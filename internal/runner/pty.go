package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/itdrills/itdrills-runner/internal/config"
	"github.com/itdrills/itdrills-runner/internal/protocol"
)

// serveStream opens an SSH PTY on host and bridges it to a new stream WebSocket.
// The returned reason is a short code for the server; details stay in the local log.
func (r *Runner) serveStream(ctx context.Context, ctrl *websocket.Conn, host config.Host, msg protocol.OpenPTY) (string, error) {
	client, err := dialSSH(ctx, host)
	if err != nil {
		return "ssh-failed", err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return "ssh-failed", err
	}
	defer session.Close()
	term := msg.Term
	if term == "" || len(term) > 32 {
		term = "xterm-256color"
	}
	rows, cols := clamp(msg.Rows, 24), clamp(msg.Cols, 80)
	if err := session.RequestPty(term, rows, cols, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
		return "ssh-failed", fmt.Errorf("pty: %w", err)
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		return "ssh-failed", err
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return "ssh-failed", err
	}
	session.Stderr = nil // a PTY merges stderr into stdout
	if cmd := persistentShell(host, msg.Terminal); cmd != "" {
		err = session.Start(cmd)
	} else {
		err = session.Shell()
	}
	if err != nil {
		return "ssh-failed", fmt.Errorf("shell: %w", err)
	}

	ws, err := r.Dialer(ctx, endpoint(r.State.Server, "/runner/v1/stream/"+msg.StreamID))
	if err != nil {
		return "stream-failed", fmt.Errorf("dial stream: %w", err)
	}
	defer ws.CloseNow()
	ws.SetReadLimit(protocol.MaxMessageBytes)
	if err := authenticate(ctx, ws, r.Identity, r.State.RunnerID, protocol.PurposeStream, msg.StreamID); err != nil {
		return "stream-failed", err
	}
	if err := writeJSON(ctx, ctrl, protocol.StreamEvent{Envelope: protocol.New(protocol.TypeStreamReady), StreamID: msg.StreamID}); err != nil {
		return "stream-failed", err
	}
	r.Log.Info("terminal open", "alias", host.Alias, "stream", msg.StreamID)

	bctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // host → browser; at EOF the shell ended: the select below sends `exit`
		defer wg.Done()
		buf := make([]byte, 16<<10)
		for {
			n, err := stdout.Read(buf)
			if n > 0 {
				if werr := ws.Write(bctx, websocket.MessageBinary, buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	go func() { // browser → host
		defer wg.Done()
		defer cancel()
		for {
			typ, data, err := ws.Read(bctx)
			if err != nil {
				return
			}
			if typ == websocket.MessageBinary {
				if _, err := stdin.Write(data); err != nil {
					return
				}
				continue
			}
			var rs protocol.Resize
			if json.Unmarshal(data, &rs) == nil && rs.Type == protocol.TypeResize {
				_ = session.WindowChange(clamp(rs.Rows, rows), clamp(rs.Cols, cols))
			}
		}
	}()

	waitErr := make(chan error, 1)
	go func() { waitErr <- session.Wait() }()
	select {
	case err := <-waitErr:
		code := 0
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitStatus()
		}
		// Shell ended: tell the browser before closing. Cancelling a read context closes a
		// coder/websocket connection, so write first and cancel afterwards.
		time.Sleep(50 * time.Millisecond) // let the last output through
		_ = writeJSON(ctx, ws, protocol.Exit{Envelope: protocol.New(protocol.TypeExit), Code: code})
		_ = ws.Close(websocket.StatusNormalClosure, "")
	case <-bctx.Done():
		_ = session.Signal(ssh.SIGHUP) // browser or server went away, or the stream was closed
	}
	cancel()
	_ = stdin.Close()
	client.Close()
	wg.Wait()
	r.Log.Info("terminal closed", "alias", host.Alias, "stream", msg.StreamID)
	return "", nil
}

// persistentShell returns the remote command that attaches terminal n to its own tmux session
// ("t1", "t2", …) on a separate tmux server (socket "itdrills", no config file), so the learner's
// own tmux setup stays untouched. Without tmux on the host: a plain login shell. "" means
// session.Shell(), as before (older servers send no terminal number, or the host opted out).
func persistentShell(host config.Host, n int) string {
	if n < 1 || n > protocol.MaxStreams || !host.Persistent() {
		return ""
	}
	return fmt.Sprintf("if command -v tmux >/dev/null 2>&1; then "+
		"exec tmux -L itdrills -f /dev/null start-server \\; set-option -g history-limit 10000 \\; "+
		"set-option -g status off \\; new-session -A -s t%d; "+
		`else exec "${SHELL:-/bin/sh}" -l; fi`, n)
}

func dialSSH(ctx context.Context, host config.Host) (*ssh.Client, error) {
	pinned, err := host.PinnedKey()
	if err != nil {
		return nil, err
	}
	keyBytes, err := os.ReadFile(host.IdentityFile)
	if err != nil {
		return nil, fmt.Errorf("identity_file: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("identity_file: %w (passphrase-protected keys are not supported yet)", err)
	}
	cfg := &ssh.ClientConfig{
		User:              host.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   ssh.FixedHostKey(pinned),
		HostKeyAlgorithms: []string{pinned.Type()},
		Timeout:           10 * time.Second,
	}
	addr := fmt.Sprintf("%s:%d", host.Address, host.Port)
	type result struct {
		c   *ssh.Client
		err error
	}
	done := make(chan result, 1)
	go func() {
		c, err := ssh.Dial("tcp", addr, cfg)
		done <- result{c, err}
	}()
	select {
	case res := <-done:
		return res.c, res.err
	case <-ctx.Done():
		go func() {
			if res := <-done; res.c != nil {
				res.c.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

func clamp(v, fallback int) int {
	if v < 1 || v > 1000 {
		return fallback
	}
	return v
}

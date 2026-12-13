package envs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Target is a machine reachable over SSH with a pinned host key.
type Target struct {
	Address string
	User    string
	Key     string // private key, OpenSSH PEM
	HostKey string // "ssh-ed25519 AAAA…"
}

// Executor runs one command on a machine and returns its exit code.
type Executor interface {
	Exec(ctx context.Context, t Target, cmd string, stdin string, out io.Writer) (int, error)
}

// SSHExecutor is the real Executor.
type SSHExecutor struct{}

func (SSHExecutor) Exec(ctx context.Context, t Target, cmd string, stdin string, out io.Writer) (int, error) {
	signer, err := ssh.ParsePrivateKey([]byte(t.Key))
	if err != nil {
		return -1, err
	}
	pinned, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.HostKey))
	if err != nil {
		return -1, fmt.Errorf("host key: %w", err)
	}
	cfg := &ssh.ClientConfig{
		User:              t.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   ssh.FixedHostKey(pinned),
		HostKeyAlgorithms: []string{pinned.Type()},
		Timeout:           10 * time.Second,
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.Address, "22"))
	if err != nil {
		return -1, err
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, t.Address, cfg)
	if err != nil {
		conn.Close()
		return -1, err
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return -1, err
	}
	defer session.Close()
	if stdin != "" {
		session.Stdin = strings.NewReader(stdin)
	}
	if out != nil {
		session.Stdout, session.Stderr = out, out
	}
	done := make(chan error, 1)
	go func() { done <- session.Run(cmd) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGTERM)
		client.Close()
		return -1, ctx.Err()
	}
	if err == nil {
		return 0, nil
	}
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		return exit.ExitStatus(), nil
	}
	return -1, err
}

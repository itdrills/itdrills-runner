package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/itdrills/itdrills-runner/internal/config"
	"github.com/itdrills/itdrills-runner/internal/envs"
	"github.com/itdrills/itdrills-runner/internal/identity"
	"github.com/itdrills/itdrills-runner/internal/protocol"
)

// --- fake ITDrills server -------------------------------------------------------------

type fakeServer struct {
	t       *testing.T
	srv     *httptest.Server
	mu      sync.Mutex
	keys    map[string]string // runner id → public key
	revoked map[string]bool
	ctrl    chan *websocket.Conn
	streams chan streamConn
	events  chan map[string]any
}

type streamConn struct {
	id   string
	conn *websocket.Conn
}

func newFakeServer(t *testing.T) *fakeServer {
	f := &fakeServer{
		t: t, keys: map[string]string{}, revoked: map[string]bool{},
		ctrl: make(chan *websocket.Conn, 4), streams: make(chan streamConn, 4), events: make(chan map[string]any, 32),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /runner/v1/register", f.register)
	mux.HandleFunc("/runner/v1/control", f.control)
	mux.HandleFunc("/runner/v1/stream/{id}", f.stream)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeServer) register(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.Token != "good-token" {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"token unknown or expired"}`))
		return
	}
	f.mu.Lock()
	f.keys["r1"] = req.PublicKey
	f.mu.Unlock()
	_, _ = w.Write([]byte(`{"runner_id":"r1"}`))
}

// handshake sends a challenge and verifies the signed answer; returns false if rejected.
func (f *fakeServer) handshake(ctx context.Context, c *websocket.Conn, purpose, streamID string) bool {
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	ch := protocol.Challenge{Envelope: protocol.New(protocol.TypeChallenge), Nonce: base64.StdEncoding.EncodeToString(nonce), Time: time.Now().Unix()}
	raw, _ := json.Marshal(ch)
	if c.Write(ctx, websocket.MessageText, raw) != nil {
		return false
	}
	_, raw, err := c.Read(ctx)
	if err != nil {
		return false
	}
	var auth protocol.Auth
	_ = json.Unmarshal(raw, &auth)
	f.mu.Lock()
	key, revoked := f.keys[auth.RunnerID], f.revoked[auth.RunnerID]
	f.mu.Unlock()
	if revoked || !identity.Verify(key, auth.Signature, protocol.SignedPayload(purpose, streamID, ch.Nonce, ch.Time)) {
		_ = c.Close(4403, "forbidden")
		return false
	}
	raw, _ = json.Marshal(protocol.New(protocol.TypeWelcome))
	return c.Write(ctx, websocket.MessageText, raw) == nil
}

func (f *fakeServer) control(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	ctx := r.Context()
	if !f.handshake(ctx, c, protocol.PurposeControl, "") {
		return
	}
	f.ctrl <- c
	for {
		_, raw, err := c.Read(ctx)
		if err != nil {
			return
		}
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil {
			f.events <- m
		}
	}
}

func (f *fakeServer) stream(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	id := r.PathValue("id")
	if !f.handshake(r.Context(), c, protocol.PurposeStream, id) {
		return
	}
	f.streams <- streamConn{id, c}
	<-r.Context().Done()
}

func (f *fakeServer) send(t *testing.T, c *websocket.Conn, v any) {
	t.Helper()
	raw, _ := json.Marshal(v)
	if err := c.Write(context.Background(), websocket.MessageText, raw); err != nil {
		t.Fatalf("send: %v", err)
	}
}

func (f *fakeServer) event(t *testing.T, typ string) map[string]any {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case m := <-f.events:
			if m["type"] == typ {
				return m
			}
		case <-deadline:
			t.Fatalf("no %q event", typ)
		}
	}
}

// --- tiny SSH server with a PTY that echoes input -------------------------------------

type sshServer struct {
	addr    string
	hostKey string // authorized_keys line
	mu      sync.Mutex
	pty     [2]uint32 // rows, cols from pty-req
	resized [2]uint32
	user    string
	execs   []string // commands received via "exec"
	ptyReqs int
}

func newSSHServer(t *testing.T, clientKey ssh.PublicKey) *sshServer {
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(hostPriv)
	s := &sshServer{hostKey: string(ssh.MarshalAuthorizedKey(signer.PublicKey()))}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if string(k.Marshal()) == string(clientKey.Marshal()) {
			s.mu.Lock()
			s.user = m.User()
			s.mu.Unlock()
			return nil, nil
		}
		return nil, errors.New("unknown key")
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s.addr = ln.Addr().String()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(nc, cfg)
		}
	}()
	return s
}

func (s *sshServer) serve(nc net.Conn, cfg *ssh.ServerConfig) {
	conn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		ch, in, err := nch.Accept()
		if err != nil {
			return
		}
		go func() {
			for req := range in {
				switch req.Type {
				case "exec":
					n := binary.BigEndian.Uint32(req.Payload)
					cmd := string(req.Payload[4 : 4+n])
					s.mu.Lock()
					s.execs = append(s.execs, cmd)
					s.mu.Unlock()
					_ = req.Reply(true, nil)
					go func() {
						if cmd == "hang" {
							return // never answers: the runner's time limit must end it
						}
						code := uint32(0)
						if strings.HasPrefix(cmd, "exit ") {
							c, _ := strconv.Atoi(strings.TrimPrefix(cmd, "exit "))
							code = uint32(c)
						}
						_, _ = ch.Write([]byte("secret output that must never leave the runner"))
						_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{code}))
						ch.Close()
					}()
				case "pty-req":
					s.mu.Lock()
					s.ptyReqs++
					s.mu.Unlock()
					// string term, uint32 cols, uint32 rows, …
					n := binary.BigEndian.Uint32(req.Payload)
					p := req.Payload[4+n:]
					s.mu.Lock()
					s.pty = [2]uint32{binary.BigEndian.Uint32(p[4:]), binary.BigEndian.Uint32(p[:4])}
					s.mu.Unlock()
					_ = req.Reply(true, nil)
				case "window-change":
					s.mu.Lock()
					s.resized = [2]uint32{binary.BigEndian.Uint32(req.Payload[4:]), binary.BigEndian.Uint32(req.Payload[:4])}
					s.mu.Unlock()
					_ = req.Reply(true, nil)
				case "shell":
					_ = req.Reply(true, nil)
				default:
					_ = req.Reply(false, nil)
				}
			}
		}()
		go func() {
			buf := make([]byte, 1024)
			for {
				n, err := ch.Read(buf)
				if err != nil {
					return
				}
				line := string(buf[:n])
				if strings.HasPrefix(line, "exit") {
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{3}))
					ch.Close()
					return
				}
				_, _ = ch.Write([]byte("echo:" + line))
			}
		}()
	}
}

// --- helpers --------------------------------------------------------------------------

type env struct {
	f      *fakeServer
	ssh    *sshServer
	runner *Runner
	dir    string
	cancel context.CancelFunc
	done   chan error
}

func setup(t *testing.T, mutate func(*config.Host)) *env {
	t.Helper()
	return setupWith(t, mutate, nil)
}

// setupWith also lets a test change the config and the runner before it starts.
func setupWith(t *testing.T, mutate func(*config.Host), prepare func(*config.Config, *Runner)) *env {
	t.Helper()
	dir := t.TempDir()
	_, clientPriv, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(clientPriv, "")
	keyPath := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	clientSigner, _ := ssh.NewSignerFromKey(clientPriv)
	s := newSSHServer(t, clientSigner.PublicKey())
	host, port, _ := net.SplitHostPort(s.addr)
	p, _ := strconv.Atoi(port)
	h := config.Host{Alias: "lab", Address: host, Port: p, User: "learner", IdentityFile: keyPath, HostKey: s.hostKey}
	if mutate != nil {
		mutate(&h)
	}
	f := newFakeServer(t)
	cfg := &config.Config{Server: f.srv.URL, StateDir: filepath.Join(dir, "state"), Hosts: []config.Host{h}}
	id, err := identity.LoadOrCreate(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	runnerID, err := Register(context.Background(), f.srv.URL, "good-token", "test", "test", id)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{
		Config: cfg, Identity: id, State: identity.State{RunnerID: runnerID, Server: f.srv.URL}, Version: "test",
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Heartbeat: 200 * time.Millisecond, PollStop: 50 * time.Millisecond,
	}
	if prepare != nil {
		prepare(cfg, r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &env{f: f, ssh: s, runner: r, dir: dir, cancel: cancel, done: make(chan error, 1)}
	go func() { e.done <- r.Run(ctx) }()
	t.Cleanup(cancel)
	return e
}

func (e *env) control(t *testing.T) *websocket.Conn {
	t.Helper()
	select {
	case c := <-e.f.ctrl:
		return c
	case <-time.After(10 * time.Second):
		t.Fatal("runner did not connect")
		return nil
	}
}

func open(alias, stream string) protocol.OpenPTY {
	return protocol.OpenPTY{Envelope: protocol.New(protocol.TypeOpenPTY), StreamID: stream, Alias: alias, Term: "xterm-256color", Rows: 30, Cols: 100}
}

// --- tests ----------------------------------------------------------------------------

func TestRegisterRejectsUnknownToken(t *testing.T) {
	f := newFakeServer(t)
	id, _ := identity.LoadOrCreate(t.TempDir())
	if _, err := Register(context.Background(), f.srv.URL, "wrong", "n", "v", id); err == nil || !strings.Contains(err.Error(), "token unknown") {
		t.Fatalf("expected rejection, got %v", err)
	}
}

func TestHelloAnnouncesOnlyAliases(t *testing.T) {
	e := setup(t, nil)
	e.control(t)
	hello := e.f.event(t, protocol.TypeHello)
	raw, _ := json.Marshal(hello)
	if !strings.Contains(string(raw), `"aliases":["lab"]`) || !strings.Contains(string(raw), `"capabilities":["pty"]`) {
		t.Fatalf("unexpected hello: %s", raw)
	}
	if strings.Contains(string(raw), "127.0.0.1") || strings.Contains(string(raw), "learner") || strings.Contains(string(raw), "id_ed25519") {
		t.Fatalf("hello leaks local details: %s", raw)
	}
}

func TestTerminalRoundTrip(t *testing.T) {
	e := setup(t, nil)
	ctrl := e.control(t)
	e.f.send(t, ctrl, open("lab", "stream-0001"))
	var sc streamConn
	select {
	case sc = <-e.f.streams:
	case <-time.After(10 * time.Second):
		t.Fatal("no stream connection")
	}
	if sc.id != "stream-0001" {
		t.Fatalf("stream id %q", sc.id)
	}
	e.f.event(t, protocol.TypeStreamReady)
	ctx := context.Background()
	if err := sc.conn.Write(ctx, websocket.MessageBinary, []byte("ls\r")); err != nil {
		t.Fatal(err)
	}
	_, data, err := sc.conn.Read(ctx)
	if err != nil || string(data) != "echo:ls\r" {
		t.Fatalf("echo: %q %v", data, err)
	}
	e.f.send(t, sc.conn, protocol.Resize{Envelope: protocol.New(protocol.TypeResize), Rows: 40, Cols: 120})
	time.Sleep(200 * time.Millisecond)
	e.ssh.mu.Lock()
	pty, resized, user := e.ssh.pty, e.ssh.resized, e.ssh.user
	e.ssh.mu.Unlock()
	if pty != [2]uint32{30, 100} || resized != [2]uint32{40, 120} || user != "learner" {
		t.Fatalf("pty %v resized %v user %q", pty, resized, user)
	}
	_ = sc.conn.Write(ctx, websocket.MessageBinary, []byte("exit\r"))
	for {
		typ, data, err := sc.conn.Read(ctx)
		if err != nil {
			t.Fatalf("expected exit message: %v", err)
		}
		if typ == websocket.MessageText {
			var ex protocol.Exit
			_ = json.Unmarshal(data, &ex)
			if ex.Type != protocol.TypeExit || ex.Code != 3 {
				t.Fatalf("exit: %s", data)
			}
			break
		}
	}
	e.f.event(t, protocol.TypeStreamDone)
	if n := e.runner.Streams(); n != 0 {
		t.Fatalf("%d streams left", n)
	}
}

func TestUnknownAliasIsRefused(t *testing.T) {
	e := setup(t, nil)
	ctrl := e.control(t)
	e.f.send(t, ctrl, open("prod-db", "stream-0002"))
	ev := e.f.event(t, protocol.TypeStreamError)
	if ev["reason"] != "unknown-alias" {
		t.Fatalf("reason %v", ev["reason"])
	}
}

func TestWrongHostKeyIsRefused(t *testing.T) {
	e := setup(t, func(h *config.Host) {
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		s, _ := ssh.NewSignerFromKey(other)
		h.HostKey = string(ssh.MarshalAuthorizedKey(s.PublicKey()))
	})
	ctrl := e.control(t)
	e.f.send(t, ctrl, open("lab", "stream-0003"))
	ev := e.f.event(t, protocol.TypeStreamError)
	if ev["reason"] != "ssh-failed" {
		t.Fatalf("reason %v", ev["reason"])
	}
}

func TestRevokeStopsTheRunner(t *testing.T) {
	e := setup(t, nil)
	ctrl := e.control(t)
	e.f.send(t, ctrl, protocol.New(protocol.TypeRevoke))
	select {
	case err := <-e.done:
		if !errors.Is(err, ErrRevoked) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("runner did not stop after revoke")
	}
}

func TestRevokedIdentityCannotReconnect(t *testing.T) {
	e := setup(t, nil)
	ctrl := e.control(t)
	e.f.mu.Lock()
	e.f.revoked["r1"] = true
	e.f.mu.Unlock()
	_ = ctrl.Close(websocket.StatusGoingAway, "restart")
	select {
	case err := <-e.done:
		if !errors.Is(err, ErrRevoked) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("runner kept retrying with a revoked identity")
	}
}

func TestEmergencyStopClosesEverythingAndStartReconnects(t *testing.T) {
	e := setup(t, nil)
	ctrl := e.control(t)
	e.f.send(t, ctrl, open("lab", "stream-0004"))
	sc := <-e.f.streams
	e.f.event(t, protocol.TypeStreamReady)
	if err := identity.SetStop(e.runner.Config.StateDir, true); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		if _, _, err := sc.conn.Read(ctx); err != nil {
			break // stream closed
		}
	}
	for {
		if _, _, err := ctrl.Read(ctx); err != nil {
			break // control connection closed
		}
	}
	select {
	case err := <-e.done:
		t.Fatalf("runner exited on emergency stop (%v); it must wait for start", err)
	case c := <-e.f.ctrl:
		_ = c
		t.Fatal("runner reconnected while the emergency stop was set")
	case <-time.After(500 * time.Millisecond):
	}
	if err := identity.SetStop(e.runner.Config.StateDir, false); err != nil {
		t.Fatal(err)
	}
	_ = e.control(t) // reconnects after start
}

func TestRegisterAndSaveUsesAFreshKeyAndKeepsTheOldOneOnFailure(t *testing.T) {
	f := newFakeServer(t)
	dir := filepath.Join(t.TempDir(), "state")
	first, err := RegisterAndSave(context.Background(), f.srv.URL, dir, "good-token", "n", "v")
	if err != nil || first.RunnerID != "r1" || first.Previous != "" {
		t.Fatalf("first: %+v %v", first, err)
	}
	key1, _ := os.ReadFile(filepath.Join(dir, "runner.key"))
	if _, err := RegisterAndSave(context.Background(), f.srv.URL, dir, "wrong", "n", "v"); err == nil {
		t.Fatal("wrong token accepted")
	}
	if kept, _ := os.ReadFile(filepath.Join(dir, "runner.key")); string(kept) != string(key1) {
		t.Fatal("failed registration replaced the identity")
	}
	if _, err := RegisterAndSave(context.Background(), f.srv.URL, dir, "good-token", "n", "v"); err != nil {
		t.Fatal(err)
	}
	if key2, _ := os.ReadFile(filepath.Join(dir, "runner.key")); string(key2) == string(key1) {
		t.Fatal("re-registration reused the old key (a revoked key would be refused)")
	}
	state, err := identity.LoadState(dir)
	if err != nil || state.RunnerID != "r1" || state.Server != f.srv.URL {
		t.Fatalf("state %+v %v", state, err)
	}
}

func TestRegisterAndSaveExplainsAMissingStateDirectory(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
	_, err := RegisterAndSave(context.Background(), "http://127.0.0.1:1", filepath.Join(parent, "state"), "t", "n", "v")
	if err == nil || !strings.Contains(err.Error(), "sudo install -d -m 700") {
		t.Fatalf("expected a hint, got %v", err)
	}
}

func TestSignatureIsBoundToPurposeAndStream(t *testing.T) {
	id, _ := identity.LoadOrCreate(t.TempDir())
	sig := id.Sign(protocol.SignedPayload(protocol.PurposeStream, "stream-a", "nonce", 1))
	if !identity.Verify(id.PublicKey(), sig, protocol.SignedPayload(protocol.PurposeStream, "stream-a", "nonce", 1)) {
		t.Fatal("own signature must verify")
	}
	for _, other := range [][]byte{
		protocol.SignedPayload(protocol.PurposeStream, "stream-b", "nonce", 1),
		protocol.SignedPayload(protocol.PurposeControl, "", "nonce", 1),
		protocol.SignedPayload(protocol.PurposeStream, "stream-a", "nonce2", 1),
		protocol.SignedPayload(protocol.PurposeStream, "stream-a", "nonce", 2),
	} {
		if identity.Verify(id.PublicKey(), sig, other) {
			t.Fatalf("signature replayable for %q", other)
		}
	}
}

func TestEndpoint(t *testing.T) {
	if got := endpoint("https://itdrills.com/", "/runner/v1/control"); got != "wss://itdrills.com/runner/v1/control" {
		t.Fatal(got)
	}
	if got := endpoint("http://127.0.0.1:8080", "/x"); got != "ws://127.0.0.1:8080/x" {
		t.Fatal(got)
	}
}

func TestReadyEnvironmentIsAnnouncedAsAlias(t *testing.T) {
	e := setup(t, nil)
	e.control(t)
	e.f.event(t, protocol.TypeHello)
	env := &envs.Env{
		ID: "abc123", Course: "linux-networking", Chapter: "tag01", ManifestVersion: 1, Backend: "multipass",
		Status: envs.StatusReady, CreatedAt: time.Now(), HostKey: e.ssh.hostKey,
		Machines: []envs.Machine{{Role: "netz", Name: "itd-abc123-netz", Address: "192.168.64.7"}},
	}
	if err := envs.Save(e.runner.Config.StateDir, env); err != nil {
		t.Fatal(err)
	}
	e.control(t) // reconnects with the new aliases
	hello := e.f.event(t, protocol.TypeHello)
	raw, _ := json.Marshal(hello)
	if !strings.Contains(string(raw), `"aliases":["lab","netz"]`) || strings.Contains(string(raw), "192.168.64.7") {
		t.Fatalf("unexpected hello: %s", raw)
	}
	if h, ok := e.runner.find("netz"); !ok || h.User != envs.Learner || h.Address != "192.168.64.7" {
		t.Fatalf("find: %+v %v", h, ok)
	}
}

// persistentRun opens terminal n and returns the commands the SSH host received via "exec".
func persistentRun(t *testing.T, mutate func(*config.Host), n int) []string {
	t.Helper()
	e := setup(t, mutate)
	ctrl := e.control(t)
	msg := open("lab", "stream-0007")
	msg.Terminal = n
	e.f.send(t, ctrl, msg)
	select {
	case <-e.f.streams:
	case <-time.After(10 * time.Second):
		t.Fatal("no stream connection")
	}
	e.ssh.mu.Lock()
	defer e.ssh.mu.Unlock()
	if e.ssh.ptyReqs != 1 {
		t.Fatalf("pty requests %d", e.ssh.ptyReqs)
	}
	return append([]string(nil), e.ssh.execs...)
}

func TestTerminalNumberAttachesToItsTmuxSession(t *testing.T) {
	execs := persistentRun(t, nil, 2)
	if len(execs) != 1 || !strings.Contains(execs[0], "tmux -L itdrills -f /dev/null") ||
		!strings.Contains(execs[0], "new-session -A -s t2;") || !strings.Contains(execs[0], `else exec "${SHELL:-/bin/sh}" -l`) {
		t.Fatalf("unexpected command: %q", execs)
	}
}

func TestPlainShellWithoutTerminalNumberOrWhenOptedOut(t *testing.T) {
	if execs := persistentRun(t, nil, 0); len(execs) != 0 {
		t.Fatalf("old servers must get a plain shell, got %q", execs)
	}
	off := false
	if execs := persistentRun(t, func(h *config.Host) { h.PersistentShell = &off }, 1); len(execs) != 0 {
		t.Fatalf("persistent_shell: false must give a plain shell, got %q", execs)
	}
	if execs := persistentRun(t, nil, protocol.MaxStreams+1); len(execs) != 0 {
		t.Fatalf("out-of-range terminal must give a plain shell, got %q", execs)
	}
}

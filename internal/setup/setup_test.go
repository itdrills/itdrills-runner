package setup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/itdrills/itdrills-runner/internal/config"
)

// sshServer is a minimal SSH server: public-key login for one key, `exec` answers with sudoExit.
type sshServer struct {
	host, port string
	key        ssh.PublicKey
	sudoExit   uint32
}

func newServer(t *testing.T, client ssh.PublicKey, sudoExit uint32) *sshServer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(k.Marshal(), client.Marshal()) {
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
	s := &sshServer{key: signer.PublicKey(), sudoExit: sudoExit}
	s.host, s.port, _ = net.SplitHostPort(ln.Addr().String())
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
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				_ = req.Reply(true, nil)
				status := make([]byte, 4)
				binary.BigEndian.PutUint32(status, s.sudoExit)
				_, _ = ch.SendRequest("exit-status", false, status)
				ch.Close()
			}
		}()
	}
}

func (s *sshServer) portInt() int { p, _ := strconv.Atoi(s.port); return p }

// clientKey writes an unencrypted ed25519 key and returns its path and public key.
func clientKey(t *testing.T, passphrase string) (string, ssh.PublicKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var block *pem.Block
	var err error
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sp, _ := ssh.NewPublicKey(pub)
	return path, sp
}

// fakeMultipass is a script that answers `multipass version`.
func fakeMultipass(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "multipass")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho 'multipass   1.15.1+mac'\necho 'multipassd  1.15.1+mac'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func newConfigPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "conf", "config.yaml")
}

func TestSaveWritesPrivateValidFileAndKeepsBackup(t *testing.T) {
	path := newConfigPath(t)
	c := &config.Config{Server: config.DefaultServer, StateDir: t.TempDir()}
	if err := SetMultipass(c, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", st.Mode(), err)
	}
	dir, _ := os.Stat(filepath.Dir(path))
	if dir.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", dir.Mode())
	}
	body, _ := os.ReadFile(path)
	for _, want := range []string{"max_cpus: 4", "max_memory_gb: 8", "max_disk_gb: 60", "enabled: true"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("missing %q in\n%s", want, body)
		}
	}
	if strings.Contains(string(body), "proxmox") || strings.Contains(string(body), "binary") || strings.Contains(string(body), "hosts") {
		t.Errorf("empty sections written:\n%s", body)
	}
	if _, err := config.Load(path); err != nil {
		t.Fatal(err)
	}
	c.Environments.Multipass.MaxCPUs = 2
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	if bak, _ := os.ReadFile(path + ".bak"); !strings.Contains(string(bak), "max_cpus: 4") {
		t.Fatalf("backup missing the old content:\n%s", bak)
	}
}

func TestSaveRejectsInvalidAndKeepsOldFile(t *testing.T) {
	path := newConfigPath(t)
	c := &config.Config{Server: config.DefaultServer, StateDir: t.TempDir()}
	_ = SetMultipass(c, 0, 0, 0)
	if err := Save(path, c); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	c.Server = "http://example.com" // plain http is invalid
	if err := Save(path, c); err == nil {
		t.Fatal("expected an error")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("old file changed")
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".config-") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
	empty := &config.Config{Server: config.DefaultServer, StateDir: t.TempDir()}
	if err := Save(newConfigPath(t), empty); err == nil {
		t.Fatal("saving nothing must fail")
	}
}

func TestEditHosts(t *testing.T) {
	c := &config.Config{}
	h := config.Host{Alias: "k0s-ctrl", Address: "10.0.0.1", User: "learner", IdentityFile: "/k", HostKey: "x"}
	if err := AddHost(c, h); err != nil {
		t.Fatal(err)
	}
	if c.Hosts[0].Port != 22 {
		t.Fatal("default port")
	}
	if err := AddHost(c, h); err == nil {
		t.Fatal("duplicate alias accepted")
	}
	bad := h
	bad.Alias = "K0S_ctrl"
	if err := AddHost(c, bad); err == nil {
		t.Fatal("invalid alias accepted")
	}
	root := h
	root.Alias, root.User = "w1", "root"
	if err := AddHost(c, root); err == nil {
		t.Fatal("root accepted")
	}
	if err := RemoveHost(c, "nope"); err == nil {
		t.Fatal("unknown alias removed")
	}
	if err := RemoveHost(c, "k0s-ctrl"); err != nil || len(c.Hosts) != 0 {
		t.Fatalf("remove: %v %v", err, c.Hosts)
	}
}

func TestProbeHostKeyLoginAndSudo(t *testing.T) {
	keyPath, pub := clientKey(t, "")
	srv := newServer(t, pub, 0)
	ctx := context.Background()
	key, err := FetchHostKey(ctx, srv.host, srv.portInt())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key.Marshal(), srv.key.Marshal()) {
		t.Fatal("wrong host key")
	}
	if fp := Fingerprint(key); !strings.HasPrefix(fp, "ED25519 SHA256:") {
		t.Fatalf("fingerprint %q", fp)
	}
	h := config.Host{Alias: "a", Address: srv.host, Port: srv.portInt(), User: "learner", IdentityFile: keyPath, HostKey: AuthorizedKey(key)}
	login, err := TestLogin(ctx, h)
	if err != nil || !login.SudoOK {
		t.Fatalf("login %+v %v", login, err)
	}
	noSudo := newServer(t, pub, 1)
	k2, _ := FetchHostKey(ctx, noSudo.host, noSudo.portInt())
	h2 := h
	h2.Port, h2.HostKey = noSudo.portInt(), AuthorizedKey(k2)
	if login, err := TestLogin(ctx, h2); err != nil || login.SudoOK {
		t.Fatalf("sudo with password must be reported: %+v %v", login, err)
	}
	// a pinned key that does not match must refuse the login
	h3 := h
	h3.HostKey = AuthorizedKey(k2)
	if _, err := TestLogin(ctx, h3); err == nil {
		t.Fatal("login with a wrong pinned key")
	}
	// nothing listens on a closed port
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if _, err := FetchHostKey(ctx, "127.0.0.1", closed); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("closed port: %v", err)
	}
}

func TestPassphraseKeyIsRejectedClearly(t *testing.T) {
	path, _ := clientKey(t, "secret")
	if _, err := LoadIdentity(path); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("got %v", err)
	}
	if _, err := LoadIdentity(filepath.Join(t.TempDir(), "missing")); err == nil || !strings.Contains(err.Error(), "ssh-keygen") {
		t.Fatalf("missing key: %v", err)
	}
}

func run(t *testing.T, w *Wizard, input string) string {
	t.Helper()
	var out bytes.Buffer
	w.In, w.Out = bufio.NewReader(strings.NewReader(input)), &out
	if err := w.Run(context.Background()); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	return out.String()
}

func TestWizardFirstRunAndExtend(t *testing.T) {
	keyPath, pub := clientKey(t, "")
	srv := newServer(t, pub, 0)
	path := newConfigPath(t)
	var registered string
	w := &Wizard{
		Path:            path,
		MultipassBinary: fakeMultipass(t),
		Register: func(_ context.Context, server, stateDir, code string) (string, error) {
			registered = server + " " + code
			return "r_test", nil
		},
	}
	input := strings.Join([]string{
		"",         // server
		"",         // multipass yes
		"", "", "", // limits
		"y",         // add machines
		"k0s-ctrl",  // name
		srv.host,    // address
		srv.port,    // port
		"",          // user learner
		keyPath,     // key
		"y",         // fingerprint matches
		"n",         // another
		"7KQM-R2XD", // code
	}, "\n") + "\n"
	out := run(t, w, input)
	for _, want := range []string{"multipass 1.15.1+mac found", "Host key of " + srv.host + ": ED25519 SHA256:", "Login as learner@" + srv.host + " · sudo without password", "Check: multipass · k0s-ctrl", "Registered (r_test)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in output:\n%s", want, out)
		}
	}
	if registered != config.DefaultServer+" 7KQM-R2XD" {
		t.Fatalf("register called with %q", registered)
	}
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	h, ok := c.Find("k0s-ctrl")
	if !ok || h.User != "learner" || h.Port != srv.portInt() || !c.Environments.Multipass.Enabled {
		t.Fatalf("saved %+v", c)
	}
	if k, _ := h.PinnedKey(); !bytes.Equal(k.Marshal(), srv.key.Marshal()) {
		t.Fatal("pinned key differs from the server's")
	}

	// second run: defaults are the saved values; add a machine, nothing else changes
	srv2 := newServer(t, pub, 0)
	w.Register = func(context.Context, string, string, string) (string, error) { return "r_second", nil }
	input = strings.Join([]string{"", "", "", "", "", "a", "k0s-w1", srv2.host, srv2.port, "", keyPath, "y", "c", ""}, "\n") + "\n"
	out = run(t, w, input)
	if !strings.Contains(out, "Machines: k0s-ctrl") || !strings.Contains(out, "Check: multipass · k0s-ctrl · k0s-w1") {
		t.Fatalf("second run:\n%s", out)
	}
	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Fatal("no backup on the second run")
	}
	c, _ = config.Load(path)
	if len(c.Hosts) != 2 {
		t.Fatalf("hosts %v", c.Aliases())
	}
}

func TestWizardRefusedFingerprintSavesNothing(t *testing.T) {
	keyPath, pub := clientKey(t, "")
	srv := newServer(t, pub, 0)
	path := newConfigPath(t)
	w := &Wizard{Path: path, MultipassBinary: fakeMultipass(t)}
	input := strings.Join([]string{"", "n", "y", "k0s-ctrl", srv.host, srv.port, "", keyPath, "n", "n"}, "\n") + "\n"
	var out bytes.Buffer
	w.In, w.Out = bufio.NewReader(strings.NewReader(input)), &out
	err := w.Run(context.Background())
	if err == nil || !strings.Contains(out.String(), "may not be your machine") {
		t.Fatalf("err=%v\n%s", err, out.String())
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("a configuration was written")
	}
}

func TestWizardAbortOnEndOfInput(t *testing.T) {
	path := newConfigPath(t)
	w := &Wizard{Path: path, MultipassBinary: fakeMultipass(t), In: bufio.NewReader(strings.NewReader("\n")), Out: &bytes.Buffer{}}
	if err := w.Run(context.Background()); !errors.Is(err, ErrAborted) {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("written although aborted")
	}
}

func TestConfigCommands(t *testing.T) {
	keyPath, pub := clientKey(t, "")
	srv := newServer(t, pub, 1) // sudo needs a password: warn, still add
	path := newConfigPath(t)
	ctx := context.Background()
	var out bytes.Buffer
	if err := Command(ctx, []string{"multipass", "-config", path, "-cpus", "2"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	key, _ := FetchHostKey(ctx, srv.host, srv.portInt())
	fp := ssh.FingerprintSHA256(key)
	wrong := strings.Replace(fp, fp[len(fp)-3:], "AAA", 1)
	if err := Command(ctx, []string{"add-host", "k0s-ctrl", "learner@" + srv.host, "-port", srv.port, "-identity", keyPath, "-fingerprint", wrong, "-config", path}, nil, &out); err == nil {
		t.Fatal("wrong fingerprint accepted")
	}
	out.Reset()
	if err := Command(ctx, []string{"add-host", "k0s-ctrl", "learner@" + srv.host, "-port", srv.port, "-identity", keyPath, "-fingerprint", fp, "-config", path}, nil, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "sudo asks for a password") {
		t.Errorf("no sudo warning:\n%s", out.String())
	}
	out.Reset()
	if err := Command(ctx, []string{"show", "-config", path}, nil, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"multipass:   on · 2 CPU", "k0s-ctrl", "ED25519 " + fp} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("show misses %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "PRIVATE") || strings.Contains(out.String(), "AAAA") {
		t.Errorf("show leaks key material:\n%s", out.String())
	}
	if err := Command(ctx, []string{"remove-host", "k0s-ctrl", "-config", path}, nil, &out); err != nil {
		t.Fatal(err)
	}
	c, _ := config.Load(path)
	if len(c.Hosts) != 0 || c.Environments.Multipass.MaxCPUs != 2 {
		t.Fatalf("after remove: %+v", c)
	}
	if err := Command(ctx, []string{"bogus"}, nil, &out); err == nil {
		t.Fatal("unknown sub-command accepted")
	}
}

func TestDefaultPath(t *testing.T) {
	t.Setenv("ITDRILLS_RUNNER_CONFIG", "/tmp/x.yaml")
	if DefaultPath() != "/tmp/x.yaml" {
		t.Fatal("env override ignored")
	}
	if DefaultStateDir("/etc/itdrills-runner/config.yaml") != "/var/lib/itdrills-runner" {
		t.Fatal("system state dir")
	}
}

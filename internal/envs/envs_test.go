package envs

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

const script = "#!/bin/sh\nset -eu\nhostnamectl set-hostname netz\n"

func bundleJSON(mutate func(map[string]any)) []byte {
	sum := sha256.Sum256([]byte(script))
	b := map[string]any{
		"format": Format, "course": "linux-networking", "chapter": "tag01", "manifest_version": 1,
		"session_minutes": 135, "arch": []string{"amd64", "arm64"}, "backends": []string{"multipass", "proxmox"},
		"nodes":     []map[string]any{{"role": "netz", "image": "ubuntu-24.04", "cpus": 2, "memory_gb": 4, "disk_gb": 20}},
		"setup":     []map[string]any{{"name": "gelaende", "sha256": hex.EncodeToString(sum[:]), "script": script}},
		"readiness": []map[string]any{{"id": "gelaende", "role": "netz", "cmd": "command -v vtysh"}},
	}
	if mutate != nil {
		mutate(b)
	}
	raw, _ := json.MarshalIndent(b, "", "  ")
	return raw
}

func sign(t *testing.T, data []byte) (string, []ed25519.PublicKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)), []ed25519.PublicKey{pub}
}

func verified(t *testing.T) *Bundle {
	t.Helper()
	data := bundleJSON(nil)
	sig, keys := sign(t, data)
	b, err := Verify(data, sig, keys)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// --- bundle ---------------------------------------------------------------------------

func TestVerifyAcceptsOnlySignedValidBundles(t *testing.T) {
	data := bundleJSON(nil)
	sig, keys := sign(t, data)
	if _, err := Verify(data, sig, keys); err != nil {
		t.Fatalf("valid bundle refused: %v", err)
	}
	if _, err := Verify(data, sig, nil); err == nil {
		t.Fatal("accepted without trusted keys")
	}
	_, other := sign(t, data)
	if _, err := Verify(data, sig, other); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("foreign key: %v", err)
	}
	tampered := []byte(strings.Replace(string(data), "netz", "evil", 1))
	if _, err := Verify(tampered, sig, keys); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered: %v", err)
	}
}

func TestVerifyRejectsInvalidContentEvenWhenSigned(t *testing.T) {
	cases := map[string]func(map[string]any){
		"checks format": func(b map[string]any) { b["format"] = "itdrills-checks/v1" },
		"unknown field": func(b map[string]any) { b["run_as"] = "root" },
		"sha mismatch": func(b map[string]any) {
			b["setup"] = []map[string]any{{"name": "gelaende", "sha256": strings.Repeat("0", 64), "script": script}}
		},
		"image": func(b map[string]any) {
			b["nodes"] = []map[string]any{{"role": "netz", "image": "debian-12", "cpus": 2, "memory_gb": 4, "disk_gb": 20}}
		},
		"too big": func(b map[string]any) {
			b["nodes"] = []map[string]any{{"role": "netz", "image": "ubuntu-24.04", "cpus": 64, "memory_gb": 4, "disk_gb": 20}}
		},
		"probe on unknown role": func(b map[string]any) {
			b["readiness"] = []map[string]any{{"id": "x", "role": "cp1", "cmd": "true"}}
		},
	}
	for name, mutate := range cases {
		data := bundleJSON(mutate)
		sig, keys := sign(t, data)
		if _, err := Verify(data, sig, keys); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// --- cloud-init -----------------------------------------------------------------------

func TestUserDataPinsHostKeyAndCreatesTwoUsers(t *testing.T) {
	learner, _ := NewKeyPair(Learner)
	admin, _ := NewKeyPair(Admin)
	host, _ := NewKeyPair("itd-abc123")
	ud, err := UserData("netz", learner, admin, host)
	if err != nil || !strings.HasPrefix(ud, "#cloud-config\n") {
		t.Fatalf("%v %q", err, ud[:20])
	}
	var c map[string]any
	if err := yaml.Unmarshal([]byte(ud), &c); err != nil {
		t.Fatal(err)
	}
	if c["hostname"] != "netz" || c["disable_root"] != true || c["ssh_deletekeys"] != true {
		t.Fatalf("config %v", c)
	}
	keys := c["ssh_keys"].(map[string]any)
	if keys["ed25519_public"] != host.Public || !strings.Contains(keys["ed25519_private"].(string), "OPENSSH PRIVATE KEY") {
		t.Fatal("host key not set")
	}
	if !strings.Contains(ud, learner.Public) || !strings.Contains(ud, admin.Public) || strings.Contains(ud, learner.Private) {
		t.Fatal("user keys wrong")
	}
}

// --- multipass ------------------------------------------------------------------------

type call struct {
	stdin string
	args  []string
}

func fakeMultipass(t *testing.T, replies map[string]string) (*Multipass, *[]call) {
	t.Helper()
	var calls []call
	run := func(_ context.Context, stdin, name string, args ...string) ([]byte, error) {
		if name != "multipass" {
			t.Fatalf("ran %s", name)
		}
		calls = append(calls, call{stdin, args})
		return []byte(replies[args[0]]), nil
	}
	return &Multipass{Run: run}, &calls
}

func TestMultipassCommands(t *testing.T) {
	mp, calls := fakeMultipass(t, map[string]string{
		"info": `{"info":{"itd-abc123-netz":{"ipv4":["192.168.64.7"]}}}`,
		"list": `{"list":[{"name":"itd-abc123-netz"},{"name":"mine"}]}`,
	})
	ctx := context.Background()
	if err := mp.Launch(ctx, "itd-abc123-netz", Node{Role: "netz", Image: "ubuntu-24.04", CPUs: 2, MemoryGB: 4, DiskGB: 20}, "#cloud-config\n"); err != nil {
		t.Fatal(err)
	}
	got := strings.Join((*calls)[0].args, " ")
	want := "launch 24.04 --name itd-abc123-netz --cpus 2 --memory 4G --disk 20G --cloud-init - --timeout 900"
	if got != want || (*calls)[0].stdin != "#cloud-config\n" {
		t.Fatalf("launch: %q stdin %q", got, (*calls)[0].stdin)
	}
	if addr, err := mp.Address(ctx, "itd-abc123-netz"); err != nil || addr != "192.168.64.7" {
		t.Fatalf("address %q %v", addr, err)
	}
	if names, _ := mp.List(ctx); strings.Join(names, ",") != "itd-abc123-netz,mine" {
		t.Fatalf("list %v", names)
	}
	_ = mp.Delete(ctx, "itd-abc123-netz")
	if got := strings.Join((*calls)[len(*calls)-1].args, " "); got != "delete --purge itd-abc123-netz" {
		t.Fatalf("delete: %q", got)
	}
}

// --- manager --------------------------------------------------------------------------

type fakeBackend struct {
	mu       sync.Mutex
	machines map[string]bool
	deleted  []string
	failOn   string
}

func newBackend(existing ...string) *fakeBackend {
	f := &fakeBackend{machines: map[string]bool{}}
	for _, n := range existing {
		f.machines[n] = true
	}
	return f
}

func (f *fakeBackend) Name() string { return "multipass" }
func (f *fakeBackend) Launch(_ context.Context, name string, _ Node, ud string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.Contains(ud, "#cloud-config") {
		return errors.New("no user data")
	}
	if f.failOn == "launch" {
		return errors.New("launch failed")
	}
	f.machines[name] = true
	return nil
}
func (f *fakeBackend) Address(context.Context, string) (string, error) { return "192.168.64.7", nil }
func (f *fakeBackend) Delete(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.machines, name)
	f.deleted = append(f.deleted, name)
	return nil
}
func (f *fakeBackend) List(context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for n := range f.machines {
		out = append(out, n)
	}
	return out, nil
}

type execCall struct{ user, cmd, stdin string }

type fakeExec struct {
	mu        sync.Mutex
	calls     []execCall
	setupExit int
	notReady  int // readiness fails this many times
}

func (f *fakeExec) Exec(_ context.Context, t Target, cmd, stdin string, out io.Writer) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, execCall{t.User, cmd, stdin})
	switch {
	case cmd == "sudo -n sh -s":
		if out != nil {
			_, _ = io.WriteString(out, "setup output stays local\n")
		}
		return f.setupExit, nil
	case t.User == Learner && f.notReady > 0:
		f.notReady--
		return 1, nil
	}
	return 0, nil
}

func manager(t *testing.T, b Backend, ex Executor) *Manager {
	t.Helper()
	return &Manager{
		StateDir: t.TempDir(), Backend: b, Exec: ex, Arch: "arm64", RetryWait: 1,
		Limits:     Limits{MaxCPUs: 4, MaxMemoryGB: 8, MaxDiskGB: 60},
		FreeMemory: func() (float64, error) { return 10, nil },
	}
}

func TestUpCreatesSetsUpChecksAndOffersAliases(t *testing.T) {
	be, ex := newBackend("mine"), &fakeExec{notReady: 2}
	m := manager(t, be, ex)
	e, err := m.Up(context.Background(), verified(t))
	if err != nil {
		t.Fatal(err)
	}
	if e.Status != StatusReady || len(e.Machines) != 1 || e.Machines[0].Name != "itd-"+e.ID+"-netz" {
		t.Fatalf("env %+v", e)
	}
	var setup *execCall
	for i := range ex.calls {
		if ex.calls[i].cmd == "sudo -n sh -s" {
			setup = &ex.calls[i]
		}
	}
	if setup == nil || setup.user != Admin || setup.stdin != script {
		t.Fatalf("setup must run as %s with the signed script on stdin: %+v", Admin, setup)
	}
	last := ex.calls[len(ex.calls)-1]
	if last.user != Learner || last.cmd != "command -v vtysh" {
		t.Fatalf("readiness must run as learner: %+v", last)
	}
	for _, f := range []string{"learner.key", "admin.key", "env.json"} {
		info, err := os.Stat(filepath.Join(Dir(m.StateDir, e.ID), f))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, err, info.Mode())
		}
	}
	hosts := Hosts(m.StateDir)
	if len(hosts) != 1 || hosts[0].Alias != "netz" || hosts[0].User != Learner || hosts[0].HostKey != e.HostKey {
		t.Fatalf("hosts %+v", hosts)
	}
	if Stamp(m.StateDir) != e.ID {
		t.Fatal("stamp must name the ready environment")
	}
}

func TestCheckRefusesLocallyWithoutNumbersInTheReason(t *testing.T) {
	b := verified(t)
	cases := map[string]func(*Manager){
		ReasonBackendOff: func(m *Manager) { m.Backend = nil },
		ReasonArch:       func(m *Manager) { m.Arch = "riscv64" },
		ReasonLimits:     func(m *Manager) { m.Limits.MaxMemoryGB = 2 },
		ReasonMemory:     func(m *Manager) { m.FreeMemory = func() (float64, error) { return 3, nil } },
		ReasonAliasInUse: func(m *Manager) { m.TakenAlias = func(a string) bool { return a == "netz" } },
	}
	for reason, mutate := range cases {
		m := manager(t, newBackend(), &fakeExec{})
		mutate(m)
		var refused *Refused
		if err := m.Check(b); !errors.As(err, &refused) || refused.Reason != reason {
			t.Errorf("%s: got %v", reason, err)
		}
	}
	m := manager(t, newBackend(), &fakeExec{})
	if _, err := m.Up(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	var refused *Refused
	if err := m.Check(b); !errors.As(err, &refused) || refused.Reason != ReasonOneAtATime {
		t.Fatalf("second environment: %v", err)
	}
}

func TestFailedSetupKeepsTheRecordAndNoAliases(t *testing.T) {
	m := manager(t, newBackend(), &fakeExec{setupExit: 3})
	e, err := m.Up(context.Background(), verified(t))
	if err == nil || e == nil || e.Status != StatusFailed || !strings.Contains(e.Error, "exit 3") {
		t.Fatalf("got %+v %v", e, err)
	}
	if len(Hosts(m.StateDir)) != 0 {
		t.Fatal("failed environment offered as alias")
	}
	log, _ := os.ReadFile(filepath.Join(Dir(m.StateDir, e.ID), "logs", "netz-gelaende.log"))
	if string(log) != "setup output stays local\n" {
		t.Fatalf("log %q", log)
	}
}

func TestDeleteRemovesOnlyItsOwnMachines(t *testing.T) {
	be := newBackend("mine", "itd-ffffff-netz")
	m := manager(t, be, &fakeExec{})
	e, err := m.Up(context.Background(), verified(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Delete(context.Background(), e.ID); err != nil {
		t.Fatal(err)
	}
	if strings.Join(be.deleted, ",") != "itd-"+e.ID+"-netz" || !be.machines["mine"] || !be.machines["itd-ffffff-netz"] {
		t.Fatalf("deleted %v, left %v", be.deleted, be.machines)
	}
	if _, err := Load(m.StateDir, e.ID); err == nil {
		t.Fatal("record still there")
	}
}

func TestDeleteRefusesATamperedRecord(t *testing.T) {
	be := newBackend("mine")
	m := manager(t, be, &fakeExec{})
	e, _ := m.Up(context.Background(), verified(t))
	e.Machines[0].Name = "mine"
	_ = Save(m.StateDir, e)
	if err := m.Delete(context.Background(), e.ID); err == nil || !be.machines["mine"] {
		t.Fatalf("deleted a machine without the prefix: %v", err)
	}
	if err := m.Delete(context.Background(), "../etc"); err == nil {
		t.Fatal("accepted a path as id")
	}
}

func TestLaunchFailureIsRecordedSoDeleteFindsIt(t *testing.T) {
	be := newBackend()
	be.failOn = "launch"
	m := manager(t, be, &fakeExec{})
	e, err := m.Up(context.Background(), verified(t))
	if err == nil || e.Status != StatusFailed || len(e.Machines) != 1 {
		t.Fatalf("got %+v %v", e, err)
	}
	if err := m.Delete(context.Background(), e.ID); err != nil {
		t.Fatal(err)
	}
}

// --- memory ---------------------------------------------------------------------------

func TestMemoryParsers(t *testing.T) {
	vm := "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:                               65536.\nPages active:                            999999.\nPages inactive:                           65536.\nPages speculative:                            0.\nPages purgeable:                              0.\n"
	if gb, err := darwinAvailable(vm); err != nil || gb != 2 {
		t.Fatalf("darwin %v %v", gb, err)
	}
	if gb, err := darwinLevel("50\n17179869184\n"); err != nil || gb != 8 {
		t.Fatalf("darwin level %v %v", gb, err)
	}
	path := filepath.Join(t.TempDir(), "meminfo")
	_ = os.WriteFile(path, []byte("MemTotal:       16384000 kB\nMemAvailable:    4194304 kB\n"), 0o600)
	if gb, err := linuxAvailable(path); err != nil || gb != 4 {
		t.Fatalf("linux %v %v", gb, err)
	}
}

func TestSignValidatesAndIsRecognised(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	data := bundleJSON(nil)
	sig, err := Sign(priv, data)
	if err != nil || !IsEnvBundle(data) {
		t.Fatalf("%v", err)
	}
	if _, err := Verify(data, sig, []ed25519.PublicKey{priv.Public().(ed25519.PublicKey)}); err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(priv, bundleJSON(func(b map[string]any) { b["nodes"] = []any{} })); err == nil {
		t.Fatal("signed an invalid bundle")
	}
	if IsEnvBundle([]byte(`{"format":"itdrills-checks/v1"}`)) {
		t.Fatal("check bundle taken for an environment bundle")
	}
}

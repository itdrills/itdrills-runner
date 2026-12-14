package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/itdrills/itdrills-runner/internal/config"
	"github.com/itdrills/itdrills-runner/internal/envs"
	"github.com/itdrills/itdrills-runner/internal/protocol"
)

const envScript = "#!/bin/sh\nset -eu\nhostnamectl set-hostname netz\n"

func envBundle() []byte {
	sum := sha256.Sum256([]byte(envScript))
	raw, _ := json.Marshal(map[string]any{
		"format": envs.Format, "course": "linux-networking", "chapter": "tag01", "manifest_version": 1,
		"session_minutes": 135, "arch": []string{"amd64", "arm64"}, "backends": []string{"multipass"},
		"nodes":     []map[string]any{{"role": "netz", "image": "ubuntu-24.04", "cpus": 2, "memory_gb": 4, "disk_gb": 20}},
		"setup":     []map[string]any{{"name": "gelaende", "sha256": hex.EncodeToString(sum[:]), "script": envScript}},
		"readiness": []map[string]any{{"id": "gelaende", "role": "netz", "cmd": "command -v vtysh"}},
	})
	return raw
}

type memBackend struct {
	mu       sync.Mutex
	machines map[string]bool
	block    bool // Launch waits until cancelled (a slow download)
}

func (b *memBackend) Name() string { return "multipass" }
func (b *memBackend) Launch(ctx context.Context, name string, _ envs.Node, _ string) error {
	b.mu.Lock()
	b.machines[name] = true
	block := b.block
	b.mu.Unlock()
	if block {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}
func (b *memBackend) Address(context.Context, string) (string, error) { return "127.0.0.1", nil }
func (b *memBackend) Delete(_ context.Context, name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.machines, name)
	return nil
}
func (b *memBackend) List(context.Context) ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for n := range b.machines {
		out = append(out, n)
	}
	return out, nil
}
func (b *memBackend) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.machines)
}

type okExec struct{}

func (okExec) Exec(context.Context, envs.Target, string, string, io.Writer) (int, error) {
	return 0, nil
}

type envTest struct {
	*env
	priv    ed25519.PrivateKey
	backend *memBackend
	free    float64
}

func setupEnvs(t *testing.T) *envTest {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	trusted = []ed25519.PublicKey{pub}
	t.Cleanup(func() { trusted = nil })
	et := &envTest{priv: priv, backend: &memBackend{machines: map[string]bool{}}, free: 12}
	et.env = setupWith(t, nil, func(c *config.Config, r *Runner) {
		c.Environments.Multipass = config.Multipass{Enabled: true, MaxCPUs: 4, MaxMemoryGB: 8, MaxDiskGB: 60}
		r.NewManager = func() *envs.Manager {
			return &envs.Manager{
				StateDir: c.StateDir, Backend: et.backend, Exec: okExec{}, RetryWait: 1,
				Limits:     envs.Limits{MaxCPUs: 4, MaxMemoryGB: 8, MaxDiskGB: 60},
				FreeMemory: func() (float64, error) { return et.free, nil },
			}
		}
	})
	return et
}

func (et *envTest) create(id string, data []byte, dry bool) protocol.CreateEnv {
	return protocol.CreateEnv{
		Envelope: protocol.New(protocol.TypeCreateEnv), RequestID: id, DryRun: dry,
		Bundle:    base64.StdEncoding.EncodeToString(data),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(et.priv, data)),
	}
}

func TestCreateEnvReportsStepsThenAnnouncesTheRole(t *testing.T) {
	et := setupEnvs(t)
	ctrl := et.control(t)
	hello, _ := json.Marshal(et.f.event(t, protocol.TypeHello))
	if !strings.Contains(string(hello), `"env"`) || !strings.Contains(string(hello), `"env_backends":["multipass"]`) {
		t.Fatalf("hello: %s", hello)
	}
	et.f.send(t, ctrl, et.create("env-req-0001", envBundle(), true))
	if ev := et.f.event(t, protocol.TypeEnvChecked); ev["request_id"] != "env-req-0001" {
		t.Fatalf("dry run: %v", ev)
	}
	if et.backend.count() != 0 {
		t.Fatal("dry run created a machine")
	}
	et.f.send(t, ctrl, et.create("env-req-0002", envBundle(), false))
	var steps []string
	for _, want := range []string{"started", "create", "setup", "readiness"} {
		ev := et.f.event(t, protocol.TypeEnvProgress)
		steps = append(steps, ev["step"].(string))
		if ev["step"] != want {
			t.Fatalf("steps %v, want %s", steps, want)
		}
	}
	ready := et.f.event(t, protocol.TypeEnvReady)
	raw, _ := json.Marshal(ready)
	if !strings.Contains(string(raw), `"roles":["netz"]`) || strings.Contains(string(raw), "127.0.0.1") {
		t.Fatalf("ready: %s", raw)
	}
	ctrl = et.control(t) // reconnects with the new alias
	hello, _ = json.Marshal(et.f.event(t, protocol.TypeHello))
	if !strings.Contains(string(hello), `"aliases":["lab","netz"]`) || !strings.Contains(string(hello), `"status":"ready"`) ||
		strings.Contains(string(hello), "127.0.0.1") {
		t.Fatalf("hello after ready: %s", hello)
	}
	envID := ready["env_id"].(string)
	et.f.send(t, ctrl, protocol.DeleteEnv{Envelope: protocol.New(protocol.TypeDeleteEnv), RequestID: "env-req-0003", EnvID: envID})
	if ev := et.f.event(t, protocol.TypeEnvDeleted); ev["env_id"] != envID || et.backend.count() != 0 {
		t.Fatalf("delete: %v, machines %d", ev, et.backend.count())
	}
}

func TestCreateEnvRefusals(t *testing.T) {
	et := setupEnvs(t)
	ctrl := et.control(t)
	et.f.event(t, protocol.TypeHello)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	foreign := et.create("env-req-0010", envBundle(), false)
	foreign.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(stranger, envBundle()))
	cases := []struct {
		msg    any
		reason string
	}{
		{foreign, "bad-signature"},
		{protocol.DeleteEnv{Envelope: protocol.New(protocol.TypeDeleteEnv), RequestID: "env-req-0011", EnvID: "../etc"}, "unknown-env"},
	}
	for _, c := range cases {
		et.f.send(t, ctrl, c.msg)
		if ev := et.f.event(t, protocol.TypeEnvError); ev["reason"] != c.reason {
			t.Fatalf("got %v, want %s", ev, c.reason)
		}
	}
	et.free = 2
	et.f.send(t, ctrl, et.create("env-req-0012", envBundle(), true))
	ev := et.f.event(t, protocol.TypeEnvError)
	raw, _ := json.Marshal(ev)
	if ev["reason"] != envs.ReasonMemory || strings.ContainsAny(string(raw), "0123456789.") && strings.Contains(string(raw), "GB") {
		t.Fatalf("memory refusal: %s", raw)
	}
	if et.backend.count() != 0 {
		t.Fatal("machine created despite refusals")
	}
}

func TestEnvNeedsTrustedKeys(t *testing.T) {
	e := setupWith(t, nil, func(c *config.Config, r *Runner) {
		c.Environments.Multipass = config.Multipass{Enabled: true, MaxCPUs: 4, MaxMemoryGB: 8, MaxDiskGB: 60}
		r.TrustedKeys = []ed25519.PublicKey{} // no keys, not even the compiled-in ones
	})
	ctrl := e.control(t)
	hello, _ := json.Marshal(e.f.event(t, protocol.TypeHello))
	if strings.Contains(string(hello), `"env"`) {
		t.Fatalf("env offered without trusted keys: %s", hello)
	}
	e.f.send(t, ctrl, protocol.CreateEnv{Envelope: protocol.New(protocol.TypeCreateEnv), RequestID: "env-req-0020", Bundle: "e30=", Signature: "x"})
	if ev := e.f.event(t, protocol.TypeEnvError); ev["reason"] != "not-enabled" {
		t.Fatalf("got %v", ev)
	}
}

func TestDeleteCancelsAnEnvironmentBeingCreated(t *testing.T) {
	et := setupEnvs(t)
	et.backend.block = true
	ctrl := et.control(t)
	et.f.event(t, protocol.TypeHello)
	et.f.send(t, ctrl, et.create("env-req-0030", envBundle(), false))
	started := et.f.event(t, protocol.TypeEnvProgress)
	et.f.event(t, protocol.TypeEnvProgress) // create: Launch now hangs
	id := started["env_id"].(string)
	et.f.send(t, ctrl, protocol.DeleteEnv{Envelope: protocol.New(protocol.TypeDeleteEnv), RequestID: "env-req-0031", EnvID: id})
	if ev := et.f.event(t, protocol.TypeEnvError); ev["request_id"] != "env-req-0030" || ev["env_id"] != id {
		t.Fatalf("creation must end with an error: %v", ev)
	}
	if ev := et.f.event(t, protocol.TypeEnvDeleted); ev["env_id"] != id || et.backend.count() != 0 {
		t.Fatalf("delete: %v, machines %d", ev, et.backend.count())
	}
}

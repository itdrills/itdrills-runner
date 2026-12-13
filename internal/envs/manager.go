package envs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/itdrills/itdrills-runner/internal/config"
)

// Limits are the local caps from config.yaml; an environment above any of them is refused.
type Limits struct {
	MaxCPUs     int
	MaxMemoryGB int
	MaxDiskGB   int
}

// Refusal reasons. Only these words ever leave the machine – no numbers about the user's hardware.
const (
	ReasonBackendOff  = "backend-aus"
	ReasonArch        = "arch-fehlt"
	ReasonLimits      = "ueber-grenzen"
	ReasonMemory      = "zu-wenig-speicher"
	ReasonOneAtATime  = "schon-eine-umgebung"
	ReasonAliasInUse  = "alias-belegt"
	memoryHeadroomGB  = 1.0
	readinessAttempts = 30
)

// Refused explains why an environment cannot be created here.
type Refused struct {
	Reason string
	Detail string // local only (CLI, journal)
}

func (r *Refused) Error() string { return r.Reason + ": " + r.Detail }

// Manager creates and deletes environments.
type Manager struct {
	StateDir   string
	Backend    Backend
	Limits     Limits
	Exec       Executor
	FreeMemory func() (float64, error) // GB available for new machines
	Arch       string                  // default runtime.GOARCH
	TakenAlias func(alias string) bool // aliases from config.yaml
	Progress   func(step string)
	Step       func(s Step) // structured progress for ITDrills (env-progress)
	RetryWait  time.Duration
}

// Step kinds reported while an environment is created.
const (
	StepStarted   = "started"
	StepCreate    = "create"
	StepSetup     = "setup"
	StepReadiness = "readiness"
)

// Step is one stage of Up: only names ITDrills already knows from the bundle, no addresses.
type Step struct {
	EnvID string
	Kind  string
	Role  string
	Name  string
}

func (m *Manager) step(s Step) {
	if m.Step != nil {
		m.Step(s)
	}
}

func (m *Manager) progress(format string, args ...any) {
	if m.Progress != nil {
		m.Progress(fmt.Sprintf(format, args...))
	}
}

// Check decides locally whether b fits here, without creating anything.
func (m *Manager) Check(b *Bundle) error {
	arch := m.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	if m.Backend == nil {
		return &Refused{ReasonBackendOff, "no backend enabled in config.yaml (environments:)"}
	}
	if !b.Supports(m.Backend.Name(), arch) {
		return &Refused{ReasonArch, fmt.Sprintf("this chapter is not prepared for %s on %s", m.Backend.Name(), arch)}
	}
	if ic, ok := m.Backend.(ImageChecker); ok {
		for _, n := range b.Nodes {
			if !ic.HasImage(n.Image) {
				return &Refused{ReasonArch, fmt.Sprintf("no template for %s in environments.%s.templates", n.Image, m.Backend.Name())}
			}
		}
	}
	cpus, mem, disk := b.Totals()
	if cpus > m.Limits.MaxCPUs || mem > m.Limits.MaxMemoryGB || disk > m.Limits.MaxDiskGB {
		return &Refused{ReasonLimits, fmt.Sprintf("needs %d CPUs, %d GB memory, %d GB disk; your limits allow %d, %d, %d",
			cpus, mem, disk, m.Limits.MaxCPUs, m.Limits.MaxMemoryGB, m.Limits.MaxDiskGB)}
	}
	if existing, _ := All(m.StateDir); len(existing) > 0 {
		return &Refused{ReasonOneAtATime, "delete the existing environment first: itdrills-runner env delete " + existing[0].ID}
	}
	for _, n := range b.Nodes {
		if m.TakenAlias != nil && m.TakenAlias(n.Role) {
			return &Refused{ReasonAliasInUse, fmt.Sprintf("alias %q is already a host in config.yaml", n.Role)}
		}
	}
	if m.FreeMemory != nil {
		free, err := m.FreeMemory()
		if err == nil && free < float64(mem)+memoryHeadroomGB {
			return &Refused{ReasonMemory, fmt.Sprintf("needs %d GB memory, about %.1f GB are free", mem, free)}
		}
	}
	return nil
}

// Up creates the environment: machines, setup as root inside them, readiness as the learner.
// On failure the record stays (status failed) so the user can inspect it or delete it.
func (m *Manager) Up(ctx context.Context, b *Bundle) (*Env, error) {
	if err := m.Check(b); err != nil {
		return nil, err
	}
	id, err := newID()
	if err != nil {
		return nil, err
	}
	learner, err1 := NewKeyPair(Learner)
	admin, err2 := NewKeyPair(Admin)
	host, err3 := NewKeyPair("itd-" + id)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	e := &Env{
		ID: id, Course: b.Course, Chapter: b.Chapter, ManifestVersion: b.ManifestVersion,
		Backend: m.Backend.Name(), Status: StatusCreating, CreatedAt: time.Now().UTC(),
		HostKey: strings.Join(strings.Fields(host.Public)[:2], " "),
	}
	if err := Save(m.StateDir, e); err != nil {
		return nil, err
	}
	m.step(Step{EnvID: id, Kind: StepStarted})
	if err := errors.Join(writeKey(m.StateDir, id, "learner.key", learner.Private),
		writeKey(m.StateDir, id, "admin.key", admin.Private)); err != nil {
		return nil, err
	}
	fail := func(err error) (*Env, error) {
		e.Status, e.Error = StatusFailed, err.Error()
		_ = Save(m.StateDir, e)
		return e, err
	}

	for _, n := range b.Nodes {
		name := e.MachineName(n.Role)
		userData, err := UserData(n.Role, learner, admin, host)
		if err != nil {
			return fail(err)
		}
		e.Machines = append(e.Machines, Machine{Role: n.Role, Name: name})
		if err := Save(m.StateDir, e); err != nil { // recorded before it exists: delete always finds it
			return fail(err)
		}
		m.progress("creating %s with %s (%d CPU, %d GB)", name, m.Backend.Name(), n.CPUs, n.MemoryGB)
		m.step(Step{EnvID: id, Kind: StepCreate, Role: n.Role})
		bs, bootstrap := m.Backend.(Bootstrapper)
		if bootstrap {
			err = bs.LaunchWithKey(ctx, name, n, admin.Public)
		} else {
			err = m.Backend.Launch(ctx, name, n, userData)
		}
		if err != nil {
			return fail(fmt.Errorf("create %s: %w", n.Role, err))
		}
		addr, err := m.Backend.Address(ctx, name)
		if err != nil {
			return fail(fmt.Errorf("address of %s: %w", n.Role, err))
		}
		if bootstrap {
			if err := m.bootstrap(ctx, bs, name, n.Role, addr, learner, admin, host); err != nil {
				return fail(fmt.Errorf("prepare %s: %w", n.Role, err))
			}
		}
		e.Machines[len(e.Machines)-1].Address = addr
		if err := Save(m.StateDir, e); err != nil {
			return fail(err)
		}
	}

	for _, mc := range e.Machines {
		t := Target{Address: mc.Address, User: Admin, Key: admin.Private, HostKey: e.HostKey}
		if err := m.retry(ctx, func() error {
			code, err := m.Exec.Exec(ctx, t, "cloud-init status --wait >/dev/null; test -d /home/"+Learner, "", nil)
			if err == nil && code != 0 {
				err = fmt.Errorf("cloud-init not done (exit %d)", code)
			}
			return err
		}); err != nil {
			return fail(fmt.Errorf("reach %s: %w", mc.Role, err))
		}
		for _, s := range b.Setup {
			m.progress("setup %s on %s", s.Name, mc.Role)
			m.step(Step{EnvID: id, Kind: StepSetup, Role: mc.Role, Name: s.Name})
			log, err := os.OpenFile(filepath.Join(Dir(m.StateDir, e.ID), "logs", mc.Role+"-"+s.Name+".log"),
				os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return fail(err)
			}
			code, err := m.Exec.Exec(ctx, t, "sudo -n sh -s", s.Script, log)
			log.Close()
			if err == nil && code != 0 {
				err = fmt.Errorf("exit %d (log: %s)", code, log.Name())
			}
			if err != nil {
				return fail(fmt.Errorf("setup %s on %s: %w", s.Name, mc.Role, err))
			}
		}
	}

	m.progress("checking readiness")
	m.step(Step{EnvID: id, Kind: StepReadiness})
	for _, p := range b.Readiness {
		var mc *Machine
		for i := range e.Machines {
			if e.Machines[i].Role == p.Role {
				mc = &e.Machines[i]
			}
		}
		t := Target{Address: mc.Address, User: Learner, Key: learner.Private, HostKey: e.HostKey}
		if err := m.retry(ctx, func() error {
			code, err := m.Exec.Exec(ctx, t, p.Cmd, "", nil)
			if err == nil && code != 0 {
				err = fmt.Errorf("not ready (exit %d)", code)
			}
			return err
		}); err != nil {
			return fail(fmt.Errorf("readiness %s: %w", p.ID, err))
		}
	}
	e.Status, e.Error = StatusReady, ""
	if err := Save(m.StateDir, e); err != nil {
		return nil, err
	}
	m.progress("ready")
	return e, nil
}

func (m *Manager) retry(ctx context.Context, f func() error) error {
	wait := m.RetryWait
	if wait == 0 {
		wait = 10 * time.Second
	}
	var err error
	for i := 0; i < readinessAttempts; i++ {
		if err = f(); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	return err
}

// bootstrap finishes a machine that started with the admin key only (Bootstrapper): it pins the
// host key read over the hypervisor API, then sets the learner and our own host key as cloud-init
// would have done. Afterwards the machine is reached with the environment's host key like any other.
func (m *Manager) bootstrap(ctx context.Context, bs Bootstrapper, name, role, addr string, learner, admin, host KeyPair) error {
	vmKey, err := bs.HostKey(ctx, name)
	if err != nil {
		return err
	}
	script, err := BootstrapScript(role, learner, host)
	if err != nil {
		return err
	}
	t := Target{Address: addr, User: Admin, Key: admin.Private, HostKey: vmKey}
	return m.retry(ctx, func() error {
		code, err := m.Exec.Exec(ctx, t, "sudo -n sh -s", script, nil)
		if err == nil && code != 0 {
			err = fmt.Errorf("bootstrap exit %d", code)
		}
		return err
	})
}

// Delete removes an environment: only machines in its record whose names carry its prefix.
func (m *Manager) Delete(ctx context.Context, id string) error {
	e, err := Load(m.StateDir, id)
	if err != nil {
		return err
	}
	if m.Backend == nil || m.Backend.Name() != e.Backend {
		return fmt.Errorf("environment %s was created with %s – enable that backend to delete it", id, e.Backend)
	}
	existing, err := m.Backend.List(ctx)
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, n := range existing {
		present[n] = true
	}
	for _, mc := range e.Machines {
		if !strings.HasPrefix(mc.Name, e.Prefix()) || mc.Name != e.MachineName(mc.Role) {
			return fmt.Errorf("environment %s: machine %q does not carry its prefix – refusing to delete", id, mc.Name)
		}
		if !present[mc.Name] {
			continue
		}
		m.progress("deleting %s", mc.Name)
		if err := m.Backend.Delete(ctx, mc.Name); err != nil {
			return err
		}
	}
	return os.RemoveAll(Dir(m.StateDir, id))
}

// FromConfig builds the manager for config.yaml: no backend unless environments.multipass is
// enabled, real SSH, local free memory, and the configured hosts' aliases as taken.
func FromConfig(cfg *config.Config) *Manager {
	m := &Manager{
		StateDir:   cfg.StateDir,
		Exec:       SSHExecutor{},
		FreeMemory: FreeMemoryGB,
		TakenAlias: func(a string) bool { _, ok := cfg.Find(a); return ok },
	}
	if mp := cfg.Environments.Multipass; mp.Enabled {
		m.Backend = &Multipass{Binary: mp.Binary}
		m.Limits = Limits{MaxCPUs: mp.MaxCPUs, MaxMemoryGB: mp.MaxMemoryGB, MaxDiskGB: mp.MaxDiskGB}
	}
	if pc := cfg.Environments.Proxmox; pc.Enabled {
		// Errors (token file gone, CA unreadable) leave no backend: the chapter then says backend-aus.
		if pve, err := NewProxmox(pc); err == nil {
			m.Backend = pve
			m.Limits = Limits{MaxCPUs: pc.MaxCPUs, MaxMemoryGB: pc.MaxMemoryGB, MaxDiskGB: pc.MaxDiskGB}
			m.FreeMemory = pve.FreeMemoryGB
			m.Arch = "amd64" // Proxmox VE runs on x86-64; the runner itself may run elsewhere
		}
	}
	return m
}

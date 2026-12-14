package setup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/itdrills/itdrills-runner/internal/config"
	"github.com/itdrills/itdrills-runner/internal/identity"
)

// Registrar registers the runner with a single-use code (runner.RegisterAndSave in production).
type Registrar func(ctx context.Context, server, stateDir, code string) (runnerID string, err error)

// Wizard is the interactive `itdrills-runner configure`. Defaults are shown in brackets; Enter
// takes them. A second run starts from the existing file and extends it.
type Wizard struct {
	Path     string
	In       *bufio.Reader
	Out      io.Writer
	Register Registrar
	// MultipassBinary overrides "multipass" (tests).
	MultipassBinary string
	// DefaultIdentity is offered for new machines (default ~/.ssh/id_ed25519).
	DefaultIdentity string
}

// ErrAborted ends the wizard without saving (end of input).
var ErrAborted = errors.New("aborted – nothing was changed")

// Run asks, writes and (optionally) registers.
func (w *Wizard) Run(ctx context.Context) error {
	c, exists, err := Open(w.Path)
	if err != nil {
		return err
	}
	registered := ""
	if exists {
		w.say("Existing: %s", tildePath(w.Path))
		if st, err := identity.LoadState(c.StateDir); err == nil {
			registered = st.RunnerID
		}
	} else {
		w.say("No configuration found – creating %s.", tildePath(w.Path))
	}
	w.say("")

	server, err := w.ask("ITDrills server", c.Server)
	if err != nil {
		return err
	}
	c.Server = server

	if err := w.multipass(ctx, c, exists); err != nil {
		return err
	}
	if err := w.hosts(ctx, c); err != nil {
		return err
	}

	if len(c.Hosts) == 0 && c.Environments.Backend() == "" {
		return errors.New("nothing to do: enable Multipass or add at least one machine – nothing was changed")
	}
	if err := Save(w.Path, c); err != nil {
		return err
	}
	w.say("")
	if exists {
		w.ok("Saved (previous file kept as %s.bak)", filepath.Base(w.Path))
	} else {
		w.ok("Written: %s (readable only by you)", tildePath(w.Path))
	}
	w.ok("Check: %s", strings.Join(summary(c), " · "))

	w.say("")
	if registered == "" && w.Register != nil {
		code, err := w.ask("Registration code from the page \"Register runner\" (empty = later)", "")
		if err != nil {
			return err
		}
		if code != "" {
			id, err := w.Register(ctx, c.Server, c.StateDir, code)
			if err != nil {
				w.bad("Registration failed: %v", err)
				w.say("  Create a new code on the page and run: itdrills-runner register%s CODE", w.configFlag())
				return nil
			}
			registered = id
			w.ok("Registered (%s).", id)
		} else {
			w.say("Register later with: itdrills-runner register%s CODE", w.configFlag())
			return nil
		}
		w.say("")
		w.say("Start with:  itdrills-runner run%s", w.configFlag())
		return nil
	}
	if registered != "" {
		w.say("Already registered – no code needed.")
		w.say("A running runner still uses the old configuration. Restart it:")
		w.say("  Ctrl+C in the window of \"itdrills-runner run\", then  itdrills-runner run%s", w.configFlag())
	}
	return nil
}

func (w *Wizard) multipass(ctx context.Context, c *config.Config, exists bool) error {
	if c.Environments.Proxmox.Enabled {
		w.say("Proxmox is enabled in this configuration – Multipass is skipped (one backend at a time).")
		return nil
	}
	def := !exists || c.Environments.Multipass.Enabled
	on, err := w.yes("Create fresh VMs with Multipass?", def)
	if err != nil {
		return err
	}
	if !on {
		DisableMultipass(c)
		return nil
	}
	info := ProbeMultipass(ctx, w.multipassBinary(c))
	if info.Version == "" {
		w.bad("Multipass not found.  macOS: brew install --cask multipass   Linux: sudo snap install multipass")
		cont, err := w.yes("Enable it anyway (install Multipass before the first chapter)?", false)
		if err != nil {
			return err
		}
		if !cont {
			DisableMultipass(c)
			return nil
		}
	} else if info.FreeGB > 0 {
		w.ok("%s found, %d GB free", info.Version, info.FreeGB)
	} else {
		w.ok("%s found", info.Version)
	}
	mp := c.Environments.Multipass
	cpus, err := w.askInt("  Max CPUs per environment", pick(0, mp.MaxCPUs, DefaultCPUs))
	if err != nil {
		return err
	}
	mem, err := w.askInt("  Max memory in GB", pick(0, mp.MaxMemoryGB, DefaultMemoryGB))
	if err != nil {
		return err
	}
	disk, err := w.askInt("  Max disk in GB", pick(0, mp.MaxDiskGB, DefaultDiskGB))
	if err != nil {
		return err
	}
	return SetMultipass(c, cpus, mem, disk)
}

func (w *Wizard) multipassBinary(c *config.Config) string {
	if w.MultipassBinary != "" {
		return w.MultipassBinary
	}
	return c.Environments.Multipass.Binary
}

func (w *Wizard) hosts(ctx context.Context, c *config.Config) error {
	w.say("")
	if len(c.Hosts) == 0 {
		add, err := w.yes("Add machines you already have (Proxmox, LXC, servers)?", false)
		if err != nil || !add {
			return err
		}
		for {
			if err := w.addHost(ctx, c); err != nil {
				return err
			}
			more, err := w.yes("  Another machine?", false)
			if err != nil || !more {
				return err
			}
		}
	}
	for {
		w.say("Machines: %s", strings.Join(c.Aliases(), "  "))
		choice, err := w.ask("What next?  [a]dd  [r]emove  [c]ontinue", "c")
		if err != nil {
			return err
		}
		switch strings.ToLower(choice) {
		case "a", "add":
			if err := w.addHost(ctx, c); err != nil {
				return err
			}
		case "r", "remove":
			alias, err := w.ask("  Name to remove", "")
			if err != nil {
				return err
			}
			if err := RemoveHost(c, alias); err != nil {
				w.bad("%v", err)
			} else {
				w.ok("%s removed", alias)
			}
		case "c", "continue":
			return nil
		}
	}
}

// addHost asks for one machine. It returns nil also when the user skips it; only end of input
// is an error.
func (w *Wizard) addHost(ctx context.Context, c *config.Config) error {
	var alias string
	for {
		a, err := w.ask("  Name from the course (e.g. k0s-ctrl)", "")
		if err != nil {
			return err
		}
		if err := CheckAlias(c, a); err != nil {
			w.bad("%v", err)
			continue
		}
		alias = a
		break
	}
	defIdentity := w.DefaultIdentity
	if defIdentity == "" {
		defIdentity = "~/.ssh/id_ed25519"
	}
	last := config.Host{Port: 22, User: "learner"}
	for {
		h := config.Host{Alias: alias}
		var err error
		if h.Address, err = w.ask("  Address", last.Address); err != nil {
			return err
		}
		if h.Port, err = w.askInt("  Port", last.Port); err != nil {
			return err
		}
		for {
			if h.User, err = w.ask("  User", last.User); err != nil {
				return err
			}
			if h.User != "root" {
				break
			}
			w.bad("Do not log in as root – use an unprivileged user with sudo.")
		}
		for {
			id, err := w.ask("  SSH key", defIdentity)
			if err != nil {
				return err
			}
			h.IdentityFile = expand(id)
			if _, err := LoadIdentity(h.IdentityFile); err != nil {
				w.bad("%v", err)
				continue
			}
			break
		}
		last = h
		defIdentity = tildePath(h.IdentityFile)
		key, err := FetchHostKey(ctx, h.Address, h.Port)
		if err != nil {
			w.bad("%v", err)
			w.say("    Is the machine running? Can this computer reach it? Test: ssh %s@%s", h.User, h.Address)
			again, err := w.ask("  [r]etry or [s]kip", "r")
			if err != nil {
				return err
			}
			if s := strings.ToLower(again); s == "s" || s == "skip" {
				w.say("  %s not added.", alias)
				return nil
			}
			continue // the previous answers are the defaults now
		}
		w.say("  Host key of %s: %s", h.Address, Fingerprint(key))
		w.say("    Compare on the machine: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub")
		match, err := w.yes("  Does the fingerprint match?", false)
		if err != nil {
			return err
		}
		if !match {
			w.bad("Not added. If the fingerprint differs, this may not be your machine – do not connect.")
			return nil
		}
		h.HostKey = AuthorizedKey(key)
		login, err := TestLogin(ctx, h)
		if err != nil {
			w.bad("%v", err)
			keep, err := w.yes("  Add it anyway?", false)
			if err != nil {
				return err
			}
			if !keep {
				w.say("  %s not added.", alias)
				return nil
			}
		} else if !login.SudoOK {
			w.ok("Login as %s@%s", h.User, h.Address)
			w.bad("sudo asks for a password. The courses need sudo without one – on the machine:")
			w.say("    echo \"%s ALL=(ALL) NOPASSWD:ALL\" | sudo tee /etc/sudoers.d/%s", h.User, h.User)
			keep, err := w.yes("  Add it anyway?", false)
			if err != nil {
				return err
			}
			if !keep {
				w.say("  %s not added.", alias)
				return nil
			}
		} else {
			w.ok("Login as %s@%s · sudo without password", h.User, h.Address)
		}
		return AddHost(c, h)
	}
}

func summary(c *config.Config) []string {
	var out []string
	if b := c.Environments.Backend(); b != "" {
		out = append(out, b)
	}
	return append(out, c.Aliases()...)
}

func (w *Wizard) configFlag() string {
	if w.Path == DefaultPath() {
		return ""
	}
	return " -config " + tildePath(w.Path)
}

// --- prompts ---

func (w *Wizard) say(format string, a ...any) { fmt.Fprintf(w.Out, format+"\n", a...) }
func (w *Wizard) ok(format string, a ...any)  { fmt.Fprintf(w.Out, "  ✓ "+format+"\n", a...) }
func (w *Wizard) bad(format string, a ...any) { fmt.Fprintf(w.Out, "  ✗ "+format+"\n", a...) }

func (w *Wizard) ask(question, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(w.Out, "%s [%s]: ", question, def)
	} else {
		fmt.Fprintf(w.Out, "%s: ", question)
	}
	line, err := w.In.ReadString('\n')
	if err != nil && (line == "" || !errors.Is(err, io.EOF)) {
		fmt.Fprintln(w.Out)
		return "", ErrAborted
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return def, nil
	}
	return line, nil
}

func (w *Wizard) askInt(question string, def int) (int, error) {
	for {
		s, err := w.ask(question, strconv.Itoa(def))
		if err != nil {
			return 0, err
		}
		n, err := strconv.Atoi(s)
		if err == nil && n > 0 {
			return n, nil
		}
		w.bad("Enter a whole number greater than 0.")
	}
}

func (w *Wizard) yes(question string, def bool) (bool, error) {
	hint := "y/N"
	if def {
		hint = "Y/n"
	}
	for {
		fmt.Fprintf(w.Out, "%s [%s]: ", question, hint)
		line, err := w.In.ReadString('\n')
		if err != nil && (line == "" || !errors.Is(err, io.EOF)) {
			fmt.Fprintln(w.Out)
			return false, ErrAborted
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "":
			return def, nil
		case "y", "yes", "j", "ja":
			return true, nil
		case "n", "no", "nein":
			return false, nil
		}
	}
}

func expand(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func tildePath(p string) string {
	if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(p, home+string(filepath.Separator)) {
		return "~" + p[len(home):]
	}
	return p
}

package setup

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/itdrills/itdrills-runner/internal/config"
	"github.com/itdrills/itdrills-runner/internal/identity"
)

// ConfigUsage documents `itdrills-runner config …`.
const ConfigUsage = `Change the configuration without questions (scripts, Ansible) – same checks as "configure":
  itdrills-runner config multipass [-cpus N] [-memory GB] [-disk GB] [-off]
  itdrills-runner config add-host ALIAS USER@ADDRESS [-port 22] [-identity ~/.ssh/id_ed25519]
                                  [-fingerprint SHA256:… | -yes]
  itdrills-runner config remove-host ALIAS
  itdrills-runner config show
  itdrills-runner config path
All take -config FILE (default: ` + "$ITDRILLS_RUNNER_CONFIG, /etc/itdrills-runner/config.yaml if it exists, else ~/.config/itdrills-runner/config.yaml" + `).
`

// Command runs `itdrills-runner config SUB …`.
func Command(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(ConfigUsage)
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("config "+sub, flag.ContinueOnError)
	fs.SetOutput(out)
	path := fs.String("config", DefaultPath(), "configuration file")
	cpus := fs.Int("cpus", 0, "max CPUs per environment (multipass)")
	memory := fs.Int("memory", 0, "max memory in GB (multipass)")
	disk := fs.Int("disk", 0, "max disk in GB (multipass)")
	off := fs.Bool("off", false, "disable Multipass (multipass)")
	port := fs.Int("port", 22, "SSH port (add-host)")
	ident := fs.String("identity", "~/.ssh/id_ed25519", "private key without passphrase (add-host)")
	fingerprint := fs.String("fingerprint", "", "expected host key fingerprint, SHA256:… (add-host)")
	yes := fs.Bool("yes", false, "accept the host key without asking (add-host)")
	rest, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}

	switch sub {
	case "path":
		fmt.Fprintln(out, *path)
		return nil
	case "show":
		c, exists, err := Open(*path)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%s does not exist – create it with: itdrills-runner configure", *path)
		}
		show(out, c)
		return nil
	case "multipass":
		return edit(*path, out, func(c *config.Config) error {
			if *off {
				DisableMultipass(c)
				fmt.Fprintln(out, "✓ environments.multipass: off")
				return nil
			}
			if err := SetMultipass(c, *cpus, *memory, *disk); err != nil {
				return err
			}
			mp := c.Environments.Multipass
			fmt.Fprintf(out, "✓ environments.multipass: on (%d CPU · %d GB · %d GB disk)\n", mp.MaxCPUs, mp.MaxMemoryGB, mp.MaxDiskGB)
			return nil
		})
	case "remove-host":
		if len(rest) != 1 {
			return errors.New("remove-host needs exactly one ALIAS")
		}
		return edit(*path, out, func(c *config.Config) error {
			if err := RemoveHost(c, rest[0]); err != nil {
				return err
			}
			fmt.Fprintf(out, "✓ %s removed\n", rest[0])
			return nil
		})
	case "add-host":
		if len(rest) != 2 {
			return errors.New("add-host needs ALIAS and USER@ADDRESS")
		}
		user, address, ok := strings.Cut(rest[1], "@")
		if !ok || user == "" || address == "" {
			return errors.New("add-host: write the login as USER@ADDRESS, e.g. learner@192.168.10.31")
		}
		h := config.Host{Alias: rest[0], Address: address, Port: *port, User: user, IdentityFile: expand(*ident)}
		return edit(*path, out, func(c *config.Config) error {
			if err := CheckAlias(c, h.Alias); err != nil {
				return err
			}
			if _, err := LoadIdentity(h.IdentityFile); err != nil {
				return err
			}
			key, err := FetchHostKey(ctx, h.Address, h.Port)
			if err != nil {
				return err
			}
			got := Fingerprint(key)
			switch {
			case *fingerprint != "":
				if !strings.HasSuffix(got, " "+strings.TrimSpace(*fingerprint)) {
					return fmt.Errorf("host key of %s is %s, not %s – not added", h.Address, got, *fingerprint)
				}
			case *yes:
			default:
				fmt.Fprintf(out, "Host key of %s: %s\n  Compare on the machine: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub\n", h.Address, got)
				w := &Wizard{In: bufio.NewReader(in), Out: out}
				match, err := w.yes("Does the fingerprint match?", false)
				if err != nil {
					return err
				}
				if !match {
					return errors.New("not added")
				}
			}
			h.HostKey = AuthorizedKey(key)
			login, err := TestLogin(ctx, h)
			if err != nil {
				return err
			}
			if !login.SudoOK {
				fmt.Fprintf(out, "! sudo asks for a password – the courses need sudo without one:\n    echo \"%s ALL=(ALL) NOPASSWD:ALL\" | sudo tee /etc/sudoers.d/%s\n", h.User, h.User)
			}
			if err := AddHost(c, h); err != nil {
				return err
			}
			fmt.Fprintf(out, "✓ fingerprint ok · login ok · %s added\n", h.Alias)
			return nil
		})
	}
	return fmt.Errorf("unknown command \"config %s\"\n\n%s", sub, ConfigUsage)
}

// edit loads (or starts) the configuration, applies change and saves it.
func edit(path string, out io.Writer, change func(*config.Config) error) error {
	c, exists, err := Open(path)
	if err != nil {
		return err
	}
	if err := change(c); err != nil {
		return err
	}
	if err := Save(path, c); err != nil {
		return err
	}
	if exists {
		fmt.Fprintf(out, "saved %s – restart a running \"itdrills-runner run\" to use it\n", tildePath(path))
	} else {
		fmt.Fprintf(out, "written %s – register with: itdrills-runner register CODE\n", tildePath(path))
	}
	return nil
}

func show(out io.Writer, c *config.Config) {
	fmt.Fprintf(out, "server:      %s\n", c.Server)
	fmt.Fprintf(out, "state_dir:   %s\n", tildePath(c.StateDir))
	if st, err := identity.LoadState(c.StateDir); err == nil {
		fmt.Fprintf(out, "registered:  %s\n", st.RunnerID)
	} else {
		fmt.Fprintln(out, "registered:  no")
	}
	if mp := c.Environments.Multipass; mp.Enabled {
		fmt.Fprintf(out, "multipass:   on · %d CPU · %d GB · %d GB disk\n", mp.MaxCPUs, mp.MaxMemoryGB, mp.MaxDiskGB)
	} else {
		fmt.Fprintln(out, "multipass:   off")
	}
	if c.Environments.Proxmox.Enabled {
		fmt.Fprintf(out, "proxmox:     on · %s · pool %s\n", c.Environments.Proxmox.URL, c.Environments.Proxmox.Pool)
	}
	if len(c.Hosts) == 0 {
		fmt.Fprintln(out, "hosts:       none")
		return
	}
	fmt.Fprintln(out, "hosts:")
	for _, h := range c.Hosts {
		fp := "host key invalid"
		if k, err := h.PinnedKey(); err == nil {
			fp = Fingerprint(k)
		}
		fmt.Fprintf(out, "  %-12s %s@%s:%d  %s\n", h.Alias, h.User, h.Address, h.Port, fp)
	}
	fmt.Fprintln(out, "(key contents are never shown)")
}

// parseInterleaved allows flags after positional arguments (config add-host A B -yes).
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

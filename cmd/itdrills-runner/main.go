// Command itdrills-runner connects your own lab machines to the ITDrills browser terminal.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/itdrills/itdrills-runner/internal/checks"
	"github.com/itdrills/itdrills-runner/internal/config"
	"github.com/itdrills/itdrills-runner/internal/envs"
	"github.com/itdrills/itdrills-runner/internal/identity"
	"github.com/itdrills/itdrills-runner/internal/runner"
	"github.com/itdrills/itdrills-runner/internal/setup"
)

// version is set at build time (-ldflags "-X main.version=…"); source builds show the commit.
var version = "dev"

func init() {
	if version != "dev" {
		return
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	var rev, dirty string
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			if s.Value == "true" {
				dirty = "-dirty"
			}
		}
	}
	if len(rev) >= 7 {
		version = "dev-" + rev[:7] + dirty
	}
}

const usage = `itdrills-runner – connect your own lab machines to the ITDrills browser terminal

Set up (asks everything, no YAML by hand):
  itdrills-runner configure [-config config.yaml]                 create or extend the configuration, register
  itdrills-runner config …                                        the same without questions – "itdrills-runner config" lists them

Usage:
  itdrills-runner register -config config.yaml -name NAME TOKEN   register once with a single-use token
  itdrills-runner run      -config config.yaml                    connect and serve terminals
  itdrills-runner check    -config config.yaml                    validate the configuration
  itdrills-runner stop     -config config.yaml                    emergency stop: close all terminals, disconnect
  itdrills-runner start    -config config.yaml                    clear the emergency stop, reconnect
  itdrills-runner version

-config defaults to $ITDRILLS_RUNNER_CONFIG, else /etc/itdrills-runner/config.yaml if it exists,
else ~/.config/itdrills-runner/config.yaml.

Throw-away environments (environments: in config.yaml, ADR 0011):
  itdrills-runner env up     -config config.yaml -bundle CHAPTER.env.json   create machines for a chapter
  itdrills-runner env list   -config config.yaml                            show environments
  itdrills-runner env delete -config config.yaml ID                         delete an environment

Maintainers of ITDrills only (offline machine, never on the server):
  itdrills-runner keygen-checks -out FILE          create a check-signing key, print the public key
  itdrills-runner sign-checks   -key FILE BUNDLE  write BUNDLE.sig for a check or environment bundle
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "version" {
		fmt.Println(version)
		if n := checks.ReleaseKeys(); n == 0 {
			fmt.Println("ITDrills signing keys: none – check commands and new environments stay off")
		} else {
			fmt.Printf("ITDrills signing keys: %d\n", n)
		}
		if checks.DevKeySet() {
			fmt.Println("development build: trusts a test signing key – never use it with itdrills.com")
		}
		return
	}
	if cmd == "configure" || cmd == "config" {
		if err := setupCommand(cmd, args); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if cmd == "env" {
		if len(args) == 0 {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		cmd, args = "env-"+args[0], args[1:]
	}
	if cmd == "keygen-checks" || cmd == "sign-checks" {
		if err := maintainer(cmd, args); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", setup.DefaultPath(), "configuration file")
	name := fs.String("name", "", "display name of this runner (register)")
	bundlePath := fs.String("bundle", "", "environment bundle, signature next to it as .sig (env up)")
	verbose := fs.Bool("v", false, "debug logging")
	_ = fs.Parse(args)

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	if strings.HasPrefix(cmd, "env-") {
		if err := envCommand(cmd, *cfgPath, *bundlePath, fs.Args()); err != nil {
			log.Error(err.Error())
			os.Exit(1)
		}
		return
	}
	if err := dispatch(cmd, *cfgPath, *name, fs.Args(), log); err != nil {
		log.Error(err.Error())
		os.Exit(1)
	}
}

func dispatch(cmd, cfgPath, name string, rest []string, log *slog.Logger) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch cmd {
	case "check":
		fmt.Printf("configuration ok: %d host(s): %v\n", len(cfg.Hosts), cfg.Aliases())
		return nil
	case "stop":
		if err := identity.SetStop(cfg.StateDir, true); err != nil {
			return err
		}
		fmt.Println("emergency stop set: all terminals close within seconds and the runner disconnects – `itdrills-runner start` reconnects it")
		return nil
	case "start":
		if err := identity.SetStop(cfg.StateDir, false); err != nil {
			return err
		}
		fmt.Println("emergency stop cleared: a running service reconnects within seconds")
		return nil
	case "register":
		if len(rest) != 1 {
			return errors.New("register needs exactly one TOKEN argument")
		}
		if name == "" {
			host, _ := os.Hostname()
			name = host
		}
		enrolled, err := runner.RegisterAndSave(ctx, cfg.Server, cfg.StateDir, rest[0], name, version)
		if err != nil {
			return err
		}
		fmt.Printf("registered as %s – start it with: itdrills-runner run -config %s\n", enrolled.RunnerID, cfgPath)
		if enrolled.Previous != "" {
			fmt.Printf("this replaces the earlier registration %s – revoke it in ITDrills if it is still listed\n", enrolled.Previous)
		}
		return nil
	case "run":
		id, err := identity.Load(cfg.StateDir)
		if err != nil {
			return err
		}
		state, err := identity.LoadState(cfg.StateDir)
		if err != nil {
			return err
		}
		r := &runner.Runner{Config: cfg, Identity: id, State: state, Version: version, Log: log}
		return r.Run(ctx)
	default:
		return fmt.Errorf("unknown command %q\n\n%s", cmd, usage)
	}
}

// maintainer runs the offline commands for check-signing keys (ADR 0010). They need no
// configuration and never contact a server.
func maintainer(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	out := fs.String("out", "", "file for the new private key (keygen-checks)")
	keyPath := fs.String("key", "", "private key file (sign-checks)")
	_ = fs.Parse(args)
	switch cmd {
	case "keygen-checks":
		if *out == "" {
			return errors.New("keygen-checks needs -out FILE")
		}
		pub, err := checks.GenerateKey(*out)
		if err != nil {
			return err
		}
		fmt.Printf("private key written to %s (keep it offline)\npublic key: %s\n", *out, pub)
		return nil
	default:
		if *keyPath == "" || fs.NArg() != 1 {
			return errors.New("sign-checks needs -key FILE and one BUNDLE argument")
		}
		key, err := checks.LoadKey(*keyPath)
		if err != nil {
			return err
		}
		bundle, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			return err
		}
		sign := checks.Sign
		if envs.IsEnvBundle(bundle) {
			sign = envs.Sign // environment bundle (ADR 0011): same key, own format and validation
		}
		sig, err := sign(key, bundle)
		if err != nil {
			return err
		}
		if err := os.WriteFile(fs.Arg(0)+".sig", []byte(sig+"\n"), 0o644); err != nil {
			return err
		}
		fmt.Printf("signed %s → %s.sig\n", fs.Arg(0), fs.Arg(0))
		return nil
	}
}

// envCommand handles `itdrills-runner env up|list|delete` (ADR 0011).
func envCommand(cmd, cfgPath, bundlePath string, rest []string) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	m := envs.FromConfig(cfg)
	m.Progress = func(step string) { fmt.Println("·", step) }
	switch cmd {
	case "env-up":
		if bundlePath == "" {
			return errors.New("env up needs -bundle CHAPTER.env.json (signature in CHAPTER.env.json.sig)")
		}
		data, err := os.ReadFile(bundlePath)
		if err != nil {
			return err
		}
		sig, err := os.ReadFile(bundlePath + ".sig")
		if err != nil {
			return fmt.Errorf("signature: %w", err)
		}
		b, err := envs.Verify(data, strings.TrimSpace(string(sig)), checks.Trusted())
		if err != nil {
			return err
		}
		e, err := m.Up(ctx, b)
		if err != nil {
			if e != nil {
				return fmt.Errorf("%w\nthe machines stay for inspection; delete them with: itdrills-runner env delete %s", err, e.ID)
			}
			return err
		}
		roles := make([]string, 0, len(e.Machines))
		for _, mc := range e.Machines {
			roles = append(roles, mc.Role)
		}
		fmt.Printf("environment %s ready for %s/%s – aliases: %s\n", e.ID, e.Course, e.Chapter, strings.Join(roles, ", "))
		return nil
	case "env-list":
		all, err := envs.All(cfg.StateDir)
		if err != nil {
			return err
		}
		if len(all) == 0 {
			fmt.Println("no environments")
		}
		for _, e := range all {
			fmt.Printf("%s  %-9s %s/%s  %s  %s\n", e.ID, e.Status, e.Course, e.Chapter, e.Backend, e.CreatedAt.Local().Format("2006-01-02 15:04"))
		}
		return nil
	case "env-delete":
		if len(rest) != 1 {
			return errors.New("env delete needs exactly one environment ID (see env list)")
		}
		if err := m.Delete(ctx, rest[0]); err != nil {
			return err
		}
		fmt.Printf("environment %s deleted\n", rest[0])
		return nil
	}
	return fmt.Errorf("unknown command %q\n\n%s", strings.Replace(cmd, "-", " ", 1), usage)
}

// setupCommand handles `configure` (interactive) and `config …` (EW-518).
func setupCommand(cmd string, args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cmd == "config" {
		return setup.Command(ctx, args, os.Stdin, os.Stdout)
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", setup.DefaultPath(), "configuration file")
	_ = fs.Parse(args)
	w := &setup.Wizard{
		Path: *cfgPath,
		In:   bufio.NewReader(os.Stdin),
		Out:  os.Stdout,
		Register: func(ctx context.Context, server, stateDir, code string) (string, error) {
			host, _ := os.Hostname()
			enrolled, err := runner.RegisterAndSave(ctx, server, stateDir, code, host, version)
			return enrolled.RunnerID, err
		},
	}
	return w.Run(ctx)
}

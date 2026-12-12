// Command itdrills-runner connects your own lab machines to the ITDrills browser terminal.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/itdrills/itdrills-runner/internal/config"
	"github.com/itdrills/itdrills-runner/internal/identity"
	"github.com/itdrills/itdrills-runner/internal/runner"
)

// version is set at build time (-ldflags "-X main.version=…").
var version = "dev"

const usage = `itdrills-runner – connect your own lab machines to the ITDrills browser terminal

Usage:
  itdrills-runner register -config config.yaml -name NAME TOKEN   register once with a single-use token
  itdrills-runner run      -config config.yaml                    connect and serve terminals
  itdrills-runner check    -config config.yaml                    validate the configuration
  itdrills-runner stop     -config config.yaml                    emergency stop: close all terminals
  itdrills-runner start    -config config.yaml                    clear the emergency stop
  itdrills-runner version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	if cmd == "version" {
		fmt.Println(version)
		return
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/itdrills-runner/config.yaml", "configuration file")
	name := fs.String("name", "", "display name of this runner (register)")
	verbose := fs.Bool("v", false, "debug logging")
	_ = fs.Parse(args)

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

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
		return identity.SetStop(cfg.StateDir, true)
	case "start":
		return identity.SetStop(cfg.StateDir, false)
	case "register":
		if len(rest) != 1 {
			return errors.New("register needs exactly one TOKEN argument")
		}
		if name == "" {
			host, _ := os.Hostname()
			name = host
		}
		id, err := identity.LoadOrCreate(cfg.StateDir)
		if err != nil {
			return err
		}
		runnerID, err := runner.Register(ctx, cfg.Server, rest[0], name, version, id)
		if err != nil {
			return err
		}
		if err := identity.SaveState(cfg.StateDir, identity.State{RunnerID: runnerID, Server: cfg.Server}); err != nil {
			return err
		}
		fmt.Printf("registered as %s – start it with: itdrills-runner run -config %s\n", runnerID, cfgPath)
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

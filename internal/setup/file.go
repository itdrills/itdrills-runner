// Package setup writes and edits the runner's config.yaml for `itdrills-runner configure` and
// `itdrills-runner config …`, so nobody has to write YAML by hand (ITDrills EW-518).
//
// Every change goes through the same path: edit the in-memory configuration, write it to a
// temporary file next to the real one, validate it with config.Load, keep a .bak of the old file
// and only then rename. A failed step never leaves a half-written configuration behind.
package setup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/itdrills/itdrills-runner/internal/config"
)

// SystemConfig is the configuration of a runner installed as a system service (Linux).
const SystemConfig = "/etc/itdrills-runner/config.yaml"

// DefaultPath is where commands look for the configuration when -config is not given:
// $ITDRILLS_RUNNER_CONFIG, else the system file if it exists, else the user's own file
// (~/.config/itdrills-runner/config.yaml – a runner on a laptop runs as the user).
func DefaultPath() string {
	if p := os.Getenv("ITDRILLS_RUNNER_CONFIG"); p != "" {
		return p
	}
	if _, err := os.Stat(SystemConfig); err == nil {
		return SystemConfig
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return SystemConfig
	}
	return filepath.Join(home, ".config", "itdrills-runner", "config.yaml")
}

// DefaultStateDir is the state directory that fits a configuration path.
func DefaultStateDir(path string) string {
	if strings.HasPrefix(path, "/etc/") {
		return "/var/lib/itdrills-runner"
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "/var/lib/itdrills-runner"
	}
	return filepath.Join(home, ".local", "state", "itdrills-runner")
}

// Open loads an existing configuration. A missing file is not an error: it returns a new,
// empty configuration with defaults and exists=false.
func Open(path string) (c *config.Config, exists bool, err error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return &config.Config{Server: config.DefaultServer, StateDir: DefaultStateDir(path)}, false, nil
	}
	c, err = config.Load(path)
	if err != nil {
		return nil, true, fmt.Errorf("cannot read the existing configuration – fix it or move it away first: %w", err)
	}
	return c, true, nil
}

// file is what Save writes: like config.Config, but without empty sections, so the file stays
// short and readable.
type file struct {
	Server       string        `yaml:"server"`
	StateDir     string        `yaml:"state_dir"`
	Environments *environments `yaml:"environments,omitempty"`
	Hosts        []host        `yaml:"hosts,omitempty"`
}

type environments struct {
	Multipass *multipass      `yaml:"multipass,omitempty"`
	Proxmox   *config.Proxmox `yaml:"proxmox,omitempty"`
}

type multipass struct {
	Enabled     bool   `yaml:"enabled"`
	Binary      string `yaml:"binary,omitempty"`
	MaxCPUs     int    `yaml:"max_cpus"`
	MaxMemoryGB int    `yaml:"max_memory_gb"`
	MaxDiskGB   int    `yaml:"max_disk_gb"`
}

type host struct {
	Alias        string `yaml:"alias"`
	Address      string `yaml:"address"`
	Port         int    `yaml:"port"`
	User         string `yaml:"user"`
	IdentityFile string `yaml:"identity_file"`
	HostKey      string `yaml:"host_key"`
	Checks       bool   `yaml:"checks,omitempty"`
	// nil keeps the default (tmux on) and stays out of the file
	PersistentShell *bool `yaml:"persistent_shell,omitempty"`
}

const header = `# itdrills-runner configuration – written by "itdrills-runner configure".
# Change it with "itdrills-runner configure" or "itdrills-runner config …"; after a change,
# restart "itdrills-runner run". The file stays on this machine: ITDrills only learns the aliases.
`

// Marshal renders the configuration as written by Save.
func Marshal(c *config.Config) ([]byte, error) {
	out := file{Server: c.Server, StateDir: c.StateDir}
	var env environments
	if mp := c.Environments.Multipass; mp.Enabled || mp.MaxCPUs > 0 {
		m := multipass(mp)
		env.Multipass = &m
	}
	if px := c.Environments.Proxmox; px.Enabled || px.URL != "" {
		env.Proxmox = &px
	}
	if env.Multipass != nil || env.Proxmox != nil {
		out.Environments = &env
	}
	for _, h := range c.Hosts {
		out.Hosts = append(out.Hosts, host(h))
	}
	body, err := yaml.Marshal(out)
	if err != nil {
		return nil, err
	}
	return append([]byte(header), body...), nil
}

// Save validates and writes the configuration with mode 0600. An existing file is kept as
// path.bak. The directory is created with mode 0700 if needed.
func Save(path string, c *config.Config) error {
	if len(c.Hosts) == 0 && c.Environments.Backend() == "" {
		return errors.New("nothing to save: enable Multipass or add at least one machine")
	}
	body, err := Marshal(c)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".config-*.yaml")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after the rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if _, err := config.Load(tmpName); err != nil {
		return fmt.Errorf("the new configuration is invalid, nothing was changed: %w", err)
	}
	if old, err := os.ReadFile(path); err == nil {
		if err := os.WriteFile(path+".bak", old, 0o600); err != nil {
			return fmt.Errorf("backup: %w", err)
		}
	}
	return os.Rename(tmpName, path)
}

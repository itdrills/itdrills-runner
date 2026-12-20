// Package config reads the runner's local configuration.
//
// The configuration maps course aliases (for example "cp1") to machines in the user's own
// network. Addresses, users, keys and host keys stay local; the server only ever sees aliases.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"github.com/itdrills/itdrills-runner/internal/protocol"
)

// DefaultServer is the ITDrills endpoint used when none is configured.
const DefaultServer = "https://itdrills.com"

// Host is one machine the runner may open terminals on.
type Host struct {
	Alias        string `yaml:"alias"`
	Address      string `yaml:"address"`       // host name or IP
	Port         int    `yaml:"port"`          // default 22
	User         string `yaml:"user"`          // unprivileged login user
	IdentityFile string `yaml:"identity_file"` // private key for this host (unencrypted in the MVP)
	HostKey      string `yaml:"host_key"`      // pinned, e.g. "ssh-ed25519 AAAA…" from /etc/ssh/ssh_host_ed25519_key.pub
	// Checks allows ITDrills-signed, read-only check commands on this host (default off).
	Checks bool `yaml:"checks"`
	// PersistentShell runs terminals in tmux (own socket "itdrills", only if tmux is installed),
	// so they survive reloads and page changes. Default on; false gives a plain login shell.
	PersistentShell *bool `yaml:"persistent_shell"`
}

// Persistent reports whether terminals on this host should attach to a tmux session.
func (h Host) Persistent() bool { return h.PersistentShell == nil || *h.PersistentShell }

// Multipass allows the runner to create throw-away machines with the local multipass CLI
// (ADR 0011). Off unless enabled; every environment must fit into the limits.
type Multipass struct {
	Enabled     bool   `yaml:"enabled"`
	Binary      string `yaml:"binary"` // default "multipass" in PATH
	MaxCPUs     int    `yaml:"max_cpus"`
	MaxMemoryGB int    `yaml:"max_memory_gb"`
	MaxDiskGB   int    `yaml:"max_disk_gb"`
}

// Proxmox allows the runner to clone throw-away VMs in a homelab (ADR 0011, EW-513). The API token
// in token_file must only have rights on the pool; the runner never touches VMs outside it.
type Proxmox struct {
	Enabled   bool   `yaml:"enabled"`
	URL       string `yaml:"url"`        // https://pve.lab:8006
	TokenFile string `yaml:"token_file"` // one line: user@realm!tokenid=secret, mode 0600
	// TLS: the SHA-256 fingerprint of the certificate (as the Proxmox web UI shows it) or a CA file.
	// Without either, the system roots must trust the certificate. There is no "insecure".
	Fingerprint string            `yaml:"fingerprint"`
	CAFile      string            `yaml:"ca_file"`
	Node        string            `yaml:"node"`
	Pool        string            `yaml:"pool"`
	Storage     string            `yaml:"storage"`
	Bridge      string            `yaml:"bridge"`    // own network, never the family's home network
	Templates   map[string]string `yaml:"templates"` // image → cloud-init template, e.g. ubuntu-24.04: ubuntu-2404-cloudinit
	MaxCPUs     int               `yaml:"max_cpus"`
	MaxMemoryGB int               `yaml:"max_memory_gb"`
	MaxDiskGB   int               `yaml:"max_disk_gb"`
}

// Environments lists the backends the runner may create machines with.
type Environments struct {
	Multipass Multipass `yaml:"multipass"`
	Proxmox   Proxmox   `yaml:"proxmox"`
}

// Backend returns the enabled backend ("multipass", "proxmox") or "".
func (e Environments) Backend() string {
	switch {
	case e.Multipass.Enabled:
		return "multipass"
	case e.Proxmox.Enabled:
		return "proxmox"
	}
	return ""
}

// Config is the content of config.yaml.
type Config struct {
	Server       string       `yaml:"server"`
	StateDir     string       `yaml:"state_dir"`
	Hosts        []Host       `yaml:"hosts"`
	Environments Environments `yaml:"environments"`
}

// Load reads and validates the configuration file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.StateDir = expandHome(c.StateDir)
	c.Environments.Multipass.Binary = expandHome(c.Environments.Multipass.Binary)
	c.Environments.Proxmox.TokenFile = expandHome(c.Environments.Proxmox.TokenFile)
	c.Environments.Proxmox.CAFile = expandHome(c.Environments.Proxmox.CAFile)
	for i := range c.Hosts {
		c.Hosts[i].IdentityFile = expandHome(c.Hosts[i].IdentityFile)
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// expandHome turns a leading "~/" into the user's home directory, so a config for a runner that
// runs as the user (Multipass on a laptop) can say state_dir: ~/.local/state/itdrills-runner.
func expandHome(p string) string {
	if !strings.HasPrefix(p, "~/") {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return p
	}
	return filepath.Join(home, p[2:])
}

func (c *Config) validate() error {
	if c.Server == "" {
		c.Server = DefaultServer
	}
	u, err := url.Parse(c.Server)
	if err != nil || u.Host == "" {
		return fmt.Errorf("server: invalid URL %q", c.Server)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return fmt.Errorf("server: must use https (http only for localhost tests)")
	}
	if c.StateDir == "" {
		return errors.New("state_dir is required")
	}
	if mp := c.Environments.Multipass; mp.Enabled {
		if mp.MaxCPUs < 1 || mp.MaxMemoryGB < 1 || mp.MaxDiskGB < 10 {
			return errors.New("environments.multipass: set max_cpus, max_memory_gb and max_disk_gb")
		}
	}
	if c.Environments.Multipass.Enabled && c.Environments.Proxmox.Enabled {
		return errors.New("environments: enable either multipass or proxmox, not both")
	}
	if err := c.Environments.Proxmox.validate(); err != nil {
		return err
	}
	if len(c.Hosts) == 0 && c.Environments.Backend() == "" {
		return errors.New("hosts: at least one host is required (or enable environments.multipass or environments.proxmox)")
	}
	seen := map[string]bool{}
	for i := range c.Hosts {
		h := &c.Hosts[i]
		if !protocol.ValidAlias(h.Alias) {
			return fmt.Errorf("hosts[%d].alias %q: use a-z, 0-9 and -", i, h.Alias)
		}
		if seen[h.Alias] {
			return fmt.Errorf("hosts[%d].alias %q is used twice", i, h.Alias)
		}
		seen[h.Alias] = true
		if h.Address == "" || h.User == "" || h.IdentityFile == "" {
			return fmt.Errorf("hosts[%d] (%s): address, user and identity_file are required", i, h.Alias)
		}
		if h.User == "root" {
			return fmt.Errorf("hosts[%d] (%s): do not log in as root – use an unprivileged user", i, h.Alias)
		}
		if h.Port == 0 {
			h.Port = 22
		}
		if h.Port < 1 || h.Port > 65535 {
			return fmt.Errorf("hosts[%d] (%s): invalid port", i, h.Alias)
		}
		if _, err := h.PinnedKey(); err != nil {
			return fmt.Errorf("hosts[%d] (%s): host_key: %w", i, h.Alias, err)
		}
	}
	return nil
}

// PinnedKey parses the configured host key.
func (h Host) PinnedKey() (ssh.PublicKey, error) {
	if strings.TrimSpace(h.HostKey) == "" {
		return nil, errors.New("missing – copy /etc/ssh/ssh_host_ed25519_key.pub of the host (never trust on first use)")
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(h.HostKey))
	return key, err
}

// Find returns the host for an alias.
func (c *Config) Find(alias string) (Host, bool) {
	for _, h := range c.Hosts {
		if h.Alias == alias {
			return h, true
		}
	}
	return Host{}, false
}

// Aliases returns all configured aliases.
func (c *Config) Aliases() []string {
	out := make([]string, 0, len(c.Hosts))
	for _, h := range c.Hosts {
		out = append(out, h.Alias)
	}
	return out
}

// CheckAliases returns the aliases with `checks: true`.
func (c *Config) CheckAliases() []string {
	var out []string
	for _, h := range c.Hosts {
		if h.Checks {
			out = append(out, h.Alias)
		}
	}
	return out
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

var (
	pveNameRE        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	pveFingerprintRE = regexp.MustCompile(`^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$`)
)

func (p Proxmox) validate() error {
	if !p.Enabled {
		return nil
	}
	u, err := url.Parse(p.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") {
		return errors.New("environments.proxmox.url: use https://host:8006")
	}
	if p.Fingerprint != "" && !pveFingerprintRE.MatchString(p.Fingerprint) {
		return errors.New("environments.proxmox.fingerprint: SHA-256 as AB:CD:… (32 bytes)")
	}
	for name, v := range map[string]string{"node": p.Node, "pool": p.Pool, "storage": p.Storage, "bridge": p.Bridge} {
		if !pveNameRE.MatchString(v) {
			return fmt.Errorf("environments.proxmox.%s is required (letters, digits, . _ -)", name)
		}
	}
	if len(p.Templates) == 0 {
		return errors.New("environments.proxmox.templates: name a cloud-init template, e.g. ubuntu-24.04: ubuntu-2404-cloudinit")
	}
	for image, tpl := range p.Templates {
		if !pveNameRE.MatchString(tpl) {
			return fmt.Errorf("environments.proxmox.templates[%s]: invalid template name", image)
		}
	}
	if p.MaxCPUs < 1 || p.MaxMemoryGB < 1 || p.MaxDiskGB < 10 {
		return errors.New("environments.proxmox: set max_cpus, max_memory_gb and max_disk_gb")
	}
	if p.TokenFile == "" {
		return errors.New("environments.proxmox.token_file is required")
	}
	if _, err := p.Token(); err != nil {
		return err
	}
	return nil
}

var pveTokenRE = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+=[0-9a-fA-F-]{36}$`)

// Token reads the API token. The file must not be readable by others; its content is never logged.
func (p Proxmox) Token() (string, error) {
	st, err := os.Stat(p.TokenFile)
	if err != nil {
		return "", fmt.Errorf("environments.proxmox.token_file: %w", err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("environments.proxmox.token_file: must not be readable by others (chmod 600 %s)", p.TokenFile)
	}
	raw, err := os.ReadFile(p.TokenFile)
	if err != nil {
		return "", fmt.Errorf("environments.proxmox.token_file: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if !pveTokenRE.MatchString(token) {
		return "", errors.New("environments.proxmox.token_file: expected one line user@realm!tokenid=<secret>")
	}
	return token, nil
}

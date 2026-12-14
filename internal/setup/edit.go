package setup

import (
	"errors"
	"fmt"

	"github.com/itdrills/itdrills-runner/internal/config"
	"github.com/itdrills/itdrills-runner/internal/protocol"
)

// Defaults for a new Multipass section: enough for every single-VM chapter.
const (
	DefaultCPUs     = 4
	DefaultMemoryGB = 8
	DefaultDiskGB   = 60
)

// SetMultipass enables Multipass with the given limits (0 keeps the current or default value).
func SetMultipass(c *config.Config, cpus, memoryGB, diskGB int) error {
	if c.Environments.Proxmox.Enabled {
		return errors.New("Proxmox is enabled – the runner uses one backend at a time; disable Proxmox first")
	}
	mp := &c.Environments.Multipass
	mp.Enabled = true
	mp.MaxCPUs = pick(cpus, mp.MaxCPUs, DefaultCPUs)
	mp.MaxMemoryGB = pick(memoryGB, mp.MaxMemoryGB, DefaultMemoryGB)
	mp.MaxDiskGB = pick(diskGB, mp.MaxDiskGB, DefaultDiskGB)
	if mp.MaxCPUs < 1 || mp.MaxMemoryGB < 1 || mp.MaxDiskGB < 10 {
		return errors.New("limits: at least 1 CPU, 1 GB memory and 10 GB disk")
	}
	return nil
}

// DisableMultipass turns Multipass off; the limits stay in the file for later.
func DisableMultipass(c *config.Config) { c.Environments.Multipass.Enabled = false }

func pick(v, current, def int) int {
	switch {
	case v != 0:
		return v
	case current != 0:
		return current
	}
	return def
}

// CheckAlias reports why an alias cannot be added, or nil.
func CheckAlias(c *config.Config, alias string) error {
	if !protocol.ValidAlias(alias) {
		return fmt.Errorf("%q: use the machine name from the course – a-z, 0-9 and -", alias)
	}
	if _, ok := c.Find(alias); ok {
		return fmt.Errorf("%q is already configured – remove it first or pick another name", alias)
	}
	return nil
}

// AddHost adds a machine. The host key must already be confirmed by the user.
func AddHost(c *config.Config, h config.Host) error {
	if err := CheckAlias(c, h.Alias); err != nil {
		return err
	}
	if h.User == "root" {
		return errors.New("do not log in as root – use an unprivileged user with sudo")
	}
	if h.Port == 0 {
		h.Port = 22
	}
	c.Hosts = append(c.Hosts, h)
	return nil
}

// RemoveHost removes a machine by alias.
func RemoveHost(c *config.Config, alias string) error {
	for i, h := range c.Hosts {
		if h.Alias == alias {
			c.Hosts = append(c.Hosts[:i], c.Hosts[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("%q is not configured", alias)
}

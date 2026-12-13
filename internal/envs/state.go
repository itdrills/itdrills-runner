package envs

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/itdrills/itdrills-runner/internal/config"
)

// Status of an environment.
const (
	StatusCreating = "creating"
	StatusReady    = "ready"
	StatusFailed   = "failed"
)

var envIDRE = regexp.MustCompile(`^[a-f0-9]{6}$`)

// Machine is one created machine.
type Machine struct {
	Role    string `json:"role"`
	Name    string `json:"name"` // backend name, always itd-<env>-<role>
	Address string `json:"address,omitempty"`
}

// Env is the local record of an environment. Only machines listed here and named with this
// environment's prefix are ever deleted.
type Env struct {
	ID              string    `json:"id"`
	Course          string    `json:"course"`
	Chapter         string    `json:"chapter"`
	ManifestVersion int       `json:"manifest_version"`
	Backend         string    `json:"backend"`
	Status          string    `json:"status"`
	Error           string    `json:"error,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	HostKey         string    `json:"host_key"`
	Machines        []Machine `json:"machines"`
}

// Prefix is the name prefix of every machine of this environment.
func (e *Env) Prefix() string { return "itd-" + e.ID + "-" }

// MachineName is the backend name for a role.
func (e *Env) MachineName(role string) string { return e.Prefix() + role }

// Dir is where an environment keeps its record, keys and logs.
func Dir(stateDir, id string) string { return filepath.Join(stateDir, "envs", id) }

func newID() (string, error) {
	b := make([]byte, 3)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Save writes the record atomically (0600).
func Save(stateDir string, e *Env) error {
	dir := Dir(stateDir, e.ID)
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "env.json.tmp")
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "env.json"))
}

// Load reads one environment.
func Load(stateDir, id string) (*Env, error) {
	if !envIDRE.MatchString(id) {
		return nil, fmt.Errorf("unknown environment %q", id)
	}
	raw, err := os.ReadFile(filepath.Join(Dir(stateDir, id), "env.json"))
	if err != nil {
		return nil, fmt.Errorf("unknown environment %q", id)
	}
	var e Env
	if err := json.Unmarshal(raw, &e); err != nil || e.ID != id {
		return nil, fmt.Errorf("environment %s: invalid record", id)
	}
	return &e, nil
}

// All returns every recorded environment, oldest first.
func All(stateDir string) ([]*Env, error) {
	entries, err := os.ReadDir(filepath.Join(stateDir, "envs"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*Env
	for _, d := range entries {
		if !d.IsDir() || !envIDRE.MatchString(d.Name()) {
			continue
		}
		if e, err := Load(stateDir, d.Name()); err == nil {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func writeKey(stateDir, id, name, private string) error {
	return os.WriteFile(filepath.Join(Dir(stateDir, id), name), []byte(private), 0o600)
}

// Hosts returns terminal hosts for every ready environment (aliases = roles).
func Hosts(stateDir string) []config.Host {
	all, _ := All(stateDir)
	var out []config.Host
	for _, e := range all {
		if e.Status != StatusReady {
			continue
		}
		for _, m := range e.Machines {
			if m.Address == "" {
				continue
			}
			out = append(out, config.Host{
				Alias:        m.Role,
				Address:      m.Address,
				Port:         22,
				User:         Learner,
				IdentityFile: filepath.Join(Dir(stateDir, e.ID), "learner.key"),
				HostKey:      e.HostKey,
			})
		}
	}
	return out
}

// Stamp changes whenever the set of ready environments changes (the runner then re-announces
// its aliases).
func Stamp(stateDir string) string {
	all, _ := All(stateDir)
	var parts []string
	for _, e := range all {
		if e.Status == StatusReady {
			parts = append(parts, e.ID)
		}
	}
	return strings.Join(parts, ",")
}

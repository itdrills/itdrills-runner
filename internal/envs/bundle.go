// Package envs creates throw-away lab environments for a course chapter (ADR 0011 in the
// ITDrills repository).
//
// An environment is a set of new machines that exists only for the chapter: the runner creates
// them through a local backend (Multipass first), runs the chapter's setup scripts as root inside
// them, checks readiness and offers them as terminal aliases. Machines the user already had are
// never touched. What may be created is described by an environment bundle that ITDrills signed
// offline – the server cannot send its own scripts or sizes – and capped by local limits in
// config.yaml.
package envs

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/itdrills/itdrills-runner/internal/checks"
	"github.com/itdrills/itdrills-runner/internal/protocol"
)

// Format is the only environment bundle format this runner understands.
const Format = "itdrills-env/v1"

// Limits for one bundle.
const (
	MaxBundleBytes = 256 << 10
	MaxNodes       = 4
	MaxScripts     = 10
	MaxProbes      = 20
)

var (
	slugRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,79}$`)
	idRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	imageRE = regexp.MustCompile(`^ubuntu-(22\.04|24\.04)$`)
)

// Node is one machine of the environment.
type Node struct {
	Role     string `json:"role"`
	Image    string `json:"image"`
	CPUs     int    `json:"cpus"`
	MemoryGB int    `json:"memory_gb"`
	DiskGB   int    `json:"disk_gb"`
}

// Script is a setup script that runs as root inside every new machine, in order.
type Script struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Script string `json:"script"`
}

// Probe is a readiness check, run as the learner after setup; exit code 0 means ready.
type Probe struct {
	ID   string `json:"id"`
	Role string `json:"role"`
	Cmd  string `json:"cmd"`
}

// Bundle is a verified environment bundle.
type Bundle struct {
	Format          string   `json:"format"`
	Course          string   `json:"course"`
	Chapter         string   `json:"chapter"`
	ManifestVersion int      `json:"manifest_version"`
	SessionMinutes  int      `json:"session_minutes"`
	Arch            []string `json:"arch"`
	Backends        []string `json:"backends"`
	Nodes           []Node   `json:"nodes"`
	Setup           []Script `json:"setup"`
	Readiness       []Probe  `json:"readiness"`
}

// ErrBadSignature means the bundle was not signed by a trusted ITDrills key.
var ErrBadSignature = errors.New("environment bundle: signature does not match a trusted ITDrills key")

// Verify checks the signature over the exact bytes, then parses and validates strictly.
func Verify(data []byte, signature string, trusted []ed25519.PublicKey) (*Bundle, error) {
	if len(trusted) == 0 {
		return nil, errors.New("environment bundle: this runner has no trusted ITDrills key")
	}
	if len(data) == 0 || len(data) > MaxBundleBytes {
		return nil, fmt.Errorf("environment bundle: size %d out of range", len(data))
	}
	if !checks.SignedBy(data, signature, trusted) {
		return nil, ErrBadSignature
	}
	var b Bundle
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("environment bundle: %w", err)
	}
	if err := b.validate(); err != nil {
		return nil, fmt.Errorf("environment bundle: %w", err)
	}
	return &b, nil
}

func (b *Bundle) validate() error {
	if b.Format != Format {
		return fmt.Errorf("unknown format %q (runner understands %s): update the runner", b.Format, Format)
	}
	if !slugRE.MatchString(b.Course) || !slugRE.MatchString(b.Chapter) || b.ManifestVersion < 1 {
		return errors.New("course, chapter or manifest_version invalid")
	}
	if b.SessionMinutes < 15 || b.SessionMinutes > 480 {
		return errors.New("session_minutes out of range")
	}
	if len(b.Arch) == 0 || len(b.Backends) == 0 {
		return errors.New("arch and backends must not be empty")
	}
	if len(b.Nodes) == 0 || len(b.Nodes) > MaxNodes {
		return fmt.Errorf("%d nodes (1–%d allowed)", len(b.Nodes), MaxNodes)
	}
	roles := map[string]bool{}
	for _, n := range b.Nodes {
		if !protocol.ValidAlias(n.Role) || len(n.Role) > 24 || roles[n.Role] {
			return fmt.Errorf("node role %q invalid or used twice", n.Role)
		}
		roles[n.Role] = true
		if !imageRE.MatchString(n.Image) {
			return fmt.Errorf("node %s: image %q is not supported by this runner", n.Role, n.Image)
		}
		if n.CPUs < 1 || n.CPUs > 16 || n.MemoryGB < 1 || n.MemoryGB > 64 || n.DiskGB < 10 || n.DiskGB > 200 {
			return fmt.Errorf("node %s: size out of range", n.Role)
		}
	}
	if len(b.Setup) > MaxScripts {
		return fmt.Errorf("%d setup scripts (at most %d)", len(b.Setup), MaxScripts)
	}
	for _, s := range b.Setup {
		if !idRE.MatchString(s.Name) || s.Script == "" {
			return fmt.Errorf("setup script %q invalid", s.Name)
		}
		sum := sha256.Sum256([]byte(s.Script))
		if hex.EncodeToString(sum[:]) != s.SHA256 {
			return fmt.Errorf("setup script %s: sha256 does not match", s.Name)
		}
	}
	if len(b.Readiness) > MaxProbes {
		return fmt.Errorf("%d readiness probes (at most %d)", len(b.Readiness), MaxProbes)
	}
	seen := map[string]bool{}
	for _, p := range b.Readiness {
		if !idRE.MatchString(p.ID) || seen[p.ID] || !roles[p.Role] || p.Cmd == "" || len(p.Cmd) > 2000 {
			return fmt.Errorf("readiness probe %q invalid", p.ID)
		}
		seen[p.ID] = true
	}
	return nil
}

// Totals returns the summed CPUs, memory and disk of all nodes.
func (b *Bundle) Totals() (cpus, memoryGB, diskGB int) {
	for _, n := range b.Nodes {
		cpus += n.CPUs
		memoryGB += n.MemoryGB
		diskGB += n.DiskGB
	}
	return
}

// Supports reports whether the bundle allows backend on arch.
func (b *Bundle) Supports(backend, arch string) bool {
	return contains(b.Backends, backend) && contains(b.Arch, arch)
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Sign validates an environment bundle like the runner would and returns the base64 signature
// (maintainers only, offline – `itdrills-runner sign-checks` picks it by the format field).
func Sign(key ed25519.PrivateKey, data []byte) (string, error) {
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, data))
	if _, err := Verify(data, sig, []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}); err != nil {
		return "", err
	}
	return sig, nil
}

// IsEnvBundle reports whether data declares the environment bundle format.
func IsEnvBundle(data []byte) bool {
	var head struct {
		Format string `json:"format"`
	}
	return json.Unmarshal(data, &head) == nil && head.Format == Format
}

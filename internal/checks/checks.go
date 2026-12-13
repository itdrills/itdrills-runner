// Package checks verifies signed check bundles (ADR 0010 in the ITDrills repository).
//
// A check bundle lists the read-only commands that tell whether a machine has the state a
// course chapter expects ("the playground from the preparation is ready"). The runner only
// executes commands from a bundle that carries a valid Ed25519 signature from a key in
// TrustedKeys, and only on hosts whose configuration says `checks: true`. A compromised
// ITDrills server can therefore only trigger commands that ITDrills signed offline – never
// its own.
package checks

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/itdrills/itdrills-runner/internal/protocol"
)

// Format is the only bundle format this runner understands.
const Format = "itdrills-checks/v1"

// Limits for one bundle.
const (
	MaxBundleBytes = 32 << 10
	MaxProbes      = 20
	MaxCmdBytes    = 2000
)

var (
	idRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	slugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,79}$`)
)

// Probe is one check command.
type Probe struct {
	ID   string `json:"id"`
	Role string `json:"role"` // chapter role (= host alias) the command runs on
	Cmd  string `json:"cmd"`
}

// Bundle is the signed content.
type Bundle struct {
	Format          string  `json:"format"`
	Course          string  `json:"course"`
	Chapter         string  `json:"chapter"`
	ManifestVersion int     `json:"manifest_version"`
	Probes          []Probe `json:"probes"`
}

// ErrBadSignature means no trusted key signed exactly these bytes.
var ErrBadSignature = errors.New("check bundle: signature does not match a trusted ITDrills key")

// Verify checks the signature over the exact bundle bytes and then parses them strictly.
// signature is base64 (standard encoding) as written by `itdrills-runner sign-checks`.
func Verify(bundle []byte, signature string, trusted []ed25519.PublicKey) (*Bundle, error) {
	if len(trusted) == 0 {
		return nil, errors.New("check bundle: this runner has no trusted ITDrills key")
	}
	if len(bundle) == 0 || len(bundle) > MaxBundleBytes {
		return nil, fmt.Errorf("check bundle: size %d out of range", len(bundle))
	}
	if !SignedBy(bundle, signature, trusted) {
		return nil, ErrBadSignature
	}
	var b Bundle
	dec := json.NewDecoder(bytes.NewReader(bundle))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("check bundle: %w", err)
	}
	if err := b.validate(); err != nil {
		return nil, fmt.Errorf("check bundle: %w", err)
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
	if len(b.Probes) == 0 || len(b.Probes) > MaxProbes {
		return fmt.Errorf("%d probes (1–%d allowed)", len(b.Probes), MaxProbes)
	}
	seen := map[string]bool{}
	for _, p := range b.Probes {
		if !idRE.MatchString(p.ID) || seen[p.ID] {
			return fmt.Errorf("probe id %q invalid or used twice", p.ID)
		}
		seen[p.ID] = true
		if !protocol.ValidAlias(p.Role) {
			return fmt.Errorf("probe %s: invalid role %q", p.ID, p.Role)
		}
		if p.Cmd == "" || len(p.Cmd) > MaxCmdBytes {
			return fmt.Errorf("probe %s: command empty or too long", p.ID)
		}
	}
	return nil
}

// For returns the probes that run on role.
func (b *Bundle) For(role string) []Probe {
	var out []Probe
	for _, p := range b.Probes {
		if p.Role == role {
			out = append(out, p)
		}
	}
	return out
}

// SignedBy reports whether signature (base64) over data verifies with one of the keys. Shared
// with environment bundles (ADR 0011), which use the same offline keys and a different format.
func SignedBy(data []byte, signature string, trusted []ed25519.PublicKey) bool {
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	for _, k := range trusted {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, data, sig) {
			return true
		}
	}
	return false
}

// ParseKeys decodes base64 raw Ed25519 public keys.
func ParseKeys(encoded []string) ([]ed25519.PublicKey, error) {
	out := make([]ed25519.PublicKey, 0, len(encoded))
	for _, e := range encoded {
		raw, err := base64.StdEncoding.DecodeString(e)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid trusted key %q", e)
		}
		out = append(out, ed25519.PublicKey(raw))
	}
	return out, nil
}

// Trusted returns the ITDrills keys compiled into this runner (see keys.go).
func Trusted() []ed25519.PublicKey {
	encoded := trustedKeys
	if devKey != "" {
		encoded = append(append([]string{}, trustedKeys...), devKey)
	}
	keys, err := ParseKeys(encoded)
	if err != nil {
		panic(err) // a broken key in the source is a build error, never a runtime choice
	}
	return keys
}

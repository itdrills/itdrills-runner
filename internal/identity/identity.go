// Package identity manages the runner's Ed25519 key pair and registration state.
//
// The private key is generated locally on first use and never leaves the machine.
// Files live in the state directory with mode 0600.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
)

const (
	keyFile   = "runner.key"
	stateFile = "runner.json"
	stopFile  = "stop"
)

// Identity is the runner's key pair.
type Identity struct {
	private ed25519.PrivateKey
}

// State is what the server told us at registration.
type State struct {
	RunnerID string `json:"runner_id"`
	Server   string `json:"server"`
}

// LoadOrCreate reads the key from dir, creating a new one if none exists.
func LoadOrCreate(dir string) (*Identity, error) {
	if err := EnsureDir(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, keyFile)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		if err := writePrivate(path, priv); err != nil {
			return nil, err
		}
		return &Identity{private: priv}, nil
	}
	if err != nil {
		return nil, err
	}
	return parse(path, raw)
}

// EnsureDir creates the state directory (mode 0700) and explains how to fix a missing
// permission, the usual case when the runner user may not write to /var/lib.
func EnsureDir(dir string) error {
	err := os.MkdirAll(dir, 0o700)
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrPermission) {
		name := "the runner user"
		if u, uerr := user.Current(); uerr == nil {
			name = u.Username
		}
		return fmt.Errorf("cannot create state directory %s: %w – create it once with: sudo install -d -m 700 -o %s %s", dir, err, name, dir)
	}
	return err
}

// Load reads an existing key; it fails if there is none.
func Load(dir string) (*Identity, error) {
	path := filepath.Join(dir, keyFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("no runner key in %s – run `itdrills-runner register` first: %w", dir, err)
	}
	return parse(path, raw)
}

func parse(path string, raw []byte) (*Identity, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by others (mode %o) – run chmod 600", path, info.Mode().Perm())
	}
	seed, err := base64.StdEncoding.DecodeString(string(trim(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s: invalid key", path)
	}
	return &Identity{private: ed25519.NewKeyFromSeed(seed)}, nil
}

func writePrivate(path string, priv ed25519.PrivateKey) error {
	data := []byte(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// PublicKey returns the base64 encoded raw public key.
func (i *Identity) PublicKey() string {
	return base64.StdEncoding.EncodeToString(i.private.Public().(ed25519.PublicKey))
}

// Sign returns the base64 encoded signature over msg.
func (i *Identity) Sign(msg []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(i.private, msg))
}

// Rotate creates a new key pair in memory (registration, rotation). Call Save after the
// server confirmed it.
func Rotate() (*Identity, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{private: priv}, nil
}

// Save writes the key to dir, replacing an existing one.
func (i *Identity) Save(dir string) error {
	return writePrivate(filepath.Join(dir, keyFile), i.private)
}

// Verify checks a base64 signature against a base64 public key (used in tests and by servers).
func Verify(publicKey, signature string, msg []byte) bool {
	pub, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}

// LoadState reads the registration state.
func LoadState(dir string) (State, error) {
	var s State
	raw, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		return s, fmt.Errorf("runner is not registered – run `itdrills-runner register`: %w", err)
	}
	if err := json.Unmarshal(raw, &s); err != nil || s.RunnerID == "" || s.Server == "" {
		return s, fmt.Errorf("%s: invalid state", filepath.Join(dir, stateFile))
	}
	return s, nil
}

// SaveState writes the registration state.
func SaveState(dir string, s State) error {
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, stateFile), append(raw, '\n'), 0o600)
}

// Stopped reports whether the local emergency stop is set.
func Stopped(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, stopFile))
	return err == nil
}

// SetStop sets or clears the local emergency stop.
func SetStop(dir string, on bool) error {
	path := filepath.Join(dir, stopFile)
	if on {
		return os.WriteFile(path, []byte("stopped\n"), 0o600)
	}
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func trim(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}

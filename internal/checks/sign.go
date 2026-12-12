package checks

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// GenerateKey writes a new signing key (base64 seed, mode 0600) to path and returns the
// base64 public key. It refuses to overwrite an existing file.
func GenerateKey(path string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), f.Close()
}

// LoadKey reads a signing key written by GenerateKey.
func LoadKey(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: permissions %v are too open (use chmod 600)", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("not a signing key written by keygen-checks")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Sign validates the bundle like the runner would and returns the base64 signature.
func Sign(key ed25519.PrivateKey, bundle []byte) (string, error) {
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, bundle))
	if _, err := Verify(bundle, sig, []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}); err != nil {
		return "", err
	}
	return sig, nil
}

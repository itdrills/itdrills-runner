package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/itdrills/itdrills-runner/internal/config"
)

// DialTimeout limits every connection attempt during setup.
const DialTimeout = 8 * time.Second

// ErrUnreachable means no SSH server answered at the address.
var ErrUnreachable = errors.New("not reachable")

var errGotKey = errors.New("host key received")

// FetchHostKey connects without logging in and returns the host's key – preferring ed25519, the
// key the setup tells users to compare (/etc/ssh/ssh_host_ed25519_key.pub). Nothing is trusted
// here: the caller shows the fingerprint and the user decides.
func FetchHostKey(ctx context.Context, address string, port int) (ssh.PublicKey, error) {
	key, err := fetchKey(ctx, address, port, []string{ssh.KeyAlgoED25519})
	if err != nil && !errors.Is(err, ErrUnreachable) {
		key, err = fetchKey(ctx, address, port, nil) // host without an ed25519 key
	}
	return key, err
}

func fetchKey(ctx context.Context, address string, port int, algos []string) (ssh.PublicKey, error) {
	var got ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User: "itdrills-runner-setup",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got = key
			return errGotKey
		},
		HostKeyAlgorithms: algos,
		Timeout:           DialTimeout,
	}
	addr := net.JoinHostPort(address, strconv.Itoa(port))
	d := net.Dialer{Timeout: DialTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%s %w (%v)", addr, ErrUnreachable, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(DialTimeout))
	_, _, _, err = ssh.NewClientConn(conn, addr, cfg)
	if got != nil {
		return got, nil
	}
	return nil, fmt.Errorf("%s: no usable SSH host key: %w", addr, err)
}

// Fingerprint renders a key like ssh-keygen -lf: "ED25519 SHA256:…".
func Fingerprint(key ssh.PublicKey) string {
	kind := strings.ToUpper(strings.TrimPrefix(key.Type(), "ssh-"))
	return kind + " " + ssh.FingerprintSHA256(key)
}

// AuthorizedKey renders a key for host_key in config.yaml.
func AuthorizedKey(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// ErrPassphrase means the identity file is encrypted; the runner cannot ask for a passphrase.
var ErrPassphrase = errors.New("the key has a passphrase – the runner cannot ask for it. Create a key just for the runner: ssh-keygen -t ed25519 -N \"\" -f ~/.ssh/itdrills_runner")

// LoadIdentity reads an unencrypted private key.
func LoadIdentity(path string) (ssh.Signer, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w – create one with: ssh-keygen -t ed25519 -N \"\" -f %s", path, err, path)
	}
	signer, err := ssh.ParsePrivateKey(raw)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		return nil, ErrPassphrase
	}
	if err != nil {
		return nil, fmt.Errorf("%s: not a private key: %w", path, err)
	}
	return signer, nil
}

// Login is the result of TestLogin.
type Login struct {
	SudoOK bool // sudo works without a password, as the courses need
}

// TestLogin logs in with the pinned host key and checks `sudo -n true`.
func TestLogin(ctx context.Context, h config.Host) (Login, error) {
	pinned, err := h.PinnedKey()
	if err != nil {
		return Login{}, err
	}
	signer, err := LoadIdentity(h.IdentityFile)
	if err != nil {
		return Login{}, err
	}
	cfg := &ssh.ClientConfig{
		User:              h.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   ssh.FixedHostKey(pinned),
		HostKeyAlgorithms: []string{pinned.Type()},
		Timeout:           DialTimeout,
	}
	addr := net.JoinHostPort(h.Address, strconv.Itoa(h.Port))
	d := net.Dialer{Timeout: DialTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Login{}, fmt.Errorf("%s %w (%v)", addr, ErrUnreachable, err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * DialTimeout))
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		return Login{}, fmt.Errorf("login as %s@%s failed – is your public key in ~/.ssh/authorized_keys of %s? (%v)", h.User, h.Address, h.User, err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()
	s, err := client.NewSession()
	if err != nil {
		return Login{}, err
	}
	defer s.Close()
	return Login{SudoOK: s.Run("sudo -n true") == nil}, nil
}

// MultipassInfo describes the local Multipass installation.
type MultipassInfo struct {
	Version string // first line of `multipass version`, empty if not found
	FreeGB  int    // free space in the home directory, 0 if unknown
}

// ProbeMultipass looks for the multipass CLI ("" = "multipass" in PATH).
func ProbeMultipass(ctx context.Context, binary string) MultipassInfo {
	if binary == "" {
		binary = "multipass"
	}
	var info MultipassInfo
	if home, err := os.UserHomeDir(); err == nil {
		info.FreeGB = freeGB(home)
	}
	path, err := exec.LookPath(binary)
	if err != nil {
		return info
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return info
	}
	line, _, _ := strings.Cut(string(bytes.TrimSpace(out)), "\n")
	info.Version = strings.Join(strings.Fields(line), " ")
	return info
}

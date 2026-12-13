package envs

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

// Users inside every new machine.
const (
	Learner = "learner"   // terminal user (sudo inside its own throw-away VM, like ITDrills environments)
	Admin   = "itd-admin" // setup and readiness, own key per environment
)

// KeyPair is an Ed25519 key in OpenSSH formats.
type KeyPair struct {
	Private string // OpenSSH PEM
	Public  string // "ssh-ed25519 AAAA…"
}

// NewKeyPair creates an Ed25519 key pair.
func NewKeyPair(comment string) (KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, err
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return KeyPair{}, err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return KeyPair{}, err
	}
	public := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		public += " " + comment
	}
	return KeyPair{Private: string(pem.EncodeToMemory(block)), Public: public}, nil
}

// UserData is the cloud-init configuration of one machine: two users with keys known only to this
// runner and a host key generated here, so the runner pins it and never trusts on first use.
func UserData(role string, learner, admin, host KeyPair) (string, error) {
	user := func(name string, key KeyPair) map[string]any {
		return map[string]any{
			"name":                name,
			"groups":              "sudo",
			"shell":               "/bin/bash",
			"sudo":                "ALL=(ALL) NOPASSWD:ALL",
			"ssh_authorized_keys": []string{key.Public},
		}
	}
	config := map[string]any{
		"hostname":        role,
		"users":           []any{"default", user(Learner, learner), user(Admin, admin)},
		"ssh_deletekeys":  true,
		"ssh_genkeytypes": []string{},
		"ssh_keys":        map[string]string{"ed25519_private": host.Private, "ed25519_public": host.Public},
		"disable_root":    true,
		"package_update":  false,
	}
	out, err := yaml.Marshal(config)
	if err != nil {
		return "", err
	}
	return "#cloud-config\n" + string(out), nil
}

// BootstrapScript does inside a fresh Proxmox VM what UserData does with cloud-init elsewhere:
// hostname, the learner with its key and sudo, and our pre-generated host key. It runs as root.
func BootstrapScript(role string, learner, host KeyPair) (string, error) {
	for _, v := range []string{role, learner.Public, host.Public, host.Private} {
		if strings.ContainsAny(v, "'\\") || strings.Contains(v, "ITD_HOST_KEY") {
			return "", fmt.Errorf("bootstrap: unexpected character in generated value")
		}
	}
	return fmt.Sprintf(`set -eu
hostnamectl set-hostname '%[1]s'
id -u %[2]s >/dev/null 2>&1 || useradd -m -s /bin/bash -G sudo %[2]s
printf '%%s\n' '%[2]s ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-itdrills-%[2]s
chmod 0440 /etc/sudoers.d/90-itdrills-%[2]s
install -d -m 0700 -o %[2]s -g %[2]s /home/%[2]s/.ssh
printf '%%s\n' '%[3]s' > /home/%[2]s/.ssh/authorized_keys
chown %[2]s:%[2]s /home/%[2]s/.ssh/authorized_keys
chmod 0600 /home/%[2]s/.ssh/authorized_keys
umask 077
rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub
cat > /etc/ssh/ssh_host_ed25519_key <<'ITD_HOST_KEY'
%[4]sITD_HOST_KEY
printf '%%s\n' '%[5]s' > /etc/ssh/ssh_host_ed25519_key.pub
chmod 0644 /etc/ssh/ssh_host_ed25519_key.pub
systemctl restart ssh 2>/dev/null || systemctl restart sshd
`, role, Learner, learner.Public, host.Private, host.Public), nil
}

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const hostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMrkuEvEJ9NRC6BOPnG3zf/tY9mLkQJprkF/64YJ8bwV"

func write(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const valid = `
server: https://itdrills.com
state_dir: /var/lib/itdrills-runner
hosts:
  - alias: cp1
    address: k8s-master.lab
    user: learner
    identity_file: /etc/itdrills-runner/id_ed25519
    host_key: "` + hostKey + `"
`

func TestValidConfig(t *testing.T) {
	c, err := Load(write(t, valid))
	if err != nil {
		t.Fatal(err)
	}
	h, ok := c.Find("cp1")
	if !ok || h.Port != 22 || c.Aliases()[0] != "cp1" {
		t.Fatalf("unexpected %+v", h)
	}
}

func TestInvalidConfigs(t *testing.T) {
	cases := map[string]string{
		"root login":        strings.Replace(valid, "user: learner", "user: root", 1),
		"missing host key":  strings.Replace(valid, `host_key: "`+hostKey+`"`, "", 1),
		"plain http":        strings.Replace(valid, "https://itdrills.com", "http://itdrills.com", 1),
		"bad alias":         strings.Replace(valid, "alias: cp1", "alias: CP_1", 1),
		"unknown field":     valid + "    command: rm -rf /\n",
		"no hosts":          "server: https://itdrills.com\nstate_dir: /x\nhosts: []\n",
		"missing state dir": strings.Replace(valid, "state_dir: /var/lib/itdrills-runner", "", 1),
		"duplicate alias":   valid + strings.SplitN(valid, "hosts:\n", 2)[1],
		"port out of range": strings.Replace(valid, "user: learner", "user: learner\n    port: 70000", 1),
	}
	for name, body := range cases {
		if _, err := Load(write(t, body)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestChecksAreOptIn(t *testing.T) {
	c, err := Load(write(t, valid))
	if err != nil || len(c.CheckAliases()) != 0 {
		t.Fatalf("checks must default to off: %v %v", c.CheckAliases(), err)
	}
	c, err = Load(write(t, valid+"    checks: true\n"))
	if err != nil || len(c.CheckAliases()) != 1 || c.CheckAliases()[0] != "cp1" {
		t.Fatalf("check aliases %v %v", c, err)
	}
}

func TestHTTPOnlyForLocalhost(t *testing.T) {
	body := strings.Replace(valid, "https://itdrills.com", "http://127.0.0.1:8000", 1)
	if _, err := Load(write(t, body)); err != nil {
		t.Fatalf("localhost over http should be allowed for tests: %v", err)
	}
}

func TestEnvironmentsNeedLimitsAndMakeHostsOptional(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "c.yaml")
		_ = os.WriteFile(p, []byte("state_dir: "+dir+"\n"+body), 0o600)
		return p
	}
	if _, err := Load(write("")); err == nil {
		t.Fatal("no hosts and no environments accepted")
	}
	if _, err := Load(write("environments:\n  multipass:\n    enabled: true\n")); err == nil {
		t.Fatal("multipass without limits accepted")
	}
	c, err := Load(write("environments:\n  multipass:\n    enabled: true\n    max_cpus: 4\n    max_memory_gb: 8\n    max_disk_gb: 60\n"))
	if err != nil || !c.Environments.Multipass.Enabled || len(c.Hosts) != 0 {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestHomeIsExpanded(t *testing.T) {
	home, _ := os.UserHomeDir()
	p := filepath.Join(t.TempDir(), "c.yaml")
	_ = os.WriteFile(p, []byte("state_dir: ~/.local/state/itdrills-runner\nenvironments:\n  multipass:\n    enabled: true\n    max_cpus: 2\n    max_memory_gb: 4\n    max_disk_gb: 20\n"), 0o600)
	c, err := Load(p)
	if err != nil || c.StateDir != filepath.Join(home, ".local/state/itdrills-runner") {
		t.Fatalf("%v %q", err, c.StateDir)
	}
}

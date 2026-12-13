package envs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// Backend creates and deletes machines. Implementations must only ever touch names they are
// given; ownership is checked by the manager before Delete.
type Backend interface {
	Name() string
	Launch(ctx context.Context, name string, n Node, userData string) error
	Address(ctx context.Context, name string) (string, error)
	Delete(ctx context.Context, name string) error
	List(ctx context.Context) ([]string, error)
}

// Runner executes a command with optional stdin and returns stdout (stderr in the error).
type Runner func(ctx context.Context, stdin string, name string, args ...string) ([]byte, error)

// ExecRunner runs real programs.
func ExecRunner(ctx context.Context, stdin string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.Bytes(), fmt.Errorf("%s %s: %s", name, args[0], msg)
	}
	return out.Bytes(), nil
}

// Multipass drives the local `multipass` CLI (macOS, Windows, Linux).
type Multipass struct {
	Run    Runner
	Binary string // default "multipass"
}

func (m *Multipass) bin() string {
	if m.Binary != "" {
		return m.Binary
	}
	return "multipass"
}

func (m *Multipass) run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	run := m.Run
	if run == nil {
		run = ExecRunner
	}
	return run(ctx, stdin, m.bin(), args...)
}

func (m *Multipass) Name() string { return "multipass" }

// image maps a bundle image to a Multipass image alias.
func image(name string) (string, error) {
	switch name {
	case "ubuntu-24.04":
		return "24.04", nil
	case "ubuntu-22.04":
		return "22.04", nil
	}
	return "", fmt.Errorf("image %q is not available with multipass", name)
}

func (m *Multipass) Launch(ctx context.Context, name string, n Node, userData string) error {
	img, err := image(n.Image)
	if err != nil {
		return err
	}
	_, err = m.run(ctx, userData, "launch", img,
		"--name", name,
		"--cpus", strconv.Itoa(n.CPUs),
		"--memory", strconv.Itoa(n.MemoryGB)+"G",
		"--disk", strconv.Itoa(n.DiskGB)+"G",
		"--cloud-init", "-",
		"--timeout", "900")
	return err
}

func (m *Multipass) Address(ctx context.Context, name string) (string, error) {
	out, err := m.run(ctx, "", "info", name, "--format", "json")
	if err != nil {
		return "", err
	}
	var info struct {
		Info map[string]struct {
			IPv4 []string `json:"ipv4"`
		} `json:"info"`
	}
	if err := json.Unmarshal(out, &info); err != nil {
		return "", fmt.Errorf("multipass info: %w", err)
	}
	if i, ok := info.Info[name]; ok && len(i.IPv4) > 0 {
		return i.IPv4[0], nil
	}
	return "", errors.New("multipass info: no IPv4 address yet")
}

func (m *Multipass) Delete(ctx context.Context, name string) error {
	_, err := m.run(ctx, "", "delete", "--purge", name)
	return err
}

func (m *Multipass) List(ctx context.Context) ([]string, error) {
	out, err := m.run(ctx, "", "list", "--format", "json")
	if err != nil {
		return nil, err
	}
	var list struct {
		List []struct {
			Name string `json:"name"`
		} `json:"list"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("multipass list: %w", err)
	}
	names := make([]string, 0, len(list.List))
	for _, i := range list.List {
		names = append(names, i.Name)
	}
	return names, nil
}

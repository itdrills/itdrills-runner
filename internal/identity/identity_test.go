package identity

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeyIsCreatedPrivateAndReloaded(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(filepath.Join(dir, keyFile))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	b, err := Load(dir)
	if err != nil || a.PublicKey() != b.PublicKey() {
		t.Fatalf("reload: %v", err)
	}
}

func TestKeyReadableByOthersIsRefused(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrCreate(dir); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(filepath.Join(dir, keyFile), 0o644)
	if _, err := Load(dir); err == nil {
		t.Fatal("expected refusal for mode 0644")
	}
}

func TestRotateAndState(t *testing.T) {
	dir := t.TempDir()
	old, _ := LoadOrCreate(dir)
	next, _ := Rotate()
	if next.PublicKey() == old.PublicKey() {
		t.Fatal("rotation must create a new key")
	}
	if err := next.Save(dir); err != nil {
		t.Fatal(err)
	}
	again, _ := Load(dir)
	if again.PublicKey() != next.PublicKey() {
		t.Fatal("saved key not loaded")
	}
	if _, err := LoadState(dir); err == nil {
		t.Fatal("unregistered runner must not load state")
	}
	_ = SaveState(dir, State{RunnerID: "r1", Server: "https://itdrills.com"})
	if s, err := LoadState(dir); err != nil || s.RunnerID != "r1" {
		t.Fatalf("state: %+v %v", s, err)
	}
}

func TestEmergencyStop(t *testing.T) {
	dir := t.TempDir()
	if Stopped(dir) {
		t.Fatal("not stopped by default")
	}
	_ = SetStop(dir, true)
	if !Stopped(dir) {
		t.Fatal("stop not set")
	}
	_ = SetStop(dir, false)
	_ = SetStop(dir, false) // idempotent
	if Stopped(dir) {
		t.Fatal("stop not cleared")
	}
}

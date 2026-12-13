package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/itdrills/itdrills-runner/internal/identity"
)

var runnerIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

type registerRequest struct {
	Token     string `json:"token"`
	PublicKey string `json:"public_key"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

type registerResponse struct {
	RunnerID string `json:"runner_id"`
	Error    string `json:"error,omitempty"`
}

// Register exchanges a single-use token for a runner id bound to this runner's public key.
func Register(ctx context.Context, server, token, name, version string, id *identity.Identity) (string, error) {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > 200 {
		return "", fmt.Errorf("invalid registration token")
	}
	body, err := json.Marshal(registerRequest{Token: token, PublicKey: id.PublicKey(), Name: name, Version: version})
	if err != nil {
		return "", err
	}
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, strings.TrimRight(server, "/")+"/runner/v1/register", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "itdrills-runner/"+version)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var out registerResponse
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode != http.StatusOK {
		if out.Error != "" {
			return "", fmt.Errorf("registration failed (%d): %s", resp.StatusCode, out.Error)
		}
		return "", fmt.Errorf("registration failed (%d)", resp.StatusCode)
	}
	if !runnerIDRE.MatchString(out.RunnerID) {
		return "", fmt.Errorf("registration failed: invalid runner id from server")
	}
	return out.RunnerID, nil
}

// Enrollment is the result of RegisterAndSave.
type Enrollment struct {
	RunnerID string
	Previous string // runner id of an earlier registration that this one replaced, if any
}

// RegisterAndSave registers with a fresh key pair and stores key and state only after the
// server accepted it. A new key every time means a revoked or stale identity never blocks a
// new registration, and a failed attempt leaves the previous identity untouched.
func RegisterAndSave(ctx context.Context, server, stateDir, token, name, version string) (Enrollment, error) {
	if err := identity.EnsureDir(stateDir); err != nil {
		return Enrollment{}, err
	}
	var out Enrollment
	if prev, err := identity.LoadState(stateDir); err == nil {
		out.Previous = prev.RunnerID
	}
	id, err := identity.Rotate()
	if err != nil {
		return Enrollment{}, err
	}
	runnerID, err := Register(ctx, server, token, name, version, id)
	if err != nil {
		return Enrollment{}, err
	}
	if err := id.Save(stateDir); err != nil {
		return Enrollment{}, err
	}
	if err := identity.SaveState(stateDir, identity.State{RunnerID: runnerID, Server: server}); err != nil {
		return Enrollment{}, err
	}
	out.RunnerID = runnerID
	if out.Previous == runnerID {
		out.Previous = ""
	}
	return out, nil
}

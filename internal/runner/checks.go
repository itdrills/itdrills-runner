package runner

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/itdrills/itdrills-runner/internal/checks"
	"github.com/itdrills/itdrills-runner/internal/config"
	"github.com/itdrills/itdrills-runner/internal/protocol"
)

// exitTimeout is reported when a probe exceeds its time limit (as coreutils timeout does).
const exitTimeout = 124

// checksEnabled reports whether the runner offers the "check" capability: it needs a
// trusted ITDrills key and at least one host with `checks: true`.
func (r *Runner) checksEnabled() bool {
	return len(r.TrustedKeys) > 0 && len(r.Config.CheckAliases()) > 0
}

func (r *Runner) capabilities() []string {
	caps := slices.Clone(Capabilities)
	if r.checksEnabled() {
		caps = append(caps, "check")
	}
	if r.envEnabled() {
		caps = append(caps, "env")
	}
	return caps
}

// runChecks verifies a signed bundle and runs its probes for one alias, one after another,
// without a PTY. Only exit codes go back to the server; output is discarded.
func (r *Runner) runChecks(ctx context.Context, ctrl *websocket.Conn, msg protocol.RunChecks) {
	fail := func(reason string) {
		_ = writeJSON(ctx, ctrl, protocol.ChecksError{
			Envelope: protocol.New(protocol.TypeChecksError), RequestID: msg.RequestID, Reason: reason,
		})
	}
	if !protocol.ValidStreamID(msg.RequestID) {
		return
	}
	host, ok := r.find(msg.Alias)
	if !protocol.ValidAlias(msg.Alias) || !ok {
		fail("unknown-alias")
		return
	}
	if !r.checksEnabled() || !host.Checks {
		fail("not-enabled")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(msg.Bundle)
	if err != nil || len(raw) > protocol.MaxCheckBundleBytes {
		fail("bad-signature")
		return
	}
	bundle, err := checks.Verify(raw, msg.Signature, r.TrustedKeys)
	if err != nil {
		r.Log.Warn("check bundle refused", "alias", msg.Alias, "error", err)
		fail("bad-signature")
		return
	}
	probes := bundle.For(msg.Alias)
	if !r.checkBusy.TryLock() {
		fail("busy")
		return
	}
	go func() {
		defer r.checkBusy.Unlock()
		results, err := r.execProbes(ctx, host, bundle, probes)
		if err != nil {
			r.Log.Warn("checks failed", "alias", msg.Alias, "error", err)
			fail("ssh-failed")
			return
		}
		_ = writeJSON(ctx, ctrl, protocol.ChecksDone{
			Envelope: protocol.New(protocol.TypeChecksDone), RequestID: msg.RequestID, Results: results,
		})
	}()
}

func (r *Runner) execProbes(ctx context.Context, host config.Host, b *checks.Bundle, probes []checks.Probe) ([]protocol.CheckResult, error) {
	results := make([]protocol.CheckResult, 0, len(probes))
	if len(probes) == 0 {
		return results, nil
	}
	client, err := dialSSH(ctx, host)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	for _, p := range probes {
		code, err := r.execOne(ctx, client, p.Cmd)
		if err != nil {
			return nil, err
		}
		// Local audit trail: what ran where, and the result – never the output.
		r.Log.Info("check", "course", b.Course, "chapter", b.Chapter, "probe", p.ID, "alias", host.Alias, "exit", code)
		results = append(results, protocol.CheckResult{ID: p.ID, OK: code == 0, Exit: code})
	}
	return results, nil
}

func (r *Runner) execOne(ctx context.Context, client *ssh.Client, cmd string) (int, error) {
	session, err := client.NewSession()
	if err != nil {
		return 0, err
	}
	defer session.Close()
	// No PTY, no stdin, output discarded.
	session.Stdin, session.Stdout, session.Stderr = nil, nil, nil
	if err := session.Start(cmd); err != nil {
		return 0, fmt.Errorf("start: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	timeout := r.CheckTimeout
	if timeout == 0 {
		timeout = protocol.CheckTimeoutSeconds * time.Second
	}
	select {
	case err := <-done:
		if err == nil {
			return 0, nil
		}
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			return exit.ExitStatus(), nil
		}
		var missing *ssh.ExitMissingError
		if errors.As(err, &missing) {
			return 255, nil
		}
		return 0, err
	case <-time.After(timeout):
		_ = session.Signal(ssh.SIGKILL)
		_ = session.Close()
		return exitTimeout, nil
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		return 0, ctx.Err()
	}
}

// trusted overrides the compiled-in keys in tests.
var trusted []ed25519.PublicKey

// keysOrDefault returns the given keys, the test override or the compiled-in ITDrills keys.
func keysOrDefault(keys []ed25519.PublicKey) []ed25519.PublicKey {
	switch {
	case keys != nil:
		return keys
	case trusted != nil:
		return trusted
	}
	return checks.Trusted()
}

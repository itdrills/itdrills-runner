package runner

import (
	"context"
	"encoding/base64"
	"errors"
	"time"

	"github.com/coder/websocket"

	"github.com/itdrills/itdrills-runner/internal/envs"
	"github.com/itdrills/itdrills-runner/internal/protocol"
)

// envEnabled reports whether the runner offers the "env" capability (ADR 0011): an enabled
// backend in config.yaml and trusted ITDrills keys to verify environment bundles.
func (r *Runner) envEnabled() bool {
	return r.Config.Environments.Multipass.Enabled && len(r.TrustedKeys) > 0
}

func (r *Runner) manager() *envs.Manager {
	if r.NewManager != nil {
		return r.NewManager()
	}
	return envs.FromConfig(r.Config)
}

// envSummaries lists the local environments for hello: names only, never addresses.
func (r *Runner) envSummaries() []protocol.EnvSummary {
	all, _ := envs.All(r.Config.StateDir)
	out := make([]protocol.EnvSummary, 0, len(all))
	for _, e := range all {
		roles := make([]string, 0, len(e.Machines))
		for _, m := range e.Machines {
			roles = append(roles, m.Role)
		}
		out = append(out, protocol.EnvSummary{
			ID: e.ID, Course: e.Course, Chapter: e.Chapter, Backend: e.Backend, Status: e.Status, Roles: roles,
		})
	}
	return out
}

func (r *Runner) setCtrl(c *websocket.Conn) {
	r.mu.Lock()
	r.ctrl = c
	r.mu.Unlock()
}

// sendCtrl writes to the current control connection. Environment work outlives a single
// connection (the runner reconnects when aliases change); without a connection the event is
// dropped and the server learns the state from the next hello.
func (r *Runner) sendCtrl(v any) {
	r.mu.Lock()
	c := r.ctrl
	r.mu.Unlock()
	if c == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = writeJSON(ctx, c, v)
}

func envEvent(typ, requestID string) protocol.EnvEvent {
	return protocol.EnvEvent{Envelope: protocol.New(typ), RequestID: requestID}
}

func refusalReason(err error) string {
	var refused *envs.Refused
	if errors.As(err, &refused) {
		return refused.Reason
	}
	return "failed"
}

// createEnv verifies a signed environment bundle and creates the environment in the
// background. Only step names and reason words go back to the server; details stay in the
// local log and in <state_dir>/envs/<id>/.
func (r *Runner) createEnv(msg protocol.CreateEnv) {
	if !protocol.ValidStreamID(msg.RequestID) {
		return
	}
	fail := func(reason, envID string) {
		ev := envEvent(protocol.TypeEnvError, msg.RequestID)
		ev.Reason, ev.EnvID = reason, envID
		r.sendCtrl(ev)
	}
	if !r.envEnabled() {
		fail("not-enabled", "")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(msg.Bundle)
	if err != nil || len(raw) > protocol.MaxEnvBundleBytes {
		fail("bad-signature", "")
		return
	}
	bundle, err := envs.Verify(raw, msg.Signature, r.TrustedKeys)
	if err != nil {
		r.Log.Warn("environment bundle refused", "error", err)
		fail("bad-signature", "")
		return
	}
	m := r.manager()
	if msg.DryRun {
		if err := m.Check(bundle); err != nil {
			fail(refusalReason(err), "")
			return
		}
		r.sendCtrl(envEvent(protocol.TypeEnvChecked, msg.RequestID))
		return
	}
	if !r.envBusy.TryLock() {
		fail("busy", "")
		return
	}
	m.Step = func(s envs.Step) {
		ev := envEvent(protocol.TypeEnvProgress, msg.RequestID)
		ev.EnvID, ev.Step, ev.Role, ev.Name = s.EnvID, s.Kind, s.Role, s.Name
		r.sendCtrl(ev)
	}
	go func() {
		defer r.envBusy.Unlock()
		r.Log.Info("creating environment", "course", bundle.Course, "chapter", bundle.Chapter, "backend", m.Backend)
		e, err := m.Up(r.runCtx, bundle)
		if err != nil {
			id := ""
			if e != nil {
				id = e.ID
			}
			r.Log.Warn("environment failed", "course", bundle.Course, "chapter", bundle.Chapter, "env", id, "error", err)
			fail(refusalReason(err), id)
			return
		}
		r.Log.Info("environment ready", "env", e.ID, "course", e.Course, "chapter", e.Chapter)
		ev := envEvent(protocol.TypeEnvReady, msg.RequestID)
		ev.EnvID = e.ID
		for _, mc := range e.Machines {
			ev.Roles = append(ev.Roles, mc.Role)
		}
		r.sendCtrl(ev)
	}()
}

// deleteEnv removes one of the runner's own environments (only machines in its record that
// carry its prefix, see envs.Manager.Delete).
func (r *Runner) deleteEnv(msg protocol.DeleteEnv) {
	if !protocol.ValidStreamID(msg.RequestID) {
		return
	}
	fail := func(reason string) {
		ev := envEvent(protocol.TypeEnvError, msg.RequestID)
		ev.Reason, ev.EnvID = reason, msg.EnvID
		r.sendCtrl(ev)
	}
	if !r.envEnabled() {
		fail("not-enabled")
		return
	}
	if _, err := envs.Load(r.Config.StateDir, msg.EnvID); err != nil {
		fail("unknown-env")
		return
	}
	if !r.envBusy.TryLock() {
		fail("busy")
		return
	}
	go func() {
		defer r.envBusy.Unlock()
		if err := r.manager().Delete(r.runCtx, msg.EnvID); err != nil {
			r.Log.Warn("deleting environment failed", "env", msg.EnvID, "error", err)
			fail("failed")
			return
		}
		r.Log.Info("environment deleted", "env", msg.EnvID)
		ev := envEvent(protocol.TypeEnvDeleted, msg.RequestID)
		ev.EnvID = msg.EnvID
		r.sendCtrl(ev)
	}()
}

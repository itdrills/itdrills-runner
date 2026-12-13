// Package runner connects to ITDrills and serves terminal streams on locally mapped hosts.
//
// Everything is outbound: one control WebSocket plus one WebSocket per terminal. The runner
// only opens interactive PTYs on hosts listed in the local configuration. It never accepts
// host addresses from the server and never logs terminal content. The only commands it runs
// on its own are check probes from bundles signed by ITDrills, on hosts with `checks: true`
// (ADR 0010).
package runner

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/itdrills/itdrills-runner/internal/config"
	"github.com/itdrills/itdrills-runner/internal/envs"
	"github.com/itdrills/itdrills-runner/internal/identity"
	"github.com/itdrills/itdrills-runner/internal/protocol"
)

// ErrRevoked means the server revoked this runner; it must not reconnect.
var ErrRevoked = errors.New("runner identity revoked by the server – register again")

// ErrStopped ends a control session when the local emergency stop is set. Run does not return
// it: the runner stays disconnected until `itdrills-runner start` clears the stop.
var ErrStopped = errors.New("local emergency stop is set (itdrills-runner stop)")

// Capabilities announced in hello. "check" is added only with a trusted key and at least one
// host with `checks: true`; "proxmox" comes later and stays off by default.
var Capabilities = []string{"pty"}

// Runner holds everything needed to serve one registered runner.
type Runner struct {
	Config   *config.Config
	Identity *identity.Identity
	State    identity.State
	Version  string
	Log      *slog.Logger

	// Hooks for tests.
	Heartbeat time.Duration
	PollStop  time.Duration
	Dialer    func(ctx context.Context, u string) (*websocket.Conn, error)

	// TrustedKeys verify check bundles; nil means the keys compiled into the runner.
	TrustedKeys  []ed25519.PublicKey
	CheckTimeout time.Duration
	// NewManager builds the environment manager; nil means envs.FromConfig (tests override it).
	NewManager func() *envs.Manager

	checkBusy sync.Mutex // one check run at a time
	envBusy   sync.Mutex // one environment created or deleted at a time
	runCtx    context.Context
	creating  *creation // the environment being created, if any (guarded by mu)
	mu        sync.Mutex
	streams   map[string]context.CancelFunc
	ctrl      *websocket.Conn // current control connection, for environment events
}

func (r *Runner) defaults() {
	if r.Log == nil {
		r.Log = slog.Default()
	}
	if r.Heartbeat == 0 {
		r.Heartbeat = protocol.HeartbeatSeconds * time.Second
	}
	if r.PollStop == 0 {
		r.PollStop = 2 * time.Second
	}
	if r.Dialer == nil {
		r.Dialer = func(ctx context.Context, u string) (*websocket.Conn, error) {
			c, _, err := websocket.Dial(ctx, u, nil)
			return c, err
		}
	}
	if r.streams == nil {
		r.streams = map[string]context.CancelFunc{}
	}
	r.TrustedKeys = keysOrDefault(r.TrustedKeys)
}

// Run keeps the control connection up until ctx ends or the runner is revoked. While the
// local emergency stop is set it stays disconnected and reconnects once it is cleared, so a
// systemd service keeps running and `itdrills-runner start` is enough to resume.
func (r *Runner) Run(ctx context.Context) error {
	r.defaults()
	r.runCtx = ctx
	backoff := time.Second
	for {
		if identity.Stopped(r.Config.StateDir) {
			if !r.waitWhileStopped(ctx) {
				return nil
			}
			backoff = time.Second
		}
		start := time.Now()
		err := r.session(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, ErrRevoked) {
			return err
		}
		if errors.Is(err, ErrStopped) {
			continue // terminals are closed; wait above until the stop is cleared
		}
		if errors.Is(err, errAliasesChanged) {
			backoff = time.Second
			continue // reconnect at once with the new aliases
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second // was connected for a while: start over
		}
		wait := backoff/2 + rand.N(backoff/2+1) // jitter: never all runners at once
		r.Log.Warn("control connection lost, reconnecting", "error", err, "in", wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		backoff = min(backoff*2, 5*time.Minute)
	}
}

// waitWhileStopped blocks while the emergency stop is set; false means ctx ended.
func (r *Runner) waitWhileStopped(ctx context.Context) bool {
	r.Log.Warn("emergency stop is set: disconnected, no terminals – run `itdrills-runner start` to reconnect")
	t := time.NewTicker(r.PollStop)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			if !identity.Stopped(r.Config.StateDir) {
				r.Log.Info("emergency stop cleared, reconnecting")
				return true
			}
		}
	}
}

func (r *Runner) session(parent context.Context) error {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	c, err := r.Dialer(ctx, endpoint(r.State.Server, "/runner/v1/control"))
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer c.CloseNow()
	c.SetReadLimit(protocol.MaxControlBytes) // create-env carries a bundle
	if err := authenticate(ctx, c, r.Identity, r.State.RunnerID, protocol.PurposeControl, ""); err != nil {
		return err
	}
	hello := protocol.Hello{
		Envelope:      protocol.New(protocol.TypeHello),
		RunnerVersion: r.Version,
		Capabilities:  r.capabilities(),
		Aliases:       r.aliases(),
	}
	if r.checksEnabled() {
		hello.CheckAliases = r.Config.CheckAliases()
	}
	if r.envEnabled() {
		hello.EnvBackends = []string{r.Config.Environments.Backend()}
		hello.Environments = r.envSummaries()
	}
	if err := writeJSON(ctx, c, hello); err != nil {
		return err
	}
	r.Log.Info("connected", "server", r.State.Server, "aliases", strings.Join(hello.Aliases, ","))
	r.setCtrl(c)
	defer r.setCtrl(nil)
	defer r.closeAllStreams()

	go r.heartbeat(ctx, cancel, c)
	go r.watchStop(ctx, cancel)

	for {
		_, raw, err := c.Read(ctx)
		if err != nil {
			if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
				return cause
			}
			return err
		}
		env, err := protocol.Peek(raw)
		if err != nil {
			_ = c.Close(websocket.StatusPolicyViolation, err.Error())
			return err
		}
		switch env.Type {
		case protocol.TypeOpenPTY:
			var msg protocol.OpenPTY
			if json.Unmarshal(raw, &msg) != nil {
				continue
			}
			r.startStream(ctx, c, msg)
		case protocol.TypeRunChecks:
			var msg protocol.RunChecks
			if json.Unmarshal(raw, &msg) == nil {
				r.runChecks(ctx, c, msg)
			}
		case protocol.TypeCreateEnv:
			var msg protocol.CreateEnv
			if json.Unmarshal(raw, &msg) == nil {
				r.createEnv(msg)
			}
		case protocol.TypeDeleteEnv:
			var msg protocol.DeleteEnv
			if json.Unmarshal(raw, &msg) == nil {
				r.deleteEnv(msg)
			}
		case protocol.TypeClose:
			var msg protocol.StreamEvent
			if json.Unmarshal(raw, &msg) == nil {
				r.stopStream(msg.StreamID)
			}
		case protocol.TypeRevoke:
			_ = c.Close(websocket.StatusNormalClosure, "revoked")
			return ErrRevoked
		default:
			r.Log.Debug("ignoring message", "type", env.Type)
		}
	}
}

func (r *Runner) heartbeat(ctx context.Context, cancel context.CancelCauseFunc, c *websocket.Conn) {
	t := time.NewTicker(r.Heartbeat)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pctx, done := context.WithTimeout(ctx, 3*r.Heartbeat)
			err := c.Ping(pctx)
			done()
			if err != nil {
				cancel(fmt.Errorf("heartbeat: %w", err))
				return
			}
		}
	}
}

func (r *Runner) watchStop(ctx context.Context, cancel context.CancelCauseFunc) {
	t := time.NewTicker(r.PollStop)
	defer t.Stop()
	stamp := envs.Stamp(r.Config.StateDir)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if identity.Stopped(r.Config.StateDir) {
				r.Log.Warn("local emergency stop set: closing all terminals")
				cancel(ErrStopped)
				return
			}
			if now := envs.Stamp(r.Config.StateDir); now != stamp && r.envIdle() {
				r.Log.Info("environments changed: announcing aliases again")
				cancel(errAliasesChanged)
				return
			}
		}
	}
}

// errAliasesChanged ends a control session so the next hello carries the new aliases.
var errAliasesChanged = errors.New("aliases changed")

// find returns the host for an alias: config.yaml first, then ready environments (ADR 0011).
func (r *Runner) find(alias string) (config.Host, bool) {
	if h, ok := r.Config.Find(alias); ok {
		return h, true
	}
	for _, h := range envs.Hosts(r.Config.StateDir) {
		if h.Alias == alias {
			return h, true
		}
	}
	return config.Host{}, false
}

// aliases are the configured hosts plus the roles of ready environments.
func (r *Runner) aliases() []string {
	out := r.Config.Aliases()
	for _, h := range envs.Hosts(r.Config.StateDir) {
		if _, taken := r.Config.Find(h.Alias); !taken {
			out = append(out, h.Alias)
		}
	}
	return out
}

func (r *Runner) startStream(ctx context.Context, ctrl *websocket.Conn, msg protocol.OpenPTY) {
	fail := func(reason string) {
		_ = writeJSON(ctx, ctrl, protocol.StreamEvent{
			Envelope: protocol.New(protocol.TypeStreamError), StreamID: msg.StreamID, Reason: reason,
		})
	}
	if !protocol.ValidStreamID(msg.StreamID) {
		return // nothing sensible to answer to
	}
	host, ok := r.find(msg.Alias)
	if !protocol.ValidAlias(msg.Alias) || !ok {
		fail("unknown-alias")
		return
	}
	sctx, cancel := context.WithCancel(ctx)
	r.mu.Lock()
	_, dup := r.streams[msg.StreamID]
	full := len(r.streams) >= protocol.MaxStreams
	if !dup && !full {
		r.streams[msg.StreamID] = cancel
	}
	r.mu.Unlock()
	if dup || full {
		cancel()
		fail("limit")
		return
	}
	go func() {
		defer cancel()
		defer r.stopStream(msg.StreamID)
		reason, err := r.serveStream(sctx, ctrl, host, msg)
		if err != nil {
			r.Log.Warn("terminal failed", "alias", msg.Alias, "stream", msg.StreamID, "error", err)
			fail(reason)
			return
		}
		_ = writeJSON(ctx, ctrl, protocol.StreamEvent{Envelope: protocol.New(protocol.TypeStreamDone), StreamID: msg.StreamID})
	}()
}

func (r *Runner) stopStream(id string) {
	r.mu.Lock()
	cancel := r.streams[id]
	delete(r.streams, id)
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (r *Runner) closeAllStreams() {
	r.mu.Lock()
	all := r.streams
	r.streams = map[string]context.CancelFunc{}
	r.mu.Unlock()
	for _, cancel := range all {
		cancel()
	}
}

// Streams returns the number of open terminal streams.
func (r *Runner) Streams() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.streams)
}

// authenticate answers the server challenge on a fresh connection.
func authenticate(ctx context.Context, c *websocket.Conn, id *identity.Identity, runnerID, purpose, streamID string) error {
	actx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, raw, err := c.Read(actx)
	if err != nil {
		return fmt.Errorf("waiting for challenge: %w", err)
	}
	if _, err := protocol.Peek(raw); err != nil {
		return err
	}
	var ch protocol.Challenge
	if err := json.Unmarshal(raw, &ch); err != nil || ch.Type != protocol.TypeChallenge || ch.Nonce == "" {
		return errors.New("expected a challenge from the server")
	}
	auth := protocol.Auth{
		Envelope:  protocol.New(protocol.TypeAuth),
		RunnerID:  runnerID,
		Signature: id.Sign(protocol.SignedPayload(purpose, streamID, ch.Nonce, ch.Time)),
	}
	if err := writeJSON(actx, c, auth); err != nil {
		return err
	}
	_, raw, err = c.Read(actx)
	if err != nil {
		var ce websocket.CloseError
		if errors.As(err, &ce) && ce.Code == 4403 {
			return ErrRevoked
		}
		return fmt.Errorf("authentication failed: %w", err)
	}
	env, err := protocol.Peek(raw)
	if err != nil {
		return err
	}
	if env.Type == protocol.TypeRevoke {
		return ErrRevoked
	}
	if env.Type != protocol.TypeWelcome {
		return fmt.Errorf("authentication failed: got %q", env.Type)
	}
	return nil
}

func writeJSON(ctx context.Context, c *websocket.Conn, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return c.Write(wctx, websocket.MessageText, raw)
}

// endpoint turns the configured https URL into the WebSocket URL for path.
func endpoint(server, path string) string {
	u, err := url.Parse(server)
	if err != nil {
		return server + path
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	return u.String()
}

// Package protocol defines the messages exchanged between the runner and the ITDrills server.
//
// See PROTOCOL.md for the full specification. Version 1 uses one outbound control WebSocket
// and one outbound WebSocket per terminal stream. Every connection is authenticated with an
// Ed25519 signature over a server challenge; no shared secrets are stored on either side.
package protocol

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
)

// Version is the protocol major version spoken by this runner.
const Version = 1

// Limits from ADR 0009.
const (
	MaxMessageBytes  = 64 << 10 // control messages and data frames
	MaxStreams       = 8        // concurrent terminal streams per runner
	HeartbeatSeconds = 30
)

// Message types.
const (
	TypeChallenge   = "challenge"     // server → runner, first message on every connection
	TypeAuth        = "auth"          // runner → server, signed answer
	TypeWelcome     = "welcome"       // server → runner, authentication accepted
	TypeHello       = "hello"         // runner → server, version, capabilities, aliases
	TypeOpenPTY     = "open-pty"      // server → runner
	TypeClose       = "close"         // server → runner, close one stream
	TypeRevoke      = "revoke"        // server → runner, identity revoked: stop for good
	TypeStreamReady = "stream-ready"  // runner → server
	TypeStreamError = "stream-error"  // runner → server
	TypeStreamDone  = "stream-closed" // runner → server
	TypeResize      = "resize"        // server → runner on a stream connection
	TypeExit        = "exit"          // runner → server on a stream connection
	TypeRotate      = "rotate"        // runner → server, new public key signed with the old one
	TypeRotated     = "rotated"       // server → runner
	TypeRunChecks   = "run-checks"    // server → runner, signed check bundle for one alias
	TypeChecksDone  = "checks-result" // runner → server, exit codes only
	TypeChecksError = "checks-error"  // runner → server
	TypeCreateEnv   = "create-env"    // server → runner, signed environment bundle (ADR 0011)
	TypeDeleteEnv   = "delete-env"    // server → runner
	TypeEnvProgress = "env-progress"  // runner → server
	TypeEnvReady    = "env-ready"     // runner → server
	TypeEnvChecked  = "env-checked"   // runner → server, answer to a dry run: it would fit
	TypeEnvDeleted  = "env-deleted"   // runner → server
	TypeEnvError    = "env-error"     // runner → server, reason word only
)

// Limits for environments (ADR 0011). Control messages from the server may carry a bundle.
const (
	MaxEnvBundleBytes = 256 << 10
	MaxControlBytes   = MaxEnvBundleBytes/3*4 + MaxMessageBytes
)

// Limits for check runs (ADR 0010).
const (
	CheckTimeoutSeconds = 15
	MaxCheckBundleBytes = 32 << 10
)

// Purposes bound into the signed challenge, so a signature for one connection cannot be
// replayed for another.
const (
	PurposeControl = "control"
	PurposeStream  = "stream"
)

var (
	aliasRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	streamRE = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
)

// ValidAlias reports whether s is an acceptable host alias (same rule as course node roles).
func ValidAlias(s string) bool { return aliasRE.MatchString(s) }

// ValidStreamID reports whether s is an acceptable stream id.
func ValidStreamID(s string) bool { return streamRE.MatchString(s) }

// Envelope is the common shape of every JSON message.
type Envelope struct {
	V    int    `json:"v"`
	Type string `json:"type"`
}

// Challenge is sent by the server as the first message on every connection.
type Challenge struct {
	Envelope
	Nonce string `json:"nonce"` // base64, 32 random bytes
	Time  int64  `json:"time"`  // unix seconds, server clock
}

// Auth answers a challenge.
type Auth struct {
	Envelope
	RunnerID  string `json:"runner_id"`
	Signature string `json:"signature"` // base64 Ed25519 signature over SignedPayload
}

// Hello is the first message after a successful control authentication.
type Hello struct {
	Envelope
	RunnerVersion string   `json:"runner_version"`
	Capabilities  []string `json:"capabilities"`
	Aliases       []string `json:"aliases"` // only aliases, never addresses or users
	// CheckAliases lists the aliases with `checks: true` (only with capability "check").
	CheckAliases []string `json:"check_aliases,omitempty"`
	// EnvBackends lists the backends that may create environments (only with capability "env").
	EnvBackends []string `json:"env_backends,omitempty"`
	// Environments are the runner's own throw-away environments: ids and names, no addresses.
	Environments []EnvSummary `json:"environments,omitempty"`
}

// EnvSummary describes one environment in hello.
type EnvSummary struct {
	ID      string   `json:"id"`
	Course  string   `json:"course"`
	Chapter string   `json:"chapter"`
	Backend string   `json:"backend"`
	Status  string   `json:"status"` // creating, ready, failed
	Roles   []string `json:"roles"`
}

// CreateEnv asks the runner to create (or, with DryRun, only check) an environment.
type CreateEnv struct {
	Envelope
	RequestID string `json:"request_id"`
	Bundle    string `json:"bundle"`    // base64 of the exact signed bytes
	Signature string `json:"signature"` // base64 Ed25519 signature over those bytes
	DryRun    bool   `json:"dry_run,omitempty"`
}

// DeleteEnv asks the runner to delete one of its environments.
type DeleteEnv struct {
	Envelope
	RequestID string `json:"request_id"`
	EnvID     string `json:"env_id"`
}

// EnvEvent reports progress or the outcome of CreateEnv/DeleteEnv.
// Reasons: not-enabled, bad-signature, busy, unknown-env, failed and the local refusals
// (backend-aus, arch-fehlt, ueber-grenzen, zu-wenig-speicher, schon-eine-umgebung, alias-belegt).
type EnvEvent struct {
	Envelope
	RequestID string   `json:"request_id"`
	EnvID     string   `json:"env_id,omitempty"`
	Step      string   `json:"step,omitempty"` // started, create, setup, readiness
	Role      string   `json:"role,omitempty"`
	Name      string   `json:"name,omitempty"`
	Roles     []string `json:"roles,omitempty"`
	Reason    string   `json:"reason,omitempty"`
}

// RunChecks asks the runner to run the probes of a signed bundle on one alias.
type RunChecks struct {
	Envelope
	RequestID string `json:"request_id"`
	Alias     string `json:"alias"`
	Bundle    string `json:"bundle"`    // base64 of the exact signed bytes
	Signature string `json:"signature"` // base64 Ed25519 signature over those bytes
}

// CheckResult is the outcome of one probe: only the exit code, never output.
type CheckResult struct {
	ID   string `json:"id"`
	OK   bool   `json:"ok"`
	Exit int    `json:"exit"`
}

// ChecksDone answers RunChecks.
type ChecksDone struct {
	Envelope
	RequestID string        `json:"request_id"`
	Results   []CheckResult `json:"results"`
}

// ChecksError refuses or aborts a RunChecks request.
// Reasons: not-enabled, bad-signature, unknown-alias, busy, ssh-failed.
type ChecksError struct {
	Envelope
	RequestID string `json:"request_id"`
	Reason    string `json:"reason"`
}

// OpenPTY asks the runner to open a terminal on a mapped host.
type OpenPTY struct {
	Envelope
	StreamID string `json:"stream_id"`
	Alias    string `json:"alias"`
	Term     string `json:"term"`
	Rows     int    `json:"rows"`
	Cols     int    `json:"cols"`
	// Terminal is the number of this terminal on the host (1…MaxStreams). With it, the runner
	// attaches to a tmux session of that number, so a reload or page change keeps the shell.
	// 0 (older servers, or a chapter about tmux itself): a plain login shell as before.
	Terminal int `json:"terminal,omitempty"`
}

// StreamEvent reports the state of a stream on the control connection.
type StreamEvent struct {
	Envelope
	StreamID string `json:"stream_id"`
	Reason   string `json:"reason,omitempty"`
}

// Resize changes the terminal size of a stream.
type Resize struct {
	Envelope
	Rows int `json:"rows"`
	Cols int `json:"cols"`
}

// Exit is sent on a stream connection when the remote shell ends.
type Exit struct {
	Envelope
	Code int `json:"code"`
}

// Rotate announces a new public key, signed with the current key.
type Rotate struct {
	Envelope
	PublicKey string `json:"public_key"` // base64 raw Ed25519 public key
	Signature string `json:"signature"`  // over RotatePayload(PublicKey), with the old key
}

// SignedPayload is the exact byte string a runner signs to answer a challenge.
// purpose is PurposeControl or PurposeStream; for streams, streamID must be set.
func SignedPayload(purpose, streamID, nonce string, t int64) []byte {
	p := purpose
	if purpose == PurposeStream {
		p = purpose + ":" + streamID
	}
	return []byte("itdrills-runner/v" + strconv.Itoa(Version) + "|" + p + "|" + nonce + "|" + strconv.FormatInt(t, 10))
}

// RotatePayload is the byte string signed with the old key when rotating.
func RotatePayload(newPublicKey string) []byte {
	return []byte("itdrills-runner/v" + strconv.Itoa(Version) + "|rotate|" + newPublicKey)
}

// Peek returns the envelope of a raw JSON message and checks the protocol version.
func Peek(raw []byte) (Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return env, fmt.Errorf("invalid message: %w", err)
	}
	if env.V != Version {
		return env, fmt.Errorf("unsupported protocol version %d (runner speaks %d): update the runner", env.V, Version)
	}
	if env.Type == "" {
		return env, fmt.Errorf("message without type")
	}
	return env, nil
}

// New returns an envelope for this protocol version.
func New(typ string) Envelope { return Envelope{V: Version, Type: typ} }

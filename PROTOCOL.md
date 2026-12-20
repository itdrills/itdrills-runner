# ITDrills Runner Protocol – version 1

Status: draft, implemented by this repository (MVP). The server side is being built in ITDrills.

## Transport

- The runner only makes **outbound** connections over HTTPS/WSS (port 443).
- `POST /runner/v1/register` – one-time registration (JSON over HTTPS).
- `GET /runner/v1/control` – one long-lived **control** WebSocket.
- `GET /runner/v1/stream/<stream_id>` – one WebSocket **per terminal**, opened by the runner when the server asks.
- Heartbeat: WebSocket ping every 30 s; a runner without an answer for 90 s is offline. Reconnects use exponential
  backoff (1 s … 5 min) with jitter.
- Limits: messages and data frames ≤ 64 KiB, at most 8 concurrent streams per runner.

## Identity

The runner creates an **Ed25519** key pair on first use (`runner.key`, mode 0600). The private key never leaves the
machine. There is no shared secret and no client certificate.

### Registration

The user creates a single-use token in ITDrills (valid for 10 minutes, stored only as a hash):

```http
POST /runner/v1/register
{"token": "…", "public_key": "<base64 raw ed25519>", "name": "homelab", "version": "0.1.0"}

200 {"runner_id": "r_…"}
4xx {"error": "token unknown or expired"}
```

### Authentication of every WebSocket

1. Server → runner: `{"v":1,"type":"challenge","nonce":"<base64 32 bytes>","time":<unix seconds>}`
2. Runner → server: `{"v":1,"type":"auth","runner_id":"…","signature":"<base64>"}` where the signature covers the
   exact bytes
   - control: `itdrills-runner/v1|control|<nonce>|<time>`
   - stream: `itdrills-runner/v1|stream:<stream_id>|<nonce>|<time>`
3. Server → runner: `{"v":1,"type":"welcome"}` – or closes with code **4403** (unknown, revoked or bad signature).

The server must reject reused nonces and challenges older than 60 s. A signature for one connection cannot be replayed
for another, because purpose, stream id, nonce and time are signed.

### Rotation and revocation

- Rotation: `{"v":1,"type":"rotate","public_key":"<new>","signature":"<old key over itdrills-runner/v1|rotate|<new>>"}`,
  answered by `rotated`. (Server support follows.)
- Revocation: the server sends `{"v":1,"type":"revoke"}` and closes all connections; afterwards every authentication
  ends with 4403. The runner then exits and does not reconnect.
- Local emergency stop: `itdrills-runner stop` creates a stop file; the runner closes all terminals and exits.

## Control messages (JSON, field `v` = 1)

| Direction | Type | Fields |
|---|---|---|
| runner → server | `hello` | `runner_version`, `capabilities` (`pty`, optional `check`, `env`), `aliases` (names only – never addresses, users or keys) |
| server → runner | `open-pty` | `stream_id`, `alias`, `term`, `rows`, `cols`, optional `terminal` (1–8: attach to tmux session `t<n>` if tmux is installed and the host allows it; missing or 0: plain login shell) |
| runner → server | `stream-ready` | `stream_id` |
| runner → server | `stream-error` | `stream_id`, `reason`: `unknown-alias`, `limit`, `ssh-failed`, `stream-failed` |
| runner → server | `stream-closed` | `stream_id` |
| server → runner | `close` | `stream_id` |
| server → runner | `revoke` | – |
| server → runner | `run-checks` | `request_id`, `alias`, `bundle` (base64 of the exact signed bytes, ≤ 32 KiB), `signature` (base64 Ed25519) |
| runner → server | `checks-result` | `request_id`, `results`: `[{id, ok, exit}]` – exit codes only, never output |
| runner → server | `checks-error` | `request_id`, `reason`: `not-enabled`, `bad-signature`, `unknown-alias`, `busy`, `ssh-failed` |
| server → runner | `create-env` | `request_id`, `bundle` (base64 of the exact signed bytes, ≤ 256 KiB), `signature`, `dry_run` (only check whether it fits) |
| server → runner | `delete-env` | `request_id`, `env_id` – cancels the environment if it is still being created |
| runner → server | `env-checked` | `request_id` – answer to a dry run: it fits |
| runner → server | `env-progress` | `request_id`, `env_id`, `step` (`started`, `create`, `setup`, `readiness`), `role`, `name` |
| runner → server | `env-ready` | `request_id`, `env_id`, `roles` |
| runner → server | `env-deleted` | `request_id`, `env_id` |
| runner → server | `env-error` | `request_id`, `env_id` (if one was recorded), `reason`: `not-enabled`, `bad-signature`, `busy`, `unknown-env`, `failed`, `backend-aus`, `arch-fehlt`, `ueber-grenzen`, `zu-wenig-speicher`, `schon-eine-umgebung`, `alias-belegt` |

`hello` lists the capability `check` and `check_aliases` only if the runner has at least one trusted ITDrills key
compiled in and at least one host with `checks: true`.

`hello` lists the capability `env`, `env_backends` and `environments` (`[{id, course, chapter, backend, status, roles}]`,
no addresses) only if `environments:` enables a backend in `config.yaml` and the runner has a trusted ITDrills key.
Creating an environment outlives the control connection: when an environment becomes ready or is deleted, the
runner reconnects and announces its aliases again (only after the answer to the request that caused it went out); events that happen while it is disconnected are not repeated,
the next `hello` carries the state. Control messages from the server may be up to 384 KiB (bundle included).

Unknown message types are ignored; a different major version (`v`) closes the connection with a clear message.

## Stream connections

After authentication:

- **binary** frames, both directions: raw terminal bytes.
- **text** frames, server → runner: `{"v":1,"type":"resize","rows":40,"cols":120}`.
- **text** frame, runner → server, once: `{"v":1,"type":"exit","code":0}` when the remote shell ends.

## What the runner executes

Only **interactive PTYs on hosts from its local configuration** (`alias → address, port, user, identity_file,
host_key`). The server only knows aliases. Host keys are pinned in the configuration – never trust on first use.
Login as `root` is refused. There is no free remote command execution.

**Check bundles** (capability `check`, off by default) are the only exception:

- Format: JSON `{"format":"itdrills-checks/v1","course","chapter","manifest_version","probes":[{"id","role","cmd"}]}`,
  at most 20 probes, unknown fields rejected.
- The runner verifies the Ed25519 signature over the exact bundle bytes against the ITDrills keys compiled into the
  runner (`internal/checks/keys.go`). The private keys are kept offline by the ITDrills maintainer and never reach the
  ITDrills server, so the server can forward signed bundles but cannot create new ones.
- Only probes whose `role` equals the requested alias run, and only on hosts with `checks: true`.
- Each probe runs over SSH **without a PTY** and without stdin, one after another, limited to 15 s (exit code 124 on
  timeout). Output is discarded; the runner logs course, chapter, probe id and exit code locally.
- Maintainers sign with `itdrills-runner keygen-checks -out FILE` (once) and `itdrills-runner sign-checks -key FILE BUNDLE`.

**Environment bundles** (capability `env`, off by default, ADR 0011 of ITDrills):

- Format `itdrills-env/v1`: machines (role, Ubuntu image, CPUs, memory, disk), setup scripts in plain text with
  their SHA-256, readiness probes; signed with the same offline keys as check bundles.
- The runner creates **new** machines only (name prefix `itd-<id>-`), runs the setup scripts as root **inside them**
  and the readiness probes as the learner user. It deletes only machines in its local record carrying that prefix.
- Limits and free memory are checked locally; the server only receives reason words.

## Data handling

Terminal bytes pass through the ITDrills gateway (TLS to the edge). They are **not end-to-end encrypted**, and they
are not stored or logged by ITDrills or by the runner.

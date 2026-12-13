# Security policy

The runner opens terminals on machines in your own network, so we take reports seriously.

- Please report vulnerabilities **privately** via GitHub's "Report a vulnerability" (Security tab) of this repository.
- Do not open public issues for security problems.
- We aim to acknowledge reports within 3 working days.

Design principles are described in [PROTOCOL.md](PROTOCOL.md): outbound-only connections, an Ed25519 identity per
runner, pinned host keys, no login as root, no remote command execution, revocation and a local emergency stop.

## Development builds

`internal/checks.devKey` lets a local build trust a throw-away signing key
(`-ldflags "-X github.com/itdrills/itdrills-runner/internal/checks.devKey=<base64>"`) to test
signed check and environment bundles end to end. Release builds never set it;
`itdrills-runner version` prints a warning when a build does.

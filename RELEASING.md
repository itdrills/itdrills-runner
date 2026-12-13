# Releasing itdrills-runner

A release is built by GitHub Actions from a tag, reproducibly, with build provenance signed keylessly
(Sigstore) and an SPDX SBOM. The workflow only creates a **draft**; a maintainer publishes it by hand.

The ITDrills signing key is separate from all of this. Its private half never touches GitHub, CI or the
ITDrills server. A release without a compiled-in key works for terminals on existing machines; check
commands and new environments then stay off (`itdrills-runner version` says so).

## 1. Signing key (once, offline)

On a machine you trust that is not the ITDrills server:

```bash
go build -o itdrills-runner ./cmd/itdrills-runner
./itdrills-runner keygen-checks -out ~/itdrills-signing.key
```

The command prints the public key (base64). Keep `~/itdrills-signing.key` offline (encrypted disk plus a
second copy, e.g. in a password manager). Losing it means a new key and a new release; leaking it means
the same, plus removing the old key from `internal/checks/keys.go`.

Add the public key to `trustedKeys` in `internal/checks/keys.go` (pull request, CI green, merge).

## 2. Sign the bundles in ITDrills

In the ITDrills repository, for every chapter bundle:

```bash
itdrills-runner sign-checks -key ~/itdrills-signing.key content/labs/<course>/<chapter>.checks.json
itdrills-runner sign-checks -key ~/itdrills-signing.key content/labs/<course>/<chapter>.env.json
```

Commit the `.sig` files. The server needs the public key in `ITT_LABS_CHECKS_PUBLIC_KEYS`.

## 3. Tag

```bash
git switch main && git pull
git tag -a v0.1.0 -m "v0.1.0"
git push origin v0.1.0
```

The workflow `release` tests, builds `itdrills-runner_{linux,darwin}_{amd64,arm64}`, `SHA256SUMS` and
`itdrills-runner.spdx.json`, attests the provenance and creates the draft release `v0.1.0`.

## 4. Check the draft, then publish

- Release notes: the version line and `ITDrills signing keys: 1` (or more), no "development build".
- Rebuild locally from the tag and compare: `git switch --detach v0.1.0 && scripts/release-build.sh 0.1.0 /tmp/rel`
  – `SHA256SUMS` must be identical to the one in the draft.
- Provenance: `gh attestation verify itdrills-runner_linux_amd64 --repo itdrills/itdrills-runner`.
- Publish the draft on GitHub.

## 5. Point ITDrills at the release

On the ITDrills server set `ITT_LABS_RUNNER_RELEASE=0.1.0`. The registration page and the guide then show
the download with checksum instead of the build from source.

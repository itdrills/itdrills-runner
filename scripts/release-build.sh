#!/bin/sh
# Builds the release files exactly as the release workflow does, so anyone can rebuild a release and
# compare SHA256SUMS: static binaries without paths, build IDs or VCS stamps.
#
#   scripts/release-build.sh 0.1.0 dist
set -eu

version=${1:-}
out=${2:-dist}
case $version in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "usage: $0 X.Y.Z [OUTDIR]" >&2; exit 2 ;;
esac

mkdir -p "$out"
export CGO_ENABLED=0
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  goos=${target%/*}
  goarch=${target#*/}
  GOOS=$goos GOARCH=$goarch go build -trimpath -buildvcs=false \
    -ldflags "-s -w -buildid= -X main.version=$version" \
    -o "$out/itdrills-runner_${goos}_${goarch}" ./cmd/itdrills-runner
done

cd "$out"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum itdrills-runner_* > SHA256SUMS
else
  shasum -a 256 itdrills-runner_* > SHA256SUMS
fi
cat SHA256SUMS

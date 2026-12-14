package checks

// trustedKeys are the public ITDrills check-signing keys (base64, raw Ed25519).
//
// The matching private keys are kept offline by the ITDrills maintainer – never on the
// ITDrills server, in a repository or in CI. Several keys may be listed to allow a rotation.
// While this list is empty the runner does not offer the "check" capability at all.
var trustedKeys = []string{
	"UBCQFWI3UFG0HfZzEKGM75Ne89IeNfJvO9v1SHEiOv8=", // ITDrills signing key 1, created 2026-12-14
}

// devKey is empty in every release. Local development builds may set a throw-away test key with
// -ldflags "-X github.com/itdrills/itdrills-runner/internal/checks.devKey=<base64>" to try signed
// bundles end to end; `itdrills-runner version` then says so.
var devKey string

// DevKeySet reports whether this build trusts a development key.
func DevKeySet() bool { return devKey != "" }

// ReleaseKeys is the number of ITDrills keys compiled in (without a development key).
func ReleaseKeys() int { return len(trustedKeys) }

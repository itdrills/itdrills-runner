package checks

// trustedKeys are the public ITDrills check-signing keys (base64, raw Ed25519).
//
// The matching private keys are kept offline by the ITDrills maintainer – never on the
// ITDrills server, in a repository or in CI. Several keys may be listed to allow a rotation.
// While this list is empty the runner does not offer the "check" capability at all.
var trustedKeys = []string{}

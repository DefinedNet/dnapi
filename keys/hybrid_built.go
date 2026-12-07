//go:build !fips140v1.0

package keys

// hybridBuilt reports whether Nebula's cert package has the hybrid curve in this build. It leaves the curve out of
// builds against the Go Cryptographic Module v1.0.0, which has no ML-DSA.
const hybridBuilt = true

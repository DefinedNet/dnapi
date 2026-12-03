//go:build fips140v1.0

// The FIPS 140-3 Go Cryptographic Module v1.0.0 has no ML-DSA, so builds against it can not use composite keys. Nebula
// leaves its hybrid curve out of them for the same reason.

package keys

import "fmt"

const mldsaAvailable = false

func fipsEnabled() bool { return true }

func SignMLDSA65Ed25519(RawMLDSA65Ed25519PrivateKey, []byte) ([]byte, error) {
	return nil, ErrMLDSAUnavailable
}

func VerifyMLDSA65Ed25519(RawMLDSA65Ed25519PublicKey, []byte, []byte) bool {
	return false
}

func mldsa65Ed25519PublicKey(RawMLDSA65Ed25519PrivateKey) (RawMLDSA65Ed25519PublicKey, error) {
	return nil, ErrMLDSAUnavailable
}

func checkMLDSA65Ed25519PublicKey(pk []byte) error {
	if len(pk) != MLDSA65Ed25519PublicKeySize {
		return fmt.Errorf("key was not %d bytes, is invalid ML-DSA-65 Ed25519 public key", MLDSA65Ed25519PublicKeySize)
	}
	return nil
}

func newKeysHybrid() ([]byte, []byte, RawMLDSA65Ed25519PublicKey, RawMLDSA65Ed25519PrivateKey, error) {
	return nil, nil, nil, nil, ErrMLDSAUnavailable
}

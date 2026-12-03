package keys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/fips140"
	"fmt"
)

// Keys contains a set of keys for each curve a network may use: P256,
// X25519/Ed25519, and Nebula's hybrid post-quantum curve. Only one set is
// used, depending on the network the host is enrolled in. At the time of
// enrollment clients do not know which curve the network uses, so every set
// must be generated.
//
// Nebula keys are returned in PEM format as the public keys is sent off to the
// DN API and the private Nebula key is written to disk and parsed by the
// Nebula library. The host keys will be used to sign requests.
type Keys struct {
	// 25519 Curve
	NebulaX25519PublicKeyPEM  []byte     // ECDH (Nebula)
	NebulaX25519PrivateKeyPEM []byte     // ECDH (Nebula)
	HostEd25519PublicKey      PublicKey  // EdDSA (DN API)
	HostEd25519PrivateKey     PrivateKey // EdDSA (DN API)

	// P256 Curve
	NebulaP256PublicKeyPEM  []byte     // ECDH (Nebula)
	NebulaP256PrivateKeyPEM []byte     // ECDH (Nebula)
	HostP256PublicKey       PublicKey  // ECDSA (DN API)
	HostP256PrivateKey      PrivateKey // ECDSA (DN API)

	// Ed25519_MLKEM768_MLDSA65 Curve. Nil when HybridAvailable is false.
	NebulaX25519MLKEM768PublicKeyPEM  []byte     // X25519 and ML-KEM-768 (Nebula)
	NebulaX25519MLKEM768PrivateKeyPEM []byte     // X25519 and ML-KEM-768 (Nebula)
	HostMLDSA65Ed25519PublicKey       PublicKey  // ML-DSA-65 and Ed25519 composite (DN API)
	HostMLDSA65Ed25519PrivateKey      PrivateKey // ML-DSA-65 and Ed25519 composite (DN API)
}

func New() (*Keys, error) {
	k := &Keys{}

	// P256 keys are FIPS 140-approved and are always generated. The DN API
	// selects which key set to use based on the enrolled network's curve.
	ecdhP256PublicKeyPEM, ecdhP256PrivateKeyPEM, ecdsaP256PublicKey, ecdsaP256PrivateKey, err := newKeysP256()
	if err != nil {
		return nil, err
	}

	ecdsaP256PublicKeyI, err := NewPublicKey(ecdsaP256PublicKey)
	if err != nil {
		return nil, err
	}

	ecdsaP256PrivateKeyI, err := NewPrivateKey(ecdsaP256PrivateKey)
	if err != nil {
		return nil, err
	}

	k.NebulaP256PublicKeyPEM = ecdhP256PublicKeyPEM
	k.NebulaP256PrivateKeyPEM = ecdhP256PrivateKeyPEM
	k.HostP256PublicKey = ecdsaP256PublicKeyI
	k.HostP256PrivateKey = ecdsaP256PrivateKeyI

	// X25519/Ed25519 are not FIPS 140-approved. Under GODEBUG=fips140=only,
	// crypto/ecdh refuses to generate an X25519 key at all, which would make
	// enrollment fail before it ever reaches the API. When FIPS mode is enabled
	// we therefore only offer P256 keys - FIPS networks are always P256, and the
	// DN API accepts an enroll request that omits the 25519 keys (see the
	// server-side NebulaHostPubkeys.HasKeys/GetNebulaPubkey handling).
	if !fips140.Enabled() {
		x25519PublicKeyPEM, x25519PrivateKeyPEM, ed25519PublicKey, ed25519PrivateKey, err := newKeys25519()
		if err != nil {
			return nil, err
		}

		ed25519PublicKeyI, err := NewPublicKey(ed25519PublicKey)
		if err != nil {
			return nil, err
		}

		ed25519PrivateKeyI, err := NewPrivateKey(ed25519PrivateKey)
		if err != nil {
			return nil, err
		}

		k.NebulaX25519PublicKeyPEM = x25519PublicKeyPEM
		k.NebulaX25519PrivateKeyPEM = x25519PrivateKeyPEM
		k.HostEd25519PublicKey = ed25519PublicKeyI
		k.HostEd25519PrivateKey = ed25519PrivateKeyI
	}

	// The hybrid curve pairs X25519 with ML-KEM-768, so it is no more
	// available under FIPS than 25519 is, and builds against the FIPS 140-3
	// module v1.0.0 have no ML-DSA for its signatures at all. The DN API
	// accepts an enroll request that omits these keys as well.
	if HybridAvailable() {
		nebulaPublicKeyPEM, nebulaPrivateKeyPEM, hostPublicKey, hostPrivateKey, err := newKeysHybrid()
		if err != nil {
			return nil, err
		}

		k.NebulaX25519MLKEM768PublicKeyPEM = nebulaPublicKeyPEM
		k.NebulaX25519MLKEM768PrivateKeyPEM = nebulaPrivateKeyPEM
		k.HostMLDSA65Ed25519PublicKey = MLDSA65Ed25519PublicKey{hostPublicKey}
		k.HostMLDSA65Ed25519PrivateKey = MLDSA65Ed25519PrivateKey{hostPrivateKey}
	}

	return k, nil
}

// PublicKey is a wrapper around public keys.
type PublicKey interface {
	// Unwrap returns the internal public key object (*ecdsa.PublicKey, ed25519.PublicKey or RawMLDSA65Ed25519PublicKey.)
	Unwrap() interface{}

	// MarshalPEM returns the public key in PEM format.
	MarshalPEM() ([]byte, error)
}

func NewPublicKey(k any) (PublicKey, error) {
	switch k := k.(type) {
	case *ecdsa.PublicKey:
		return P256PublicKey{k}, nil
	case ed25519.PublicKey:
		return Ed25519PublicKey{k}, nil
	case RawMLDSA65Ed25519PublicKey:
		return MLDSA65Ed25519PublicKey{k}, nil
	default:
		return nil, fmt.Errorf("unsupported public key type: %T", k)
	}
}

// PrivateKey is an interface used to generically sign messages regardless of
// the network curve.
type PrivateKey interface {
	// Sign signs the message with the private key and returns the signature.
	Sign(msg []byte) ([]byte, error)

	// Unwrap returns the internal private key object (*ecdsa.PrivateKey, ed25519.PrivateKey or RawMLDSA65Ed25519PrivateKey.)
	Unwrap() interface{}

	// MarshalPEM returns the private key in PEM format.
	MarshalPEM() ([]byte, error)

	// Public returns the public key associated with the private key.
	Public() PublicKey
}

func NewPrivateKey(k any) (PrivateKey, error) {
	switch k := k.(type) {
	case *ecdsa.PrivateKey:
		return P256PrivateKey{k}, nil
	case ed25519.PrivateKey:
		return Ed25519PrivateKey{k}, nil
	case RawMLDSA65Ed25519PrivateKey:
		return MLDSA65Ed25519PrivateKey{k}, nil
	default:
		return nil, fmt.Errorf("unsupported private key type: %T", k)
	}
}

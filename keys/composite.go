package keys

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/slackhq/nebula/cert"
)

// Networks on Nebula's hybrid post-quantum curve, cert.Curve_Ed25519_MLKEM768_MLDSA65, sign with the composite of
// ML-DSA-65 and Ed25519 that RFC 10073 names id-MLDSA65-Ed25519-SHA512: the host signs its API requests with a
// composite host key, and the API signs its responses with the network's CAs, whose keys are that composite.
//
// Keys and signatures are laid out as RFC 10073 serializes them, ML-DSA-65 first: a public key is the ML-DSA-65 key
// followed by the Ed25519 key, a signature the ML-DSA-65 signature followed by the Ed25519 signature, and a private
// key the ML-DSA-65 seed followed by the Ed25519 seed. This is also the layout of a Nebula CA key on the curve, and
// what the Raw types hold. In PEM a host key is wrapped in its X.509 form, see composite_asn1.go; a trusted key is a
// Nebula CA's public key and is written as Nebula writes it, bare.
//
// The sizes are constants of crypto/mldsa, which every build has even where its functions are missing, see
// ErrMLDSAUnavailable.
const (
	MLDSA65Ed25519PublicKeySize  = mldsa.MLDSA65PublicKeySize + ed25519.PublicKeySize
	MLDSA65Ed25519PrivateKeySize = mldsa.PrivateKeySize + ed25519.SeedSize
	MLDSA65Ed25519SignatureSize  = mldsa.MLDSA65SignatureSize + ed25519.SignatureSize
)

// SignatureContext is the RFC 10073 ctx of every composite signature made for the DN API, by hosts and by CAs alike.
// Nebula signs certificates with an empty ctx, so a CA's signature of an API message can never stand in for its
// signature of a certificate, nor the reverse.
const SignatureContext = "DEFINED API"

// ErrMLDSAUnavailable is returned for composite keys by builds that can not run ML-DSA: those against the FIPS 140-3
// Go Cryptographic Module v1.0.0, which leave Nebula's hybrid curve out as well.
var ErrMLDSAUnavailable = errors.New("ML-DSA is not available in this build")

// ErrCurveUnavailable is returned when a network's curve has no keys in this process: the 25519 and hybrid curves
// in FIPS 140 mode, where X25519 is not approved, and the hybrid curve in builds without ML-DSA.
var ErrCurveUnavailable = errors.New("the network's curve is not available in this build or FIPS 140 mode")

const HostMLDSA65Ed25519PublicKeyBanner = "DEFINED HOST MLDSA65 ED25519 PUBLIC KEY"
const HostMLDSA65Ed25519PrivateKeyBanner = "DEFINED HOST MLDSA65 ED25519 PRIVATE KEY"

// nebulaMLDSA65Ed25519PublicKeyBanner is the banner Nebula gives the public key of a CA on the hybrid curve.
const nebulaMLDSA65Ed25519PublicKeyBanner = "NEBULA MLDSA65 ED25519 PUBLIC KEY"

// RawMLDSA65Ed25519PublicKey is a composite public key: the ML-DSA-65 key followed by the Ed25519 key.
type RawMLDSA65Ed25519PublicKey []byte

// RawMLDSA65Ed25519PrivateKey is a composite private key: the ML-DSA-65 seed followed by the Ed25519 seed.
type RawMLDSA65Ed25519PrivateKey []byte

// HybridAvailable reports whether this build and process can use Nebula's hybrid curve and the composite host keys
// that go with it. It is false for builds without ML-DSA, and in FIPS 140 mode, where X25519 is not approved.
func HybridAvailable() bool {
	return mldsaAvailable && cert.Curve_Ed25519_MLKEM768_MLDSA65.Known() && !fipsEnabled()
}

// MLDSA65Ed25519PublicKey is a wrapper around a composite public key that implements the PublicKey interface.
type MLDSA65Ed25519PublicKey struct {
	RawMLDSA65Ed25519PublicKey
}

func (k MLDSA65Ed25519PublicKey) Unwrap() interface{} {
	return k.RawMLDSA65Ed25519PublicKey
}

func (k MLDSA65Ed25519PublicKey) MarshalPEM() ([]byte, error) {
	return MarshalHostMLDSA65Ed25519PublicKey(k.RawMLDSA65Ed25519PublicKey)
}

// MLDSA65Ed25519PrivateKey is a wrapper around a composite private key that implements the PrivateKey interface.
type MLDSA65Ed25519PrivateKey struct {
	RawMLDSA65Ed25519PrivateKey
}

func (k MLDSA65Ed25519PrivateKey) Sign(msg []byte) ([]byte, error) {
	return SignMLDSA65Ed25519(k.RawMLDSA65Ed25519PrivateKey, msg)
}

func (k MLDSA65Ed25519PrivateKey) Unwrap() interface{} {
	return k.RawMLDSA65Ed25519PrivateKey
}

func (k MLDSA65Ed25519PrivateKey) MarshalPEM() ([]byte, error) {
	return MarshalHostMLDSA65Ed25519PrivateKey(k.RawMLDSA65Ed25519PrivateKey)
}

// Public returns the key's public key, or nil if the key is malformed or the build has no ML-DSA.
func (k MLDSA65Ed25519PrivateKey) Public() PublicKey {
	pub, err := mldsa65Ed25519PublicKey(k.RawMLDSA65Ed25519PrivateKey)
	if err != nil {
		return nil
	}
	return MLDSA65Ed25519PublicKey{pub}
}

// MLDSA65Ed25519TrustedKey is the composite implementation of TrustedKey: the public key of a CA on Nebula's hybrid
// curve.
type MLDSA65Ed25519TrustedKey struct {
	PublicKey RawMLDSA65Ed25519PublicKey
}

func (key MLDSA65Ed25519TrustedKey) Verify(data []byte, sig []byte) bool {
	return VerifyMLDSA65Ed25519(key.PublicKey, data, sig)
}

func (key MLDSA65Ed25519TrustedKey) Unwrap() any {
	return key.PublicKey
}

func (key MLDSA65Ed25519TrustedKey) MarshalPEM() ([]byte, error) {
	return pem.EncodeToMemory(&pem.Block{Type: nebulaMLDSA65Ed25519PublicKeyBanner, Bytes: key.PublicKey}), nil
}

// MarshalHostMLDSA65Ed25519PublicKey returns a composite host public key in PEM: its SubjectPublicKeyInfo, as the
// other host public keys are theirs.
func MarshalHostMLDSA65Ed25519PublicKey(k RawMLDSA65Ed25519PublicKey) ([]byte, error) {
	b, err := marshalPKIXMLDSA65Ed25519PublicKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: HostMLDSA65Ed25519PublicKeyBanner, Bytes: b}), nil
}

// MarshalHostMLDSA65Ed25519PrivateKey returns a composite host private key in PEM: its PKCS #8 form, as the Ed25519
// host private key is its.
func MarshalHostMLDSA65Ed25519PrivateKey(k RawMLDSA65Ed25519PrivateKey) ([]byte, error) {
	b, err := marshalPKCS8MLDSA65Ed25519PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: HostMLDSA65Ed25519PrivateKeyBanner, Bytes: b}), nil
}

// UnmarshalHostMLDSA65Ed25519PublicKey reads a composite host public key. Its length is checked in every build; that
// its ML-DSA-65 half is well formed, only in builds with ML-DSA.
func UnmarshalHostMLDSA65Ed25519PublicKey(b []byte) (RawMLDSA65Ed25519PublicKey, []byte, error) {
	k, r := pem.Decode(b)
	if k == nil {
		return nil, r, fmt.Errorf("input did not contain a valid PEM encoded block")
	}
	if k.Type != HostMLDSA65Ed25519PublicKeyBanner {
		return nil, r, fmt.Errorf("bytes did not contain a proper DN ML-DSA-65 Ed25519 public key banner")
	}
	pub, err := parsePKIXMLDSA65Ed25519PublicKey(k.Bytes)
	if err != nil {
		return nil, r, err
	}
	if err := checkMLDSA65Ed25519PublicKey(pub); err != nil {
		return nil, r, err
	}
	return pub, r, nil
}

func UnmarshalHostMLDSA65Ed25519PrivateKey(b []byte) (RawMLDSA65Ed25519PrivateKey, []byte, error) {
	k, r := pem.Decode(b)
	if k == nil {
		return nil, r, fmt.Errorf("input did not contain a valid PEM encoded block")
	}
	if k.Type != HostMLDSA65Ed25519PrivateKeyBanner {
		return nil, r, fmt.Errorf("bytes did not contain a proper DN ML-DSA-65 Ed25519 private key banner")
	}
	priv, err := parsePKCS8MLDSA65Ed25519PrivateKey(k.Bytes)
	if err != nil {
		return nil, r, err
	}
	return priv, r, nil
}

// compositePrefix is the Prefix of every RFC 10073 composite signature (§2.2), and mldsa65Ed25519Label the Label of
// id-MLDSA65-Ed25519-SHA512 (§6).
const (
	compositePrefix     = "CompositeAlgorithmSignatures2025"
	mldsa65Ed25519Label = "COMPSIG-MLDSA65-Ed25519-SHA512"
)

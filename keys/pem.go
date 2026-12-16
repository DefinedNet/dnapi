package keys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	"github.com/slackhq/nebula/cert"
)

const HostEd25519PublicKeyBanner = "DEFINED HOST ED25519 PUBLIC KEY"
const HostEd25519PrivateKeyBanner = "DEFINED HOST ED25519 PRIVATE KEY"
const HostP256PublicKeyBanner = "DEFINED HOST P256 PUBLIC KEY"
const HostP256PrivateKeyBanner = "DEFINED HOST P256 PRIVATE KEY"

func MarshalHostEd25519PublicKey(k ed25519.PublicKey) ([]byte, error) {
	b, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  HostEd25519PublicKeyBanner,
		Bytes: b,
	}), nil
}

func MarshalHostEd25519PrivateKey(k ed25519.PrivateKey) ([]byte, error) {
	b, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  HostEd25519PrivateKeyBanner,
		Bytes: b,
	}), nil
}

func MarshalHostP256PublicKey(k *ecdsa.PublicKey) ([]byte, error) {
	b, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  HostP256PublicKeyBanner,
		Bytes: b,
	}), nil
}

func MarshalHostP256PrivateKey(k *ecdsa.PrivateKey) ([]byte, error) {
	b, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  HostP256PrivateKeyBanner,
		Bytes: b,
	}), nil
}

func UnmarshalHostEd25519PublicKey(b []byte) (ed25519.PublicKey, []byte, error) {
	k, r := pem.Decode(b)
	if k == nil {
		return nil, r, fmt.Errorf("input did not contain a valid PEM encoded block")
	}
	if k.Type != HostEd25519PublicKeyBanner {
		return nil, r, fmt.Errorf("bytes did not contain a proper DN Ed25519 public key banner")
	}

	pkey, err := x509.ParsePKIXPublicKey(k.Bytes)
	if err != nil {
		return nil, r, fmt.Errorf("failed to parse public key: %s", err)
	}

	ek, ok := pkey.(ed25519.PublicKey)
	if !ok {
		return nil, r, fmt.Errorf("public key was not an Ed25519 key")
	}
	return ek, r, nil
}

func UnmarshalHostEd25519PrivateKey(b []byte) (ed25519.PrivateKey, []byte, error) {
	k, r := pem.Decode(b)
	if k == nil {
		return nil, r, fmt.Errorf("input did not contain a valid PEM encoded block")
	}
	if k.Type != HostEd25519PrivateKeyBanner {
		return nil, r, fmt.Errorf("bytes did not contain a proper DN Ed25519 private key banner")
	}

	pkey, err := x509.ParsePKCS8PrivateKey(k.Bytes)
	if err != nil {
		return nil, r, fmt.Errorf("failed to parse private key: %s", err)
	}

	ek, ok := pkey.(ed25519.PrivateKey)
	if !ok {
		return nil, r, fmt.Errorf("private key was not an Ed25519 key")
	}
	return ek, r, nil
}

func UnmarshalHostP256PublicKey(b []byte) (*ecdsa.PublicKey, []byte, error) {
	k, r := pem.Decode(b)
	if k == nil {
		return nil, r, fmt.Errorf("input did not contain a valid PEM encoded block")
	}
	if k.Type != HostP256PublicKeyBanner {
		return nil, r, fmt.Errorf("bytes did not contain a proper DN P256 public key banner")
	}

	pkey, err := x509.ParsePKIXPublicKey(k.Bytes)
	if err != nil {
		return nil, r, fmt.Errorf("failed to parse public key: %s", err)
	}

	ek, ok := pkey.(*ecdsa.PublicKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, r, fmt.Errorf("public key was not a P-256 key")
	}
	return ek, r, nil
}

func UnmarshalHostP256PrivateKey(b []byte) (*ecdsa.PrivateKey, []byte, error) {
	k, r := pem.Decode(b)
	if k == nil {
		return nil, r, fmt.Errorf("input did not contain a valid PEM encoded block")
	}
	if k.Type != HostP256PrivateKeyBanner {
		return nil, r, fmt.Errorf("bytes did not contain a proper DN P256 private key banner")
	}

	pkey, err := x509.ParseECPrivateKey(k.Bytes)
	if err != nil {
		return nil, r, fmt.Errorf("failed to parse private key: %s", err)
	}
	if pkey.Curve != elliptic.P256() {
		return nil, r, fmt.Errorf("private key was not a P-256 key")
	}

	return pkey, r, nil
}

func UnmarshalHostPrivateKey(b []byte) (PrivateKey, []byte, error) {
	k, r := pem.Decode(b)
	if k == nil {
		return nil, r, fmt.Errorf("input did not contain a valid PEM encoded block")
	}

	switch k.Type {
	case HostP256PrivateKeyBanner:
		pkey, r, err := UnmarshalHostP256PrivateKey(b)
		if err != nil {
			return nil, r, err
		}
		pk, err := NewPrivateKey(pkey)
		return pk, r, err

	case HostEd25519PrivateKeyBanner:
		pkey, r, err := UnmarshalHostEd25519PrivateKey(b)
		if err != nil {
			return nil, r, err
		}
		pk, err := NewPrivateKey(pkey)
		return pk, r, err

	case HostMLDSA65Ed25519PrivateKeyBanner:
		pkey, r, err := UnmarshalHostMLDSA65Ed25519PrivateKey(b)
		if err != nil {
			return nil, r, err
		}
		pk, err := NewPrivateKey(pkey)
		return pk, r, err

	default:
		return nil, r, fmt.Errorf("input did not contain a valid private key banner")
	}
}

func UnmarshalTrustedKey(b []byte) (TrustedKey, []byte, error) {
	k, r := pem.Decode(b)
	if k == nil {
		return nil, r, fmt.Errorf("input did not contain a valid PEM encoded block")
	}

	// we could use Nebula's implementation here, but we want to make sure we only see these specific banners.
	switch k.Type {
	case cert.ECDSAP256PublicKeyBanner:
		if len(k.Bytes) != 65 {
			return nil, r, fmt.Errorf("key was not 65 bytes, is invalid P256 public key")
		}
		pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), k.Bytes)
		if err != nil {
			return nil, r, fmt.Errorf("failed to parse public key: %s", err)
		}
		return P256TrustedKey{pk}, r, nil
	case cert.Ed25519PublicKeyBanner:
		if len(k.Bytes) != ed25519.PublicKeySize {
			return nil, r, fmt.Errorf("key was not 32 bytes, is invalid ed25519 public key")
		}

		return Ed25519TrustedKey{ed25519.PublicKey(k.Bytes)}, r, nil
	case cert.MLDSA65Ed25519PublicKeyBanner:
		if err := checkMLDSA65Ed25519PublicKey(k.Bytes); err != nil {
			return nil, r, err
		}
		return MLDSA65Ed25519TrustedKey{RawMLDSA65Ed25519PublicKey(k.Bytes)}, r, nil
	default:
		return nil, r, fmt.Errorf("input did not contain a valid public key banner")
	}
}

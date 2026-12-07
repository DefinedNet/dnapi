package keys

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

// The X.509 forms of a composite ML-DSA-65 Ed25519 key, as RFC 10073 section 5 gives them: a SubjectPublicKeyInfo
// for the public key and a PKCS #8 OneAsymmetricKey for the private key. In both, the algorithm is
// id-MLDSA65-Ed25519-SHA512 with no parameters, and the key is the raw composite key of section 4 with no encoding
// of its own.
//
// These stand in for x509.MarshalPKIXPublicKey, x509.ParsePKIXPublicKey, x509.MarshalPKCS8PrivateKey and
// x509.ParsePKCS8PrivateKey, which the other host keys use and which do not know composite keys. They write what
// those would, checked against the RFC's test vector, so they can be swapped for them, with nothing already written
// to change, once crypto/x509 does.

// oidMLDSA65Ed25519SHA512 is id-MLDSA65-Ed25519-SHA512, RFC 10073 section 6.
var oidMLDSA65Ed25519SHA512 = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 48}

// compositeAlgorithm is the AlgorithmIdentifier of both forms. Its parameters must be absent, which a zero
// pkix.AlgorithmIdentifier.Parameters marshals as.
var compositeAlgorithm = pkix.AlgorithmIdentifier{Algorithm: oidMLDSA65Ed25519SHA512}

// subjectPublicKeyInfo is SubjectPublicKeyInfo of RFC 5280.
type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// oneAsymmetricKey is OneAsymmetricKey of RFC 5958, which at version 0 is PrivateKeyInfo of PKCS #8.
type oneAsymmetricKey struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
	Attributes asn1.RawValue  `asn1:"optional,tag:0"`
	PublicKey  asn1.BitString `asn1:"optional,tag:1"`
}

// errNonCanonical refuses an encoding other than the one the marshallers write. encoding/asn1 ignores elements after
// a struct's last field and accepts more than one form of some values, so the parsers re-marshal what they read and
// require the same bytes, to give each key one encoding.
var errNonCanonical = errors.New("key is not in canonical DER form")

// checkCompositeAlgorithm holds an AlgorithmIdentifier to id-MLDSA65-Ed25519-SHA512 with absent parameters.
func checkCompositeAlgorithm(alg pkix.AlgorithmIdentifier) error {
	if !alg.Algorithm.Equal(oidMLDSA65Ed25519SHA512) {
		return fmt.Errorf("key algorithm is %v, not id-MLDSA65-Ed25519-SHA512", alg.Algorithm)
	}
	if len(alg.Parameters.FullBytes) != 0 {
		return errors.New("id-MLDSA65-Ed25519-SHA512 takes no parameters")
	}
	return nil
}

// marshalPKIXMLDSA65Ed25519PublicKey returns the DER SubjectPublicKeyInfo of a composite public key.
func marshalPKIXMLDSA65Ed25519PublicKey(k RawMLDSA65Ed25519PublicKey) ([]byte, error) {
	if len(k) != MLDSA65Ed25519PublicKeySize {
		return nil, fmt.Errorf("key was not %d bytes, is invalid ML-DSA-65 Ed25519 public key", MLDSA65Ed25519PublicKeySize)
	}
	return asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: compositeAlgorithm,
		PublicKey: asn1.BitString{Bytes: k, BitLength: 8 * len(k)},
	})
}

// parsePKIXMLDSA65Ed25519PublicKey reads the DER SubjectPublicKeyInfo of a composite public key. It checks the key's
// length and nothing else of it.
func parsePKIXMLDSA65Ed25519PublicKey(der []byte) (RawMLDSA65Ed25519PublicKey, error) {
	var spki subjectPublicKeyInfo
	if rest, err := asn1.Unmarshal(der, &spki); err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	} else if len(rest) != 0 {
		return nil, errors.New("failed to parse public key: trailing data")
	}
	if err := checkCompositeAlgorithm(spki.Algorithm); err != nil {
		return nil, err
	}
	k := spki.PublicKey.RightAlign()
	if spki.PublicKey.BitLength != 8*MLDSA65Ed25519PublicKeySize || len(k) != MLDSA65Ed25519PublicKeySize {
		return nil, fmt.Errorf("key was not %d bytes, is invalid ML-DSA-65 Ed25519 public key", MLDSA65Ed25519PublicKeySize)
	}
	if canon, err := marshalPKIXMLDSA65Ed25519PublicKey(k); err != nil || !bytes.Equal(canon, der) {
		return nil, fmt.Errorf("failed to parse public key: %w", errNonCanonical)
	}
	return RawMLDSA65Ed25519PublicKey(k), nil
}

// marshalPKCS8MLDSA65Ed25519PrivateKey returns the DER PKCS #8 form of a composite private key: version 0, with
// neither attributes nor the public key, as x509.MarshalPKCS8PrivateKey writes its keys.
func marshalPKCS8MLDSA65Ed25519PrivateKey(k RawMLDSA65Ed25519PrivateKey) ([]byte, error) {
	if len(k) != MLDSA65Ed25519PrivateKeySize {
		return nil, fmt.Errorf("key was not %d bytes, is invalid ML-DSA-65 Ed25519 private key", MLDSA65Ed25519PrivateKeySize)
	}
	return asn1.Marshal(oneAsymmetricKey{Algorithm: compositeAlgorithm, PrivateKey: k})
}

// parsePKCS8MLDSA65Ed25519PrivateKey reads the DER PKCS #8 form of a composite private key. RFC 10073 leaves the
// public key optional in it; one that is there must be the private key's own.
func parsePKCS8MLDSA65Ed25519PrivateKey(der []byte) (RawMLDSA65Ed25519PrivateKey, error) {
	var key oneAsymmetricKey
	if rest, err := asn1.Unmarshal(der, &key); err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	} else if len(rest) != 0 {
		return nil, errors.New("failed to parse private key: trailing data")
	}
	// Version 1 is the OneAsymmetricKey that may carry the public key.
	if key.Version != 0 && key.Version != 1 {
		return nil, fmt.Errorf("failed to parse private key: unsupported version %d", key.Version)
	}
	if err := checkCompositeAlgorithm(key.Algorithm); err != nil {
		return nil, err
	}
	if len(key.PrivateKey) != MLDSA65Ed25519PrivateKeySize {
		return nil, fmt.Errorf("key was not %d bytes, is invalid ML-DSA-65 Ed25519 private key", MLDSA65Ed25519PrivateKeySize)
	}
	k := RawMLDSA65Ed25519PrivateKey(key.PrivateKey)
	if key.PublicKey.BitLength != 0 {
		if key.Version != 1 {
			return nil, errors.New("failed to parse private key: a version 0 key carries no public key")
		}
		pub := key.PublicKey.RightAlign()
		if key.PublicKey.BitLength != 8*MLDSA65Ed25519PublicKeySize || len(pub) != MLDSA65Ed25519PublicKeySize {
			return nil, errors.New("failed to parse private key: its public key is not an ML-DSA-65 Ed25519 public key")
		}
		if own, err := mldsa65Ed25519PublicKey(k); err != nil || !bytes.Equal(own, pub) {
			return nil, errors.New("failed to parse private key: its public key is not the private key's")
		}
	}
	// Attributes are left out, so a key that carries any is refused: nothing here writes or reads them. So is an
	// empty public key, which would otherwise marshal back as present.
	canonKey := oneAsymmetricKey{Version: key.Version, Algorithm: compositeAlgorithm, PrivateKey: key.PrivateKey}
	if key.PublicKey.BitLength != 0 {
		canonKey.PublicKey = key.PublicKey
	}
	canon, err := asn1.Marshal(canonKey)
	if err != nil || !bytes.Equal(canon, der) {
		return nil, fmt.Errorf("failed to parse private key: %w", errNonCanonical)
	}
	return k, nil
}

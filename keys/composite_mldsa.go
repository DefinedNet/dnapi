package keys

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"fmt"

	"github.com/slackhq/nebula/cert"
)

// compositeMessage returns M' of RFC 10073 §3.2 for message m under ctx:
// Prefix || Label || len(ctx) || ctx || SHA-512(m).
func compositeMessage(ctx string, m []byte) []byte {
	sum := sha512.Sum512(m)
	out := make([]byte, 0, len(compositePrefix)+len(mldsa65Ed25519Label)+1+len(ctx)+len(sum))
	out = append(out, compositePrefix...)
	out = append(out, mldsa65Ed25519Label...)
	out = append(out, byte(len(ctx)))
	out = append(out, ctx...)
	return append(out, sum[:]...)
}

// SignMLDSA65Ed25519 signs msg with a composite private key as id-MLDSA65-Ed25519-SHA512 does (RFC 10073 §3.2), under
// SignatureContext: ML-DSA-65 over M' with the label as its context, then Ed25519 over M'.
func SignMLDSA65Ed25519(sk RawMLDSA65Ed25519PrivateKey, msg []byte) ([]byte, error) {
	return signMLDSA65Ed25519(sk, SignatureContext, msg)
}

func signMLDSA65Ed25519(sk RawMLDSA65Ed25519PrivateKey, ctx string, msg []byte) ([]byte, error) {
	if len(sk) != MLDSA65Ed25519PrivateKeySize {
		return nil, fmt.Errorf("key was not %d bytes, is invalid ML-DSA-65 Ed25519 private key", MLDSA65Ed25519PrivateKeySize)
	}
	mldsaSK, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), sk[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}
	mp := compositeMessage(ctx, msg)
	sig, err := mldsaSK.Sign(rand.Reader, mp, &mldsa.Options{Context: mldsa65Ed25519Label})
	if err != nil {
		return nil, err
	}
	return append(sig, ed25519.Sign(ed25519.NewKeyFromSeed(sk[mldsa.PrivateKeySize:]), mp)...), nil
}

// VerifyMLDSA65Ed25519 checks a composite signature of msg made under SignatureContext. Both halves must verify (RFC
// 10073 §3.3).
func VerifyMLDSA65Ed25519(pk RawMLDSA65Ed25519PublicKey, msg, sig []byte) bool {
	return verifyMLDSA65Ed25519(pk, SignatureContext, msg, sig)
}

func verifyMLDSA65Ed25519(pk RawMLDSA65Ed25519PublicKey, ctx string, msg, sig []byte) bool {
	if len(pk) != MLDSA65Ed25519PublicKeySize || len(sig) != MLDSA65Ed25519SignatureSize {
		return false
	}
	mldsaPK, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pk[:mldsa.MLDSA65PublicKeySize])
	if err != nil {
		return false
	}
	mp := compositeMessage(ctx, msg)
	if mldsa.Verify(mldsaPK, mp, sig[:mldsa.MLDSA65SignatureSize], &mldsa.Options{Context: mldsa65Ed25519Label}) != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pk[mldsa.MLDSA65PublicKeySize:]), mp, sig[mldsa.MLDSA65SignatureSize:])
}

func mldsa65Ed25519PublicKey(sk RawMLDSA65Ed25519PrivateKey) (RawMLDSA65Ed25519PublicKey, error) {
	if len(sk) != MLDSA65Ed25519PrivateKeySize {
		return nil, fmt.Errorf("key was not %d bytes, is invalid ML-DSA-65 Ed25519 private key", MLDSA65Ed25519PrivateKeySize)
	}
	mldsaSK, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), sk[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}
	edPK := ed25519.NewKeyFromSeed(sk[mldsa.PrivateKeySize:]).Public().(ed25519.PublicKey)
	return append(mldsaSK.PublicKey().Bytes(), edPK...), nil
}

func checkMLDSA65Ed25519PublicKey(pk []byte) error {
	if len(pk) != MLDSA65Ed25519PublicKeySize {
		return fmt.Errorf("key was not %d bytes, is invalid ML-DSA-65 Ed25519 public key", MLDSA65Ed25519PublicKeySize)
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pk[:mldsa.MLDSA65PublicKeySize]); err != nil {
		return fmt.Errorf("invalid ML-DSA-65 public key: %w", err)
	}
	return nil
}

// newMLDSA65Ed25519Keypair returns a new composite (pubkey, privkey) pair usable for signing.
func newMLDSA65Ed25519Keypair() (RawMLDSA65Ed25519PublicKey, RawMLDSA65Ed25519PrivateKey, error) {
	mldsaSK, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	edPK, edSK, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return append(mldsaSK.PublicKey().Bytes(), edPK...), append(mldsaSK.Bytes(), edSK.Seed()...), nil
}

// newKeysHybrid returns a new set of Nebula (X25519 and ML-KEM-768 key agreement) keys in PEM format and a new set of
// composite ML-DSA-65 Ed25519 (request signing) keys.
func newKeysHybrid() ([]byte, []byte, RawMLDSA65Ed25519PublicKey, RawMLDSA65Ed25519PrivateKey, error) {
	const curve = cert.Curve_Ed25519_MLKEM768_MLDSA65
	pub, priv, err := cert.GenerateKeypair(curve)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to generate Nebula keypair: %s", err)
	}

	hostPub, hostPriv, err := newMLDSA65Ed25519Keypair()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("failed to generate ML-DSA-65 Ed25519 keypair: %s", err)
	}

	return cert.MarshalPublicKeyToPEM(curve, pub), cert.MarshalPrivateKeyToPEM(curve, priv), hostPub, hostPriv, nil
}

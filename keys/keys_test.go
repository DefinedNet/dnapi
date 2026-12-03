package keys

import (
	"crypto/fips140"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
)

// TestNewFIPSAware verifies that New() adapts its key generation to FIPS mode.
//
// The FIPS-approved P256 keys are always generated. The non-FIPS-approved
// X25519/Ed25519 keys must only be generated when FIPS is not enabled - under
// GODEBUG=fips140=only, crypto/ecdh refuses to generate an X25519 key at all,
// so generating them would make New() (and therefore enrollment) fail.
//
// This test adapts to the mode it runs under. CI exercises both branches by
// running the package normally (non-FIPS) and again with
// GOFIPS140=v1.0.0 GODEBUG=fips140=only.
func TestNewFIPSAware(t *testing.T) {
	k, err := New()
	if err != nil {
		t.Fatalf("New() failed (fips140.Enabled=%v): %v", fips140.Enabled(), err)
	}

	// P256 keys are always expected, in either mode.
	if len(k.NebulaP256PublicKeyPEM) == 0 || len(k.NebulaP256PrivateKeyPEM) == 0 {
		t.Error("expected P256 Nebula (ECDH) keys to be generated")
	}
	if k.HostP256PublicKey == nil || k.HostP256PrivateKey == nil {
		t.Error("expected P256 host (ECDSA) keys to be generated")
	}

	// The hybrid curve's keys go with HybridAvailable, which is false under FIPS.
	if HybridAvailable() && fips140.Enabled() {
		t.Error("HybridAvailable() is true in FIPS 140 mode")
	}
	if HybridAvailable() != (mldsaAvailable && !fips140.Enabled()) {
		t.Errorf("HybridAvailable() = %v with mldsaAvailable = %v, fips140.Enabled() = %v", HybridAvailable(), mldsaAvailable, fips140.Enabled())
	}
	if HybridAvailable() {
		if len(k.NebulaX25519MLKEM768PublicKeyPEM) == 0 || len(k.NebulaX25519MLKEM768PrivateKeyPEM) == 0 {
			t.Error("expected X25519MLKEM768 Nebula keys to be generated")
		}
		if k.HostMLDSA65Ed25519PublicKey == nil || k.HostMLDSA65Ed25519PrivateKey == nil {
			t.Error("expected ML-DSA-65 Ed25519 host keys to be generated")
		}
	} else {
		if k.NebulaX25519MLKEM768PublicKeyPEM != nil || k.NebulaX25519MLKEM768PrivateKeyPEM != nil {
			t.Error("expected X25519MLKEM768 Nebula keys to be omitted")
		}
		if k.HostMLDSA65Ed25519PublicKey != nil || k.HostMLDSA65Ed25519PrivateKey != nil {
			t.Error("expected ML-DSA-65 Ed25519 host keys to be omitted")
		}
	}

	if fips140.Enabled() {
		// Under FIPS the 25519 keys must be omitted entirely.
		if k.NebulaX25519PublicKeyPEM != nil || k.NebulaX25519PrivateKeyPEM != nil {
			t.Error("expected X25519 Nebula keys to be omitted under FIPS")
		}
		if k.HostEd25519PublicKey != nil || k.HostEd25519PrivateKey != nil {
			t.Error("expected Ed25519 host keys to be omitted under FIPS")
		}
	} else {
		// Without FIPS, both key sets are generated (unchanged behavior).
		if len(k.NebulaX25519PublicKeyPEM) == 0 || len(k.NebulaX25519PrivateKeyPEM) == 0 {
			t.Error("expected X25519 Nebula keys to be generated when not in FIPS mode")
		}
		if k.HostEd25519PublicKey == nil || k.HostEd25519PrivateKey == nil {
			t.Error("expected Ed25519 host keys to be generated when not in FIPS mode")
		}
	}
}

// TestMLDSA65Ed25519 covers the composite host key: PEM round trips, signing, and that a signature is bound to its
// message, its key and SignatureContext.
func TestMLDSA65Ed25519(t *testing.T) {
	if !HybridAvailable() {
		t.Skip("the hybrid curve is not available in this build")
	}

	k, err := New()
	if err != nil {
		t.Fatal(err)
	}
	priv := k.HostMLDSA65Ed25519PrivateKey

	// The Nebula keys are the hybrid curve's.
	if _, _, curve, err := cert.UnmarshalPublicKeyFromPEM(k.NebulaX25519MLKEM768PublicKeyPEM); err != nil || curve != cert.Curve_Ed25519_MLKEM768_MLDSA65 {
		t.Fatalf("Nebula public key: curve %v, err %v", curve, err)
	}
	if _, _, curve, err := cert.UnmarshalPrivateKeyFromPEM(k.NebulaX25519MLKEM768PrivateKeyPEM); err != nil || curve != cert.Curve_Ed25519_MLKEM768_MLDSA65 {
		t.Fatalf("Nebula private key: curve %v, err %v", curve, err)
	}

	privPEM, err := priv.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	priv2, rest, err := UnmarshalHostPrivateKey(privPEM)
	if err != nil || len(rest) != 0 {
		t.Fatalf("UnmarshalHostPrivateKey: rest %q, err %v", rest, err)
	}

	pubPEM, err := priv2.Public().MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	wantPubPEM, _ := k.HostMLDSA65Ed25519PublicKey.MarshalPEM()
	if string(pubPEM) != string(wantPubPEM) {
		t.Fatal("public key derived from the unmarshalled private key differs")
	}
	pub, rest, err := UnmarshalHostMLDSA65Ed25519PublicKey(pubPEM)
	if err != nil || len(rest) != 0 {
		t.Fatalf("UnmarshalHostMLDSA65Ed25519PublicKey: rest %q, err %v", rest, err)
	}
	if len(pub) != MLDSA65Ed25519PublicKeySize {
		t.Fatalf("public key is %d bytes", len(pub))
	}

	msg := []byte("a signed request")
	sig, err := priv2.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != MLDSA65Ed25519SignatureSize {
		t.Fatalf("signature is %d bytes", len(sig))
	}
	if !VerifyMLDSA65Ed25519(pub, msg, sig) {
		t.Fatal("signature did not verify")
	}
	if VerifyMLDSA65Ed25519(pub, []byte("another request"), sig) {
		t.Error("signature verified for another message")
	}
	for _, i := range []int{0, len(sig) - 1} {
		bad := append([]byte{}, sig...)
		bad[i] ^= 1
		if VerifyMLDSA65Ed25519(pub, msg, bad) {
			t.Errorf("signature verified with byte %d flipped: both halves must verify", i)
		}
	}
	other, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if VerifyMLDSA65Ed25519(other.HostMLDSA65Ed25519PublicKey.Unwrap().(RawMLDSA65Ed25519PublicKey), msg, sig) {
		t.Error("signature verified under another key")
	}

	// A CA on the hybrid curve has a key of the same form, which signs API messages under SignatureContext and
	// certificates, through Nebula, under an empty context.
	caPub, caPriv, err := cert.GenerateSigningKeypair(cert.Curve_Ed25519_MLKEM768_MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	tk, rest, err := UnmarshalTrustedKey(cert.MarshalSigningPublicKeyToPEM(cert.Curve_Ed25519_MLKEM768_MLDSA65, caPub))
	if err != nil || len(rest) != 0 {
		t.Fatalf("UnmarshalTrustedKey: rest %q, err %v", rest, err)
	}
	caSig, err := SignMLDSA65Ed25519(caPriv, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !tk.Verify(msg, caSig) {
		t.Fatal("trusted key did not verify the CA's signature")
	}
	tkPEM, err := tk.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	if tks, err := TrustedKeysFromPEM(tkPEM); err != nil || len(tks) != 1 {
		t.Fatalf("TrustedKeysFromPEM: %d keys, err %v", len(tks), err)
	}

	// Neither signature stands in for the other. A certificate signed the way the API signs messages is one Nebula
	// refuses, and Nebula's signature of a certificate does not verify as a signature of the same bytes here.
	tbs := &cert.TBSCertificate{
		Version:   cert.Version2,
		Curve:     cert.Curve_Ed25519_MLKEM768_MLDSA65,
		Name:      "ca",
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(time.Hour),
		PublicKey: caPub,
		IsCA:      true,
	}
	var signingInput []byte
	forged, err := tbs.SignWith(nil, tbs.Curve, func(b []byte) ([]byte, error) {
		signingInput = b
		return SignMLDSA65Ed25519(caPriv, b)
	})
	if err != nil {
		t.Fatal(err)
	}
	if forged.CheckSignature(caPub) {
		t.Error("a signature made under SignatureContext verified as a certificate's")
	}
	genuine, err := tbs.Sign(nil, tbs.Curve, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	if !genuine.CheckSignature(caPub) {
		t.Fatal("Nebula's own signature of the certificate did not verify")
	}
	if tk.Verify(signingInput, genuine.Signature()) {
		t.Error("a certificate's signature verified as a signature made under SignatureContext")
	}
}

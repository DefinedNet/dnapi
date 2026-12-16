package keys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

// Each case is a well-formed key of the wrong algorithm or curve under one
// of the legacy host key banners. Decoding must return an error, not panic
// and not return the key.
func TestUnmarshalHostKeyRejectsWrongKeyUnderBanner(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	pkix := func(k any) []byte {
		b, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pkcs8 := func(k any) []byte {
		b, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sec1 := func(k *ecdsa.PrivateKey) []byte {
		b, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	block := func(banner string, der []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: banner, Bytes: der})
	}

	decode := map[string]func([]byte) (any, []byte, error){
		HostEd25519PublicKeyBanner: func(b []byte) (any, []byte, error) {
			return UnmarshalHostEd25519PublicKey(b)
		},
		HostEd25519PrivateKeyBanner: func(b []byte) (any, []byte, error) {
			return UnmarshalHostEd25519PrivateKey(b)
		},
		HostP256PublicKeyBanner: func(b []byte) (any, []byte, error) {
			return UnmarshalHostP256PublicKey(b)
		},
		HostP256PrivateKeyBanner: func(b []byte) (any, []byte, error) {
			return UnmarshalHostP256PrivateKey(b)
		},
	}

	tests := map[string]struct {
		banner string
		der    []byte
	}{
		"P-256 SPKI under Ed25519 public banner":    {HostEd25519PublicKeyBanner, pkix(&p256.PublicKey)},
		"P-256 PKCS#8 under Ed25519 private banner": {HostEd25519PrivateKeyBanner, pkcs8(p256)},
		"Ed25519 SPKI under P256 public banner":     {HostP256PublicKeyBanner, pkix(edPub)},
		"P-384 SPKI under P256 public banner":       {HostP256PublicKeyBanner, pkix(&p384.PublicKey)},
		"P-384 SEC1 under P256 private banner":      {HostP256PrivateKeyBanner, sec1(p384)},
		"Ed25519 PKCS#8 under P256 private banner":  {HostP256PrivateKeyBanner, pkcs8(edPriv)},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			k, _, err := decode[tc.banner](block(tc.banner, tc.der))
			if err == nil {
				t.Fatalf("decoded %T, want an error", k)
			}
		})
	}

	// The right key under each banner still decodes.
	valid := map[string][]byte{
		HostEd25519PublicKeyBanner:  pkix(edPub),
		HostEd25519PrivateKeyBanner: pkcs8(edPriv),
		HostP256PublicKeyBanner:     pkix(&p256.PublicKey),
		HostP256PrivateKeyBanner:    sec1(p256),
	}
	for banner, der := range valid {
		t.Run("valid "+banner, func(t *testing.T) {
			if _, _, err := decode[banner](block(banner, der)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

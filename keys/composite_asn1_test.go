package keys

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"os"
	"testing"
)

// rfc10073Vector is the id-MLDSA65-Ed25519-SHA512 test vector of RFC 10073 Appendix E.
type rfc10073Vector struct {
	PK      []byte `json:"pk"`
	X5C     []byte `json:"x5c"`
	SK      []byte `json:"sk"`
	SKPKCS8 []byte `json:"sk_pkcs8"`

	// M signed with an empty ctx is S, and with Ctx is SWithContext.
	M            []byte `json:"m"`
	Ctx          []byte `json:"ctx"`
	S            []byte `json:"s"`
	SWithContext []byte `json:"sWithContext"`
}

func loadRFC10073Vector(t testing.TB) rfc10073Vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/rfc10073_mldsa65_ed25519.json")
	if err != nil {
		t.Fatal(err)
	}
	var v rfc10073Vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.PK) != MLDSA65Ed25519PublicKeySize || len(v.SK) != MLDSA65Ed25519PrivateKeySize {
		t.Fatalf("vector has a %d byte public key and a %d byte private key", len(v.PK), len(v.SK))
	}
	return v
}

// TestCompositeX509FormsMatchRFC10073 holds the X.509 forms written here to the RFC's own: what they write is what
// crypto/x509 will have to write once it knows composite keys, so they can be swapped for it.
func TestCompositeX509FormsMatchRFC10073(t *testing.T) {
	v := loadRFC10073Vector(t)

	// The private key's PKCS #8 form, byte for byte.
	pkcs8, err := marshalPKCS8MLDSA65Ed25519PrivateKey(v.SK)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pkcs8, v.SKPKCS8) {
		t.Errorf("PKCS #8 form differs from the RFC's:\n got %x\nwant %x", pkcs8, v.SKPKCS8)
	}
	sk, err := parsePKCS8MLDSA65Ed25519PrivateKey(v.SKPKCS8)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sk, v.SK) {
		t.Error("the RFC's PKCS #8 form parsed to another private key")
	}

	// The public key's SubjectPublicKeyInfo, byte for byte, as the RFC's certificate of the key carries it.
	// crypto/x509 parses a certificate whose key algorithm it does not know and keeps the raw structure.
	crt, err := x509.ParseCertificate(v.X5C)
	if err != nil {
		t.Fatalf("failed to parse the RFC's certificate: %v", err)
	}
	spki, err := marshalPKIXMLDSA65Ed25519PublicKey(v.PK)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(spki, crt.RawSubjectPublicKeyInfo) {
		t.Errorf("SubjectPublicKeyInfo differs from the RFC's:\n got %x\nwant %x", spki[:32], crt.RawSubjectPublicKeyInfo[:32])
	}
	pk, err := parsePKIXMLDSA65Ed25519PublicKey(crt.RawSubjectPublicKeyInfo)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pk, v.PK) {
		t.Error("the RFC's SubjectPublicKeyInfo parsed to another public key")
	}

	// And through PEM, the form host keys are kept and sent in.
	pubPEM, err := MarshalHostMLDSA65Ed25519PublicKey(v.PK)
	if err != nil {
		t.Fatal(err)
	}
	privPEM, err := MarshalHostMLDSA65Ed25519PrivateKey(v.SK)
	if err != nil {
		t.Fatal(err)
	}
	if got, rest, err := UnmarshalHostMLDSA65Ed25519PublicKey(pubPEM); err != nil || len(rest) != 0 || !bytes.Equal(got, v.PK) {
		t.Errorf("public key did not survive PEM: err %v, rest %d bytes", err, len(rest))
	}
	if got, rest, err := UnmarshalHostMLDSA65Ed25519PrivateKey(privPEM); err != nil || len(rest) != 0 || !bytes.Equal(got, v.SK) {
		t.Errorf("private key did not survive PEM: err %v, rest %d bytes", err, len(rest))
	}

	// The vector's private key is the one of its public key.
	own, err := mldsa65Ed25519PublicKey(v.SK)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(own, v.PK) {
		t.Error("the vector's private key derives another public key")
	}
}

func TestCompositeX509FormsRefuse(t *testing.T) {
	v := loadRFC10073Vector(t)
	marshal := func(val any) []byte {
		t.Helper()
		b, err := asn1.Marshal(val)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	bits := func(b []byte) asn1.BitString { return asn1.BitString{Bytes: b, BitLength: 8 * len(b)} }
	// within appends DER elements inside the outermost SEQUENCE, where encoding/asn1 ignores any past the struct's
	// last field.
	within := func(der []byte, elems ...byte) []byte {
		t.Helper()
		var seq asn1.RawValue
		if _, err := asn1.Unmarshal(der, &seq); err != nil {
			t.Fatal(err)
		}
		seq.Bytes = append(append([]byte{}, seq.Bytes...), elems...)
		seq.FullBytes = nil
		return marshal(seq)
	}
	// An empty [1] BIT STRING, which reads the same as an absent one.
	emptyPK := []byte{0x81, 0x01, 0x00}
	ed25519Alg := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 101, 112}}
	withNull := pkix.AlgorithmIdentifier{Algorithm: oidMLDSA65Ed25519SHA512, Parameters: asn1.NullRawValue}
	otherPK := append([]byte{}, v.PK...)
	otherPK[len(otherPK)-1] ^= 1

	good := marshal(subjectPublicKeyInfo{Algorithm: compositeAlgorithm, PublicKey: bits(v.PK)})
	for name, der := range map[string][]byte{
		"another algorithm": marshal(subjectPublicKeyInfo{Algorithm: ed25519Alg, PublicKey: bits(v.PK)}),
		"parameters":        marshal(subjectPublicKeyInfo{Algorithm: withNull, PublicKey: bits(v.PK)}),
		"a short key":       marshal(subjectPublicKeyInfo{Algorithm: compositeAlgorithm, PublicKey: bits(v.PK[1:])}),
		"a long key":        marshal(subjectPublicKeyInfo{Algorithm: compositeAlgorithm, PublicKey: bits(append(append([]byte{}, v.PK...), 0))}),
		"unused bits":       marshal(subjectPublicKeyInfo{Algorithm: compositeAlgorithm, PublicKey: asn1.BitString{Bytes: append(append([]byte{}, v.PK...), 0), BitLength: 8*len(v.PK) + 4}}),
		"trailing data":     append(append([]byte{}, good...), 0),
		"an extra element":  within(good, 0x02, 0x01, 0x2a),
		"a truncated key":   good[:len(good)-1],
		"the raw key":       v.PK,
		"nothing":           nil,
	} {
		if _, err := parsePKIXMLDSA65Ed25519PublicKey(der); err == nil {
			t.Errorf("public key with %s was accepted", name)
		}
	}

	goodSK := marshal(oneAsymmetricKey{Algorithm: compositeAlgorithm, PrivateKey: v.SK})
	withPK := marshal(oneAsymmetricKey{Version: 1, Algorithm: compositeAlgorithm, PrivateKey: v.SK, PublicKey: bits(v.PK)})
	for name, der := range map[string][]byte{
		"another algorithm":          marshal(oneAsymmetricKey{Algorithm: ed25519Alg, PrivateKey: v.SK}),
		"parameters":                 marshal(oneAsymmetricKey{Algorithm: withNull, PrivateKey: v.SK}),
		"a short key":                marshal(oneAsymmetricKey{Algorithm: compositeAlgorithm, PrivateKey: v.SK[1:]}),
		"a long key":                 marshal(oneAsymmetricKey{Algorithm: compositeAlgorithm, PrivateKey: append(append([]byte{}, v.SK...), 0)}),
		"an unknown version":         marshal(oneAsymmetricKey{Version: 2, Algorithm: compositeAlgorithm, PrivateKey: v.SK}),
		"a public key at version 0":  marshal(oneAsymmetricKey{Algorithm: compositeAlgorithm, PrivateKey: v.SK, PublicKey: bits(v.PK)}),
		"a public key of wrong size": marshal(oneAsymmetricKey{Version: 1, Algorithm: compositeAlgorithm, PrivateKey: v.SK, PublicKey: bits(v.PK[1:])}),
		"trailing data":              append(append([]byte{}, goodSK...), 0),
		"an extra element":           within(goodSK, 0x02, 0x01, 0x2a),
		"an empty public key":        within(marshal(oneAsymmetricKey{Version: 1, Algorithm: compositeAlgorithm, PrivateKey: v.SK}), emptyPK...),
		"attributes":                 marshal(oneAsymmetricKey{Algorithm: compositeAlgorithm, PrivateKey: v.SK, Attributes: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true}}),
		"a second public key":        within(withPK, marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, Bytes: append([]byte{0}, v.PK...)})...),
		"a truncated key":            goodSK[:len(goodSK)-1],
		"the raw key":                v.SK,
		"nothing":                    nil,
	} {
		if _, err := parsePKCS8MLDSA65Ed25519PrivateKey(der); err == nil {
			t.Errorf("private key with %s was accepted", name)
		}
	}

	// RFC 10073 leaves the public key optional in the private key's form. Its own is accepted; another's is not.
	if sk, err := parsePKCS8MLDSA65Ed25519PrivateKey(withPK); err != nil || !bytes.Equal(sk, v.SK) {
		t.Errorf("private key carrying its public key: %v", err)
	}
	withOther := marshal(oneAsymmetricKey{Version: 1, Algorithm: compositeAlgorithm, PrivateKey: v.SK, PublicKey: bits(otherPK)})
	if _, err := parsePKCS8MLDSA65Ed25519PrivateKey(withOther); err == nil {
		t.Error("private key carrying another key's public key was accepted")
	}

	// The marshallers refuse keys of the wrong size too.
	if _, err := marshalPKIXMLDSA65Ed25519PublicKey(v.PK[1:]); err == nil {
		t.Error("a short public key was marshalled")
	}
	if _, err := marshalPKCS8MLDSA65Ed25519PrivateKey(v.SK[1:]); err == nil {
		t.Error("a short private key was marshalled")
	}
}

func TestMLDSA65Ed25519PublicPanicsOnMalformedKey(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Error("Public of a malformed key did not panic")
		}
	}()
	MLDSA65Ed25519PrivateKey{RawMLDSA65Ed25519PrivateKey: make([]byte, 3)}.Public()
}

package keys

import (
	"bytes"
	"testing"
)

// FuzzParsePKIXMLDSA65Ed25519PublicKey holds the parser that checks a host public key at enrollment to accept
// only what marshalPKIXMLDSA65Ed25519PublicKey writes: a key that parses must marshal back to the same bytes.
func FuzzParsePKIXMLDSA65Ed25519PublicKey(f *testing.F) {
	v := loadRFC10073Vector(f)
	der, err := marshalPKIXMLDSA65Ed25519PublicKey(v.PK)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(der)
	f.Add(der[:len(der)-1])
	f.Add(append(bytes.Clone(der), 0))

	f.Fuzz(func(t *testing.T, in []byte) {
		k, err := parsePKIXMLDSA65Ed25519PublicKey(in)
		if err != nil {
			return
		}
		out, err := marshalPKIXMLDSA65Ed25519PublicKey(k)
		if err != nil {
			t.Fatalf("parsed key does not marshal: %v", err)
		}
		if !bytes.Equal(in, out) {
			t.Fatalf("accepted a non-canonical encoding:\n in  %x\n out %x", in, out)
		}
	})
}

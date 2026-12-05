package keys

import (
	"crypto/mldsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCompositeVector checks the composite signature against the id-MLDSA65-Ed25519-SHA512 vector of RFC 10073
// Appendix E, under both its empty ctx and its non-empty one, which is what covers SignatureContext's encoding.
func TestCompositeVector(t *testing.T) {
	t.Parallel()
	v := loadRFC10073Vector(t)

	pk, err := mldsa65Ed25519PublicKey(v.SK)
	require.NoError(t, err)
	assert.Equal(t, v.PK, []byte(pk))

	for _, c := range []struct {
		ctx string
		sig []byte
	}{{"", v.S}, {string(v.Ctx), v.SWithContext}} {
		assert.True(t, verifyMLDSA65Ed25519(v.PK, c.ctx, v.M, c.sig), "ctx %q", c.ctx)
		assert.False(t, verifyMLDSA65Ed25519(v.PK, c.ctx, append(v.M, 0), c.sig), "ctx %q", c.ctx)
		assert.False(t, VerifyMLDSA65Ed25519(v.PK, v.M, c.sig), "ctx %q verified under SignatureContext", c.ctx)

		sig, err := signMLDSA65Ed25519(v.SK, c.ctx, v.M)
		require.NoError(t, err)
		assert.True(t, verifyMLDSA65Ed25519(v.PK, c.ctx, v.M, sig), "ctx %q", c.ctx)
		// ML-DSA signs hedged, Ed25519 deterministically, so only the Ed25519 half matches the vector's.
		assert.Equal(t, c.sig[mldsa.MLDSA65SignatureSize:], sig[mldsa.MLDSA65SignatureSize:], "ctx %q", c.ctx)
	}
}

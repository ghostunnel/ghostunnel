package spiffetest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

// Methods to generate private keys. If generation starts slowing down test
// execution then switch over to pre-generated keys.

// NewEC256Key returns an ECDSA key over the P256 curve
func NewEC256Key(tb testing.TB) *ecdsa.PrivateKey {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(tb, err)
	return key
}

// NewMLDSA65Key returns an ML-DSA-65 key.
func NewMLDSA65Key(tb testing.TB) *mldsa.PrivateKey {
	tb.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(tb, err)
	return key
}

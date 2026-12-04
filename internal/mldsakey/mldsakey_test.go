/*-
 * Copyright 2026 Ghostunnel Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package mldsakey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// readSeedPrivFixture returns the PKCS#8 DER of an OpenSSL-written ML-DSA key
// in the default seed-and-expanded ("seed-priv") encoding.
func readSeedPrivFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name+"-seed-priv.pem"))
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	return block.Bytes
}

// splitSeedPriv decodes a seed-priv PKCS#8 key into its two halves.
func splitSeedPriv(t *testing.T, der []byte) (pkcs8PrivateKey, mldsaSeedAndExpandedKey) {
	t.Helper()
	var info pkcs8PrivateKey
	_, err := asn1.Unmarshal(der, &info)
	require.NoError(t, err)
	var both mldsaSeedAndExpandedKey
	_, err = asn1.Unmarshal(info.PrivateKey, &both)
	require.NoError(t, err)
	return info, both
}

// joinSeedPriv re-encodes a seed-priv PKCS#8 key from its halves.
func joinSeedPriv(t *testing.T, info pkcs8PrivateKey, both mldsaSeedAndExpandedKey) []byte {
	t.Helper()
	inner, err := asn1.Marshal(both)
	require.NoError(t, err)
	info.PrivateKey = inner
	der, err := asn1.Marshal(info)
	require.NoError(t, err)
	return der
}

func TestNormalizeMLDSASeedPriv(t *testing.T) {
	for _, tc := range []struct {
		name   string
		params mldsa.Parameters
	}{
		{"ml-dsa-44", mldsa.MLDSA44()},
		{"ml-dsa-65", mldsa.MLDSA65()},
		{"ml-dsa-87", mldsa.MLDSA87()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			der := readSeedPrivFixture(t, tc.name)
			_, err := x509.ParsePKCS8PrivateKey(der)
			require.Error(t, err, "test precondition: crypto/x509 rejects seed-priv")

			out, err := Normalize(der)
			require.NoError(t, err)
			key, err := x509.ParsePKCS8PrivateKey(out)
			require.NoError(t, err)
			mk, ok := key.(*mldsa.PrivateKey)
			require.True(t, ok)
			assert.Equal(t, tc.params, mk.PublicKey().Parameters())

			_, both := splitSeedPriv(t, der)
			assert.Equal(t, both.Seed, mk.Bytes(), "the seed must be carried over")
		})
	}
}

func TestNormalizeMLDSAMismatchedHalves(t *testing.T) {
	der := readSeedPrivFixture(t, "ml-dsa-65")
	info, both := splitSeedPriv(t, der)

	// Expanded key of a different key: rho and tr no longer match the seed.
	other := readSeedPrivFixture(t, "ml-dsa-44")
	_, otherBoth := splitSeedPriv(t, other)
	wrongTr := both
	wrongTr.ExpandedKey = append([]byte(nil), both.ExpandedKey...)
	wrongTr.ExpandedKey[64] ^= 0xff
	wrongRho := both
	wrongRho.ExpandedKey = append([]byte(nil), both.ExpandedKey...)
	wrongRho.ExpandedKey[0] ^= 0xff
	wrongSeed := both
	wrongSeed.Seed = append([]byte(nil), otherBoth.Seed...)

	for name, b := range map[string]mldsaSeedAndExpandedKey{
		"tr":   wrongTr,
		"rho":  wrongRho,
		"seed": wrongSeed,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Normalize(joinSeedPriv(t, info, b))
			assert.ErrorContains(t, err, "seed and expanded key do not match")
		})
	}

	short := both
	short.ExpandedKey = both.ExpandedKey[:100]
	_, err := Normalize(joinSeedPriv(t, info, short))
	assert.ErrorContains(t, err, "expanded key is 100 bytes")

	shortSeed := both
	shortSeed.Seed = both.Seed[:16]
	_, err = Normalize(joinSeedPriv(t, info, shortSeed))
	assert.ErrorContains(t, err, "seed is 16 bytes")

	info.PrivateKey = []byte{0x30, 0x03, 0x02, 0x01, 0x00}
	der, err = asn1.Marshal(info)
	require.NoError(t, err)
	_, err = Normalize(der)
	assert.ErrorContains(t, err, "malformed seed and expanded key")
}

func TestNormalizeMLDSALeavesOtherKeysAlone(t *testing.T) {
	seedOnlyKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	seedOnly, err := x509.MarshalPKCS8PrivateKey(seedOnlyKey)
	require.NoError(t, err)

	for name, der := range map[string][]byte{
		"seed-only": seedOnly,
		"garbage":   []byte("not asn.1"),
		"ECDSA":     ecdsaPKCS8(t),
	} {
		t.Run(name, func(t *testing.T) {
			out, err := Normalize(der)
			require.NoError(t, err)
			assert.Equal(t, der, out)
		})
	}
}

func TestNormalizeMLDSAExpandedOnly(t *testing.T) {
	// Expanded-only: the seed cannot be recovered, so the key is rejected
	// with an error that says how to fix it.
	info, both := splitSeedPriv(t, readSeedPrivFixture(t, "ml-dsa-65"))
	expandedOnly, err := asn1.Marshal(both.ExpandedKey)
	require.NoError(t, err)
	info.PrivateKey = expandedOnly
	der, err := asn1.Marshal(info)
	require.NoError(t, err)

	_, err = Normalize(der)
	require.ErrorIs(t, err, ErrExpandedOnly)
	assert.ErrorContains(t, err, "ML-DSA-65")
}

func ecdsaPKCS8(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return der
}

// withPrivateKey returns the ML-DSA-65 fixture with its inner private key
// replaced by inner.
func withPrivateKey(t *testing.T, inner []byte) []byte {
	t.Helper()
	info, _ := splitSeedPriv(t, readSeedPrivFixture(t, "ml-dsa-65"))
	info.PrivateKey = inner
	der, err := asn1.Marshal(info)
	require.NoError(t, err)
	return der
}

func TestNormalizeMLDSARawExpandedKey(t *testing.T) {
	// Java's keytool before JDK 27 stored the bare expanded key. Its first
	// byte is random, so try values that look like each ASN.1 alternative.
	_, both := splitSeedPriv(t, readSeedPrivFixture(t, "ml-dsa-65"))
	for _, first := range []byte{0x04, 0x30, 0x80, 0x12} {
		raw := append([]byte{first}, both.ExpandedKey[1:]...)
		_, err := Normalize(withPrivateKey(t, raw))
		assert.ErrorIs(t, err, ErrExpandedOnly, "first byte %#x", first)
	}
}

func TestNormalizeMLDSAStrict(t *testing.T) {
	info, both := splitSeedPriv(t, readSeedPrivFixture(t, "ml-dsa-65"))

	// A malformed or short OCTET STRING is not reported as expanded-only.
	for name, inner := range map[string][]byte{
		"truncated":   {0x04, 0xff},
		"short":       {0x04, 0x01, 0x00},
		"wrong-size":  append([]byte{0x04, 0x02}, 0x00, 0x00),
		"extra-bytes": append(mustMarshal(t, both.ExpandedKey), 0x00),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Normalize(withPrivateKey(t, inner))
			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrExpandedOnly)
			assert.ErrorContains(t, err, "malformed expanded key")
		})
	}

	t.Run("trailing-element", func(t *testing.T) {
		type withExtra struct {
			Seed, ExpandedKey, Extra []byte
		}
		inner := mustMarshal(t, withExtra{both.Seed, both.ExpandedKey, []byte("junk")})
		_, err := Normalize(withPrivateKey(t, inner))
		assert.ErrorContains(t, err, "malformed seed and expanded key")
	})

	t.Run("parameters", func(t *testing.T) {
		bad := info
		bad.Algo.Parameters = asn1.NullRawValue
		_, err := Normalize(mustMarshal(t, bad))
		assert.ErrorContains(t, err, "parameters must be absent")
	})

	t.Run("version", func(t *testing.T) {
		bad := info
		bad.Version = 5
		_, err := Normalize(mustMarshal(t, bad))
		assert.ErrorContains(t, err, "unsupported PKCS#8 version 5")

		// OneAsymmetricKey (version 1) is allowed.
		bad.Version = 1
		_, err = Normalize(mustMarshal(t, bad))
		assert.NoError(t, err)
	})
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	der, err := asn1.Marshal(v)
	require.NoError(t, err)
	return der
}

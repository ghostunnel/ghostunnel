/*-
 * Copyright 2025 Ghostunnel Contributors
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
	"crypto/mldsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seedPriv returns the fixture key, an ML-DSA-65 key in OpenSSL's
// default seed-and-expanded ("seed-priv") encoding, as DER and decoded.
func seedPriv(t *testing.T) ([]byte, pkcs8PrivateKey, mldsaSeedAndExpandedKey) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "tests", "testdata", "mldsa", "pqserver-seed-priv.key"))
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	var info pkcs8PrivateKey
	_, err = asn1.Unmarshal(block.Bytes, &info)
	require.NoError(t, err)
	var both mldsaSeedAndExpandedKey
	_, err = asn1.Unmarshal(info.PrivateKey, &both)
	require.NoError(t, err)
	return block.Bytes, info, both
}

// withPrivateKey re-encodes info with inner (any ASN.1 value) as its key.
func withPrivateKey(t *testing.T, info pkcs8PrivateKey, inner any) []byte {
	t.Helper()
	var err error
	info.PrivateKey, err = asn1.Marshal(inner)
	require.NoError(t, err)
	der, err := asn1.Marshal(info)
	require.NoError(t, err)
	return der
}

func TestNormalizeSeedPriv(t *testing.T) {
	der, _, both := seedPriv(t)
	_, err := x509.ParsePKCS8PrivateKey(der)
	require.Error(t, err, "test precondition: crypto/x509 rejects seed-priv")

	out, err := Normalize(der)
	require.NoError(t, err)
	key, err := x509.ParsePKCS8PrivateKey(out)
	require.NoError(t, err)
	require.IsType(t, &mldsa.PrivateKey{}, key)
	assert.Equal(t, both.Seed, key.(*mldsa.PrivateKey).Bytes(), "the seed must be carried over")
}

func TestNormalizeMismatchedHalves(t *testing.T) {
	_, info, both := seedPriv(t)

	wrongRho := both
	wrongRho.ExpandedKey = append([]byte(nil), both.ExpandedKey...)
	wrongRho.ExpandedKey[0] ^= 0xff
	_, err := Normalize(withPrivateKey(t, info, wrongRho))
	assert.ErrorContains(t, err, "seed and expanded key do not match")

	wrongTr := both
	wrongTr.ExpandedKey = append([]byte(nil), both.ExpandedKey...)
	wrongTr.ExpandedKey[64] ^= 0xff
	_, err = Normalize(withPrivateKey(t, info, wrongTr))
	assert.ErrorContains(t, err, "seed and expanded key do not match")

	shortSeed := both
	shortSeed.Seed = both.Seed[:16]
	_, err = Normalize(withPrivateKey(t, info, shortSeed))
	assert.Error(t, err)
}

func TestNormalizeExpandedOnly(t *testing.T) {
	_, info, both := seedPriv(t)
	_, err := Normalize(withPrivateKey(t, info, both.ExpandedKey))
	require.ErrorIs(t, err, ErrExpandedOnly)
	assert.ErrorContains(t, err, "ML-DSA-65")
}

func TestNormalizeLeavesOtherKeysAlone(t *testing.T) {
	_, _, both := seedPriv(t)
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), both.Seed)
	require.NoError(t, err)
	seedOnly, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	for name, der := range map[string][]byte{
		"seed-only": seedOnly,
		"garbage":   []byte("not asn.1"),
	} {
		out, err := Normalize(der)
		require.NoError(t, err, name)
		assert.Equal(t, der, out, name)
	}
}

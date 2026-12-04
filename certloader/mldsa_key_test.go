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

package certloader

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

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

			out, err := normalizeMLDSAPKCS8(der)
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
			_, err := normalizeMLDSAPKCS8(joinSeedPriv(t, info, b))
			assert.ErrorContains(t, err, "seed and expanded key do not match")
		})
	}

	short := both
	short.ExpandedKey = both.ExpandedKey[:100]
	_, err := normalizeMLDSAPKCS8(joinSeedPriv(t, info, short))
	assert.ErrorContains(t, err, "expanded key is 100 bytes")

	shortSeed := both
	shortSeed.Seed = both.Seed[:16]
	_, err = normalizeMLDSAPKCS8(joinSeedPriv(t, info, shortSeed))
	assert.ErrorContains(t, err, "seed is 16 bytes")

	info.PrivateKey = []byte{0x30, 0x03, 0x02, 0x01, 0x00}
	der, err = asn1.Marshal(info)
	require.NoError(t, err)
	_, err = normalizeMLDSAPKCS8(der)
	assert.ErrorContains(t, err, "malformed seed and expanded key")
}

func TestNormalizeMLDSALeavesOtherKeysAlone(t *testing.T) {
	seedOnlyKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	seedOnly, err := x509.MarshalPKCS8PrivateKey(seedOnlyKey)
	require.NoError(t, err)

	// Expanded-only: cannot be converted, crypto/x509 reports it.
	info, both := splitSeedPriv(t, readSeedPrivFixture(t, "ml-dsa-65"))
	expandedOnly, err := asn1.Marshal(both.ExpandedKey)
	require.NoError(t, err)
	info.PrivateKey = expandedOnly
	expandedOnlyDER, err := asn1.Marshal(info)
	require.NoError(t, err)

	for name, der := range map[string][]byte{
		"seed-only":     seedOnly,
		"expanded-only": expandedOnlyDER,
		"garbage":       []byte("not asn.1"),
		"ECDSA":         ecdsaPKCS8(t),
	} {
		t.Run(name, func(t *testing.T) {
			out, err := normalizeMLDSAPKCS8(der)
			require.NoError(t, err)
			assert.Equal(t, der, out)
		})
	}
}

// TestLoadMLDSASeedPrivPEM loads an OpenSSL default-encoded ML-DSA key from
// disk, both as --cert/--key and as a combined PEM keystore.
func TestLoadMLDSASeedPrivPEM(t *testing.T) {
	der := readSeedPrivFixture(t, "ml-dsa-65")
	out, err := normalizeMLDSAPKCS8(der)
	require.NoError(t, err)
	parsed, err := x509.ParsePKCS8PrivateKey(out)
	require.NoError(t, err)
	key := parsed.(*mldsa.PrivateKey)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "seed-priv"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	require.NoError(t, err)

	dir := t.TempDir()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM, err := os.ReadFile(filepath.Join("testdata", "ml-dsa-65-seed-priv.pem"))
	require.NoError(t, err)
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	combinedPath := filepath.Join(dir, "combined.pem")
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))
	require.NoError(t, os.WriteFile(combinedPath, append(certPEM, keyPEM...), 0o600))

	for name, load := range map[string]func() (Certificate, error){
		"cert/key": func() (Certificate, error) { return CertificateFromPEMFiles(certPath, keyPath, "") },
		"keystore": func() (Certificate, error) { return CertificateFromKeystore(combinedPath, "", "") },
	} {
		t.Run(name, func(t *testing.T) {
			c, err := load()
			require.NoError(t, err)
			cert, err := c.GetCertificate(nil)
			require.NoError(t, err)
			require.IsType(t, &mldsa.PrivateKey{}, cert.PrivateKey)
			assert.True(t, key.Equal(cert.PrivateKey))
		})
	}
}

func ecdsaPKCS8(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return der
}

func TestCountPostQuantumAnchors(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	selfSigned := func(pub, priv any) []byte {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		require.NoError(t, err)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	var bundle []byte
	bundle = append(bundle, selfSigned(ecKey.Public(), ecKey)...)
	bundle = append(bundle, selfSigned(mlKey.PublicKey(), mlKey)...)
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")})...)
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecdsaPKCS8(t)})...)
	path := filepath.Join(t.TempDir(), "bundle.pem")
	require.NoError(t, os.WriteFile(path, bundle, 0o600))

	n, err := CountPostQuantumAnchors(path)
	require.NoError(t, err)
	assert.Equal(t, 1, n)

	_, err = CountPostQuantumAnchors(filepath.Join(t.TempDir(), "missing.pem"))
	assert.Error(t, err)
}

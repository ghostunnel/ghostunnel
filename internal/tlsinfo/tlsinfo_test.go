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

package tlsinfo

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func selfSigned(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	return der
}

func TestKeyAlgorithmName(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	cases := []struct {
		key  crypto.Signer
		want string
	}{
		{rsaKey, "RSA"},
		{ecKey, "ECDSA"},
		{edKey, "Ed25519"},
	}
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		key, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		cases = append(cases, struct {
			key  crypto.Signer
			want string
		}{key, params.String()})
	}
	for _, tc := range cases {
		cert, err := x509.ParseCertificate(selfSigned(t, tc.key))
		require.NoError(t, err)
		assert.Equal(t, tc.want, KeyAlgorithmName(cert))
	}
	assert.Equal(t, "unknown", KeyAlgorithmName(&x509.Certificate{}))
}

func TestKeyExchangeName(t *testing.T) {
	assert.Equal(t, "none", KeyExchangeName(0), "legacy RSA key exchange has no group")
	assert.Equal(t, "X25519MLKEM768", KeyExchangeName(tls.X25519MLKEM768))
}

func TestPeerAndLocalKeyAlgorithmName(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	der := selfSigned(t, key)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	assert.Equal(t, "none", PeerKeyAlgorithmName(&tls.ConnectionState{}))
	assert.Equal(t, "ML-DSA-65", PeerKeyAlgorithmName(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}))

	assert.Equal(t, "none", LocalKeyAlgorithmName(&tls.ConnectionState{}))
	assert.Equal(t, "resumed", LocalKeyAlgorithmName(&tls.ConnectionState{DidResume: true}))
	assert.Equal(t, "unknown", LocalKeyAlgorithmName(&tls.ConnectionState{LocalCertificate: [][]byte{{0x30, 0x00}}}))
	state := &tls.ConnectionState{LocalCertificate: [][]byte{der}}
	assert.Equal(t, "ML-DSA-65", LocalKeyAlgorithmName(state))

	// The second lookup of the same slice is served from the cache.
	first := LocalCertificate(state)
	assert.Same(t, first, LocalCertificate(state))
	// A different certificate is parsed afresh.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	assert.Equal(t, "ECDSA", LocalKeyAlgorithmName(&tls.ConnectionState{LocalCertificate: [][]byte{selfSigned(t, ecKey)}}))
	assert.Nil(t, LocalCertificate(&tls.ConnectionState{LocalCertificate: [][]byte{{}}}))
}

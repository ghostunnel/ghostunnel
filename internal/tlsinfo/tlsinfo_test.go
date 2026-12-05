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

package tlsinfo

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/ghostunnel/ghostunnel/internal/testcerts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKeyAlgorithmName(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	mldsa87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)

	for want, key := range map[string]crypto.Signer{
		"RSA":       rsaKey,
		"ECDSA":     testcerts.ECDSAKey(t),
		"Ed25519":   edKey,
		"ML-DSA-65": testcerts.MLDSAKey(t),
		"ML-DSA-87": mldsa87,
	} {
		assert.Equal(t, want, KeyAlgorithmName(testcerts.SelfSigned(t, key).Leaf))
	}
	assert.Equal(t, "unknown", KeyAlgorithmName(&x509.Certificate{}))
}

func TestPeerAndLocalKeyAlgorithmName(t *testing.T) {
	cert := testcerts.SelfSigned(t, testcerts.MLDSAKey(t))

	assert.Equal(t, "none", PeerKeyAlgorithmName(&tls.ConnectionState{}))
	assert.Equal(t, "ML-DSA-65", PeerKeyAlgorithmName(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert.Leaf}}))

	assert.Equal(t, "none", LocalKeyAlgorithmName(&tls.ConnectionState{}))
	assert.Equal(t, "resumed", LocalKeyAlgorithmName(&tls.ConnectionState{DidResume: true}))
	assert.Equal(t, "unknown", LocalKeyAlgorithmName(&tls.ConnectionState{LocalCertificate: [][]byte{{0x30, 0x00}}}))
	assert.Equal(t, "ML-DSA-65", LocalKeyAlgorithmName(&tls.ConnectionState{LocalCertificate: cert.Certificate}))
}

func TestIsPostQuantumKeyExchange(t *testing.T) {
	assert.True(t, IsPostQuantumKeyExchange(tls.X25519MLKEM768))
	assert.True(t, IsPostQuantumKeyExchange(tls.MLKEM1024))
	assert.False(t, IsPostQuantumKeyExchange(tls.X25519))
}

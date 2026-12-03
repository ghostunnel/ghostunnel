/*-
 * Copyright 2026 Ghostunnel Authors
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

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ghostunnel/ghostunnel/certloader"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeSelfSignedIdentity writes a self-signed certificate for key and its
// PKCS#8 private key as PEM files and returns their paths.
func writeSelfSignedIdentity(t *testing.T, cn string, key crypto.Signer) (certPath, keyPath string) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	dir := t.TempDir()
	certPath = filepath.Join(dir, cn+"-cert.pem")
	keyPath = filepath.Join(dir, cn+"-key.pem")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600))
	return certPath, keyPath
}

func newECDSAIdentity(t *testing.T, cn string) certloader.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	identity, err := certloader.IdentityFromPEMFiles(writeSelfSignedIdentity(t, cn, key))
	require.NoError(t, err)
	return identity
}

func newMLDSAIdentity(t *testing.T, cn string) certloader.Certificate {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	identity, err := certloader.IdentityFromPEMFiles(writeSelfSignedIdentity(t, cn, key))
	require.NoError(t, err)
	return identity
}

// The note fires only when every configured identity is classical: a
// migration setup with an ML-DSA certificate anywhere in the list is fine, and
// so is having no identity at all (client mode with --disable-authentication).
func TestPostQuantumIdentityNote(t *testing.T) {
	classical := newECDSAIdentity(t, "classical")
	pq := newMLDSAIdentity(t, "pq")

	assert.Empty(t, postQuantumIdentityNote(), "no identities, nothing to note")
	assert.Empty(t, postQuantumIdentityNote(pq), "an ML-DSA identity needs no note")
	assert.Empty(t, postQuantumIdentityNote(pq, classical), "ML-DSA first, classical fallback is the intended migration setup")
	assert.Empty(t, postQuantumIdentityNote(classical, pq), "an ML-DSA identity anywhere in the list is enough")

	note := postQuantumIdentityNote(classical)
	assert.Contains(t, note, "--require-pq-auth is set")
	assert.Contains(t, note, `"CN=classical" uses ECDSA`)
	assert.Contains(t, note, "will reject this instance")

	assert.Contains(t, postQuantumIdentityNote(classical, newECDSAIdentity(t, "other")), `"CN=other" uses ECDSA`, "every classical identity is named")
}

// buildCertificate logs the note when --require-pq-auth is set with classical
// identities only, and stays quiet otherwise.
func TestBuildCertificateLogsPostQuantumIdentityNote(t *testing.T) {
	origRequirePQAuth := *requirePQAuth
	t.Cleanup(func() { *requirePQAuth = origRequirePQAuth })

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	classicalCert, classicalKey := writeSelfSignedIdentity(t, "classical", ecKey)
	pqKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	pqCert, pqKeyPath := writeSelfSignedIdentity(t, "pq", pqKey)

	build := func(certPaths, keyPaths []string) string {
		var buf bytes.Buffer
		logger := log.New(&buf, "", 0)
		cert, err := buildCertificate(nil, certPaths, keyPaths, nil, classicalCert, logger)
		require.NoError(t, err)
		require.NotNil(t, cert)
		return buf.String()
	}

	*requirePQAuth = false
	assert.NotContains(t, build([]string{classicalCert}, []string{classicalKey}), "note: --require-pq-auth", "no note without the flag")

	*requirePQAuth = true
	assert.Contains(t, build([]string{classicalCert}, []string{classicalKey}), "note: --require-pq-auth is set, but none of the configured certificates has a post-quantum (ML-DSA) key")
	assert.NotContains(t, build([]string{pqCert, classicalCert}, []string{pqKeyPath, classicalKey}), "note: --require-pq-auth", "an ML-DSA identity in the list needs no note")
}

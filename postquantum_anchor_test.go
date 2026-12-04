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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func selfSignedCAPEM(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestWarnIfNoPostQuantumAnchor(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	classical := selfSignedCAPEM(t, ecKey)
	pq := selfSignedCAPEM(t, mlKey)

	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return path
	}
	classicalOnly := write("classical.pem", classical)
	mixed := write("mixed.pem", append(append([]byte{}, classical...), pq...))

	originalLogger := logger
	defer func() { logger = originalLogger }()
	var buf bytes.Buffer
	logger = log.New(&buf, "", 0)

	for _, tc := range []struct {
		name   string
		path   string
		expect string
	}{
		{"system roots", "", "system trust store, which is unlikely to contain ML-DSA roots"},
		{"classical bundle", classicalOnly, "contains no ML-DSA certificate; every client will be rejected"},
		{"mixed bundle", mixed, ""},
		{"unreadable bundle", filepath.Join(dir, "missing.pem"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf.Reset()
			warnIfNoPostQuantumAnchor(tc.path, "client")
			if tc.expect == "" {
				assert.Empty(t, buf.String())
				return
			}
			assert.Contains(t, buf.String(), "warning: --require-pq-auth is set")
			assert.Contains(t, buf.String(), tc.expect)
		})
	}
}

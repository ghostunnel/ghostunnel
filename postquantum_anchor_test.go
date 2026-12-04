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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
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

func TestWarnIfClassicalIdentities(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	parse := func(key crypto.Signer) *x509.Certificate {
		block, _ := pem.Decode(selfSignedCAPEM(t, key))
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		return cert
	}
	classical, pq := parse(ecKey), parse(mlKey)

	originalLogger := logger
	origAuth, origKex, origGroups := *requirePQAuth, *requirePQKeyExchange, *keyExchanges
	defer func() {
		logger = originalLogger
		*requirePQAuth, *requirePQKeyExchange, *keyExchanges = origAuth, origKex, origGroups
	}()
	var buf bytes.Buffer
	logger = log.New(&buf, "", 0)

	for _, tc := range []struct {
		name       string
		auth, kex  bool
		groups     string
		identities []*x509.Certificate
		want       string
	}{
		{name: "nothing required", identities: []*x509.Certificate{classical}},
		{name: "auth required, classical", auth: true, identities: []*x509.Certificate{classical}, want: "--require-pq-auth is set, but none of Ghostunnel's own certificates"},
		{name: "kex required, classical", kex: true, identities: []*x509.Certificate{classical}, want: "authentication remains classical"},
		{name: "pq-only groups, classical", groups: "MLKEM1024", identities: []*x509.Certificate{classical}, want: "authentication remains classical"},
		{name: "mixed groups, classical", groups: "MLKEM1024,X25519", identities: []*x509.Certificate{classical}},
		{name: "auth required, ML-DSA second", auth: true, identities: []*x509.Certificate{classical, pq}},
		{name: "auth required, no identity", auth: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf.Reset()
			*requirePQAuth, *requirePQKeyExchange, *keyExchanges = tc.auth, tc.kex, tc.groups
			warnIfClassicalIdentities(tc.identities)
			if tc.want == "" {
				assert.Empty(t, buf.String())
			} else {
				assert.Contains(t, buf.String(), tc.want)
			}
		})
	}
}

func TestStatusReportsPostQuantumSettings(t *testing.T) {
	origAuth, origKex, origGroups := *requirePQAuth, *requirePQKeyExchange, *keyExchanges
	defer func() {
		*requirePQAuth, *requirePQKeyExchange, *keyExchanges = origAuth, origKex, origGroups
	}()

	// Defaults: nothing required, Go's default groups, no identities.
	*requirePQAuth, *requirePQKeyExchange, *keyExchanges = false, false, ""
	resp := newStatusHandler(dummyDial, "", "", "", "").status(context.Background())
	assert.Equal(t, statusTLS{}, resp.TLS)

	*requirePQAuth, *requirePQKeyExchange, *keyExchanges = true, true, "SecP384r1MLKEM1024,MLKEM1024"
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	block, _ := pem.Decode(selfSignedCAPEM(t, mlKey))
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	handler := newStatusHandler(dummyDial, "", "", "", "")
	handler.SetIdentities(func() []*x509.Certificate { return []*x509.Certificate{cert} })
	resp = handler.status(context.Background())
	assert.True(t, resp.TLS.RequirePQKeyExchange)
	assert.True(t, resp.TLS.RequirePQAuth)
	assert.Equal(t, []string{"SecP384r1MLKEM1024", "MLKEM1024"}, resp.TLS.KeyExchanges)
	require.Len(t, resp.TLS.Identities, 1)
	assert.Equal(t, statusIdentity{
		Subject:            "CN=root",
		KeyAlgorithm:       "ML-DSA-87",
		SignatureAlgorithm: "ML-DSA-87",
		NotAfter:           cert.NotAfter,
	}, resp.TLS.Identities[0])

	out, err := json.Marshal(resp)
	require.NoError(t, err)
	assert.Contains(t, string(out), `"tls":{"require_pq_kex":true,"require_pq_auth":true,"key_exchanges":["SecP384r1MLKEM1024","MLKEM1024"],"identities":[{"subject":"CN=root","key_algorithm":"ML-DSA-87"`)
}

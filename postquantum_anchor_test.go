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

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostunnel/ghostunnel/internal/testcerts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWarnIfNoPostQuantumAnchor(t *testing.T) {
	classical := testcerts.PEM(testcerts.SelfSigned(t, testcerts.ECDSAKey(t)))
	pq, err := os.ReadFile(filepath.Join("tests", "testdata", "mldsa", "pqroot.crt"))
	require.NoError(t, err)

	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return path
	}
	classicalOnly := write("classical.pem", classical)
	mixed := write("mixed.pem", append(classical, pq...))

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
	cert := testcerts.SelfSigned(t, testcerts.MLDSAKey(t)).Leaf

	handler := newStatusHandler(dummyDial, "", "", "", "")
	handler.SetIdentities(func() []*x509.Certificate { return []*x509.Certificate{cert} })
	resp = handler.status(context.Background())
	assert.True(t, resp.TLS.RequirePQKeyExchange)
	assert.True(t, resp.TLS.RequirePQAuth)
	assert.Equal(t, []string{"SecP384r1MLKEM1024", "MLKEM1024"}, resp.TLS.KeyExchanges)
	require.Len(t, resp.TLS.Identities, 1)
	assert.Equal(t, statusIdentity{
		Subject:            "CN=localhost,OU=localhost",
		KeyAlgorithm:       "ML-DSA-65",
		SignatureAlgorithm: "ML-DSA-65",
		NotAfter:           cert.NotAfter,
	}, resp.TLS.Identities[0])

	out, err := json.Marshal(resp)
	require.NoError(t, err)
	assert.Contains(t, string(out), `"tls":{"require_pq_kex":true,"require_pq_auth":true,"key_exchanges":["SecP384r1MLKEM1024","MLKEM1024"],"identities":[{"subject":"CN=localhost,OU=localhost","key_algorithm":"ML-DSA-65"`)
}

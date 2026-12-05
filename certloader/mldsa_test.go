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

package certloader

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The ML-DSA-65 fixtures shared with the integration tests: a root, and a
// server and a client identity in every format Ghostunnel loads. See the
// README next to them.
const mldsaFixturePassword = "changeit"

func mldsaFixture(name string) string {
	return filepath.Join("..", "tests", "testdata", "mldsa", name)
}

// TestLoadMLDSAIdentity loads the same ML-DSA-65 identity from every
// supported format, with the key in the seed-only encoding and in OpenSSL's
// default seed-and-expanded ("seed-priv") encoding.
func TestLoadMLDSAIdentity(t *testing.T) {
	combined := filepath.Join(t.TempDir(), "combined.pem")
	certPEM, err := os.ReadFile(mldsaFixture("pqserver.crt"))
	require.NoError(t, err)
	keyPEM, err := os.ReadFile(mldsaFixture("pqserver-seed-priv.key"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(combined, append(certPEM, keyPEM...), 0o600))

	keystore := func(path string) func() (Certificate, error) {
		return func() (Certificate, error) {
			return CertificateFromKeystore(path, mldsaFixturePassword, mldsaFixture("pqroot.crt"))
		}
	}
	pemFiles := func(key string) func() (Certificate, error) {
		return func() (Certificate, error) {
			return CertificateFromPEMFiles(mldsaFixture("pqserver.crt"), mldsaFixture(key), mldsaFixture("pqroot.crt"))
		}
	}
	var want *mldsa.PrivateKey
	for _, tc := range []struct {
		name string
		load func() (Certificate, error)
	}{
		{"cert/key", pemFiles("pqserver.key")},
		{"cert/key seed-priv", pemFiles("pqserver-seed-priv.key")},
		{"combined PEM seed-priv", keystore(combined)},
		{"PKCS#12", keystore(mldsaFixture("pqserver.p12"))},
		{"PKCS#12 seed-priv", keystore(mldsaFixture("pqserver-seed-priv.p12"))},
		{"JCEKS", keystore(mldsaFixture("pqserver.jceks"))},
		{"JCEKS seed-priv", keystore(mldsaFixture("pqserver-seed-priv.jceks"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, err := tc.load()
			require.NoError(t, err)
			assert.Equal(t, "CN=pqserver,OU=pqserver,O=ghostunnel,ST=CA,C=US", cert.GetIdentifier())
			assert.NotNil(t, cert.GetTrustStore())
			assert.NoError(t, cert.Reload())

			c, err := cert.GetCertificate(nil)
			require.NoError(t, err)
			assert.Equal(t, x509.MLDSA65, c.Leaf.SignatureAlgorithm)
			require.IsType(t, &mldsa.PrivateKey{}, c.PrivateKey)
			if want == nil {
				want = c.PrivateKey.(*mldsa.PrivateKey)
			}
			assert.True(t, want.Equal(c.PrivateKey), "every format holds the same key")
		})
	}
}

// TestMLDSAMutualTLSHandshake runs a full mutually authenticated handshake
// through the TLSConfigSource plumbing with ML-DSA certificates on both sides
// and checks what the peers observe.
func TestMLDSAMutualTLSHandshake(t *testing.T) {
	serverCert, err := CertificateFromPEMFiles(mldsaFixture("pqserver.crt"), mldsaFixture("pqserver.key"), mldsaFixture("pqroot.crt"))
	require.NoError(t, err)
	clientCert, err := CertificateFromKeystore(mldsaFixture("pqclient.p12"), mldsaFixturePassword, mldsaFixture("pqroot.crt"))
	require.NoError(t, err)

	logger := log.New(io.Discard, "", 0)
	serverConfig, err := TLSConfigSourceFromCertificate(serverCert, logger).GetServerConfig(&tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
	})
	require.NoError(t, err)
	clientConfig, err := TLSConfigSourceFromCertificate(clientCert, logger).GetClientConfig(&tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: "localhost",
	})
	require.NoError(t, err)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverConfig.GetServerConfig())
	require.NoError(t, err)
	defer ln.Close()

	serverState := make(chan tls.ConnectionState, 1)
	go func() {
		defer close(serverState)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		tlsConn := c.(*tls.Conn)
		if tlsConn.Handshake() == nil {
			serverState <- tlsConn.ConnectionState()
		}
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), clientConfig.GetClientConfig())
	require.NoError(t, err, "ML-DSA mutual TLS handshake should succeed")
	defer conn.Close()

	cs := conn.ConnectionState()
	assert.Equal(t, x509.MLDSA, cs.PeerCertificates[0].PublicKeyAlgorithm, "client sees the ML-DSA server certificate")
	assert.Equal(t, tls.X25519MLKEM768, cs.CurveID, "key exchange is the default hybrid")

	ss, ok := <-serverState
	require.True(t, ok)
	assert.Equal(t, "pqclient", ss.PeerCertificates[0].Subject.CommonName)
	require.Len(t, ss.VerifiedChains, 1)
	for _, c := range ss.VerifiedChains[0] {
		assert.Equal(t, x509.MLDSA, c.PublicKeyAlgorithm, "every certificate in the verified chain is ML-DSA")
	}
}

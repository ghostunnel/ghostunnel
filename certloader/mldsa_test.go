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
	"encoding/pem"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/ghostunnel/ghostunnel/internal/mldsakey"
	"github.com/ghostunnel/ghostunnel/internal/testcerts"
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

func TestCountPostQuantumAnchors(t *testing.T) {
	pqRoot, err := os.ReadFile(mldsaFixture("pqroot.crt"))
	require.NoError(t, err)
	bundle := append(testcerts.PEM(testcerts.SelfSigned(t, testcerts.ECDSAKey(t))), pqRoot...)
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")})...)
	path := filepath.Join(t.TempDir(), "bundle.pem")
	require.NoError(t, os.WriteFile(path, bundle, 0o600))

	n, err := CountPostQuantumAnchors(path)
	require.NoError(t, err)
	assert.Equal(t, 1, n)

	_, err = CountPostQuantumAnchors(filepath.Join(t.TempDir(), "missing.pem"))
	assert.Error(t, err)
}

// TestLoadMLDSAJCEKS loads ML-DSA-65 keystores written by Java's keytool and
// serves a TLS 1.3 handshake with each one that Go can use.
func TestLoadMLDSAJCEKS(t *testing.T) {
	dir := filepath.Join("jceks", "testdata")
	for _, name := range []string{"ml-dsa-65-default.jceks", "ml-dsa-65-both.jceks"} {
		t.Run(name, func(t *testing.T) {
			c, err := IdentityFromKeystore(filepath.Join(dir, name), "changeit")
			require.NoError(t, err)
			cert, err := c.GetCertificate(nil)
			require.NoError(t, err)
			require.IsType(t, &mldsa.PrivateKey{}, cert.PrivateKey)

			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			errs := make(chan error, 1)
			go func() {
				errs <- tls.Server(server, &tls.Config{
					Certificates: []tls.Certificate{*cert},
					MinVersion:   tls.VersionTLS13,
				}).Handshake()
			}()
			// The keytool certificate has no SAN, so skip name checks; TLS
			// 1.3 still verifies the server's ML-DSA CertificateVerify.
			conn := tls.Client(client, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}) // #nosec G402 -- test only
			require.NoError(t, conn.Handshake())
			require.NoError(t, <-errs)
			assert.Equal(t, cert.Leaf.Raw, conn.ConnectionState().PeerCertificates[0].Raw)
		})
	}

	_, err := IdentityFromKeystore(filepath.Join(dir, "ml-dsa-65-expandedkey.jceks"), "changeit")
	require.ErrorIs(t, err, mldsakey.ErrExpandedOnly)
}

// TestNormalizeMLDSAPrivateKeysUsedBlockOnly checks that only the private key
// tls.X509KeyPair uses is normalized: a later block that Ghostunnel would
// not use, even an unusable one, does not stop the file from loading.
func TestNormalizeMLDSAPrivateKeysUsedBlockOnly(t *testing.T) {
	keyPEM, err := os.ReadFile(mldsaFixture("pqserver-seed-priv.key"))
	require.NoError(t, err)
	used, _ := pem.Decode(keyPEM)
	require.NotNil(t, used)
	unusable := &pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not a key")}
	cert := &pem.Block{Type: "CERTIFICATE", Bytes: []byte("cert")}

	out, err := normalizeMLDSAPrivateKeys([]*pem.Block{cert, used, unusable})
	require.NoError(t, err)
	require.Len(t, out, 3)
	assert.Equal(t, cert, out[0])
	assert.NotEqual(t, used.Bytes, out[1].Bytes, "the used key is converted to seed-only")
	_, err = x509.ParsePKCS8PrivateKey(out[1].Bytes)
	require.NoError(t, err)
	assert.Equal(t, unusable, out[2])

	// An EC PRIVATE KEY first means the PKCS#8 block after it is unused.
	ec := &pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("ec")}
	out, err = normalizeMLDSAPrivateKeys([]*pem.Block{ec, used})
	require.NoError(t, err)
	assert.Equal(t, used, out[1])
}

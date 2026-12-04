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
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ghostunnel/ghostunnel/internal/mldsakey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seedPrivFixture is an OpenSSL-written ML-DSA-65 key in the default
// seed-and-expanded ("seed-priv") encoding.
var seedPrivFixture = filepath.Join("..", "internal", "mldsakey", "testdata", "ml-dsa-65-seed-priv.pem")

// TestLoadMLDSASeedPrivPEM loads an OpenSSL default-encoded ML-DSA key from
// disk, both as --cert/--key and as a combined PEM keystore.
func TestLoadMLDSASeedPrivPEM(t *testing.T) {
	keyPEM, err := os.ReadFile(seedPrivFixture)
	require.NoError(t, err)
	block, _ := pem.Decode(keyPEM)
	require.NotNil(t, block)
	out, err := mldsakey.Normalize(block.Bytes)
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
	keyPEM, err := os.ReadFile(seedPrivFixture)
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

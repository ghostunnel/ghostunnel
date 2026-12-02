package certloader

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"software.sslmate.com/src/go-pkcs12"
)

// mldsaIdentity is an ML-DSA leaf certificate, its key and the ML-DSA root
// that issued it, in the on-disk forms ghostunnel loads.
type mldsaIdentity struct {
	dir      string
	certPath string
	keyPath  string
	caPath   string
	p12Path  string
	leaf     *x509.Certificate
	key      *mldsa.PrivateKey
}

// newMLDSAIdentity issues a root CA and a leaf for cn, both ML-DSA-65, and
// writes cert, PKCS#8 (seed-only) key, CA bundle and a PKCS#12 keystore.
func newMLDSAIdentity(t *testing.T, cn string, extKeyUsage x509.ExtKeyUsage) *mldsaIdentity {
	t.Helper()
	dir := t.TempDir()

	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "root-" + cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.PublicKey(), rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn, OrganizationalUnit: []string{cn}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{extKeyUsage},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, root, leafKey.PublicKey(), rootKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	require.NoError(t, err)

	id := &mldsaIdentity{
		dir:      dir,
		certPath: filepath.Join(dir, cn+"-cert.pem"),
		keyPath:  filepath.Join(dir, cn+"-key.pem"),
		caPath:   filepath.Join(dir, "cacert.pem"),
		p12Path:  filepath.Join(dir, cn+".p12"),
		leaf:     leaf,
		key:      leafKey,
	}
	require.NoError(t, os.WriteFile(id.certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0600))
	require.NoError(t, os.WriteFile(id.keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600))
	require.NoError(t, os.WriteFile(id.caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), 0600))

	p12, err := pkcs12.Modern.Encode(leafKey, leaf, []*x509.Certificate{root}, "")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(id.p12Path, p12, 0600))
	return id
}

func assertMLDSACertificate(t *testing.T, cert Certificate, cn string) {
	t.Helper()
	assert.Equal(t, "CN="+cn+",OU="+cn, cert.GetIdentifier())
	c, err := cert.GetCertificate(nil)
	require.NoError(t, err)
	require.NotNil(t, c.Leaf)
	assert.Equal(t, x509.MLDSA, c.Leaf.PublicKeyAlgorithm)
	assert.Equal(t, x509.MLDSA65, c.Leaf.SignatureAlgorithm, "the ML-DSA root signed the leaf")
	_, ok := c.PrivateKey.(*mldsa.PrivateKey)
	assert.True(t, ok, "private key should be an ML-DSA key, got %T", c.PrivateKey)
	assert.NotNil(t, cert.GetTrustStore())
}

// TestCertificateFromPEMFilesMLDSA loads an ML-DSA-65 certificate and
// seed-only PKCS#8 key from PEM files, the encoding written by Go, OpenSSL
// with -provparam ml-dsa.output_formats=seed-only, and Python cryptography.
func TestCertificateFromPEMFilesMLDSA(t *testing.T) {
	id := newMLDSAIdentity(t, "server", x509.ExtKeyUsageServerAuth)
	cert, err := CertificateFromPEMFiles(id.certPath, id.keyPath, id.caPath)
	require.NoError(t, err)
	assertMLDSACertificate(t, cert, "server")
	assert.NoError(t, cert.Reload())
}

// TestCertificateFromKeystoreMLDSA loads an ML-DSA-65 identity from a PKCS#12
// keystore. The key is re-encoded through PKCS#8 on the way out of the
// keystore, so this also covers keyToPEM for ML-DSA keys.
func TestCertificateFromKeystoreMLDSA(t *testing.T) {
	id := newMLDSAIdentity(t, "client", x509.ExtKeyUsageClientAuth)
	cert, err := CertificateFromKeystore(id.p12Path, "", id.caPath)
	require.NoError(t, err)
	assertMLDSACertificate(t, cert, "client")
	assert.NoError(t, cert.Reload())
}

// TestMLDSAMutualTLSHandshake runs a full mutually authenticated handshake
// through the TLSConfigSource plumbing with ML-DSA certificates on both sides,
// each verified against its ML-DSA root, and checks what the peers observe.
func TestMLDSAMutualTLSHandshake(t *testing.T) {
	server := newMLDSAIdentity(t, "server", x509.ExtKeyUsageServerAuth)
	client := newMLDSAIdentity(t, "client", x509.ExtKeyUsageClientAuth)

	// Each side trusts the other's root.
	serverCert, err := CertificateFromPEMFiles(server.certPath, server.keyPath, client.caPath)
	require.NoError(t, err)
	clientCert, err := CertificateFromKeystore(client.p12Path, "", server.caPath)
	require.NoError(t, err)

	logger := log.New(io.Discard, "", 0)
	serverSource := TLSConfigSourceFromCertificate(serverCert, logger)
	clientSource := TLSConfigSourceFromCertificate(clientCert, logger)

	serverConfig, err := serverSource.GetServerConfig(&tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
	})
	require.NoError(t, err)
	clientConfig, err := clientSource.GetClientConfig(&tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: "localhost",
	})
	require.NoError(t, err)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverConfig.GetServerConfig())
	require.NoError(t, err)
	defer ln.Close()

	serverState := make(chan tls.ConnectionState, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			close(serverState)
			return
		}
		defer c.Close()
		tlsConn := c.(*tls.Conn)
		if err := tlsConn.Handshake(); err != nil {
			close(serverState)
			return
		}
		serverState <- tlsConn.ConnectionState()
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), clientConfig.GetClientConfig())
	require.NoError(t, err, "ML-DSA mutual TLS handshake should succeed")
	defer conn.Close()

	cs := conn.ConnectionState()
	assert.Equal(t, uint16(tls.VersionTLS13), cs.Version)
	assert.Equal(t, x509.MLDSA, cs.PeerCertificates[0].PublicKeyAlgorithm, "client sees the ML-DSA server certificate")
	assert.Equal(t, tls.X25519MLKEM768, cs.CurveID, "key exchange is the default hybrid")

	ss, ok := <-serverState
	require.True(t, ok)
	// The PKCS#12 keystore carries the root too, so the client presents a
	// two-certificate chain; the leaf comes first.
	require.NotEmpty(t, ss.PeerCertificates)
	assert.Equal(t, x509.MLDSA, ss.PeerCertificates[0].PublicKeyAlgorithm, "server sees the ML-DSA client certificate")
	assert.Equal(t, "client", ss.PeerCertificates[0].Subject.CommonName)
	require.Len(t, ss.VerifiedChains, 1)
	for _, c := range ss.VerifiedChains[0] {
		assert.Equal(t, x509.MLDSA, c.PublicKeyAlgorithm, "every certificate in the verified chain is ML-DSA")
	}
}

// TestMLDSAKeyToPEMRoundTrip checks that ML-DSA keys survive the PKCS#8
// re-encoding used for PKCS#12 and JCEKS keystores.
func TestMLDSAKeyToPEMRoundTrip(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	block, err := keyToPEM(key)
	require.NoError(t, err)
	assert.Equal(t, "PRIVATE KEY", block.Type)

	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	require.NoError(t, err)
	parsedKey, ok := parsed.(*mldsa.PrivateKey)
	require.True(t, ok, "expected *mldsa.PrivateKey, got %T", parsed)
	assert.Equal(t, key.Bytes(), parsedKey.Bytes())
}

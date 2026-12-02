package certloader

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// staticCertificate is a Certificate with a fixed tls.Certificate and a
// controllable Reload outcome.
type staticCertificate struct {
	baseCertificate
	id        string
	reloadErr error
	reloads   atomic.Int32
}

func (s *staticCertificate) Reload() error {
	s.reloads.Add(1)
	return s.reloadErr
}

func (s *staticCertificate) GetIdentifier() string { return s.id }

func newStaticCertificate(t *testing.T, id string, cert tls.Certificate) *staticCertificate {
	t.Helper()
	s := &staticCertificate{id: id}
	s.cachedCertificate.Store(&cert)
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)
	s.cachedCertPool.Store(pool)
	return s
}

// selfSignedTLSCert issues a self-signed localhost certificate with the given
// key, suitable as both a server and a client certificate.
func selfSignedTLSCert(t *testing.T, key crypto.Signer) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "fallback-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func newMLDSACert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	return selfSignedTLSCert(t, key)
}

func newECDSACert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return selfSignedTLSCert(t, key)
}

// TestFallbackCertificateServerSelection drives real handshakes against a
// server with an ML-DSA primary and an ECDSA fallback: a modern client gets
// the post-quantum certificate, a TLS 1.2 client (which cannot use ML-DSA)
// gets the classical one.
func TestFallbackCertificateServerSelection(t *testing.T) {
	primary := newStaticCertificate(t, "primary", newMLDSACert(t))
	fallback := newStaticCertificate(t, "fallback", newECDSACert(t))
	cert := CertificateWithFallback(primary, fallback)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		GetCertificate: cert.GetCertificate,
		MinVersion:     tls.VersionTLS12,
	})
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()

	dial := func(cfg *tls.Config) tls.ConnectionState {
		cfg.InsecureSkipVerify = true //nolint:gosec // G402: the test inspects the served certificate.
		conn, err := tls.Dial("tcp", ln.Addr().String(), cfg)
		require.NoError(t, err)
		defer conn.Close()
		return conn.ConnectionState()
	}

	state := dial(&tls.Config{MinVersion: tls.VersionTLS13})
	assert.Equal(t, x509.MLDSA, state.PeerCertificates[0].PublicKeyAlgorithm, "a TLS 1.3 client that advertises ML-DSA gets the primary")

	state = dial(&tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12})
	assert.Equal(t, x509.ECDSA, state.PeerCertificates[0].PublicKeyAlgorithm, "a TLS 1.2 client cannot use ML-DSA and gets the fallback")
}

// TestFallbackCertificateClientSelection drives the client side: an ML-DSA
// primary client certificate is sent to a TLS 1.3 server, the ECDSA fallback
// to a server that only speaks TLS 1.2.
func TestFallbackCertificateClientSelection(t *testing.T) {
	primary := newStaticCertificate(t, "primary", newMLDSACert(t))
	fallback := newStaticCertificate(t, "fallback", newECDSACert(t))
	cert := CertificateWithFallback(primary, fallback)
	serverCert := newECDSACert(t)

	for _, tc := range []struct {
		name       string
		maxVersion uint16
		want       x509.PublicKeyAlgorithm
	}{
		{"TLS 1.3 server gets the primary", tls.VersionTLS13, x509.MLDSA},
		{"TLS 1.2 server gets the fallback", tls.VersionTLS12, x509.ECDSA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{serverCert},
				ClientAuth:   tls.RequireAnyClientCert,
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tc.maxVersion,
			})
			require.NoError(t, err)
			defer ln.Close()

			got := make(chan tls.ConnectionState, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					close(got)
					return
				}
				defer c.Close()
				tlsConn := c.(*tls.Conn)
				if err := tlsConn.Handshake(); err != nil {
					close(got)
					return
				}
				got <- tlsConn.ConnectionState()
			}()

			conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
				InsecureSkipVerify:   true, //nolint:gosec // G402: self-signed test server.
				GetClientCertificate: cert.GetClientCertificate,
				MinVersion:           tls.VersionTLS12,
			})
			require.NoError(t, err)
			defer conn.Close()

			state, ok := <-got
			require.True(t, ok, "server handshake must succeed")
			require.Len(t, state.PeerCertificates, 1)
			assert.Equal(t, tc.want, state.PeerCertificates[0].PublicKeyAlgorithm)
		})
	}
}

func TestFallbackCertificateNilInfoReturnsPrimary(t *testing.T) {
	primary := newStaticCertificate(t, "primary", newMLDSACert(t))
	fallback := newStaticCertificate(t, "fallback", newECDSACert(t))
	cert := CertificateWithFallback(primary, fallback)

	got, err := cert.GetCertificate(nil)
	require.NoError(t, err)
	assert.Equal(t, x509.MLDSA, got.Leaf.PublicKeyAlgorithm)

	got, err = cert.GetClientCertificate(nil)
	require.NoError(t, err)
	assert.Equal(t, x509.MLDSA, got.Leaf.PublicKeyAlgorithm)

	assert.Equal(t, "primary (fallback: fallback)", cert.GetIdentifier())
	assert.Same(t, primary.GetTrustStore(), cert.GetTrustStore(), "the trust store comes from the primary")
}

// TestFallbackCertificateNeitherSupportedReturnsPrimary: when the peer can use
// neither certificate, the primary is handed back so crypto/tls reports the
// real incompatibility instead of ghostunnel guessing.
func TestFallbackCertificateNeitherSupportedReturnsPrimary(t *testing.T) {
	primary := newStaticCertificate(t, "primary", newMLDSACert(t))
	fallback := newStaticCertificate(t, "fallback", newMLDSACert(t))
	cert := CertificateWithFallback(primary, fallback)

	// A TLS 1.2 request cannot carry ML-DSA signatures.
	info := &tls.CertificateRequestInfo{
		Version:          tls.VersionTLS12,
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
	}
	got, err := cert.GetClientCertificate(info)
	require.NoError(t, err)
	assert.Same(t, primary.cachedCertificate.Load(), got)
}

// TestFallbackCertificateEmptyFallbackIsNeverServed: a fallback source that
// holds no certificate (e.g. a bare trust bundle) is not a usable fallback.
func TestFallbackCertificateEmptyFallbackIsNeverServed(t *testing.T) {
	primary := newStaticCertificate(t, "primary", newMLDSACert(t))
	empty := &staticCertificate{id: ""}
	empty.cachedCertificate.Store(new(tls.Certificate))
	cert := CertificateWithFallback(primary, empty)

	info := &tls.CertificateRequestInfo{
		Version:          tls.VersionTLS12,
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
	}
	got, err := cert.GetClientCertificate(info)
	require.NoError(t, err)
	assert.Equal(t, x509.MLDSA, got.Leaf.PublicKeyAlgorithm)
}

func TestFallbackCertificateReload(t *testing.T) {
	primary := newStaticCertificate(t, "primary", newMLDSACert(t))
	fallback := newStaticCertificate(t, "fallback", newECDSACert(t))
	cert := CertificateWithFallback(primary, fallback)

	require.NoError(t, cert.Reload())
	assert.EqualValues(t, 1, primary.reloads.Load())
	assert.EqualValues(t, 1, fallback.reloads.Load())

	// A failing primary does not stop the fallback from reloading, and the
	// error names the certificate that failed.
	primary.reloadErr = errors.New("disk on fire")
	err := cert.Reload()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reloading primary certificate: disk on fire")
	assert.EqualValues(t, 2, fallback.reloads.Load())

	// Both failing: both errors are reported.
	fallback.reloadErr = errors.New("also on fire")
	err = cert.Reload()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reloading primary certificate: disk on fire")
	assert.Contains(t, err.Error(), "reloading fallback certificate: also on fire")
}

// TestFallbackCertificateThroughTLSConfigSource checks the wrapper composes
// with the TLSConfigSource plumbing used by main: the source can serve, and a
// reload of the source reloads both certificates.
func TestFallbackCertificateThroughTLSConfigSource(t *testing.T) {
	primary := newStaticCertificate(t, "primary", newMLDSACert(t))
	fallback := newStaticCertificate(t, "fallback", newECDSACert(t))
	source := TLSConfigSourceFromCertificate(CertificateWithFallback(primary, fallback), log.New(io.Discard, "", 0))

	assert.True(t, source.CanServe())
	require.NoError(t, source.Reload())
	assert.EqualValues(t, 1, primary.reloads.Load())
	assert.EqualValues(t, 1, fallback.reloads.Load())

	serverConfig, err := source.GetServerConfig(&tls.Config{MinVersion: tls.VersionTLS12})
	require.NoError(t, err)
	assert.NotNil(t, serverConfig.GetServerConfig().GetCertificate)
}

package certloader

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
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
	return s
}

// selfSignedTLSCert issues a self-signed localhost certificate with the given
// key, suitable as both a server and a client certificate.
func selfSignedTLSCert(t *testing.T, key crypto.Signer) tls.Certificate {
	t.Helper()
	return selfSignedTLSCertForName(t, key, "localhost")
}

// selfSignedTLSCertForName is selfSignedTLSCert with the DNS SAN chosen by
// the caller, for selection tests that turn on the requested server name.
func selfSignedTLSCertForName(t *testing.T, key crypto.Signer, dnsName string) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:              []string{dnsName},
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

// writeListCABundle writes the leaves of the given certificates as a PEM
// bundle and returns its path, for use as a CertificateList trust store.
func writeListCABundle(t *testing.T, certs ...tls.Certificate) string {
	t.Helper()
	var pemData []byte
	for _, c := range certs {
		pemData = append(pemData, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]})...)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, pemData, 0o600))
	return path
}

func newList(t *testing.T, certs ...Certificate) Certificate {
	t.Helper()
	list, err := CertificateList("", nil, certs...)
	require.NoError(t, err)
	return list
}

// TestCertificateListServerSelection drives real handshakes against a server
// with an ML-DSA certificate listed first and an ECDSA one second: a modern
// client gets the post-quantum certificate, a TLS 1.2 client (which cannot use
// ML-DSA) gets the classical one.
func TestCertificateListServerSelection(t *testing.T) {
	pq := newStaticCertificate(t, "pq", newMLDSACert(t))
	classical := newStaticCertificate(t, "classical", newECDSACert(t))
	cert := newList(t, pq, classical)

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
	assert.Equal(t, x509.MLDSA, state.PeerCertificates[0].PublicKeyAlgorithm, "a TLS 1.3 client that advertises ML-DSA gets the first certificate")

	state = dial(&tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12})
	assert.Equal(t, x509.ECDSA, state.PeerCertificates[0].PublicKeyAlgorithm, "a TLS 1.2 client cannot use ML-DSA and gets the second")
}

// TestCertificateListClientSelection drives the client side: the ML-DSA client
// certificate is sent to a TLS 1.3 server, the ECDSA one to a server that only
// speaks TLS 1.2.
func TestCertificateListClientSelection(t *testing.T) {
	pq := newStaticCertificate(t, "pq", newMLDSACert(t))
	classical := newStaticCertificate(t, "classical", newECDSACert(t))
	cert := newList(t, pq, classical)
	serverCert := newECDSACert(t)

	for _, tc := range []struct {
		name       string
		maxVersion uint16
		want       x509.PublicKeyAlgorithm
	}{
		{"TLS 1.3 server gets the first certificate", tls.VersionTLS13, x509.MLDSA},
		{"TLS 1.2 server gets the second", tls.VersionTLS12, x509.ECDSA},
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

// TestCertificateListServerSelectionHonorsServerName: a server certificate
// also has to be valid for the name the client asked for (SNI), so a TLS 1.3
// client that supports ML-DSA still gets the classical certificate when the
// ML-DSA one does not cover the requested name.
func TestCertificateListServerSelectionHonorsServerName(t *testing.T) {
	pqKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	pq := newStaticCertificate(t, "pq", selfSignedTLSCertForName(t, pqKey, "pq.example"))
	classical := newStaticCertificate(t, "classical", newECDSACert(t)) // localhost
	cert := newList(t, pq, classical)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		GetCertificate: cert.GetCertificate,
		MinVersion:     tls.VersionTLS13,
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

	for _, tc := range []struct {
		serverName string
		want       x509.PublicKeyAlgorithm
	}{
		{"pq.example", x509.MLDSA},
		{"localhost", x509.ECDSA},
		{"", x509.MLDSA}, // no SNI: no name to check, first supported wins
	} {
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // G402: the test inspects the served certificate.
			ServerName:         tc.serverName,
			MinVersion:         tls.VersionTLS13,
		})
		require.NoError(t, err, "server name %q", tc.serverName)
		assert.Equal(t, tc.want, conn.ConnectionState().PeerCertificates[0].PublicKeyAlgorithm, "server name %q", tc.serverName)
		conn.Close()
	}
}

// TestCertificateListClientSelectionHonorsAcceptableCAs: a client certificate
// also has to be issued by one of the CAs the server lists in its certificate
// request, so a TLS 1.3 server that supports ML-DSA but only trusts the
// classical root gets the classical certificate.
func TestCertificateListClientSelectionHonorsAcceptableCAs(t *testing.T) {
	// Self-signed test certificates are their own issuer, so a ClientCAs pool
	// holding only the classical leaf advertises only its name; the two leaves
	// need distinct subjects for that name to tell them apart.
	pqKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	pqCert := selfSignedTLSCertForName(t, pqKey, "pq.example")
	classicalCert := newECDSACert(t)
	cert := newList(t, newStaticCertificate(t, "pq", pqCert), newStaticCertificate(t, "classical", classicalCert))
	serverCert := newECDSACert(t)

	classicalOnly := x509.NewCertPool()
	classicalOnly.AddCert(classicalCert.Leaf)
	both := x509.NewCertPool()
	both.AddCert(pqCert.Leaf)
	both.AddCert(classicalCert.Leaf)

	for _, tc := range []struct {
		name      string
		clientCAs *x509.CertPool
		want      x509.PublicKeyAlgorithm
	}{
		{"server trusts only the classical issuer", classicalOnly, x509.ECDSA},
		{"server trusts both issuers", both, x509.MLDSA},
		{"server advertises no CAs", nil, x509.MLDSA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{serverCert},
				ClientAuth:   tls.RequireAnyClientCert,
				ClientCAs:    tc.clientCAs,
				MinVersion:   tls.VersionTLS13,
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
				MinVersion:           tls.VersionTLS13,
			})
			require.NoError(t, err)
			defer conn.Close()

			state, ok := <-got
			require.True(t, ok, "server handshake must succeed")
			require.NotEmpty(t, state.PeerCertificates)
			assert.Equal(t, tc.want, state.PeerCertificates[0].PublicKeyAlgorithm)
		})
	}
}

func TestCertificateListNilInfoReturnsFirst(t *testing.T) {
	pq := newStaticCertificate(t, "pq", newMLDSACert(t))
	classical := newStaticCertificate(t, "classical", newECDSACert(t))
	cert := newList(t, pq, classical)

	got, err := cert.GetCertificate(nil)
	require.NoError(t, err)
	assert.Equal(t, x509.MLDSA, got.Leaf.PublicKeyAlgorithm)

	got, err = cert.GetClientCertificate(nil)
	require.NoError(t, err)
	assert.Equal(t, x509.MLDSA, got.Leaf.PublicKeyAlgorithm)

	assert.Equal(t, "pq, classical", cert.GetIdentifier())
}

// TestCertificateListNoneSupportedReturnsFirst: when the peer can use none of
// the certificates, the first is handed back so crypto/tls reports the real
// incompatibility instead of ghostunnel guessing.
func TestCertificateListNoneSupportedReturnsFirst(t *testing.T) {
	first := newStaticCertificate(t, "first", newMLDSACert(t))
	second := newStaticCertificate(t, "second", newMLDSACert(t))
	cert := newList(t, first, second)

	// A TLS 1.2 request cannot carry ML-DSA signatures.
	info := &tls.CertificateRequestInfo{
		Version:          tls.VersionTLS12,
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
	}
	got, err := cert.GetClientCertificate(info)
	require.NoError(t, err)
	assert.Same(t, first.cachedCertificate.Load(), got)
}

// TestCertificateListEmptyMemberIsNeverServed: a member that holds no
// certificate (e.g. a bare trust bundle) is skipped.
func TestCertificateListEmptyMemberIsNeverServed(t *testing.T) {
	pq := newStaticCertificate(t, "pq", newMLDSACert(t))
	empty := &staticCertificate{id: "empty"}
	empty.cachedCertificate.Store(new(tls.Certificate))
	cert := newList(t, pq, empty)

	info := &tls.CertificateRequestInfo{
		Version:          tls.VersionTLS12,
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
	}
	got, err := cert.GetClientCertificate(info)
	require.NoError(t, err)
	assert.Equal(t, x509.MLDSA, got.Leaf.PublicKeyAlgorithm)
}

func TestCertificateListRequiresMembers(t *testing.T) {
	_, err := CertificateList("", nil)
	require.Error(t, err)
}

func TestCertificateListReload(t *testing.T) {
	first := newStaticCertificate(t, "first", newMLDSACert(t))
	second := newStaticCertificate(t, "second", newECDSACert(t))
	cert := newList(t, first, second)

	require.NoError(t, cert.Reload())
	assert.EqualValues(t, 1, first.reloads.Load())
	assert.EqualValues(t, 1, second.reloads.Load())

	// A failing member does not stop the others from reloading, and the
	// error names the position that failed (only when there are several).
	single := newList(t, newStaticCertificate(t, "only", newECDSACert(t)))
	single.(*certificateList).certs[0].(*staticCertificate).reloadErr = errors.New("alone on fire")
	assert.EqualError(t, single.Reload(), "alone on fire")

	first.reloadErr = errors.New("disk on fire")
	err := cert.Reload()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reloading certificate 1 of 2: disk on fire")
	assert.EqualValues(t, 2, second.reloads.Load())

	// Both failing: both errors are reported, on one line, and both remain
	// reachable through errors.Is.
	second.reloadErr = errors.New("also on fire")
	err = cert.Reload()
	require.Error(t, err)
	assert.Equal(t, "reloading certificate 1 of 2: disk on fire; reloading certificate 2 of 2: also on fire", err.Error())
	assert.ErrorIs(t, err, first.reloadErr)
	assert.ErrorIs(t, err, second.reloadErr)
	assert.NotContains(t, err.Error(), "\n")
}

// TestCertificateListReloadPartialFailureLogsLoaded: when some identities
// rotate and one fails, the caller reports the error instead of its usual
// "loaded certificate" line, so the list itself names the ones that did load.
func TestCertificateListReloadPartialFailureLogsLoaded(t *testing.T) {
	first := newStaticCertificate(t, "first", newMLDSACert(t))
	second := newStaticCertificate(t, "second", newECDSACert(t))
	var buf bytes.Buffer
	cert, err := CertificateList("", log.New(&buf, "", 0), first, second)
	require.NoError(t, err)

	require.NoError(t, cert.Reload())
	assert.Empty(t, buf.String(), "a fully successful reload is logged by the caller, not the list")

	first.reloadErr = errors.New("disk on fire")
	require.Error(t, cert.Reload())
	assert.Equal(t, "loaded certificate: second\n", buf.String())
}

// TestCertificateListReloadBrokenTrustStore: a CA bundle that no longer loads
// stops the reload before any identity rotates, so a bad --cacert leaves the
// whole configuration as it was, as with a single identity.
func TestCertificateListReloadBrokenTrustStore(t *testing.T) {
	pqCert, classicalCert := newMLDSACert(t), newECDSACert(t)
	first := newStaticCertificate(t, "first", pqCert)
	second := newStaticCertificate(t, "second", classicalCert)
	caPath := writeListCABundle(t, pqCert, classicalCert)
	cert, err := CertificateList(caPath, nil, first, second)
	require.NoError(t, err)
	require.NoError(t, cert.Reload())
	assert.EqualValues(t, 1, first.reloads.Load())

	require.NoError(t, os.WriteFile(caPath, []byte("not a certificate"), 0o600))
	err = cert.Reload()
	require.Error(t, err)
	assert.EqualValues(t, 1, first.reloads.Load(), "identities must not rotate when the trust store fails to load")
	assert.EqualValues(t, 1, second.reloads.Load())
}

// TestCertificateListSharedTrustStore: the list loads the CA bundle once and
// serves it for all members, which carry no trust store of their own.
func TestCertificateListSharedTrustStore(t *testing.T) {
	pqCert, classicalCert := newMLDSACert(t), newECDSACert(t)
	dir := t.TempDir()
	write := func(name string, der []byte, key crypto.Signer) (string, string) {
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		require.NoError(t, err)
		certPath := filepath.Join(dir, name+".crt")
		keyPath := filepath.Join(dir, name+".key")
		require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
		require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
		return certPath, keyPath
	}
	pq, err := IdentityFromPEMFiles(write("pq", pqCert.Certificate[0], pqCert.PrivateKey.(crypto.Signer)))
	require.NoError(t, err)
	classical, err := IdentityFromPEMFiles(write("classical", classicalCert.Certificate[0], classicalCert.PrivateKey.(crypto.Signer)))
	require.NoError(t, err)
	assert.Nil(t, pq.GetTrustStore(), "identities carry no trust store")
	assert.Nil(t, classical.GetTrustStore(), "identities carry no trust store")

	cert, err := CertificateList(writeListCABundle(t, pqCert, classicalCert), nil, pq, classical)
	require.NoError(t, err)
	pool := cert.GetTrustStore()
	require.NotNil(t, pool)
	assert.False(t, pool.Equal(x509.NewCertPool()), "the bundle must not be empty")

	// Reload refreshes the shared pool along with the members.
	require.NoError(t, cert.Reload())
	assert.NotSame(t, pool, cert.GetTrustStore(), "reload produces a fresh pool")

	// A missing bundle fails construction.
	_, err = CertificateList(filepath.Join(dir, "missing.pem"), nil, pq)
	require.Error(t, err)
}

// TestCertificateListThroughTLSConfigSource checks the list composes with the
// TLSConfigSource plumbing used by main: the source can serve, and a reload of
// the source reloads every member.
func TestCertificateListThroughTLSConfigSource(t *testing.T) {
	first := newStaticCertificate(t, "first", newMLDSACert(t))
	second := newStaticCertificate(t, "second", newECDSACert(t))
	source := TLSConfigSourceFromCertificate(newList(t, first, second), log.New(io.Discard, "", 0))

	assert.True(t, source.CanServe())
	require.NoError(t, source.Reload())
	assert.EqualValues(t, 1, first.reloads.Load())
	assert.EqualValues(t, 1, second.reloads.Load())

	serverConfig, err := source.GetServerConfig(&tls.Config{MinVersion: tls.VersionTLS12})
	require.NoError(t, err)
	assert.NotNil(t, serverConfig.GetServerConfig().GetCertificate)
}

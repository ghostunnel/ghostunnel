/*-
 * Copyright 2026 Ghostunnel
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

package tlsinfo

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVersion(t *testing.T) {
	assert.Equal(t, "1.3", Version(tls.VersionTLS13))
	assert.Equal(t, "1.2", Version(tls.VersionTLS12))
	assert.Equal(t, "1.1", Version(tls.VersionTLS11))
	assert.Equal(t, "1.0", Version(tls.VersionTLS10))
	assert.Equal(t, "0x0300", Version(0x0300))
}

func TestGroup(t *testing.T) {
	assert.Equal(t, None, Group(0))
	assert.Equal(t, "X25519MLKEM768", Group(tls.X25519MLKEM768))
	assert.Equal(t, "CurveP256", Group(tls.CurveP256))
	assert.Equal(t, "X25519", Group(tls.X25519))
}

func TestKeyType(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	assert.Equal(t, "RSA-2048", KeyType(&rsaKey.PublicKey))
	assert.Equal(t, "ECDSA-P256", KeyType(&p256.PublicKey))
	assert.Equal(t, "ECDSA-P384", KeyType(&p384.PublicKey))
	assert.Equal(t, "ECDSA", KeyType(&ecdsa.PublicKey{}))
	assert.Equal(t, "Ed25519", KeyType(edPub))
	assert.Equal(t, "ML-DSA-65", KeyType(mldsaKey.PublicKey()))
	assert.Equal(t, Unknown, KeyType(nil))
	assert.Equal(t, Unknown, KeyType("not a key"))
}

func TestOffered(t *testing.T) {
	hello := &tls.ClientHelloInfo{
		SupportedVersions: []uint16{0x2a2a, tls.VersionTLS13, tls.VersionTLS12},
		SupportedCurves:   []tls.CurveID{0x8a8a, tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	}
	assert.Equal(t, "versions=1.3,1.2 groups=X25519MLKEM768,X25519,CurveP256", Offered(hello))

	assert.Equal(t, "versions=none groups=none", Offered(&tls.ClientHelloInfo{}))

	long := &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS12}}
	for i := range maxOffered + 4 {
		long.SupportedCurves = append(long.SupportedCurves, tls.X25519)
		_ = i
	}
	got := Offered(long)
	assert.Contains(t, got, ",...")
	assert.Len(t, got, len("versions=1.2 groups=")+maxOffered*len("X25519,")+len("..."))
}

func TestIsGREASE(t *testing.T) {
	for _, v := range []uint16{0x0a0a, 0x1a1a, 0xfafa} {
		assert.True(t, isGREASE(v), "%#04x", v)
	}
	for _, v := range []uint16{0x0a1a, 0x001d, 0x11ec} {
		assert.False(t, isGREASE(v), "%#04x", v)
	}
}

func TestConnectionString(t *testing.T) {
	c := Connection{Version: "1.3", Group: "X25519MLKEM768", PeerKey: "ML-DSA-65"}
	assert.Equal(t, "tls=1.3 group=X25519MLKEM768 peer-key=ML-DSA-65", c.String())
}

func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// handshake runs one client/server handshake over loopback and returns the
// server's view of it.
func handshake(t *testing.T, server, client *tls.Config) tls.ConnectionState {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", server)
	require.NoError(t, err)
	defer ln.Close()

	type result struct {
		state tls.ConnectionState
		err   error
	}
	results := make(chan result, 1)
	done := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			results <- result{err: err}
			return
		}
		defer c.Close()
		s := c.(*tls.Conn)
		if err := s.Handshake(); err != nil {
			results <- result{err: err}
			return
		}
		// The byte lets the client finish reading TLS 1.3 session tickets.
		_, err = s.Write([]byte{0})
		results <- result{state: s.ConnectionState(), err: err}
		<-done
	}()
	defer close(done)

	c, err := tls.Dial("tcp", ln.Addr().String(), client)
	require.NoError(t, err)
	defer c.Close()
	_, err = c.Read(make([]byte, 1))
	require.NoError(t, err)

	r := <-results
	require.NoError(t, r.err)
	return r.state
}

// TestFromStateResumed pins what crypto/tls reports on a resumed connection:
// the group (restored from the session in TLS 1.2, negotiated afresh in TLS
// 1.3) and the peer certificates are both available, so resumed connections
// can be counted like full ones.
func TestFromStateResumed(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(Version(version), func(t *testing.T) {
			serverCert, pool := testCert(t)
			clientCert, _ := testCert(t)

			server := &tls.Config{
				Certificates: []tls.Certificate{serverCert},
				ClientAuth:   tls.RequireAndVerifyClientCert,
				ClientCAs:    x509.NewCertPool(),
				MaxVersion:   version,
			}
			server.ClientCAs.AddCert(clientCert.Leaf)
			client := &tls.Config{
				RootCAs:            pool,
				ServerName:         "localhost",
				Certificates:       []tls.Certificate{clientCert},
				ClientSessionCache: tls.NewLRUClientSessionCache(1),
				CurvePreferences:   []tls.CurveID{tls.CurveP256},
				MaxVersion:         version,
			}

			full := handshake(t, server, client)
			require.False(t, full.DidResume)
			resumed := handshake(t, server, client)
			require.True(t, resumed.DidResume, "second handshake must resume")

			want := Connection{Version: Version(version), Group: "CurveP256", PeerKey: "ECDSA-P256"}
			assert.Equal(t, want, FromState(&full))
			assert.Equal(t, want, FromState(&resumed))
		})
	}
}

func TestFromStateNoPeerCert(t *testing.T) {
	state := tls.ConnectionState{Version: tls.VersionTLS12}
	assert.Equal(t, Connection{Version: "1.2", Group: None, PeerKey: None}, FromState(&state))
}

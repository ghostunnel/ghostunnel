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

package certloader

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type staticServerConfig struct{ config atomic.Pointer[tls.Config] }

func (s *staticServerConfig) GetServerConfig() *tls.Config { return s.config.Load() }

func helloTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// serveOne accepts one connection on a listener serving r's configs, runs the
// handshake and returns the server-side conn and the handshake error.
func serveOne(t *testing.T, r *ClientHelloRecorder, client *tls.Config) (*tls.Conn, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	listener := NewListener(ln, r)

	go func() {
		c, err := tls.Dial("tcp", ln.Addr().String(), client)
		if err == nil {
			c.Close()
		}
	}()

	c, err := listener.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { c.Close() })
	conn := c.(*tls.Conn)
	return conn, conn.Handshake()
}

// A failed handshake leaves a record of what the client offered, and Take
// returns it once.
func TestClientHelloRecorderFailedHandshake(t *testing.T) {
	inner := &staticServerConfig{}
	inner.config.Store(&tls.Config{
		Certificates: []tls.Certificate{helloTestCert(t)},
		MinVersion:   tls.VersionTLS13,
	})
	r := RecordClientHellos(inner)

	conn, err := serveOne(t, r, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // the handshake is meant to fail.
		MaxVersion:         tls.VersionTLS12,
		CurvePreferences:   []tls.CurveID{tls.CurveP256, tls.X25519},
	})
	require.Error(t, err)

	assert.Equal(t, "versions=1.2 groups=X25519,CurveP256", r.Take(conn))
	assert.Empty(t, r.Take(conn), "Take must forget the entry")
}

// The recorder keys on the conn the tls.Conn wraps, so Take accepts either.
func TestClientHelloRecorderTakeNetConn(t *testing.T) {
	inner := &staticServerConfig{}
	inner.config.Store(&tls.Config{Certificates: []tls.Certificate{helloTestCert(t)}})
	r := RecordClientHellos(inner)

	conn, err := serveOne(t, r, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // test against a self-signed server.
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
	})
	require.NoError(t, err)
	assert.Equal(t, "versions=1.3,1.2 groups=X25519MLKEM768", r.Take(conn.NetConn()))
	assert.Empty(t, r.Take(conn))
}

// An existing GetConfigForClient hook (the ACME challenge hook) still runs and
// its config is used.
func TestClientHelloRecorderChainsHook(t *testing.T) {
	cert := helloTestCert(t)
	var hookCalls atomic.Int32
	base := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		hookCalls.Add(1)
		// Relax the minimum version so the TLS 1.2 client below gets in.
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
	}
	inner := &staticServerConfig{}
	inner.config.Store(base)
	r := RecordClientHellos(inner)

	conn, err := serveOne(t, r, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // test against a self-signed server.
		MaxVersion:         tls.VersionTLS12,
	})
	require.NoError(t, err, "the inner hook's config must be used")
	assert.EqualValues(t, 1, hookCalls.Load())
	assert.NotEmpty(t, r.Take(conn), "the offer must be recorded before the inner hook runs")
}

// The wrapper returns the same config until the inner config changes, so it
// can sit under BindSessionsToGeneration without defeating its cache.
func TestClientHelloRecorderConfigStable(t *testing.T) {
	inner := &staticServerConfig{}
	inner.config.Store(&tls.Config{})
	r := RecordClientHellos(inner)

	first := r.GetServerConfig()
	require.Same(t, first, r.GetServerConfig())
	assert.NotSame(t, inner.GetServerConfig(), first, "the inner config must not be mutated")
	assert.Nil(t, inner.GetServerConfig().GetConfigForClient)

	inner.config.Store(&tls.Config{})
	second := r.GetServerConfig()
	assert.NotSame(t, first, second, "a new inner config must be picked up")
	assert.Same(t, second, r.GetServerConfig())
}

func TestClientHelloRecorderTakeUnknown(t *testing.T) {
	r := RecordClientHellos(&staticServerConfig{})
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	assert.Empty(t, r.Take(a))
}

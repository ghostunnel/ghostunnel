/*-
 * Copyright 2015 Square Inc.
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

package proxy

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/ghostunnel/ghostunnel/metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNilMetricsAreNoOps verifies that the no-op metrics handles record
// nothing. This is what makes skipping collection (when no sink is configured)
// free on the connection hot path: updates land on no-op handles. The connection
// handler records its lifetime with UpdateSince rather than wrapping work in the
// timer, so all that matters here is that updates are observably no-ops.
func TestNilMetricsAreNoOps(t *testing.T) {
	m := metrics.NilMetrics()

	counters := []metrics.Counter{
		m.OpenCounter, m.ConnTimeoutCounter, m.TotalCounter, m.SuccessCounter,
		m.ErrorCounter, m.HandshakeTimeoutCounter,
	}
	for _, c := range counters {
		// Exercising a no-op handle must not panic and must not record anywhere.
		c.Inc(1)
		c.Dec(1)
	}

	timers := []metrics.Timer{m.HandshakeTimer, m.ConnTimer}
	for _, tm := range timers {
		tm.UpdateSince(time.Now())
	}
}

// TestLiveMetricsRegisterCanonicalNames verifies that LiveMetrics registers
// every metric under its canonical, externally-visible name on the supplied
// registry, and that recording through a handle is observable under that name.
// The names are part of Ghostunnel's exported surface, so this guards against
// an accidental rename.
func TestLiveMetricsRegisterCanonicalNames(t *testing.T) {
	registry := metrics.NewRegistry("ghostunnel")
	m := metrics.LiveMetrics(registry)

	// Every counter must be readable by its canonical name.
	for _, name := range []string{
		"conn.open", "conn.timeout", "accept.total", "accept.success",
		"accept.error", "accept.timeout",
	} {
		_, ok := registry.SingleValue(name)
		assert.True(t, ok, "counter %q must be registered", name)
	}
	for _, name := range []string{"conn.handshake", "conn.lifetime"} {
		_, ok := registry.TimerCount(name)
		assert.True(t, ok, "timer %q must be registered", name)
	}

	// Live handles actually record.
	m.TotalCounter.Inc(1)
	v, ok := registry.SingleValue("accept.total")
	assert.True(t, ok)
	assert.Equal(t, int64(1), v, "live counter must record")

	// Labeled counters render under <metric>.<label value>.
	m.KeyExchangeCounter.Inc("X25519MLKEM768")
	m.PeerKeyAlgorithmCounter.Inc("ML-DSA-65")
	v, ok = registry.SingleValue("conn.key_exchange.X25519MLKEM768")
	assert.True(t, ok, "conn.key_exchange must be registered")
	assert.Equal(t, int64(1), v)
	v, ok = registry.SingleValue("conn.peer_key_algorithm.ML-DSA-65")
	assert.True(t, ok, "conn.peer_key_algorithm must be registered")
	assert.Equal(t, int64(1), v)
	m.LocalKeyAlgorithmCounter.Inc("ML-DSA-87")
	v, ok = registry.SingleValue("conn.local_key_algorithm.ML-DSA-87")
	assert.True(t, ok, "conn.local_key_algorithm must be registered")
	assert.Equal(t, int64(1), v)
}

// TestHandshakeMetricsRecorded proves that a proxied TLS connection is counted
// under the key exchange it negotiated and the peer key algorithm it
// authenticated with, in both directions of use: a TLS client in server mode
// (counted once the backend is dialed) and a plain client whose backend is TLS
// in client mode.
func TestHandshakeMetricsRecorded(t *testing.T) {
	tlsCert, _ := selfSignedCert(t)
	clientCert, _ := selfSignedCert(t)

	t.Run("server mode", func(t *testing.T) {
		registry := metrics.NewRegistry("ghostunnel")
		m := metrics.LiveMetrics(registry)

		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		incoming := tls.NewListener(tcpLn, &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			ClientAuth:   tls.RequireAnyClientCert,
			MinVersion:   tls.VersionTLS12,
		})
		target, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer target.Close()
		dialer := func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", target.Addr().String())
		}
		p := New(incoming, Timeouts{Connect: 5 * time.Second, Close: 5 * time.Second, MaxLifetime: 5 * time.Second}, 1, dialer, &testLogger{}, LogEverything, ProxyProtocolOff, m)
		go p.Accept()
		defer p.Shutdown()

		src, err := tls.Dial("tcp", incoming.Addr().String(), &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test certificate.
			Certificates:       []tls.Certificate{clientCert},
			MinVersion:         tls.VersionTLS12,
		})
		require.NoError(t, err)
		dst, err := target.Accept()
		require.NoError(t, err)
		_, _ = src.Write([]byte("A"))
		buf := make([]byte, 1)
		_, err = io.ReadFull(dst, buf)
		require.NoError(t, err)

		v, ok := registry.SingleValue("conn.key_exchange.X25519MLKEM768")
		assert.True(t, ok, "two Go peers negotiate the hybrid PQ key exchange by default")
		assert.Equal(t, int64(1), v)
		v, ok = registry.SingleValue("conn.peer_key_algorithm.ECDSA")
		assert.True(t, ok, "the client certificate is ECDSA")
		assert.Equal(t, int64(1), v)
		v, ok = registry.SingleValue("conn.local_key_algorithm.ECDSA")
		assert.True(t, ok, "the server certificate is ECDSA")
		assert.Equal(t, int64(1), v)

		src.Close()
		dst.Close()
	})

	t.Run("client mode", func(t *testing.T) {
		registry := metrics.NewRegistry("ghostunnel")
		m := metrics.LiveMetrics(registry)

		incoming, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		tcpTarget, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		target := tls.NewListener(tcpTarget, &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			MinVersion:   tls.VersionTLS12,
		})
		defer target.Close()
		dialer := func(ctx context.Context) (net.Conn, error) {
			d := tls.Dialer{Config: &tls.Config{
				InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test certificate.
				MinVersion:         tls.VersionTLS12,
			}}
			return d.DialContext(ctx, "tcp", target.Addr().String())
		}
		p := New(incoming, Timeouts{Connect: 5 * time.Second, Close: 5 * time.Second, MaxLifetime: 5 * time.Second}, 1, dialer, &testLogger{}, LogEverything, ProxyProtocolOff, m)
		go p.Accept()
		defer p.Shutdown()

		src, err := net.Dial("tcp", incoming.Addr().String())
		require.NoError(t, err)
		dst, err := target.Accept()
		require.NoError(t, err)
		_, _ = src.Write([]byte("A"))
		buf := make([]byte, 1)
		_, err = io.ReadFull(dst, buf)
		require.NoError(t, err)

		v, ok := registry.SingleValue("conn.key_exchange.X25519MLKEM768")
		assert.True(t, ok)
		assert.Equal(t, int64(1), v)
		v, ok = registry.SingleValue("conn.peer_key_algorithm.ECDSA")
		assert.True(t, ok, "the server certificate is ECDSA")
		assert.Equal(t, int64(1), v)
		v, ok = registry.SingleValue("conn.local_key_algorithm.none")
		assert.True(t, ok, "the client presents no certificate")
		assert.Equal(t, int64(1), v)

		src.Close()
		dst.Close()
	})
}

// TestNewMetricsWiring pins the injection seam New relies on: passing nil keeps
// the historical default-registry behavior, while NilMetrics yields a proxy
// whose hot-path handles never touch a registry. This is the proxy-side guard
// against silently re-enabling collection.
func TestNewMetricsWiring(t *testing.T) {
	p := proxyForTest(&failingListener{}, nil)
	assert.Same(t, defaultMetrics, p.metrics, "nil handle must fall back to the default metrics")

	nilHandles := metrics.NilMetrics()
	nilP := New(&failingListener{}, Timeouts{Connect: time.Second, Close: time.Second, MaxLifetime: time.Second}, 1, nil, &testLogger{}, 0, ProxyProtocolOff, nilHandles)
	assert.Same(t, nilHandles, nilP.metrics, "NilMetrics handles must be used verbatim")
}

// TestNilMetricsProxyForwardsData proves a NilMetrics proxy still forwards
// bytes end-to-end: connection handling must never depend on the metrics
// handles doing any work.
func TestNilMetricsProxyForwardsData(t *testing.T) {
	// Plain TCP listener (incoming) and backend (target).
	incoming, err := net.Listen("tcp", "127.0.0.1:0")
	assert.NoError(t, err)
	target, err := net.Listen("tcp", "127.0.0.1:0")
	assert.NoError(t, err)
	defer target.Close()

	dialer := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", target.Addr().String())
	}

	p := New(incoming, Timeouts{Connect: 5 * time.Second, Close: 5 * time.Second, MaxLifetime: 5 * time.Second}, 1, dialer, &testLogger{}, LogEverything, ProxyProtocolOff, metrics.NilMetrics())
	go p.Accept()
	defer p.Shutdown()

	src, err := net.Dial("tcp", incoming.Addr().String())
	assert.NoError(t, err)
	defer src.Close()

	dst, err := target.Accept()
	assert.NoError(t, err)
	defer dst.Close()

	_, err = src.Write([]byte("ping"))
	assert.NoError(t, err)

	_ = dst.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4)
	n, err := io.ReadFull(dst, buf)
	assert.NoError(t, err, "backend must receive forwarded data even with no-op metrics")
	assert.Equal(t, "ping", string(buf[:n]))
}

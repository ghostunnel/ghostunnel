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

package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ghostunnel/ghostunnel/metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lineRecorder is a Logger that keeps every line, for tests that wait on a
// particular log message.
type lineRecorder struct {
	mu    sync.Mutex
	lines []string
}

func (r *lineRecorder) Printf(format string, v ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, fmt.Sprintf(format, v...))
}

// waitFor returns the first line containing substr, failing the test if none
// shows up in time.
func (r *lineRecorder) waitFor(t *testing.T, substr string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		for _, l := range r.lines {
			if strings.Contains(l, substr) {
				r.mu.Unlock()
				return l
			}
		}
		r.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t.Fatalf("no log line contains %q; got %q", substr, r.lines)
	return ""
}

func testTimeouts() Timeouts {
	return Timeouts{Connect: 5 * time.Second, Close: 5 * time.Second, MaxLifetime: 5 * time.Second}
}

// TestTLSParamsServerMode checks that a server-mode connection logs and counts
// the negotiated version, group and client certificate key type.
func TestTLSParamsServerMode(t *testing.T) {
	serverCert, _ := selfSignedCert(t)
	clientCert, _ := selfSignedCert(t)

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	incoming := tls.NewListener(tcpLn, &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAnyClientCert,
	})

	target, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer target.Close()
	dialer := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", target.Addr().String())
	}

	registry := metrics.NewRegistry("ghostunnel")
	logger := &lineRecorder{}
	p := New(incoming, testTimeouts(), 1, dialer, logger, LogEverything, ProxyProtocolOff, metrics.LiveMetrics(registry))
	var taken []net.Conn
	var takenMu sync.Mutex
	p.TakeClientHello = func(c net.Conn) string {
		takenMu.Lock()
		defer takenMu.Unlock()
		taken = append(taken, c)
		return "unused"
	}
	go p.Accept()
	defer p.Shutdown()

	src, err := tls.Dial("tcp", incoming.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // test against a self-signed server.
		Certificates:       []tls.Certificate{clientCert},
		CurvePreferences:   []tls.CurveID{tls.X25519},
	})
	require.NoError(t, err)
	defer src.Close()
	dst, err := target.Accept()
	require.NoError(t, err)
	defer dst.Close()

	line := logger.waitFor(t, "opening pipe")
	assert.True(t, strings.HasSuffix(line, "[tls=1.3 group=X25519 peer-key=ECDSA-P256]"), "line: %q", line)

	v, ok := registry.SingleValue("conn.tls.1_3.X25519.ECDSA-P256")
	assert.True(t, ok, "conn.tls series must exist")
	assert.Equal(t, int64(1), v)

	takenMu.Lock()
	assert.Len(t, taken, 1, "TakeClientHello must be called once after a successful handshake")
	takenMu.Unlock()

	src.Close()
	dst.Close()
	line = logger.waitFor(t, "closed pipe")
	assert.Contains(t, line, "[forwarded ")
	assert.True(t, strings.HasSuffix(line, "[tls=1.3 group=X25519 peer-key=ECDSA-P256]"), "line: %q", line)
}

// TestTLSParamsClientMode checks that in client mode, where the backend is the
// TLS side, the backend's parameters are logged and counted.
func TestTLSParamsClientMode(t *testing.T) {
	backendCert, _ := selfSignedCert(t)
	backendLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{backendCert},
		MaxVersion:   tls.VersionTLS12,
	})
	require.NoError(t, err)
	defer backendLn.Close()
	backendConns := make(chan net.Conn, 1)
	go func() {
		c, err := backendLn.Accept()
		if err == nil {
			backendConns <- c
		}
	}()

	dialer := func(ctx context.Context) (net.Conn, error) {
		d := tls.Dialer{Config: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // test against a self-signed server.
			CurvePreferences:   []tls.CurveID{tls.CurveP256},
		}}
		return d.DialContext(ctx, "tcp", backendLn.Addr().String())
	}

	incoming, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	registry := metrics.NewRegistry("ghostunnel")
	logger := &lineRecorder{}
	p := New(incoming, testTimeouts(), 1, dialer, logger, LogEverything, ProxyProtocolOff, metrics.LiveMetrics(registry))
	go p.Accept()
	defer p.Shutdown()

	src, err := net.Dial("tcp", incoming.Addr().String())
	require.NoError(t, err)
	defer src.Close()

	// The backend's handshake runs when the proxy dials; a write makes the
	// server side complete it too.
	_, err = src.Write([]byte("x"))
	require.NoError(t, err)
	dst := <-backendConns
	defer dst.Close()
	_, err = io.ReadFull(dst, make([]byte, 1))
	require.NoError(t, err)

	line := logger.waitFor(t, "opening pipe")
	assert.True(t, strings.HasSuffix(line, "[tls=1.2 group=CurveP256 peer-key=ECDSA-P256]"), "line: %q", line)

	v, ok := registry.SingleValue("conn.tls.1_2.CurveP256.ECDSA-P256")
	assert.True(t, ok, "conn.tls series must exist")
	assert.Equal(t, int64(1), v)
}

// TestHandshakeErrorLogsOffer checks that what TakeClientHello reports is
// appended to the handshake error, and that the fixed log prefix is kept.
func TestHandshakeErrorLogsOffer(t *testing.T) {
	serverCert, _ := selfSignedCert(t)
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	incoming := tls.NewListener(tcpLn, &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS13,
	})

	registry := metrics.NewRegistry("ghostunnel")
	logger := &lineRecorder{}
	p := New(incoming, testTimeouts(), 1, nil, logger, LogEverything, ProxyProtocolOff, metrics.LiveMetrics(registry))
	p.TakeClientHello = func(net.Conn) string { return "versions=1.2 groups=X25519" }
	go p.Accept()
	defer p.Shutdown()

	_, err = tls.Dial("tcp", incoming.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // the handshake is meant to fail.
		MaxVersion:         tls.VersionTLS12,
	})
	require.Error(t, err)

	line := logger.waitFor(t, "error on TLS handshake")
	assert.True(t, strings.HasSuffix(line, " [offered versions=1.2 groups=X25519]"), "line: %q", line)

	// No handshake completed, so nothing is counted.
	_, ok := registry.SingleValue("conn.tls.1_2.X25519.none")
	assert.False(t, ok)
}

func TestTLSParamsStringNoTLS(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	assert.Empty(t, tlsParamsString(a, b))
}

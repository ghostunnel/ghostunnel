package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBytesWithUnit(t *testing.T) {
	cases := []struct {
		n        int64
		expected string
	}{
		{0, "0 bytes"},
		{1, "1 bytes"},
		{1 << 9, "512 bytes"},
		{1<<10 - 1, "1023 bytes"},
		{1 << 10, "1.0 KiB"},
		{1<<10 + 1<<9, "1.5 KiB"},
		{1 << 19, "512.0 KiB"},
		{1 << 20, "1.0 MiB"},
		{1<<20 + 1<<19, "1.5 MiB"},
		{1 << 29, "512.0 MiB"},
		{1 << 30, "1.0 GiB"},
		{1<<30 + 1<<29, "1.5 GiB"},
		{1 << 39, "512.0 GiB"},
		{1 << 40, "1.0 TiB"},
		{1<<40 + 1<<39, "1.5 TiB"},
		{1 << 49, "512.0 TiB"},
		{1 << 50, "1.0 PiB"},
		{1<<50 + 1<<49, "1.5 PiB"},
		{1 << 59, "512.0 PiB"},
		{1 << 60, "1.0 EiB"},
		{1<<60 + 1<<59, "1.5 EiB"},
		{math.MaxInt64, "8.0 EiB"},
	}

	for _, c := range cases {
		result := bytesWithUnit(c.n)
		if result != c.expected {
			t.Errorf("%d: got %s, wanted %s", c.n, result, c.expected)
		}
	}
}

// tlsPair establishes a loopback mTLS connection and returns the server-side
// and client-side ends, plus the plain TCP connection underneath the server end
// for comparison.
func tlsPair(t *testing.T) (server, client net.Conn) {
	t.Helper()
	return tlsPairWithClientAuth(t, tls.RequireAnyClientCert)
}

// tlsPairWithClientAuth is tlsPair with the server's client authentication
// policy chosen by the caller; the client only sends its certificate when asked.
func tlsPairWithClientAuth(t *testing.T, clientAuth tls.ClientAuthType) (server, client net.Conn) {
	t.Helper()
	serverCert, _ := selfSignedCert(t)
	clientCert, _ := selfSignedCert(t)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   clientAuth,
		MinVersion:   tls.VersionTLS12,
	})
	require.NoError(t, err)
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		if tlsConn, ok := c.(*tls.Conn); ok {
			_ = tlsConn.Handshake()
		}
		accepted <- c
	}()

	client, err = tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test certificate.
		Certificates:       []tls.Certificate{clientCert},
		MinVersion:         tls.VersionTLS12,
	})
	require.NoError(t, err)
	server = <-accepted
	require.NotNil(t, server)
	return server, client
}

func TestHandshakeString(t *testing.T) {
	server, client := tlsPair(t)
	defer server.Close()
	defer client.Close()

	plain, plainPeer := net.Pipe()
	defer plain.Close()
	defer plainPeer.Close()

	// Server mode: the accepted connection is TLS, the backend is plain.
	got := handshakeString(server, plain)
	assert.Equal(t, "[TLS 1.3, key exchange X25519MLKEM768, peer key ECDSA]", got)

	// Client mode: the accepted connection is plain, the backend is TLS. The
	// order of the arguments must not matter.
	assert.Equal(t, got, handshakeString(plain, server))

	// No TLS at all: nothing to say.
	assert.Empty(t, handshakeString(plain, plainPeer))

	// No client certificate (--disable-authentication): the peer key part is
	// still present, as "none", so the line always has the same shape.
	noAuthServer, noAuthClient := tlsPairWithClientAuth(t, tls.NoClientCert)
	defer noAuthServer.Close()
	defer noAuthClient.Close()
	assert.Equal(t, "[TLS 1.3, key exchange X25519MLKEM768, peer key none]", handshakeString(noAuthServer, plain))

	state, ok := tlsConnectionState(plain, server)
	assert.True(t, ok)
	assert.Equal(t, "X25519MLKEM768", keyExchangeName(state))
	assert.Equal(t, "ECDSA", peerKeyAlgorithmName(state))

	_, ok = tlsConnectionState(plain, plainPeer)
	assert.False(t, ok)
}

func TestKeyExchangeAndPeerKeyNames(t *testing.T) {
	assert.Equal(t, "none", keyExchangeName(tls.ConnectionState{}), "legacy RSA key exchange has no group")
	assert.Equal(t, "CurveP256", keyExchangeName(tls.ConnectionState{CurveID: tls.CurveP256}))
	assert.Equal(t, "none", peerKeyAlgorithmName(tls.ConnectionState{}), "no peer certificate")

	_, cert := selfSignedCert(t)
	state := tls.ConnectionState{Version: tls.VersionTLS12, CurveID: tls.X25519, PeerCertificates: []*x509.Certificate{cert}}
	assert.Equal(t, "ECDSA", peerKeyAlgorithmName(state))
}

// TestOpeningPipeLogCarriesHandshake checks the log line an operator sees:
// "opening pipe" ends with the negotiated parameters, "closed pipe" with the
// transfer statistics, both in the same trailing field.
func TestOpeningPipeLogCarriesHandshake(t *testing.T) {
	server, client := tlsPair(t)
	defer server.Close()
	defer client.Close()
	plain, plainPeer := net.Pipe()
	defer plain.Close()
	defer plainPeer.Close()

	var lines []string
	p := New(nil, Timeouts{Connect: time.Second, Close: time.Second}, 0, nil, &callbackLogger{callback: func(format string, v ...any) {
		lines = append(lines, fmt.Sprintf(format, v...))
	}}, LogConnections, ProxyProtocolOff, nil)

	p.logConnectionMessage("opening", server, plain, -1, -1, time.Time{})
	p.logConnectionMessage("closed", server, plain, 5, 7, time.Now().Add(-time.Second))
	require.Len(t, lines, 2)
	assert.Contains(t, lines[0], "opening pipe:")
	assert.True(t, strings.HasSuffix(lines[0], "[TLS 1.3, key exchange X25519MLKEM768, peer key ECDSA]"), lines[0])
	assert.Contains(t, lines[1], "closed pipe:")
	assert.Contains(t, lines[1], "[forwarded 5 bytes, returned 7 bytes, open")
	assert.NotContains(t, lines[1], "key exchange", "the closed line keeps the statistics only")
}

package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"
)

var byteUnits []string = []string{
	"KiB",
	"MiB",
	"GiB",
	"TiB",
	"PiB",
}

func bytesWithUnit(n int64) string {
	if n < (1 << 10) {
		return fmt.Sprintf("%d bytes", n)
	}
	for _, unit := range byteUnits {
		if n < (1 << 20) {
			return fmt.Sprintf("%1.1f %s", float32(n)/float32(1024), unit)
		}
		n = n >> 10
	}
	return fmt.Sprintf("%1.1f EiB", float32(n)/float32(1024))
}

func connStatsString(forwarded, returned int64, open time.Duration) string {
	if forwarded < 0 || returned < 0 || open == 0 {
		return ""
	}
	if open > time.Millisecond {
		open = open.Round(time.Millisecond)
	}

	return fmt.Sprintf("[forwarded %s, returned %s, open %s]", bytesWithUnit(forwarded), bytesWithUnit(returned), open.String())
}

func peerCertificatesString(conn net.Conn) string {
	if tlsConn, ok := conn.(*tls.Conn); ok {
		state := tlsConn.ConnectionState()
		if len(state.PeerCertificates) > 0 {
			return state.PeerCertificates[0].Subject.String()
		}

		return "no cert"
	}

	return "no tls"
}

// tlsConnectionState returns the connection state of whichever of the two
// ends of a proxied pair is a TLS connection. Exactly one end is TLS: the
// accepted connection in server mode, the backend in client mode.
func tlsConnectionState(a, b net.Conn) (tls.ConnectionState, bool) {
	for _, conn := range []net.Conn{a, b} {
		if tlsConn, ok := conn.(*tls.Conn); ok {
			return tlsConn.ConnectionState(), true
		}
	}
	return tls.ConnectionState{}, false
}

// keyExchangeName names the key exchange negotiated for state, as used for the
// conn.key_exchange metric label and in connection logs. crypto/tls reports a
// zero CurveID for the legacy RSA key exchange, which Ghostunnel's cipher suite
// lists never enable; "none" keeps that case visible should it ever occur.
func keyExchangeName(state tls.ConnectionState) string {
	if state.CurveID == 0 {
		return "none"
	}
	return state.CurveID.String()
}

// peerKeyAlgorithmName names the public key algorithm of the peer's leaf
// certificate (e.g. "RSA", "ECDSA", "Ed25519", "ML-DSA"), or "none" when the
// peer presented no certificate.
func peerKeyAlgorithmName(state tls.ConnectionState) string {
	if len(state.PeerCertificates) == 0 {
		return "none"
	}
	alg := state.PeerCertificates[0].PublicKeyAlgorithm
	if alg == x509.UnknownPublicKeyAlgorithm {
		// String() would print the numeric value "0". Reachable only in SPKI
		// pin mode, where a certificate with an unrecognized key type is still
		// accepted if pinned.
		return "unknown"
	}
	return alg.String()
}

// handshakeString summarizes the negotiated TLS parameters of a proxied pair
// for the "opening pipe" log line, e.g. "[TLS 1.3, key exchange
// X25519MLKEM768, peer key ML-DSA]". This is what makes a silent fallback to a
// classical key exchange or certificate visible to an operator. All three
// parts are always present ("none" when the peer sent no certificate), so the
// line has one shape to grep for. Returns the empty string if neither end is a
// TLS connection.
func handshakeString(a, b net.Conn) string {
	state, ok := tlsConnectionState(a, b)
	if !ok {
		return ""
	}
	return "[" + strings.Join([]string{
		tls.VersionName(state.Version),
		"key exchange " + keyExchangeName(state),
		"peer key " + peerKeyAlgorithmName(state),
	}, ", ") + "]"
}

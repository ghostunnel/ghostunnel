package proxy

import (
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"github.com/ghostunnel/ghostunnel/internal/tlsinfo"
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

// tlsParamsString describes the negotiated TLS parameters of the first of conns
// that is a TLS connection, e.g.
// "[tls=1.3 group=X25519MLKEM768 peer-key=ECDSA-P256]". It returns "" if none
// is.
func tlsParamsString(conns ...net.Conn) string {
	for _, conn := range conns {
		if tlsConn, ok := conn.(*tls.Conn); ok {
			state := tlsConn.ConnectionState()
			return "[" + tlsinfo.FromState(&state).String() + "]"
		}
	}
	return ""
}

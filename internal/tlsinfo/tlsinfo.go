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

// Package tlsinfo names the properties of a TLS connection that matter for a
// post-quantum migration inventory: the protocol version, the key exchange
// group and the type of the peer's certificate key. The same names are used in
// connection logs and as metric label values, so an operator can match one to
// the other.
package tlsinfo

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"strings"
)

// None names an absent property: a TLS 1.2 connection without (EC)DHE key
// exchange has no group, and a peer that sent no certificate has no key.
const None = "none"

// Unknown names a certificate key of a type this package does not recognize.
const Unknown = "unknown"

// Connection holds the names of a connection's version, key exchange group
// and peer certificate key type.
type Connection struct {
	Version string
	Group   string
	PeerKey string
}

// FromState describes a completed handshake.
func FromState(state *tls.ConnectionState) Connection {
	peerKey := None
	if len(state.PeerCertificates) > 0 {
		peerKey = KeyType(state.PeerCertificates[0].PublicKey)
	}
	return Connection{
		Version: Version(state.Version),
		Group:   Group(state.CurveID),
		PeerKey: peerKey,
	}
}

// String formats c for a log line, e.g.
// "tls=1.3 group=X25519MLKEM768 peer-key=ECDSA-P256".
func (c Connection) String() string {
	return "tls=" + c.Version + " group=" + c.Group + " peer-key=" + c.PeerKey
}

// Version names a TLS protocol version, e.g. "1.3".
func Version(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "1.3"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS10:
		return "1.0"
	}
	return fmt.Sprintf("0x%04x", v)
}

// Group names a key exchange group as crypto/tls does, e.g. "X25519MLKEM768"
// or "CurveP256". Zero, which crypto/tls reports when no (EC)DHE key exchange
// took place, is named None.
func Group(id tls.CurveID) string {
	if id == 0 {
		return None
	}
	return id.String()
}

// KeyType names the type of a certificate public key, including its size,
// curve or parameter set: "RSA-2048", "ECDSA-P256", "Ed25519" or "ML-DSA-65".
func KeyType(pub any) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		if k.Curve == nil {
			return "ECDSA"
		}
		return "ECDSA-" + strings.ReplaceAll(k.Curve.Params().Name, "-", "")
	case ed25519.PublicKey:
		return "Ed25519"
	case *mldsa.PublicKey:
		return k.Parameters().String()
	}
	return Unknown
}

// isGREASE reports whether v is a GREASE value (RFC 8701), which clients
// sprinkle into lists to keep servers tolerant of unknown entries.
func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

// maxOffered caps how many entries of a client's list Offered reports, so a
// client cannot inflate a log line by sending a long list.
const maxOffered = 16

// Offered describes the versions and key exchange groups a client offered in
// its ClientHello, e.g. "versions=1.3,1.2 groups=X25519MLKEM768,X25519".
// GREASE values are left out.
func Offered(hello *tls.ClientHelloInfo) string {
	versions := make([]string, 0, len(hello.SupportedVersions))
	for _, v := range hello.SupportedVersions {
		if !isGREASE(v) {
			versions = append(versions, Version(v))
		}
	}
	groups := make([]string, 0, len(hello.SupportedCurves))
	for _, g := range hello.SupportedCurves {
		if !isGREASE(uint16(g)) {
			groups = append(groups, Group(g))
		}
	}
	return "versions=" + list(versions) + " groups=" + list(groups)
}

func list(items []string) string {
	if len(items) == 0 {
		return None
	}
	if len(items) > maxOffered {
		return strings.Join(items[:maxOffered], ",") + ",..."
	}
	return strings.Join(items, ",")
}

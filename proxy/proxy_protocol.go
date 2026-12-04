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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"net"

	proxyproto "github.com/pires/go-proxyproto"
)

// ProxyProtocolMode controls PROXY protocol v2 header generation.
type ProxyProtocolMode int

const (
	// ProxyProtocolOff disables PROXY protocol headers.
	ProxyProtocolOff ProxyProtocolMode = iota
	// ProxyProtocolConn sends connection info (src/dst IP+port) only, no TLVs.
	ProxyProtocolConn
	// ProxyProtocolTLS sends connection info + TLS metadata (version, ALPN, SNI) without client cert details.
	ProxyProtocolTLS
	// ProxyProtocolTLSFull sends connection info + all TLVs including client certificate.
	ProxyProtocolTLSFull
)

// PROXY protocol v2 client flag constants (from spec section 2.2.5).
const (
	pp2ClientSSL      = 0x01
	pp2ClientCertConn = 0x02
	pp2ClientCertSess = 0x04
)

func transportProtocol(c net.Conn) proxyproto.AddressFamilyAndProtocol {
	switch addr := c.RemoteAddr().(type) {
	case *net.TCPAddr:
		if addr.IP.To4() != nil {
			return proxyproto.TCPv4
		}
		return proxyproto.TCPv6
	case *net.UnixAddr:
		// Unix-domain listeners are valid PROXY protocol carriers; without
		// this case, go-proxyproto's formatVersion2 rejects the *net.UnixAddr
		// SourceAddr/DestinationAddr as ErrInvalidAddress and every connection
		// fails per-connection at WriteTo time.
		return proxyproto.UnixStream
	}
	return proxyproto.UNSPEC
}

func proxyProtoHeader(c net.Conn, tlsState *tls.ConnectionState, mode ProxyProtocolMode) (*proxyproto.Header, error) {
	h := &proxyproto.Header{
		Version:           2,
		Command:           proxyproto.PROXY,
		TransportProtocol: transportProtocol(c),
		SourceAddr:        c.RemoteAddr(),
		DestinationAddr:   c.LocalAddr(),
	}

	if tlsState != nil && mode >= ProxyProtocolTLS {
		tlvs, err := buildTLVs(tlsState, mode)
		if err != nil {
			return nil, fmt.Errorf("building TLVs: %w", err)
		}
		if len(tlvs) > 0 {
			if err := h.SetTLVs(tlvs); err != nil {
				return nil, fmt.Errorf("setting TLVs: %w", err)
			}
		}
	}

	return h, nil
}

// buildTLVs constructs the top-level TLV list from TLS connection state.
func buildTLVs(state *tls.ConnectionState, mode ProxyProtocolMode) ([]proxyproto.TLV, error) {
	var tlvs []proxyproto.TLV

	// PP2_TYPE_ALPN
	if state.NegotiatedProtocol != "" {
		tlvs = append(tlvs, proxyproto.TLV{
			Type:  proxyproto.PP2_TYPE_ALPN,
			Value: []byte(state.NegotiatedProtocol),
		})
	}

	// PP2_TYPE_AUTHORITY (SNI)
	if state.ServerName != "" {
		tlvs = append(tlvs, proxyproto.TLV{
			Type:  proxyproto.PP2_TYPE_AUTHORITY,
			Value: []byte(state.ServerName),
		})
	}

	// PP2_TYPE_SSL with nested sub-TLVs
	sslTLV, err := buildSSLTLV(state, mode)
	if err != nil {
		return nil, err
	}
	tlvs = append(tlvs, sslTLV)

	return tlvs, nil
}

// opensslCipherSuiteNames maps the TLS 1.2 cipher suites crypto/tls can
// negotiate to their OpenSSL names. The PROXY protocol specification gives
// PP2_SUBTYPE_SSL_CIPHER as "the US-ASCII string name of the used cipher, for
// example ECDHE-RSA-AES128-GCM-SHA256", which is the OpenSSL spelling that
// HAProxy emits, so backends match on that form. TLS 1.3 suites have the same
// name in both namings and need no entry.
var opensslCipherSuiteNames = map[uint16]string{
	tls.TLS_RSA_WITH_RC4_128_SHA:                      "RC4-SHA",
	tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:                 "DES-CBC3-SHA",
	tls.TLS_RSA_WITH_AES_128_CBC_SHA:                  "AES128-SHA",
	tls.TLS_RSA_WITH_AES_256_CBC_SHA:                  "AES256-SHA",
	tls.TLS_RSA_WITH_AES_128_CBC_SHA256:               "AES128-SHA256",
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256:               "AES128-GCM-SHA256",
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384:               "AES256-GCM-SHA384",
	tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA:              "ECDHE-ECDSA-RC4-SHA",
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:          "ECDHE-ECDSA-AES128-SHA",
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:          "ECDHE-ECDSA-AES256-SHA",
	tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA:                "ECDHE-RSA-RC4-SHA",
	tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:           "ECDHE-RSA-DES-CBC3-SHA",
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:            "ECDHE-RSA-AES128-SHA",
	tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:            "ECDHE-RSA-AES256-SHA",
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:       "ECDHE-ECDSA-AES128-SHA256",
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256:         "ECDHE-RSA-AES128-SHA256",
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:         "ECDHE-RSA-AES128-GCM-SHA256",
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:       "ECDHE-ECDSA-AES128-GCM-SHA256",
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:         "ECDHE-RSA-AES256-GCM-SHA384",
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:       "ECDHE-ECDSA-AES256-GCM-SHA384",
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:   "ECDHE-RSA-CHACHA20-POLY1305",
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: "ECDHE-ECDSA-CHACHA20-POLY1305",
}

// opensslCipherSuiteName returns the OpenSSL name of a cipher suite for the
// PP2_SUBTYPE_SSL_CIPHER sub-TLV, falling back to crypto/tls's IANA name for
// a suite without a known OpenSSL spelling.
func opensslCipherSuiteName(id uint16) string {
	if name, ok := opensslCipherSuiteNames[id]; ok {
		return name
	}
	return tls.CipherSuiteName(id)
}

// buildSSLTLV constructs the PP2_TYPE_SSL TLV with its 5-byte sub-header
// and nested sub-TLVs containing TLS connection metadata.
func buildSSLTLV(state *tls.ConnectionState, mode ProxyProtocolMode) (proxyproto.TLV, error) {
	var subTLVs []proxyproto.TLV

	// Always include TLS version and cipher suite
	subTLVs = append(subTLVs, proxyproto.TLV{
		Type:  proxyproto.PP2_SUBTYPE_SSL_VERSION,
		Value: []byte(tls.VersionName(state.Version)),
	})
	subTLVs = append(subTLVs, proxyproto.TLV{
		Type:  proxyproto.PP2_SUBTYPE_SSL_CIPHER,
		Value: []byte(opensslCipherSuiteName(state.CipherSuite)),
	})

	// Key exchange group (e.g. X25519MLKEM768), which lets a backend tell
	// post-quantum protected connections from classical ones. Omitted for the
	// legacy RSA key exchange, which has no group.
	if state.CurveID != 0 {
		subTLVs = append(subTLVs, proxyproto.TLV{
			Type:  proxyproto.PP2_SUBTYPE_SSL_GROUP,
			Value: []byte(state.CurveID.String()),
		})
	}

	// Algorithms of the certificate Ghostunnel presented, which with several
	// configured identities shows which one this client got (e.g. ML-DSA or
	// a classical fallback). crypto/tls only reports it for full handshakes,
	// so both are omitted on resumed connections.
	if local := localCertificate(state); local != nil {
		subTLVs = append(subTLVs,
			proxyproto.TLV{
				Type:  proxyproto.PP2_SUBTYPE_SSL_SIG_ALG,
				Value: []byte(opensslSignatureAlgorithmName(local.SignatureAlgorithm)),
			},
			proxyproto.TLV{
				Type:  proxyproto.PP2_SUBTYPE_SSL_KEY_ALG,
				Value: []byte(keyAlgorithmName(local)),
			})
	}

	// Client certificate fields (only in TLSFull mode and if a cert was presented)
	if mode == ProxyProtocolTLSFull && len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]

		if cert.Subject.CommonName != "" {
			subTLVs = append(subTLVs, proxyproto.TLV{
				Type:  proxyproto.PP2_SUBTYPE_SSL_CN,
				Value: []byte(cert.Subject.CommonName),
			})
		}

		// Full DER-encoded client certificate (extension, not in HAProxy spec)
		subTLVs = append(subTLVs, proxyproto.TLV{
			Type:  proxyproto.PP2_SUBTYPE_SSL_CLIENT_CERT,
			Value: cert.Raw,
		})
	}

	// Build 5-byte sub-header: 1 byte flags + 4 bytes verify result
	var flags byte = pp2ClientSSL
	if mode == ProxyProtocolTLSFull && len(state.PeerCertificates) > 0 {
		// Set both flags: Ghostunnel doesn't distinguish connection-level vs
		// session-level (resumed) cert presentation — the cert was verified
		// on this connection either way.
		flags |= pp2ClientCertConn | pp2ClientCertSess
	}
	var header [5]byte
	header[0] = flags
	binary.BigEndian.PutUint32(header[1:5], 0) // verify=0, cert already verified by ghostunnel

	// Encode sub-TLVs and append after the 5-byte header
	subTLVBytes, err := proxyproto.JoinTLVs(subTLVs)
	if err != nil {
		return proxyproto.TLV{}, fmt.Errorf("encoding SSL sub-TLVs: %w", err)
	}

	value := make([]byte, len(header)+len(subTLVBytes))
	copy(value, header[:])
	copy(value[len(header):], subTLVBytes)

	return proxyproto.TLV{Type: proxyproto.PP2_TYPE_SSL, Value: value}, nil
}

// localCertificate parses the leaf of the certificate chain Ghostunnel
// presented on the connection, or returns nil if there was none (a resumed
// connection) or it cannot be parsed.
func localCertificate(state *tls.ConnectionState) *x509.Certificate {
	if len(state.LocalCertificate) == 0 {
		return nil
	}
	cert, err := x509.ParseCertificate(state.LocalCertificate[0])
	if err != nil {
		return nil
	}
	return cert
}

// opensslSignatureAlgorithmNames maps certificate signature algorithms to
// their OpenSSL short names. PP2_SUBTYPE_SSL_SIG_ALG is "the US-ASCII string
// name of the algorithm used to sign the certificate presented by the
// frontend"; HAProxy fills it with the OpenSSL name, so that is the form
// backends match on.
var opensslSignatureAlgorithmNames = map[x509.SignatureAlgorithm]string{
	x509.SHA1WithRSA:      "RSA-SHA1",
	x509.SHA256WithRSA:    "RSA-SHA256",
	x509.SHA384WithRSA:    "RSA-SHA384",
	x509.SHA512WithRSA:    "RSA-SHA512",
	x509.SHA256WithRSAPSS: "RSASSA-PSS",
	x509.SHA384WithRSAPSS: "RSASSA-PSS",
	x509.SHA512WithRSAPSS: "RSASSA-PSS",
	x509.ECDSAWithSHA1:    "ecdsa-with-SHA1",
	x509.ECDSAWithSHA256:  "ecdsa-with-SHA256",
	x509.ECDSAWithSHA384:  "ecdsa-with-SHA384",
	x509.ECDSAWithSHA512:  "ecdsa-with-SHA512",
	x509.PureEd25519:      "ED25519",
	x509.MLDSA44:          "ML-DSA-44",
	x509.MLDSA65:          "ML-DSA-65",
	x509.MLDSA87:          "ML-DSA-87",
}

// opensslSignatureAlgorithmName returns the OpenSSL name of a certificate
// signature algorithm, falling back to crypto/x509's name.
func opensslSignatureAlgorithmName(alg x509.SignatureAlgorithm) string {
	if name, ok := opensslSignatureAlgorithmNames[alg]; ok {
		return name
	}
	return alg.String()
}

// keyAlgorithmName names the key of a certificate for
// PP2_SUBTYPE_SSL_KEY_ALG ("the algorithm used to generate the key of the
// certificate presented by the frontend"), in HAProxy's form: the algorithm
// and its size for RSA and ECDSA ("RSA2048", "EC256"), the OpenSSL name
// otherwise ("ED25519", "ML-DSA-65").
func keyAlgorithmName(cert *x509.Certificate) string {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA%d", pub.N.BitLen())
	case *ecdsa.PublicKey:
		return fmt.Sprintf("EC%d", pub.Curve.Params().BitSize)
	case ed25519.PublicKey:
		return "ED25519"
	case *mldsa.PublicKey:
		return pub.Parameters().String()
	default:
		return cert.PublicKeyAlgorithm.String()
	}
}

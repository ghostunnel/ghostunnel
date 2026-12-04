/*-
 * Copyright 2026 Ghostunnel Contributors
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

// Package tlsinfo names the negotiated parameters of TLS connections the same
// way everywhere Ghostunnel reports them: logs, metrics, OPA input and the
// status endpoint.
package tlsinfo

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"sync/atomic"
)

// KeyAlgorithmName names the public key algorithm of cert: "RSA", "ECDSA",
// "Ed25519", or the ML-DSA parameter set ("ML-DSA-44", "ML-DSA-65" or
// "ML-DSA-87"), so that the security level of a post-quantum certificate is
// visible. Returns "unknown" for a key type crypto/x509 does not recognize,
// which is reachable only in SPKI pin mode.
func KeyAlgorithmName(cert *x509.Certificate) string {
	if pub, ok := cert.PublicKey.(*mldsa.PublicKey); ok {
		return pub.Parameters().String()
	}
	if cert.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		// String() would print the numeric value "0".
		return "unknown"
	}
	return cert.PublicKeyAlgorithm.String()
}

// KeyExchangeName names the key exchange group negotiated on a connection.
// crypto/tls reports a zero CurveID for the legacy RSA key exchange, which
// Ghostunnel's cipher suite lists never enable; "none" keeps that case visible
// should it ever occur.
func KeyExchangeName(c tls.CurveID) string {
	if c == 0 {
		return "none"
	}
	return c.String()
}

// PeerKeyAlgorithmName names the key algorithm of the peer's leaf certificate,
// or returns "none" if the peer presented no certificate.
func PeerKeyAlgorithmName(state *tls.ConnectionState) string {
	if len(state.PeerCertificates) == 0 {
		return "none"
	}
	return KeyAlgorithmName(state.PeerCertificates[0])
}

// LocalKeyAlgorithmName names the key algorithm of the certificate Ghostunnel
// presented on the connection. Returns "resumed" for a resumed session, for
// which crypto/tls does not record the certificate, "none" if no certificate
// was presented (a client without a client certificate), and "unknown" if the
// certificate cannot be parsed.
func LocalKeyAlgorithmName(state *tls.ConnectionState) string {
	if len(state.LocalCertificate) == 0 {
		if state.DidResume {
			return "resumed"
		}
		return "none"
	}
	cert := LocalCertificate(state)
	if cert == nil {
		return "unknown"
	}
	return KeyAlgorithmName(cert)
}

type parsedLeaf struct {
	der  []byte
	cert *x509.Certificate
}

// lastLocal caches the most recently parsed local leaf. Every connection
// presents the same certificate until the next reload, and crypto/tls hands
// out the very slice the certificate was loaded into, so a pointer comparison
// almost always avoids parsing it again.
var lastLocal atomic.Pointer[parsedLeaf]

// LocalCertificate parses the leaf of the certificate chain Ghostunnel
// presented on the connection, or returns nil if there was none (a resumed
// session) or it cannot be parsed.
func LocalCertificate(state *tls.ConnectionState) *x509.Certificate {
	if len(state.LocalCertificate) == 0 || len(state.LocalCertificate[0]) == 0 {
		return nil
	}
	der := state.LocalCertificate[0]
	if last := lastLocal.Load(); last != nil && len(last.der) == len(der) && &last.der[0] == &der[0] {
		return last.cert
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	lastLocal.Store(&parsedLeaf{der: der, cert: cert})
	return cert
}

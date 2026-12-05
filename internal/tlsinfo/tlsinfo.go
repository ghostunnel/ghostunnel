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
	"slices"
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

// PostQuantumKeyExchanges lists the key exchange groups that provide
// post-quantum security: the ML-KEM hybrids and pure ML-KEM. Hybrids count as
// post-quantum because their shared secret is derived from both components, so
// breaking the classical half does not help an attacker who cannot also break
// ML-KEM. This is the set --require-pq-kex restricts negotiation to.
var PostQuantumKeyExchanges = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.MLKEM1024,
}

// IsPostQuantumKeyExchange reports whether the key exchange group c is one of
// PostQuantumKeyExchanges.
func IsPostQuantumKeyExchange(c tls.CurveID) bool {
	return slices.Contains(PostQuantumKeyExchanges, c)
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

// LocalCertificate parses the leaf of the certificate chain Ghostunnel
// presented on the connection, or returns nil if there was none (a resumed
// session) or it cannot be parsed.
func LocalCertificate(state *tls.ConnectionState) *x509.Certificate {
	if len(state.LocalCertificate) == 0 {
		return nil
	}
	cert, err := x509.ParseCertificate(state.LocalCertificate[0])
	if err != nil {
		return nil
	}
	return cert
}

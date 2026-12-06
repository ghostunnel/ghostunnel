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
// way everywhere Ghostunnel reports them: logs, metrics and the
// PROXY protocol header.
package tlsinfo

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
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

// PeerKeyAlgorithmName names the key algorithm of the peer's leaf certificate,
// or returns "none" if the peer presented no certificate.
func PeerKeyAlgorithmName(state *tls.ConnectionState) string {
	if len(state.PeerCertificates) == 0 {
		return "none"
	}
	return KeyAlgorithmName(state.PeerCertificates[0])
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

/*-
 * Copyright 2025 Ghostunnel Contributors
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

package certloader

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
)

// fallbackCertificate pairs a primary Certificate with a fallback that is
// offered only to peers that cannot use the primary. It exists so that an
// operator can deploy a post-quantum (ML-DSA) certificate as the primary
// identity while still serving peers that only understand classical
// signature algorithms: Go's crypto/tls rejects a certificate the peer did
// not advertise support for, so without the fallback those handshakes would
// fail outright.
//
// Selection is driven by the peer's own announcement — the client hello's
// signature algorithms, TLS versions and (for server certificates) cipher
// suites and curves, or the server's certificate request — via
// tls.ClientHelloInfo.SupportsCertificate and
// tls.CertificateRequestInfo.SupportsCertificate. The primary is always
// preferred; the fallback is used only when the primary is unsupported and
// the fallback is supported. When neither fits, the primary is returned so
// that the handshake fails with crypto/tls's own diagnostic rather than a
// silently downgraded identity.
//
// The trust store is taken from the primary; both certificates are expected
// to share one CA bundle.
type fallbackCertificate struct {
	primary  Certificate
	fallback Certificate
}

// CertificateWithFallback wraps primary so that fallback is served to peers
// that cannot use primary. See fallbackCertificate for the selection rules.
func CertificateWithFallback(primary, fallback Certificate) Certificate {
	return &fallbackCertificate{primary: primary, fallback: fallback}
}

// Reload reloads both certificates. Both are attempted even if the first
// fails, so a broken fallback file never blocks a primary rotation (and vice
// versa); the errors are joined.
func (f *fallbackCertificate) Reload() error {
	var errs []error
	if err := f.primary.Reload(); err != nil {
		errs = append(errs, fmt.Errorf("reloading primary certificate: %w", err))
	}
	if err := f.fallback.Reload(); err != nil {
		errs = append(errs, fmt.Errorf("reloading fallback certificate: %w", err))
	}
	return errors.Join(errs...)
}

// GetIdentifier names both certificates for logging.
func (f *fallbackCertificate) GetIdentifier() string {
	return fmt.Sprintf("%s (fallback: %s)", f.primary.GetIdentifier(), f.fallback.GetIdentifier())
}

// GetCertificate selects the server certificate for a client hello. A nil
// hello (as used by CanServe-style probes) always yields the primary.
func (f *fallbackCertificate) GetCertificate(clientHello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	primary, err := f.primary.GetCertificate(clientHello)
	if err != nil {
		return nil, err
	}
	if clientHello == nil || supportsCertificate(primary, clientHello.SupportsCertificate) {
		return primary, nil
	}
	fallback, err := f.fallback.GetCertificate(clientHello)
	if err != nil {
		return nil, err
	}
	if supportsCertificate(fallback, clientHello.SupportsCertificate) {
		return fallback, nil
	}
	return primary, nil
}

// GetClientCertificate selects the client certificate for a server's
// certificate request. A nil request always yields the primary.
func (f *fallbackCertificate) GetClientCertificate(certInfo *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	primary, err := f.primary.GetClientCertificate(certInfo)
	if err != nil {
		return nil, err
	}
	if certInfo == nil || supportsCertificate(primary, certInfo.SupportsCertificate) {
		return primary, nil
	}
	fallback, err := f.fallback.GetClientCertificate(certInfo)
	if err != nil {
		return nil, err
	}
	if supportsCertificate(fallback, certInfo.SupportsCertificate) {
		return fallback, nil
	}
	return primary, nil
}

// GetTrustStore returns the primary certificate's trust store.
func (f *fallbackCertificate) GetTrustStore() *x509.CertPool {
	return f.primary.GetTrustStore()
}

// supportsCertificate reports whether the peer, as described by check (one of
// the crypto/tls SupportsCertificate methods), can use cert. A nil or empty
// certificate is never "supported": it means the source has nothing to offer.
func supportsCertificate(cert *tls.Certificate, check func(*tls.Certificate) error) bool {
	if cert == nil || len(cert.Certificate) == 0 {
		return false
	}
	return check(cert) == nil
}

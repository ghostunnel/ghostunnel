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
	"strings"
)

// certificateList serves the first of several identities that the peer can
// use, in the order given, mirroring how crypto/tls picks from
// tls.Config.Certificates: the first certificate the peer supports wins, and
// if the peer supports none, the first certificate is sent so that the
// handshake fails with crypto/tls's own diagnostic rather than a silently
// downgraded identity.
//
// Support is judged from the peer's own announcement (signature algorithms,
// TLS versions and, for a server certificate, cipher suites and curves) via
// tls.ClientHelloInfo.SupportsCertificate and
// tls.CertificateRequestInfo.SupportsCertificate. The typical use is a
// post-quantum migration, with an ML-DSA certificate first and a classical one
// after it for peers that cannot use ML-DSA yet.
//
// The identities carry no trust store of their own (see IdentityFromPEMFiles
// and IdentityFromKeystore); the list loads the CA bundle once and serves it
// for all of them.
type certificateList struct {
	certs []Certificate
	trust trustBundle
}

// CertificateList combines several identities, in order of preference, into
// one reloadable Certificate that serves whichever the peer supports, and
// loads the trust store from caBundlePath (the system pool if empty). See
// certificateList for the selection rules.
func CertificateList(caBundlePath string, certs ...Certificate) (Certificate, error) {
	if len(certs) == 0 {
		return nil, errors.New("no certificates given")
	}
	l := &certificateList{
		certs: certs,
		trust: trustBundle{caBundlePath: caBundlePath},
	}
	if err := l.trust.Reload(); err != nil {
		return nil, err
	}
	return l, nil
}

// Reload reloads every identity and the trust store. All of them are
// attempted even if one fails, so a broken file never blocks the rotation of
// the others; the errors are joined.
func (l *certificateList) Reload() error {
	var errs []error
	for i, cert := range l.certs {
		if err := cert.Reload(); err != nil {
			errs = append(errs, fmt.Errorf("reloading certificate %d of %d: %w", i+1, len(l.certs), err))
		}
	}
	if err := l.trust.Reload(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// GetIdentifier names all identities for logging, in preference order.
func (l *certificateList) GetIdentifier() string {
	ids := make([]string, 0, len(l.certs))
	for _, cert := range l.certs {
		ids = append(ids, cert.GetIdentifier())
	}
	return strings.Join(ids, ", ")
}

// GetCertificate selects the server certificate for a client hello. A nil
// hello (as used by CanServe-style probes) yields the first identity.
func (l *certificateList) GetCertificate(clientHello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	var check func(*tls.Certificate) error
	if clientHello != nil {
		check = clientHello.SupportsCertificate
	}
	return l.select_(check, func(c Certificate) (*tls.Certificate, error) {
		return c.GetCertificate(clientHello)
	})
}

// GetClientCertificate selects the client certificate for a server's
// certificate request. A nil request yields the first identity.
func (l *certificateList) GetClientCertificate(certInfo *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	var check func(*tls.Certificate) error
	if certInfo != nil {
		check = certInfo.SupportsCertificate
	}
	return l.select_(check, func(c Certificate) (*tls.Certificate, error) {
		return c.GetClientCertificate(certInfo)
	})
}

// select_ returns the first identity's certificate that passes check, or the
// first identity's certificate if none does (or check is nil). get reads the
// current tls.Certificate from an identity; its error aborts the selection.
func (l *certificateList) select_(check func(*tls.Certificate) error, get func(Certificate) (*tls.Certificate, error)) (*tls.Certificate, error) {
	var first *tls.Certificate
	for _, c := range l.certs {
		cert, err := get(c)
		if err != nil {
			return nil, err
		}
		if first == nil {
			first = cert
			if check == nil {
				return first, nil
			}
		}
		if cert != nil && len(cert.Certificate) > 0 && check(cert) == nil {
			return cert, nil
		}
	}
	return first, nil
}

// GetTrustStore returns the shared trust store.
func (l *certificateList) GetTrustStore() *x509.CertPool {
	return l.trust.GetTrustStore()
}

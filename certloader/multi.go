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
	"log"
	"strings"
)

// certificateList serves the first of several identities that the peer can
// use, in the order given: the first certificate the peer supports wins, and
// if the peer supports none, the first certificate is sent so that the
// handshake fails with crypto/tls's own diagnostic rather than a silently
// downgraded identity. On the server side this is exactly how crypto/tls picks
// from tls.Config.Certificates. On the client side crypto/tls would instead
// send no certificate at all when none is supported; the list deliberately
// sends the first one, as a single identity always did, so the server's
// rejection names the certificate rather than reporting a missing one.
//
// Support is judged from the peer's own announcement via
// tls.ClientHelloInfo.SupportsCertificate and
// tls.CertificateRequestInfo.SupportsCertificate: signature algorithms and TLS
// versions on both sides; for a server certificate also the cipher suites and
// curves, and the name the client asked for (SNI), which the certificate must
// be valid for; for a client certificate also the server's acceptable CAs
// (certificate_authorities), one of which must have issued it. The typical use
// is a post-quantum migration, with an ML-DSA certificate first and a
// classical one after it for peers that cannot use ML-DSA yet.
//
// The identities carry no trust store of their own (see IdentityFromPEMFiles
// and IdentityFromKeystore); the list loads the CA bundle once and serves it
// for all of them.
type certificateList struct {
	certs  []Certificate
	trust  trustBundle
	logger *log.Logger
}

// CertificateList combines several identities, in order of preference, into
// one reloadable Certificate that serves whichever the peer supports, and
// loads the trust store from caBundlePath (the system pool if empty). See
// certificateList for the selection rules. logger, if not nil, receives a line
// per identity that rotated when a reload of several identities partially
// fails (the caller only logs a fully successful reload).
func CertificateList(caBundlePath string, logger *log.Logger, certs ...Certificate) (Certificate, error) {
	if len(certs) == 0 {
		return nil, errors.New("no certificates given")
	}
	l := &certificateList{
		certs:  certs,
		trust:  trustBundle{caBundlePath: caBundlePath},
		logger: logger,
	}
	if err := l.trust.Reload(); err != nil {
		return nil, err
	}
	return l, nil
}

// Reload reloads the trust store and then every identity. A broken CA bundle
// stops the reload before any identity rotates, as a single identity always
// behaved; a broken identity file never blocks the rotation of the others.
// The identity errors are reported together on one line, each naming the
// identity's position when there is more than one.
func (l *certificateList) Reload() error {
	if err := l.trust.Reload(); err != nil {
		return err
	}
	var errs []error
	var loaded []string
	for i, cert := range l.certs {
		err := cert.Reload()
		if err == nil {
			loaded = append(loaded, cert.GetIdentifier())
			continue
		}
		if len(l.certs) > 1 {
			err = fmt.Errorf("reloading certificate %d of %d: %w", i+1, len(l.certs), err)
		}
		errs = append(errs, err)
	}
	if len(errs) == 0 {
		return nil
	}
	// The caller reports the error instead of the usual "loaded certificate"
	// line, so name the identities that did rotate.
	if l.logger != nil {
		for _, id := range loaded {
			l.logger.Printf("loaded certificate: %s", id)
		}
	}
	if len(errs) == 1 {
		return errs[0]
	}
	return reloadErrors(errs)
}

// reloadErrors joins several reload errors on a single line, so that the
// caller's log entry stays one line (errors.Join separates with newlines).
type reloadErrors []error

func (e reloadErrors) Error() string {
	msgs := make([]string, len(e))
	for i, err := range e {
		msgs[i] = err.Error()
	}
	return strings.Join(msgs, "; ")
}

// Unwrap exposes the joined errors to errors.Is and errors.As.
func (e reloadErrors) Unwrap() []error { return e }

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
	return l.pick(check, func(c Certificate) (*tls.Certificate, error) {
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
	return l.pick(check, func(c Certificate) (*tls.Certificate, error) {
		return c.GetClientCertificate(certInfo)
	})
}

// pick returns the first identity's certificate that passes check, or the
// first identity's certificate if none does (or check is nil). get reads the
// current tls.Certificate from an identity; its error aborts the selection.
func (l *certificateList) pick(check func(*tls.Certificate) error, get func(Certificate) (*tls.Certificate, error)) (*tls.Certificate, error) {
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

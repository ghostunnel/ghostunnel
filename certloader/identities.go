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

package certloader

import (
	"crypto/tls"
	"crypto/x509"
)

// identityReporter is implemented by the Certificates and TLSConfigSources
// that can list the leaf certificates they serve.
type identityReporter interface {
	identities() []*x509.Certificate
}

// Identities returns the leaf certificates that src, a Certificate or a
// TLSConfigSource, currently serves as Ghostunnel's own identity, in order of
// preference. It returns nil if src serves no certificate, or cannot tell:
// the ACME source, whose certificates are managed by certmagic, and the SPIFFE
// source before its first configuration was built.
func Identities(src any) []*x509.Certificate {
	if r, ok := src.(identityReporter); ok {
		return r.identities()
	}
	return nil
}

// leafOf returns the parsed leaf of cert, or nil if there is none.
func leafOf(cert *tls.Certificate) *x509.Certificate {
	if cert == nil || len(cert.Certificate) == 0 {
		return nil
	}
	if cert.Leaf != nil {
		return cert.Leaf
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil
	}
	return leaf
}

func (b *baseCertificate) identities() []*x509.Certificate {
	if leaf := leafOf(b.cachedCertificate.Load()); leaf != nil {
		return []*x509.Certificate{leaf}
	}
	return nil
}

func (l *certificateList) identities() []*x509.Certificate {
	var out []*x509.Certificate
	for _, cert := range l.certs {
		out = append(out, Identities(cert)...)
	}
	return out
}

func (c *certTLSConfigSource) identities() []*x509.Certificate {
	return Identities(c.cert)
}

func (s *spiffeTLSConfigSource) identities() []*x509.Certificate {
	source := s.lastSource.Load()
	if source == nil {
		return nil
	}
	svid, err := source.GetX509SVID()
	if err != nil || len(svid.Certificates) == 0 {
		return nil
	}
	return svid.Certificates[:1]
}

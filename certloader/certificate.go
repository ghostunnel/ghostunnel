/*-
 * Copyright 2018 Square Inc.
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
	"sync/atomic"

	"github.com/ghostunnel/ghostunnel/internal/tlsinfo"
)

// baseCertificate holds cached certificate and trust store pointers shared by
// concrete Certificate types. Embed it and implement only Reload().
type baseCertificate struct {
	cachedCertificate atomic.Pointer[tls.Certificate]
	cachedCertPool    atomic.Pointer[x509.CertPool]
}

// GetCertificate retrieves the actual underlying tls.Certificate.
func (b *baseCertificate) GetCertificate(clientHello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return b.cachedCertificate.Load(), nil
}

// GetClientCertificate retrieves the certificate for mTLS client authentication.
func (b *baseCertificate) GetClientCertificate(certInfo *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return b.cachedCertificate.Load(), nil
}

// GetTrustStore returns the most up-to-date version of the trust store / CA bundle.
func (b *baseCertificate) GetTrustStore() *x509.CertPool {
	return b.cachedCertPool.Load()
}

// GetIdentifier returns an identifier for the certificate for logging.
func (b *baseCertificate) GetIdentifier() string {
	return b.cachedCertificate.Load().Leaf.Subject.String()
}

// DescribeCertificate returns the subject and key type of cert's current
// certificate for logging, e.g. "CN=server (ECDSA-P256 key)", or "" if cert
// holds no certificate. A certificate with an empty subject, identified by its
// SANs only, is described as "<empty subject>".
func DescribeCertificate(cert Certificate) string {
	id := cert.GetIdentifier()
	c, err := cert.GetCertificate(nil)
	if err != nil || c == nil || c.Leaf == nil {
		return id
	}
	if id == "" {
		id = "<empty subject>"
	}
	return id + " (" + tlsinfo.KeyType(c.Leaf.PublicKey) + " key)"
}

// Certificate wraps a TLS certificate and supports reloading at runtime.
type Certificate interface {
	// Reload will reload the certificate and private key. Subsequent calls
	// to GetCertificate/GetClientCertificate will return the newly loaded
	// certificate, if reloading was successful. If reloading failed, the old
	// state is kept.
	Reload() error

	// GetIdentifier returns an identifier for the certificate for logging.
	GetIdentifier() string

	// GetCertificate returns the current underlying certificate.
	// Can be used for tls.Config's GetCertificate callback.
	GetCertificate(clientHello *tls.ClientHelloInfo) (*tls.Certificate, error)

	// GetClientCertificate returns the current underlying certificate.
	// Can be used for tls.Config's GetClientCertificate callback.
	GetClientCertificate(certInfo *tls.CertificateRequestInfo) (*tls.Certificate, error)

	// GetTrustStore returns the most up-to-date version of the trust store / CA bundle.
	GetTrustStore() *x509.CertPool
}

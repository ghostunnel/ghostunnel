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

package certloader

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type leafCertificate struct {
	mockCertificateWithPrivateKey
	cert *tls.Certificate
}

func (l *leafCertificate) GetIdentifier() string {
	if l.cert.Leaf == nil {
		return "no-leaf"
	}
	return l.cert.Leaf.Subject.String()
}

func (l *leafCertificate) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return l.cert, nil
}

func TestDescribeCertificate(t *testing.T) {
	cert := helloTestCert(t)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	require.NoError(t, err)
	cert.Leaf = leaf

	assert.Equal(t, "CN=localhost (ECDSA-P256 key)", DescribeCertificate(&leafCertificate{cert: &cert}))
	assert.Equal(t, "no-leaf", DescribeCertificate(&leafCertificate{cert: &tls.Certificate{}}))

	// A certificate with an empty subject still has its key type described.
	leaf.Subject = pkix.Name{}
	assert.Equal(t, "<empty subject> (ECDSA-P256 key)", DescribeCertificate(&leafCertificate{cert: &cert}))

	noCert, err := NoCertificate("")
	require.NoError(t, err)
	assert.Empty(t, DescribeCertificate(noCert))
}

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
	"log"
	"testing"

	"github.com/ghostunnel/ghostunnel/internal/testcerts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIdentities(t *testing.T) {
	pq := newStaticCertificate("pq", testcerts.SelfSigned(t, testcerts.MLDSAKey(t)))
	classicalCert := testcerts.SelfSigned(t, testcerts.ECDSAKey(t))
	classicalCert.Leaf = nil // parsed on demand
	classical := newStaticCertificate("classical", classicalCert)

	list, err := CertificateList("", pq, classical)
	require.NoError(t, err)
	source := TLSConfigSourceFromCertificate(list, log.Default())

	ids := Identities(source)
	require.Len(t, ids, 2)
	assert.Equal(t, x509.MLDSA, ids[0].PublicKeyAlgorithm, "order of preference is kept")
	assert.Equal(t, x509.ECDSA, ids[1].PublicKeyAlgorithm)

	assert.Len(t, Identities(classical), 1)

	noCert, err := NoCertificate("")
	require.NoError(t, err)
	assert.Nil(t, Identities(TLSConfigSourceFromCertificate(noCert, log.Default())), "no certificate, no identities")
	assert.Nil(t, Identities(&staticCertificate{}), "empty certificate")
	assert.Nil(t, Identities(newStaticCertificate("broken", tls.Certificate{Certificate: [][]byte{{0x30}}})), "unparseable leaf")
	assert.Nil(t, Identities(struct{}{}), "unknown sources cannot tell")
	assert.Nil(t, Identities(&spiffeTLSConfigSource{}), "SPIFFE before its first configuration")
}

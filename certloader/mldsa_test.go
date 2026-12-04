/*-
 * Copyright Ghostunnel contributors.
 * SPDX-License-Identifier: Apache-2.0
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
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The keystores in testdata/mldsa*.p12 store the private key in the format
// OpenSSL writes by default (seed and expanded key), with the same PBES2
// AES-256-CBC / PBKDF2-HMAC-SHA256 / SHA-256 MAC parameters as OpenSSL 3.
// They have an empty password and a self-signed certificate for localhost.
// See testdata/mldsa-gen in the go-pkcs12 fork for how they were generated.
func TestKeystoreMLDSA(t *testing.T) {
	for _, test := range []struct {
		name   string
		params mldsa.Parameters
		scheme tls.SignatureScheme
	}{
		{"mldsa44", mldsa.MLDSA44(), tls.MLDSA44},
		{"mldsa65", mldsa.MLDSA65(), tls.MLDSA65},
		{"mldsa87", mldsa.MLDSA87(), tls.MLDSA87},
	} {
		t.Run(test.name, func(t *testing.T) {
			cert, err := CertificateFromKeystore("testdata/"+test.name+".p12", "", "")
			require.NoError(t, err)

			tlsCert, err := cert.GetCertificate(nil)
			require.NoError(t, err)
			key, ok := tlsCert.PrivateKey.(*mldsa.PrivateKey)
			require.True(t, ok, "expected *mldsa.PrivateKey, got %T", tlsCert.PrivateKey)
			assert.Equal(t, test.params, key.PublicKey().Parameters())

			roots := x509.NewCertPool()
			roots.AddCert(tlsCert.Leaf)

			serverConn, clientConn := net.Pipe()
			defer serverConn.Close()
			defer clientConn.Close()

			server := tls.Server(serverConn, &tls.Config{
				GetCertificate: cert.GetCertificate,
				MinVersion:     tls.VersionTLS12,
			})
			client := tls.Client(clientConn, &tls.Config{
				RootCAs:    roots,
				ServerName: "localhost",
				MinVersion: tls.VersionTLS12,
			})

			serverErr := make(chan error, 1)
			go func() { serverErr <- server.Handshake() }()
			require.NoError(t, client.Handshake())
			require.NoError(t, <-serverErr)

			state := client.ConnectionState()
			assert.Equal(t, uint16(tls.VersionTLS13), state.Version)
			assert.True(t, state.PeerCertificates[0].Equal(tlsCert.Leaf))
		})
	}
}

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
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCheckKeychainKeyType(t *testing.T) {
	for alg, wantErr := range map[x509.PublicKeyAlgorithm]bool{
		x509.RSA:     false,
		x509.ECDSA:   false,
		x509.MLDSA:   true,
		x509.Ed25519: true,
	} {
		t.Run(alg.String(), func(t *testing.T) {
			err := checkKeychainKeyType(&x509.Certificate{PublicKeyAlgorithm: alg, Subject: pkix.Name{CommonName: "id"}})
			if wantErr {
				assert.ErrorContains(t, err, "keychain identities only support RSA and ECDSA keys")
				assert.ErrorContains(t, err, alg.String())
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

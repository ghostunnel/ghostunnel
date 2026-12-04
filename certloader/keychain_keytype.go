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
	"fmt"
)

// checkKeychainKeyType rejects keychain identities whose key the certstore
// signers cannot use. They sign RSA and ECDSA digests only; an ML-DSA (or
// Ed25519) identity would load fine and then fail every handshake with an
// opaque signing error, so it is refused up front instead.
func checkKeychainKeyType(leaf *x509.Certificate) error {
	switch leaf.PublicKeyAlgorithm {
	case x509.RSA, x509.ECDSA:
		return nil
	default:
		return fmt.Errorf("keychain identity %q has a %s key, but keychain identities only support RSA and ECDSA keys; use --cert/--key or --keystore for %s", leaf.Subject, leaf.PublicKeyAlgorithm, leaf.PublicKeyAlgorithm)
	}
}

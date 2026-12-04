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
	"encoding/pem"
	"slices"
	"strings"

	"github.com/ghostunnel/ghostunnel/internal/mldsakey"
)

// normalizeMLDSAPrivateKeys rewrites the private key that tls.X509KeyPair
// will use (the first block whose type ends in "PRIVATE KEY") if it is an
// ML-DSA key in the seed-and-expanded encoding, to the seed-only encoding (see
// mldsakey.Normalize). Other blocks are returned unchanged, so that a key
// Ghostunnel does not use cannot stop the file from loading.
func normalizeMLDSAPrivateKeys(blocks []*pem.Block) ([]*pem.Block, error) {
	out := slices.Clone(blocks)
	for i, block := range blocks {
		if block.Type != "PRIVATE KEY" && !strings.HasSuffix(block.Type, " PRIVATE KEY") {
			continue
		}
		if block.Type == "PRIVATE KEY" {
			der, err := mldsakey.Normalize(block.Bytes)
			if err != nil {
				return nil, err
			}
			out[i] = &pem.Block{Type: block.Type, Headers: block.Headers, Bytes: der}
		}
		break
	}
	return out, nil
}

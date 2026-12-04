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
	"bytes"
	"crypto/mldsa"
	"crypto/sha3"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
)

// ML-DSA private keys have three PKCS#8 encodings (RFC 9881): the 32-byte
// seed alone, the expanded private key alone, or a SEQUENCE carrying both.
// Go's crypto/x509 only accepts the seed alone, but OpenSSL 3.5+ writes both
// by default ("seed-priv"). normalizeMLDSAPrivateKeys rewrites the "both"
// encoding to seed-only so keys straight out of OpenSSL load without a
// conversion step. The expanded-only encoding cannot be converted (the seed
// cannot be recovered from it) and is left for crypto/x509 to reject.

// mldsaVariant describes one ML-DSA parameter set as far as PKCS#8 is concerned.
type mldsaVariant struct {
	oid    asn1.ObjectIdentifier
	params mldsa.Parameters
	// expandedKeySize is the size of the expanded private key (FIPS 204,
	// Table 2, "private key").
	expandedKeySize int
}

var mldsaVariants = []mldsaVariant{
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, mldsa.MLDSA44(), 2560},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, mldsa.MLDSA65(), 4032},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}, mldsa.MLDSA87(), 4896},
}

// pkcs8PrivateKey is the PKCS#8 PrivateKeyInfo structure (RFC 5208), with the
// optional attributes omitted, as crypto/x509 also does.
type pkcs8PrivateKey struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// mldsaSeedAndExpandedKey is the "both" alternative of the ML-DSA private key
// CHOICE: SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }.
type mldsaSeedAndExpandedKey struct {
	Seed        []byte
	ExpandedKey []byte
}

// normalizeMLDSAPrivateKeys rewrites every "PRIVATE KEY" block holding an
// ML-DSA key in the seed-and-expanded encoding to the seed-only encoding.
// Other blocks are returned unchanged.
func normalizeMLDSAPrivateKeys(blocks []*pem.Block) ([]*pem.Block, error) {
	out := make([]*pem.Block, len(blocks))
	for i, block := range blocks {
		out[i] = block
		if block.Type != "PRIVATE KEY" {
			continue
		}
		der, err := normalizeMLDSAPKCS8(block.Bytes)
		if err != nil {
			return nil, err
		}
		out[i] = &pem.Block{Type: block.Type, Headers: block.Headers, Bytes: der}
	}
	return out, nil
}

// normalizeMLDSAPKCS8 returns der unchanged unless it is an ML-DSA PKCS#8
// private key in the seed-and-expanded encoding, which it converts to the
// seed-only encoding. The seed is authoritative; the expanded key must belong
// to the same public key (its rho and tr components are checked), so that a
// file whose two halves disagree is rejected instead of silently trusted.
func normalizeMLDSAPKCS8(der []byte) ([]byte, error) {
	var info pkcs8PrivateKey
	if !unmarshalAll(der, &info) {
		// Not something we recognize; crypto/x509 reports the error.
		return der, nil
	}
	var variant *mldsaVariant
	for i := range mldsaVariants {
		if info.Algo.Algorithm.Equal(mldsaVariants[i].oid) {
			variant = &mldsaVariants[i]
			break
		}
	}
	// Only the "both" encoding (a SEQUENCE) needs rewriting.
	if variant == nil || len(info.PrivateKey) == 0 || info.PrivateKey[0] != 0x30 {
		return der, nil
	}

	var both mldsaSeedAndExpandedKey
	if !unmarshalAll(info.PrivateKey, &both) {
		return nil, fmt.Errorf("invalid %s private key: malformed seed and expanded key", variant.params)
	}
	if len(both.Seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("invalid %s private key: seed is %d bytes, expected %d", variant.params, len(both.Seed), mldsa.PrivateKeySize)
	}
	if len(both.ExpandedKey) != variant.expandedKeySize {
		return nil, fmt.Errorf("invalid %s private key: expanded key is %d bytes, expected %d", variant.params, len(both.ExpandedKey), variant.expandedKeySize)
	}

	key, err := mldsa.NewPrivateKey(variant.params, both.Seed)
	if err != nil {
		return nil, fmt.Errorf("invalid %s private key: %w", variant.params, err)
	}
	if !expandedKeyMatches(both.ExpandedKey, key.PublicKey().Bytes()) {
		return nil, fmt.Errorf("invalid %s private key: seed and expanded key do not match", variant.params)
	}

	seedOnly, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("unable to re-encode %s private key: %w", variant.params, err)
	}
	return seedOnly, nil
}

// unmarshalAll reports whether der is exactly one DER value that decodes
// into out.
func unmarshalAll(der []byte, out any) bool {
	rest, err := asn1.Unmarshal(der, out)
	return err == nil && len(rest) == 0
}

// expandedKeyMatches reports whether an expanded ML-DSA private key belongs to
// the public key pub. FIPS 204 encodes the expanded key as
// rho (32) || K (32) || tr (64) || s1 || s2 || t0, where rho is also the first
// 32 bytes of the public key and tr = SHAKE256(pub, 64). Checking both binds
// the expanded key to pub without re-implementing key expansion.
func expandedKeyMatches(expanded, pub []byte) bool {
	if len(expanded) < 128 || len(pub) < 32 {
		return false
	}
	return bytes.Equal(expanded[:32], pub[:32]) &&
		bytes.Equal(expanded[64:128], sha3.SumSHAKE256(pub, 64))
}

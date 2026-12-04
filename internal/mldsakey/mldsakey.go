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

// Package mldsakey converts ML-DSA private keys to the PKCS#8 encoding Go's
// crypto/x509 reads.
//
// ML-DSA private keys have three PKCS#8 encodings (RFC 9881): the 32-byte
// seed alone, the expanded private key alone, or a SEQUENCE carrying both.
// Go only reads the seed alone. OpenSSL 3.5 and later write both by default
// ("seed-priv"), and Java's keytool (JDK 27 and later) does when
// jdk.mldsa.pkcs8.encoding=both.
// Normalize rewrites that encoding to the seed alone, so such keys load
// without a conversion step.
package mldsakey

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha3"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

// ErrExpandedOnly is returned for an ML-DSA private key that holds only the
// expanded key. Go needs the seed, which cannot be recovered from it. This is
// the RFC 9881 expandedKey encoding, and also the raw key that Java's keytool
// wrote before JDK 27.
var ErrExpandedOnly = errors.New("only the expanded key is present, not the seed; create the key again with the seed (the default in OpenSSL and in Java's keytool from JDK 27)")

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

// Normalize returns der unchanged unless it is an ML-DSA PKCS#8 private key
// in the seed-and-expanded encoding, which it converts to the seed-only
// encoding. The seed is authoritative; the expanded key must belong to the
// same public key (its rho and tr components are checked), so that a key
// whose two halves disagree is rejected instead of silently trusted. An
// ML-DSA key that holds only the expanded key returns an error wrapping
// ErrExpandedOnly. Other ML-DSA keys are checked for the RFC 9881 rules
// (version, absent parameters) and returned unchanged. Anything else,
// including input that is not PKCS#8, is returned unchanged for crypto/x509
// to accept or reject.
func Normalize(der []byte) ([]byte, error) {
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
	if variant == nil {
		return der, nil
	}
	// PrivateKeyInfo is version 0, OneAsymmetricKey (with a public key) is
	// version 1. RFC 9881 requires the parameters to be absent.
	if info.Version != 0 && info.Version != 1 {
		return nil, fmt.Errorf("invalid %s private key: unsupported PKCS#8 version %d", variant.params, info.Version)
	}
	if len(info.Algo.Parameters.FullBytes) != 0 {
		return nil, fmt.Errorf("invalid %s private key: algorithm parameters must be absent", variant.params)
	}
	// Java's keytool before JDK 27 stored the expanded key with no ASN.1
	// wrapping. Only that encoding has exactly the expanded key's size.
	if len(info.PrivateKey) == variant.expandedKeySize {
		return nil, fmt.Errorf("invalid %s private key: %w", variant.params, ErrExpandedOnly)
	}
	if len(info.PrivateKey) == 0 {
		return der, nil
	}
	switch info.PrivateKey[0] {
	case 0x04:
		// expandedKey OCTET STRING: the seed is missing.
		var expanded []byte
		if !unmarshalAll(info.PrivateKey, &expanded) || len(expanded) != variant.expandedKeySize {
			return nil, fmt.Errorf("invalid %s private key: malformed expanded key", variant.params)
		}
		return nil, fmt.Errorf("invalid %s private key: %w", variant.params, ErrExpandedOnly)
	case 0x30:
		// both SEQUENCE: rewritten below.
	default:
		// seed [0] IMPLICIT OCTET STRING, or something crypto/x509 rejects.
		return der, nil
	}

	var both mldsaSeedAndExpandedKey
	if !unmarshalAll(info.PrivateKey, &both) {
		return nil, fmt.Errorf("invalid %s private key: malformed seed and expanded key", variant.params)
	}
	// encoding/asn1 ignores extra elements at the end of a SEQUENCE. Re-encode
	// to make sure there are none.
	if canonical, err := asn1.Marshal(both); err != nil || !bytes.Equal(canonical, info.PrivateKey) {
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

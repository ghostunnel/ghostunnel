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
// expanded key. Go needs the seed, which cannot be recovered from it.
var ErrExpandedOnly = errors.New("only the expanded key is present, not the seed; create the key again with the seed (the default in OpenSSL and in Java's keytool from JDK 27)")

var (
	oidMLDSA44 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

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
// same public key, so that a key whose two halves disagree is rejected instead
// of silently trusted. An ML-DSA key that holds only the expanded key returns
// an error wrapping ErrExpandedOnly. Anything else, including input that is
// not PKCS#8, is returned unchanged for crypto/x509 to accept or reject.
func Normalize(der []byte) ([]byte, error) {
	var info pkcs8PrivateKey
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		return der, nil //nolint:nilerr // not PKCS#8: crypto/x509 reports the error.
	}
	var params mldsa.Parameters
	switch {
	case info.Algo.Algorithm.Equal(oidMLDSA44):
		params = mldsa.MLDSA44()
	case info.Algo.Algorithm.Equal(oidMLDSA65):
		params = mldsa.MLDSA65()
	case info.Algo.Algorithm.Equal(oidMLDSA87):
		params = mldsa.MLDSA87()
	default:
		return der, nil
	}
	if len(info.PrivateKey) == 0 {
		return der, nil
	}
	switch info.PrivateKey[0] {
	case 0x04: // expandedKey OCTET STRING
		return nil, fmt.Errorf("invalid %s private key: %w", params, ErrExpandedOnly)
	case 0x30: // both SEQUENCE
	default: // seed [0] IMPLICIT OCTET STRING, or something crypto/x509 rejects
		return der, nil
	}

	var both mldsaSeedAndExpandedKey
	if _, err := asn1.Unmarshal(info.PrivateKey, &both); err != nil {
		return nil, fmt.Errorf("invalid %s private key: %w", params, err)
	}
	key, err := mldsa.NewPrivateKey(params, both.Seed)
	if err != nil {
		return nil, fmt.Errorf("invalid %s private key: %w", params, err)
	}
	if !expandedKeyMatches(both.ExpandedKey, key.PublicKey().Bytes()) {
		return nil, fmt.Errorf("invalid %s private key: seed and expanded key do not match", params)
	}
	return x509.MarshalPKCS8PrivateKey(key)
}

// expandedKeyMatches reports whether an expanded ML-DSA private key belongs to
// the public key pub. FIPS 204 encodes the expanded key as
// rho (32) || K (32) || tr (64) || s1 || s2 || t0, where rho is also the first
// 32 bytes of the public key and tr = SHAKE256(pub, 64). Checking both binds
// the expanded key to pub without re-implementing key expansion.
func expandedKeyMatches(expanded, pub []byte) bool {
	return len(expanded) >= 128 &&
		bytes.Equal(expanded[:32], pub[:32]) &&
		bytes.Equal(expanded[64:128], sha3.SumSHAKE256(pub, 64))
}

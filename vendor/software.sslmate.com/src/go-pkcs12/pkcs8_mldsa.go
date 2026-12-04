// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.27

package pkcs12

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha3"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
)

var (
	// see https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
	oidMLDSA44 = asn1.ObjectIdentifier([]int{2, 16, 840, 1, 101, 3, 4, 3, 17})
	oidMLDSA65 = asn1.ObjectIdentifier([]int{2, 16, 840, 1, 101, 3, 4, 3, 18})
	oidMLDSA87 = asn1.ObjectIdentifier([]int{2, 16, 840, 1, 101, 3, 4, 3, 19})
)

type pkcs8PrivateKeyInfo struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
	// optional attributes omitted
}

// mldsaSeedAndExpandedKey is the "both" alternative of the ML-DSA-PrivateKey
// CHOICE from the IETF LAMPS ML-DSA X.509 profile:
//
//	both SEQUENCE {
//	    seed        OCTET STRING (SIZE (32)),
//	    expandedKey OCTET STRING
//	}
type mldsaSeedAndExpandedKey struct {
	Seed        []byte
	ExpandedKey []byte
}

// mldsaParameters returns the parameter set and the size of the FIPS 204
// expanded private key encoding for the given algorithm OID.
func mldsaParameters(oid asn1.ObjectIdentifier) (params mldsa.Parameters, expandedKeySize int, ok bool) {
	switch {
	case oid.Equal(oidMLDSA44):
		return mldsa.MLDSA44(), 2560, true
	case oid.Equal(oidMLDSA65):
		return mldsa.MLDSA65(), 4032, true
	case oid.Equal(oidMLDSA87):
		return mldsa.MLDSA87(), 4896, true
	}
	return mldsa.Parameters{}, 0, false
}

// parseMLDSAPrivateKey parses a PKCS#8 ML-DSA private key in the "both"
// format, which x509.ParsePKCS8PrivateKey rejects.  ok is false if der is
// not such a key, in which case the caller should report its own error.
//
// The key is reconstructed from the seed.  The expanded key is checked for
// consistency with the seed by comparing the public seed rho and the public
// key hash tr that it embeds.
func parseMLDSAPrivateKey(der []byte) (key interface{}, ok bool, err error) {
	var info pkcs8PrivateKeyInfo
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		return nil, false, nil
	}
	params, expandedKeySize, ok := mldsaParameters(info.Algo.Algorithm)
	if !ok {
		return nil, false, nil
	}
	if len(info.PrivateKey) == 0 || info.PrivateKey[0] != 0x30 {
		// Not the "both" format: x509.ParsePKCS8PrivateKey's error stands.
		return nil, false, nil
	}

	if len(info.Algo.Parameters.FullBytes) != 0 {
		return nil, true, errors.New("pkcs12: invalid ML-DSA private key parameters")
	}
	var both mldsaSeedAndExpandedKey
	if rest, err := asn1.Unmarshal(info.PrivateKey, &both); err != nil {
		return nil, true, errors.New("pkcs12: invalid ML-DSA private key: " + err.Error())
	} else if len(rest) != 0 {
		return nil, true, errors.New("pkcs12: invalid ML-DSA private key: trailing data")
	}
	if len(both.Seed) != mldsa.PrivateKeySize {
		return nil, true, errors.New("pkcs12: invalid ML-DSA private key: wrong seed length")
	}
	if len(both.ExpandedKey) != expandedKeySize {
		return nil, true, errors.New("pkcs12: invalid ML-DSA private key: wrong expanded key length")
	}

	privateKey, err := mldsa.NewPrivateKey(params, both.Seed)
	if err != nil {
		return nil, true, errors.New("pkcs12: invalid ML-DSA private key: " + err.Error())
	}

	// FIPS 204 skEncode: rho (32 bytes) || K (32 bytes) || tr (64 bytes) || ...
	// pkEncode: rho (32 bytes) || t1, and tr = H(pk, 64).
	publicKey := privateKey.PublicKey().Bytes()
	tr := sha3.SumSHAKE256(publicKey, 64)
	if !bytes.Equal(both.ExpandedKey[:32], publicKey[:32]) || !bytes.Equal(both.ExpandedKey[64:128], tr) {
		return nil, true, errors.New("pkcs12: invalid ML-DSA private key: seed and expanded key do not match")
	}

	return privateKey, true, nil
}

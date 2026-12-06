package pkcs12

import (
	"encoding/asn1"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	oidPublicKeyMLDSA44 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidPublicKeyMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidPublicKeyMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

func isMLDSA(oid asn1.ObjectIdentifier) bool {
	return oid.Equal(oidPublicKeyMLDSA44) || oid.Equal(oidPublicKeyMLDSA65) || oid.Equal(oidPublicKeyMLDSA87)
}

// mldsaBothToSeedOnly takes a DER-encoded PKCS#8 ML-DSA private key whose inner
// private key uses the "both" format of RFC 9881,
//
//	both SEQUENCE {
//	    seed        OCTET STRING (SIZE (32)),
//	    expandedKey OCTET STRING
//	}
//
// and returns the DER-encoded PKCS#8 structure for the same key in the
// seed-only format (seed [0] IMPLICIT OCTET STRING). The version, algorithm
// identifier and any trailing PKCS#8 fields (attributes, public key) are
// carried over unchanged.
//
// Consistency of seed and expandedKey is not checked.
//
// It returns nil if der is not an ML-DSA private key in the "both" format,
// or on any other error.
func mldsaBothToSeedOnly(der []byte) []byte {
	input := cryptobyte.String(der)

	var pkcs8, algID, privateKey cryptobyte.String
	var version int
	var oid asn1.ObjectIdentifier
	if !input.ReadASN1(&pkcs8, cbasn1.SEQUENCE) || !input.Empty() ||
		!pkcs8.ReadASN1Integer(&version) ||
		!pkcs8.ReadASN1(&algID, cbasn1.SEQUENCE) ||
		!algID.ReadASN1ObjectIdentifier(&oid) || !algID.Empty() ||
		!pkcs8.ReadASN1(&privateKey, cbasn1.OCTET_STRING) {
		return nil
	}
	// Whatever is left in pkcs8 is copied verbatim.

	if !isMLDSA(oid) {
		return nil
	}

	var both, seed, expandedKey cryptobyte.String
	if !privateKey.ReadASN1(&both, cbasn1.SEQUENCE) || !privateKey.Empty() ||
		!both.ReadASN1(&seed, cbasn1.OCTET_STRING) ||
		!both.ReadASN1(&expandedKey, cbasn1.OCTET_STRING) || !both.Empty() ||
		len(seed) != 32 {
		return nil
	}

	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1Int64(int64(version))
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(oid)
		})
		b.AddASN1(cbasn1.OCTET_STRING, func(b *cryptobyte.Builder) {
			// seed [0] IMPLICIT OCTET STRING
			b.AddASN1(cbasn1.Tag(0).ContextSpecific(), func(b *cryptobyte.Builder) {
				b.AddBytes(seed)
			})
		})
		b.AddBytes(pkcs8)
	})
	out, err := b.Bytes()
	if err != nil {
		return nil
	}
	return out
}

// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package pkcs12

import "crypto/x509"

// parsePKCS8PrivateKey parses an unencrypted PKCS#8 private key.  It accepts
// everything that x509.ParsePKCS8PrivateKey does, plus ML-DSA private keys
// in the "both" (seed and expanded key) format, which is what OpenSSL writes
// by default.
func parsePKCS8PrivateKey(der []byte) (interface{}, error) {
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err == nil {
		return key, nil
	}
	if key, ok, mldsaErr := parseMLDSAPrivateKey(der); ok {
		return key, mldsaErr
	}
	return nil, err
}

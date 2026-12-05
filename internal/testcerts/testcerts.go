/*-
 * Copyright 2025 Ghostunnel Contributors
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

// Package testcerts issues throwaway certificates for unit tests.
package testcerts

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// ECDSAKey returns a new P-256 key.
func ECDSAKey(tb testing.TB) *ecdsa.PrivateKey {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(tb, err)
	return key
}

// MLDSAKey returns a new ML-DSA-65 key.
func MLDSAKey(tb testing.TB) *mldsa.PrivateKey {
	tb.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(tb, err)
	return key
}

// SelfSigned returns a self-signed certificate for key. It is a CA and is
// also valid as a server and client certificate for 127.0.0.1 and dnsNames
// (localhost if none are given), so it can serve as a trust anchor, a leaf,
// or both at once.
func SelfSigned(tb testing.TB, key crypto.Signer, dnsNames ...string) tls.Certificate {
	tb.Helper()
	if len(dnsNames) == 0 {
		dnsNames = []string{"localhost"}
	}
	tmpl := template(dnsNames[0], dnsNames)
	tmpl.KeyUsage |= x509.KeyUsageCertSign
	tmpl.BasicConstraintsValid = true
	tmpl.IsCA = true
	return create(tb, tmpl, tmpl, key, key)
}

// Issue returns a server and client certificate for key with CN and OU cn,
// valid for localhost and 127.0.0.1, signed by ca.
func Issue(tb testing.TB, ca tls.Certificate, key crypto.Signer, cn string) tls.Certificate {
	tb.Helper()
	signer, ok := ca.PrivateKey.(crypto.Signer)
	require.True(tb, ok, "CA key must be a crypto.Signer")
	cert := create(tb, template(cn, []string{"localhost"}), ca.Leaf, key, signer)
	cert.Certificate = append(cert.Certificate, ca.Certificate...)
	return cert
}

// PEM returns the leaf certificates of certs as a PEM bundle.
func PEM(certs ...tls.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]})...)
	}
	return out
}

func template(cn string, dnsNames []string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn, OrganizationalUnit: []string{cn}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
}

func create(tb testing.TB, tmpl, parent *x509.Certificate, key, signer crypto.Signer) tls.Certificate {
	tb.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	require.NoError(tb, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(tb, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

/*-
 * Copyright Ghostunnel contributors.
 * SPDX-License-Identifier: Apache-2.0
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

// Command mkkeystore packs a PEM certificate chain and private key into a
// keystore, for the integration tests. It exists because the tools the tests
// otherwise use cannot always write ML-DSA keys into the formats Ghostunnel
// reads: "openssl pkcs12 -export" needs OpenSSL 3.5 or later, the Python
// cryptography package cannot write them to PKCS#12 at all, and only JDK 27
// or later can put them in a JCEKS keystore that Ghostunnel accepts.
//
// Usage:
//
//	mkkeystore -format pkcs12|jceks -cert chain.pem -key key.pem -password pw -out out.p12
//	mkkeystore -format cert -key key.pem -ca root.crt -cakey root.key -name server -out server.crt
//
// The chain file holds the leaf first, then any intermediates and roots to
// include. For PKCS#12, an ML-DSA key is always stored seed-only. For JCEKS,
// the private key is stored with the PKCS#8 encoding it has in the key file,
// so an OpenSSL "seed-priv" key gives the same keystore as keytool with
// -J-Djdk.mldsa.pkcs8.encoding=both.
//
// The cert format issues a leaf certificate for an existing key, signed by
// the given CA, with the same names the Python harness uses (CN and OU set
// to -name, SANs for localhost). The Python tools cannot read ML-DSA keys in
// OpenSSL's "seed-priv" encoding, so this is how the tests get a certificate
// for one without the openssl CLI 3.5+.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"

	"github.com/ghostunnel/ghostunnel/certloader/jceks/jcekstest"
	"github.com/ghostunnel/ghostunnel/internal/mldsakey"
	"software.sslmate.com/src/go-pkcs12"
)

func main() {
	format := flag.String("format", "", "keystore format: pkcs12 or jceks")
	certPath := flag.String("cert", "", "PEM certificate chain, leaf first")
	keyPath := flag.String("key", "", "PEM PKCS#8 private key")
	password := flag.String("password", "", "keystore password")
	alias := flag.String("alias", "ghostunnel", "JCEKS alias")
	out := flag.String("out", "", "output file")
	caPath := flag.String("ca", "", "CA certificate (cert format)")
	caKeyPath := flag.String("cakey", "", "CA private key (cert format)")
	name := flag.String("name", "", "CN and OU of the issued certificate (cert format)")
	flag.Parse()

	var err error
	if *format == "cert" {
		err = issue(*keyPath, *caPath, *caKeyPath, *name, *out)
	} else {
		err = run(*format, *certPath, *keyPath, *password, *alias, *out)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "mkkeystore: %v\n", err)
		os.Exit(1) //nolint:forbidigo // standalone test helper, not the ghostunnel binary
	}
}

func run(format, certPath, keyPath, password, alias, out string) error {
	chain, err := readPEM(certPath, "CERTIFICATE")
	if err != nil {
		return err
	}
	keys, err := readPEM(keyPath, "PRIVATE KEY")
	if err != nil {
		return err
	}
	if len(chain) == 0 || len(keys) != 1 {
		return errors.New("need at least one certificate and exactly one PKCS#8 private key")
	}

	var data []byte
	switch format {
	case "pkcs12":
		key, err := parseKey(keys[0])
		if err != nil {
			return err
		}
		certs := make([]*x509.Certificate, len(chain))
		for i, der := range chain {
			if certs[i], err = x509.ParseCertificate(der); err != nil {
				return fmt.Errorf("parsing certificate %d: %w", i, err)
			}
		}
		data, err = pkcs12.Modern.Encode(key, certs[0], certs[1:], password)
		if err != nil {
			return fmt.Errorf("encoding PKCS#12: %w", err)
		}
	case "jceks":
		encrypted, err := jcekstest.EncryptKey(keys[0], password)
		if err != nil {
			return fmt.Errorf("encrypting private key: %w", err)
		}
		data, err = jcekstest.Encode(alias, encrypted, chain, password)
		if err != nil {
			return fmt.Errorf("encoding JCEKS: %w", err)
		}
	default:
		return fmt.Errorf("unknown format %q", format)
	}
	return os.WriteFile(out, data, 0o600)
}

func readPEM(path, blockType string) ([][]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var ders [][]byte
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return ders, nil
		}
		if block.Type == blockType {
			ders = append(ders, block.Bytes)
		}
	}
}

func parseKey(der []byte) (crypto.Signer, error) {
	der, err := mldsakey.Normalize(der)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parsing private key: %w", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("unsupported private key type %T", key)
	}
	return signer, nil
}

func readKey(path string) (crypto.Signer, error) {
	keys, err := readPEM(path, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	if len(keys) != 1 {
		return nil, fmt.Errorf("%q: need exactly one PKCS#8 private key", path)
	}
	return parseKey(keys[0])
}

func issue(keyPath, caPath, caKeyPath, name, out string) error {
	key, err := readKey(keyPath)
	if err != nil {
		return err
	}
	caKey, err := readKey(caKeyPath)
	if err != nil {
		return err
	}
	caDER, err := readPEM(caPath, "CERTIFICATE")
	if err != nil {
		return err
	}
	if len(caDER) == 0 {
		return fmt.Errorf("%q: no certificate", caPath)
	}
	ca, err := x509.ParseCertificate(caDER[0])
	if err != nil {
		return fmt.Errorf("parsing CA certificate: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         name,
			Country:            []string{"US"},
			Province:           []string{"CA"},
			Organization:       []string{"ghostunnel"},
			OrganizationalUnit: []string{name},
		},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(5 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"localhost", name},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		return fmt.Errorf("issuing certificate: %w", err)
	}
	return os.WriteFile(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
}

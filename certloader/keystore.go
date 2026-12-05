/*-
 * Copyright 2018 Square Inc.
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

package certloader

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"github.com/ghostunnel/ghostunnel/internal/mldsakey"
)

type keystoreCertificate struct {
	baseCertificate
	// Keystore or PEM files path
	keystorePaths []string
	// Password for keystore (may be empty)
	keystorePassword string
	// Root CA bundle path
	caBundlePath string
	// File format indicator (e.g. "PEM", "PKCS12", "JCEKS", "DER", or "" for auto-detect)
	format string
}

// CertificateFromPEMFiles creates a reloadable certificate from a set of PEM files.
func CertificateFromPEMFiles(certificatePath, keyPath, caBundlePath string) (Certificate, error) {
	return newKeystoreCertificate([]string{certificatePath, keyPath}, "", caBundlePath, "PEM")
}

// CertificateFromKeystore creates a reloadable certificate from a PKCS#12 keystore.
func CertificateFromKeystore(keystorePath, keystorePassword, caBundlePath string) (Certificate, error) {
	return newKeystoreCertificate([]string{keystorePath}, keystorePassword, caBundlePath, "")
}

func newKeystoreCertificate(paths []string, password, caBundlePath, format string) (Certificate, error) {
	c := keystoreCertificate{
		keystorePaths:    paths,
		keystorePassword: password,
		caBundlePath:     caBundlePath,
		format:           format,
	}
	if err := c.Reload(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Reload transparently reloads the certificate.
func (c *keystoreCertificate) Reload() error {
	var pemBlocks []*pem.Block
	for _, path := range c.keystorePaths {
		blocks, err := readCertificateFile(path, c.keystorePassword, c.format)
		if err != nil {
			return fmt.Errorf("reading certificate file: %w", err)
		}
		pemBlocks = append(pemBlocks, blocks...)
	}
	var pemBytes []byte
	for _, block := range pemBlocks {
		if block.Type == "PRIVATE KEY" {
			// crypto/x509 accepts ML-DSA keys in the seed-only encoding only.
			der, err := mldsakey.Normalize(block.Bytes)
			if err != nil {
				return fmt.Errorf("reading private key: %w", err)
			}
			block = &pem.Block{Type: block.Type, Headers: block.Headers, Bytes: der}
		}
		pemBytes = append(pemBytes, pem.EncodeToMemory(block)...)
	}

	certAndKey, err := tls.X509KeyPair(pemBytes, pemBytes)
	if err != nil {
		return fmt.Errorf("parsing X509 key pair: %w", err)
	}

	certAndKey.Leaf, err = x509.ParseCertificate(certAndKey.Certificate[0])
	if err != nil {
		return fmt.Errorf("parsing leaf certificate: %w", err)
	}

	bundle, err := LoadTrustStore(c.caBundlePath)
	if err != nil {
		return fmt.Errorf("loading trust store: %w", err)
	}

	c.cachedCertificate.Store(&certAndKey)
	c.cachedCertPool.Store(bundle)

	return nil
}

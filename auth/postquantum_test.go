/*-
 * Copyright 2026 Ghostunnel Authors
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

package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pqTestKey generates a signing key of the requested kind for chain tests.
func pqTestKey(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	switch kind {
	case "mldsa":
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		return key
	case "ecdsa":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return key
	default:
		t.Fatalf("unknown key kind %q", kind)
		return nil
	}
}

// pqTestChain builds a two-certificate chain (leaf, root) where the root key
// is of rootKind and the leaf key is of leafKind. The leaf is signed by the
// root, so its signature algorithm follows the root's key type.
func pqTestChain(t *testing.T, leafKind, rootKind string) []*x509.Certificate {
	t.Helper()
	rootKey := pqTestKey(t, rootKind)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "root-" + rootKind},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.Public(), rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	leafKey := pqTestKey(t, leafKind)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "gopher", OrganizationalUnit: []string{"circle"}},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, root, leafKey.Public(), rootKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)

	return []*x509.Certificate{leaf, root}
}

func TestVerifyPostQuantumChain(t *testing.T) {
	tests := []struct {
		name     string
		leafKind string
		rootKind string
		wantErr  string
	}{
		{name: "all ML-DSA", leafKind: "mldsa", rootKind: "mldsa"},
		{name: "all ECDSA", leafKind: "ecdsa", rootKind: "ecdsa", wantErr: "ECDSA public key"},
		{name: "ML-DSA leaf under ECDSA root", leafKind: "mldsa", rootKind: "ecdsa", wantErr: "ECDSA-SHA256, but a post-quantum (ML-DSA) signature is required"},
		{name: "ECDSA leaf under ML-DSA root", leafKind: "ecdsa", rootKind: "mldsa", wantErr: "ECDSA public key"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyPostQuantumChain(pqTestChain(t, tc.leafKind, tc.rootKind))
			if tc.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
			assert.Contains(t, err.Error(), "unauthorized:")
		})
	}
}

// A ML-DSA leaf signed by an ECDSA root must be rejected by the signature
// check specifically: the leaf key alone is not enough.
func TestVerifyPostQuantumChainChecksSignatureNotJustKey(t *testing.T) {
	chain := pqTestChain(t, "mldsa", "ecdsa")
	assert.Equal(t, x509.MLDSA, chain[0].PublicKeyAlgorithm, "test precondition: PQ leaf key")
	assert.False(t, isPostQuantumSignature(chain[0].SignatureAlgorithm), "test precondition: classical signature")
	assert.Error(t, verifyPostQuantumChain(chain))
}

func TestAuthorizeRequirePostQuantum(t *testing.T) {
	pq := pqTestChain(t, "mldsa", "mldsa")
	classical := pqTestChain(t, "ecdsa", "ecdsa")

	acl := ACL{AllowAll: true, RequirePostQuantum: true}
	assert.NoError(t, acl.VerifyPeerCertificateServer(nil, [][]*x509.Certificate{pq}), "PQ chain should be allowed")
	assert.Error(t, acl.VerifyPeerCertificateServer(nil, [][]*x509.Certificate{classical}), "classical chain should be rejected despite --allow-all")
	assert.NoError(t, acl.VerifyPeerCertificateServer(nil, [][]*x509.Certificate{classical, pq}), "one fully PQ chain among several is sufficient")
	assert.Error(t, acl.VerifyPeerCertificateServer(nil, nil), "no chains should still be rejected")

	// The requirement composes with the allow rules rather than replacing them.
	acl = ACL{AllowedCNs: []string{"someone-else"}, RequirePostQuantum: true}
	assert.ErrorIs(t, acl.VerifyPeerCertificateServer(nil, [][]*x509.Certificate{pq}), errPrincipalNotAllowed, "PQ chain with a non-matching CN should still be rejected")
	acl = ACL{AllowedCNs: []string{"gopher"}, RequirePostQuantum: true}
	assert.NoError(t, acl.VerifyPeerCertificateServer(nil, [][]*x509.Certificate{pq}))
	assert.Error(t, acl.VerifyPeerCertificateServer(nil, [][]*x509.Certificate{classical}))

	// Without the requirement, classical chains remain acceptable.
	acl = ACL{AllowAll: true}
	assert.NoError(t, acl.VerifyPeerCertificateServer(nil, [][]*x509.Certificate{classical}))
}

func TestVerifyRequirePostQuantum(t *testing.T) {
	pq := pqTestChain(t, "mldsa", "mldsa")
	classical := pqTestChain(t, "ecdsa", "ecdsa")

	// An otherwise empty client ACL fails open to hostname verification, but
	// the PQ requirement still applies.
	acl := ACL{RequirePostQuantum: true}
	assert.NoError(t, acl.VerifyPeerCertificateClient(nil, [][]*x509.Certificate{pq}))
	assert.Error(t, acl.VerifyPeerCertificateClient(nil, [][]*x509.Certificate{classical}))

	acl = ACL{AllowedOUs: []string{"circle"}, RequirePostQuantum: true}
	assert.NoError(t, acl.VerifyPeerCertificateClient(nil, [][]*x509.Certificate{pq}))
	assert.Error(t, acl.VerifyPeerCertificateClient(nil, [][]*x509.Certificate{classical}))
}

func TestRequirePostQuantumWithPinning(t *testing.T) {
	pq := pqTestChain(t, "mldsa", "mldsa")
	classical := pqTestChain(t, "ecdsa", "ecdsa")

	pinFor := func(cert *x509.Certificate) SPKIPin {
		digest := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		return SPKIPin{hash: crypto.SHA256, digest: digest[:]}
	}

	// Pinning skips chain validation, so the requirement is checked on the
	// pinned leaf itself.
	acl := ACL{AllowedPins: []SPKIPin{pinFor(pq[0])}, RequirePostQuantum: true}
	assert.NoError(t, acl.VerifyPeerCertificateServer([][]byte{pq[0].Raw}, nil))
	assert.NoError(t, acl.VerifyPeerCertificateClient([][]byte{pq[0].Raw}, nil))

	acl = ACL{AllowedPins: []SPKIPin{pinFor(classical[0])}, RequirePostQuantum: true}
	err := acl.VerifyPeerCertificateServer([][]byte{classical[0].Raw}, nil)
	require.Error(t, err, "a pinned classical key must be rejected")
	assert.Contains(t, err.Error(), "ECDSA public key")
	assert.Error(t, acl.VerifyPeerCertificateClient([][]byte{classical[0].Raw}, nil))

	assert.Error(t, acl.VerifyPeerCertificateServer(nil, nil), "no certificate presented")
}

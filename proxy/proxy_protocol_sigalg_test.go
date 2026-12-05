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

package proxy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"testing"

	"github.com/ghostunnel/ghostunnel/internal/testcerts"
	proxyproto "github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sslSubTLVs(t *testing.T, state *tls.ConnectionState, mode ProxyProtocolMode) map[proxyproto.PP2Type]string {
	t.Helper()
	tlv, err := buildSSLTLV(state, mode)
	require.NoError(t, err)
	subTLVs, err := proxyproto.SplitTLVs(tlv.Value[5:])
	require.NoError(t, err)
	out := map[proxyproto.PP2Type]string{}
	for _, st := range subTLVs {
		out[st.Type] = string(st.Value)
	}
	return out
}

func TestBuildSSLTLVLocalCertificateAlgorithms(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		key    crypto.Signer
		sigAlg string
		keyAlg string
	}{
		{"ML-DSA", mlKey, "ML-DSA-87", "ML-DSA-87"},
		{"ECDSA", ecKey, "ecdsa-with-SHA384", "EC384"},
		{"RSA", rsaKey, "RSA-SHA256", "RSA2048"},
		{"Ed25519", edKey, "ED25519", "ED25519"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := &tls.ConnectionState{
				Version:          tls.VersionTLS13,
				CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
				CurveID:          tls.X25519MLKEM768,
				LocalCertificate: testcerts.SelfSigned(t, tc.key).Certificate,
			}
			// Present in both modes: they describe Ghostunnel's own
			// certificate, not the client.
			for _, mode := range []ProxyProtocolMode{ProxyProtocolTLS, ProxyProtocolTLSFull} {
				sub := sslSubTLVs(t, state, mode)
				assert.Equal(t, tc.sigAlg, sub[proxyproto.PP2_SUBTYPE_SSL_SIG_ALG])
				assert.Equal(t, tc.keyAlg, sub[proxyproto.PP2_SUBTYPE_SSL_KEY_ALG])
			}
		})
	}
}

func TestBuildSSLTLVNoLocalCertificate(t *testing.T) {
	// A resumed connection: crypto/tls does not report the local certificate.
	for name, local := range map[string][][]byte{
		"resumed":     nil,
		"unparseable": {[]byte("garbage")},
	} {
		t.Run(name, func(t *testing.T) {
			state := &tls.ConnectionState{
				Version:          tls.VersionTLS13,
				CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
				DidResume:        local == nil,
				LocalCertificate: local,
			}
			sub := sslSubTLVs(t, state, ProxyProtocolTLSFull)
			assert.NotContains(t, sub, proxyproto.PP2_SUBTYPE_SSL_SIG_ALG)
			assert.NotContains(t, sub, proxyproto.PP2_SUBTYPE_SSL_KEY_ALG)
		})
	}
}

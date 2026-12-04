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

package auth

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pqKexPolicy allows a peer only over a post-quantum key exchange.
func pqKexPolicy(t *testing.T) staticPolicy {
	t.Helper()
	module := `package policy
	default allow := false
	allow if {
		input.connection.post_quantum_key_exchange
		input.connection.key_exchange == "X25519MLKEM768"
		input.connection.version == "TLS 1.3"
		input.certificate.Subject.CommonName == "gopher"
	}
	`
	q, err := rego.New(
		rego.Query("data.policy.allow"),
		rego.Module("test.rego", module),
	).PrepareForEval(context.Background())
	require.NoError(t, err)
	return staticPolicy{&q}
}

func pqState(curve tls.CurveID) tls.ConnectionState {
	return tls.ConnectionState{
		Version:          tls.VersionTLS13,
		CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
		CurveID:          curve,
		PeerCertificates: fakeChains[0],
		VerifiedChains:   fakeChains,
	}
}

func TestConfigureServerOPAConnection(t *testing.T) {
	acl := ACL{AllowOPAQuery: pqKexPolicy(t), OPAQueryTimeout: 10 * time.Second}
	config := &tls.Config{}
	acl.ConfigureServer(config)
	require.NotNil(t, config.VerifyPeerCertificate)
	require.NotNil(t, config.VerifyConnection, "OPA must be evaluated in VerifyConnection")

	// The certificate half defers to VerifyConnection.
	assert.NoError(t, config.VerifyPeerCertificate(nil, fakeChains))
	assert.NoError(t, config.VerifyConnection(pqState(tls.X25519MLKEM768)))
	assert.ErrorIs(t, config.VerifyConnection(pqState(tls.X25519)), errPrincipalNotAllowed)

	// No certificate: fails closed.
	noCert := pqState(tls.X25519MLKEM768)
	noCert.PeerCertificates = nil
	assert.ErrorIs(t, config.VerifyConnection(noCert), errPrincipalNotAllowed)

	// A resumed connection keeps the decision of its full handshake.
	resumed := pqState(tls.X25519)
	resumed.DidResume = true
	assert.NoError(t, config.VerifyConnection(resumed))

	// The ACL value itself is unchanged: used directly, it still evaluates
	// OPA in VerifyPeerCertificate (without connection input, so this
	// policy denies).
	assert.Error(t, acl.VerifyPeerCertificateServer(nil, fakeChains))
}

func TestConfigureServerOPAWithSubjectRule(t *testing.T) {
	acl := ACL{AllowedCNs: []string{"gopher"}, AllowOPAQuery: pqKexPolicy(t), OPAQueryTimeout: 10 * time.Second}
	config := &tls.Config{}
	acl.ConfigureServer(config)
	// A subject rule match allows regardless of the policy (logical OR).
	assert.NoError(t, config.VerifyPeerCertificate(nil, fakeChains))
	assert.NoError(t, config.VerifyConnection(pqState(tls.X25519)))
}

func TestConfigureServerOPAStillChecksPostQuantumAuth(t *testing.T) {
	acl := ACL{AllowOPAQuery: pqKexPolicy(t), OPAQueryTimeout: 10 * time.Second, RequirePostQuantum: true}
	config := &tls.Config{}
	acl.ConfigureServer(config)
	assert.ErrorContains(t, config.VerifyPeerCertificate(nil, fakeChains), "post-quantum")
}

func TestConfigureClientOPAConnection(t *testing.T) {
	acl := ACL{AllowOPAQuery: pqKexPolicy(t), OPAQueryTimeout: 10 * time.Second}
	config := &tls.Config{}
	acl.ConfigureClient(config)
	require.NotNil(t, config.VerifyConnection)
	assert.NoError(t, config.VerifyPeerCertificate(nil, fakeChains))
	assert.NoError(t, config.VerifyConnection(pqState(tls.X25519MLKEM768)))
	assert.ErrorIs(t, config.VerifyConnection(pqState(tls.CurveP256)), errPrincipalNotAllowed)
}

func TestConfigureWithoutOPA(t *testing.T) {
	for name, configure := range map[string]func(ACL, *tls.Config){
		"server": ACL.ConfigureServer,
		"client": ACL.ConfigureClient,
	} {
		t.Run(name, func(t *testing.T) {
			config := &tls.Config{VerifyConnection: func(tls.ConnectionState) error { return nil }}
			configure(ACL{AllowedCNs: []string{"gopher"}}, config)
			assert.NotNil(t, config.VerifyPeerCertificate)
			assert.Nil(t, config.VerifyConnection)
			assert.NoError(t, config.VerifyPeerCertificate(nil, fakeChains))
		})
	}
}

func TestConnectionInput(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	cert := &x509.Certificate{PublicKeyAlgorithm: x509.MLDSA, PublicKey: key.PublicKey(), SignatureAlgorithm: x509.MLDSA65}
	in := ConnectionInput(tls.ConnectionState{
		Version:            tls.VersionTLS13,
		CipherSuite:        tls.TLS_AES_256_GCM_SHA384,
		CurveID:            tls.SecP384r1MLKEM1024,
		NegotiatedProtocol: "h2",
		ServerName:         "example.com",
		PeerCertificates:   []*x509.Certificate{cert},
	})
	assert.Equal(t, map[string]any{
		"version":                   "TLS 1.3",
		"cipher_suite":              "TLS_AES_256_GCM_SHA384",
		"key_exchange":              "SecP384r1MLKEM1024",
		"post_quantum_key_exchange": true,
		"alpn":                      "h2",
		"server_name":               "example.com",
		"peer_key_algorithm":        "ML-DSA-65",
		"peer_signature_algorithm":  "ML-DSA-65",
	}, in)

	in = ConnectionInput(tls.ConnectionState{Version: tls.VersionTLS12, CipherSuite: tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256})
	assert.Equal(t, "none", in["key_exchange"])
	assert.Equal(t, false, in["post_quantum_key_exchange"])
	assert.Equal(t, "none", in["peer_key_algorithm"])
	assert.Equal(t, "none", in["peer_signature_algorithm"])
}

func TestIsPostQuantumKeyExchange(t *testing.T) {
	for _, c := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024} {
		assert.True(t, IsPostQuantumKeyExchange(c), c.String())
	}
	for _, c := range []tls.CurveID{0, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521} {
		assert.False(t, IsPostQuantumKeyExchange(c), c.String())
	}
}

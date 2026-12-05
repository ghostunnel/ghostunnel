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

package certloader

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/ghostunnel/ghostunnel/internal/testcerts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// staticCertificate is a Certificate with a fixed tls.Certificate and a
// controllable Reload outcome.
type staticCertificate struct {
	baseCertificate
	id        string
	reloadErr error
	reloads   atomic.Int32
}

func (s *staticCertificate) Reload() error {
	s.reloads.Add(1)
	return s.reloadErr
}

func (s *staticCertificate) GetIdentifier() string { return s.id }

func newStaticCertificate(id string, cert tls.Certificate) *staticCertificate {
	s := &staticCertificate{id: id}
	s.cachedCertificate.Store(&cert)
	return s
}

// newPQAndClassicalList returns a list with a self-signed ML-DSA certificate
// (for pqNames) first and a self-signed ECDSA one (for classicalNames) second.
func newPQAndClassicalList(t *testing.T, pqNames, classicalNames []string) (list Certificate, pq, classical *staticCertificate) {
	t.Helper()
	pq = newStaticCertificate("pq", testcerts.SelfSigned(t, testcerts.MLDSAKey(t), pqNames...))
	classical = newStaticCertificate("classical", testcerts.SelfSigned(t, testcerts.ECDSAKey(t), classicalNames...))
	list, err := CertificateList(pq, classical)
	require.NoError(t, err)
	return list, pq, classical
}

// handshake connects a client to a server over TCP and returns the key
// algorithm of the certificate each side received from the other ("" if none).
func handshake(t *testing.T, serverConfig, clientConfig *tls.Config) (fromServer, fromClient string) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverConfig)
	require.NoError(t, err)
	defer ln.Close()

	peerKey := func(state tls.ConnectionState) string {
		if len(state.PeerCertificates) == 0 {
			return ""
		}
		return state.PeerCertificates[0].PublicKeyAlgorithm.String()
	}
	got := make(chan string, 1)
	go func() {
		defer close(got)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if c.(*tls.Conn).Handshake() == nil {
			got <- peerKey(c.(*tls.Conn).ConnectionState())
		}
	}()

	clientConfig.InsecureSkipVerify = true //nolint:gosec // G402: the tests inspect the served certificate.
	conn, err := tls.Dial("tcp", ln.Addr().String(), clientConfig)
	require.NoError(t, err)
	defer conn.Close()
	fromClient, ok := <-got
	require.True(t, ok, "server handshake must succeed")
	return peerKey(conn.ConnectionState()), fromClient
}

// TestCertificateListServerSelection drives real handshakes against a server
// with an ML-DSA certificate listed first and an ECDSA one second. A client
// gets the first certificate it can use: by signature algorithm (TLS 1.2
// cannot use ML-DSA) and by the name it asked for.
func TestCertificateListServerSelection(t *testing.T) {
	list, _, _ := newPQAndClassicalList(t, []string{"localhost"}, []string{"localhost", "classical.example"})

	for _, tc := range []struct {
		name       string
		maxVersion uint16
		serverName string
		want       string
	}{
		{"TLS 1.3 client gets the first certificate", tls.VersionTLS13, "localhost", "ML-DSA"},
		{"TLS 1.2 client gets the second", tls.VersionTLS12, "localhost", "ECDSA"},
		{"name only the second is valid for", tls.VersionTLS13, "classical.example", "ECDSA"},
		{"no server name", tls.VersionTLS13, "", "ML-DSA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := handshake(t,
				&tls.Config{GetCertificate: list.GetCertificate, MinVersion: tls.VersionTLS12},
				&tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tc.maxVersion, ServerName: tc.serverName})
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestCertificateListClientSelection drives the client side: the server gets
// the first certificate it can use, by signature algorithm and by the CAs it
// lists in its certificate request.
func TestCertificateListClientSelection(t *testing.T) {
	// Self-signed certificates are their own issuer; distinct names give them
	// distinct issuer names for the server to list.
	list, _, classical := newPQAndClassicalList(t, []string{"pq.example"}, []string{"classical.example"})
	serverCert := testcerts.SelfSigned(t, testcerts.ECDSAKey(t))
	classicalOnly := x509.NewCertPool()
	classicalOnly.AddCert(classical.cachedCertificate.Load().Leaf)

	for _, tc := range []struct {
		name       string
		maxVersion uint16
		clientCAs  *x509.CertPool
		want       string
	}{
		{"TLS 1.3 server gets the first certificate", tls.VersionTLS13, nil, "ML-DSA"},
		{"TLS 1.2 server gets the second", tls.VersionTLS12, nil, "ECDSA"},
		{"server only accepts the second issuer", tls.VersionTLS13, classicalOnly, "ECDSA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, got := handshake(t,
				&tls.Config{
					Certificates: []tls.Certificate{serverCert},
					ClientAuth:   tls.RequireAnyClientCert,
					ClientCAs:    tc.clientCAs,
					MinVersion:   tls.VersionTLS12,
					MaxVersion:   tc.maxVersion,
				},
				&tls.Config{GetClientCertificate: list.GetClientCertificate, MinVersion: tls.VersionTLS12})
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestCertificateListReload(t *testing.T) {
	list, first, second := newPQAndClassicalList(t, nil, nil)

	require.NoError(t, list.Reload())
	assert.EqualValues(t, 1, first.reloads.Load())
	assert.EqualValues(t, 1, second.reloads.Load())

	// A failing member does not stop the others from reloading, and the
	// error names the position that failed.
	first.reloadErr = errors.New("disk on fire")
	assert.EqualError(t, list.Reload(), "reloading certificate 1 of 2: disk on fire")
	assert.Equal(t, "pq, classical", list.GetIdentifier())
	assert.EqualValues(t, 2, second.reloads.Load())

	second.reloadErr = errors.New("also on fire")
	err := list.Reload()
	assert.ErrorIs(t, err, first.reloadErr)
	assert.ErrorIs(t, err, second.reloadErr)
}

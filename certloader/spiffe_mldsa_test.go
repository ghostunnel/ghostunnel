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

package certloader

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	spiffetest "github.com/ghostunnel/ghostunnel/certloader/internal/test"
)

// TestWorkloadAPIMLDSASVID serves and verifies ML-DSA X.509-SVIDs obtained
// from the Workload API: both ends present an ML-DSA SVID issued by an ML-DSA
// CA, and the access control callback sees all-ML-DSA chains.
func TestWorkloadAPIMLDSASVID(t *testing.T) {
	td := spiffeid.RequireTrustDomainFromString("example.org")
	ca := spiffetest.NewMLDSACA(t, td)
	svid := ca.CreateX509SVID(spiffeid.RequireFromPath(td, "/pq"))
	require.Equal(t, x509.MLDSA, svid.Certificates[0].PublicKeyAlgorithm, "test precondition")

	workloadAPI := spiffetest.New(t)
	workloadAPI.SetX509SVIDResponse(&spiffetest.X509SVIDResponse{
		Bundle: ca.X509Bundle(),
		SVIDs:  []*x509svid.SVID{svid},
	})
	defer workloadAPI.Stop()

	source, err := TLSConfigSourceFromWorkloadAPI(workloadAPI.Addr(), false, 10*time.Second, log.New(io.Discard, "", 0))
	require.NoError(t, err, "go-spiffe must accept ML-DSA SVIDs")
	defer source.(*spiffeTLSConfigSource).Close()

	allMLDSA := func(_ [][]byte, chains [][]*x509.Certificate) error {
		if len(chains) == 0 {
			return errors.New("no verified chains")
		}
		for _, cert := range chains[0] {
			if cert.PublicKeyAlgorithm != x509.MLDSA {
				return errors.New("classical certificate in chain")
			}
		}
		return nil
	}
	serverConfig, err := source.GetServerConfig(&tls.Config{VerifyPeerCertificate: allMLDSA})
	require.NoError(t, err)
	clientConfig, err := source.GetClientConfig(&tls.Config{VerifyPeerCertificate: allMLDSA})
	require.NoError(t, err)
	ids := Identities(source)
	require.Len(t, ids, 1, "the served SVID is reported once a configuration was built")
	assert.Equal(t, x509.MLDSA, ids[0].PublicKeyAlgorithm)

	listener, err := tls.Listen("tcp", "localhost:0", serverConfig.GetServerConfig())
	require.NoError(t, err)
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		serverErr <- conn.(*tls.Conn).Handshake()
	}()

	conn, err := tls.Dial("tcp", listener.Addr().String(), clientConfig.GetClientConfig())
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, <-serverErr)

	state := conn.ConnectionState()
	assert.Equal(t, uint16(tls.VersionTLS13), state.Version)
	require.NotEmpty(t, state.PeerCertificates)
	assert.Equal(t, x509.MLDSA, state.PeerCertificates[0].PublicKeyAlgorithm)
	require.NotEmpty(t, state.LocalCertificate)
	local, err := x509.ParseCertificate(state.LocalCertificate[0])
	require.NoError(t, err)
	assert.Equal(t, x509.MLDSA, local.PublicKeyAlgorithm)
}

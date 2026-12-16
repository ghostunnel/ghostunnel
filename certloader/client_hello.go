/*-
 * Copyright 2026 Ghostunnel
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
	"net"
	"sync"
	"sync/atomic"

	"github.com/ghostunnel/ghostunnel/internal/tlsinfo"
)

// ClientHelloRecorder is a TLSServerConfig that remembers, per connection,
// the TLS versions and key exchange groups each client offered. A failed
// handshake leaves no tls.ConnectionState behind, so this is the only record
// of what a client rejected by a policy (such as GODEBUG=tlskex=pq) supports.
//
// Every connection served with its configs must be passed to Take once its
// handshake ends, whether or not it succeeded, or its entry is never freed.
type ClientHelloRecorder struct {
	inner TLSServerConfig

	// hellos maps the net.Conn a tls.Conn wraps to a description of its
	// ClientHello.
	hellos sync.Map

	// Cached config, keyed on the inner config pointer, so the hot path is a
	// pointer comparison rather than a clone per connection. Two callers racing
	// a change may each build once, which is harmless.
	cached atomic.Pointer[helloRecordingConfig]
}

type helloRecordingConfig struct {
	inner  *tls.Config
	config *tls.Config
}

// RecordClientHellos wraps inner so that the configs it returns record each
// client's offer. Any GetConfigForClient hook on the inner config (such as the
// ACME challenge hook) still runs, after the offer is recorded.
func RecordClientHellos(inner TLSServerConfig) *ClientHelloRecorder {
	return &ClientHelloRecorder{inner: inner}
}

// GetServerConfig returns the inner config with a GetConfigForClient hook that
// records the client's offer.
func (r *ClientHelloRecorder) GetServerConfig() *tls.Config {
	inner := r.inner.GetServerConfig()
	if cached := r.cached.Load(); cached != nil && cached.inner == inner {
		return cached.config
	}
	config := inner.Clone()
	next := inner.GetConfigForClient
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		r.hellos.Store(hello.Conn, tlsinfo.Offered(hello))
		if next != nil {
			return next(hello)
		}
		return nil, nil
	}
	r.cached.Store(&helloRecordingConfig{inner: inner, config: config})
	return config
}

// Take returns what the client on conn offered and forgets it. conn may be the
// *tls.Conn or the connection it wraps. It returns "" if nothing was recorded,
// e.g. because the client never sent a valid ClientHello.
func (r *ClientHelloRecorder) Take(conn net.Conn) string {
	if tlsConn, ok := conn.(*tls.Conn); ok {
		conn = tlsConn.NetConn()
	}
	v, _ := r.hellos.LoadAndDelete(conn)
	offered, _ := v.(string)
	return offered
}

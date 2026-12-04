/*-
 * Copyright 2015 Square Inc.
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

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/ghostunnel/ghostunnel/internal/tlsinfo"
	"github.com/ghostunnel/ghostunnel/proxy"
)

type statusDialer struct {
	dial proxy.DialFunc
}

func (sd statusDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return sd.dial(ctx)
}

type statusHandler struct {
	// Mutex for locking
	mu *sync.Mutex
	// Backend dialer and HTTP client to check if target is up and running
	// - dialer is used for raw TCP status checks
	// - client is used for HTTP status checks if a statusTargetAddress is supplied
	dial                proxy.DialFunc
	client              *http.Client
	command             string
	listenAddress       string
	forwardAddress      string
	statusTargetAddress string
	// Current status
	listening bool
	reloading bool
	stopping  bool
	// Last time we reloaded
	lastReload time.Time
	// tls describes the post-quantum settings; identities, if set, lists the
	// certificates Ghostunnel currently serves (see SetIdentities).
	tls        statusTLS
	identities func() []*x509.Certificate
}

// statusTLS reports the TLS settings that decide how much of the traffic is
// post-quantum protected, so that a fleet can be audited from its status
// endpoints.
type statusTLS struct {
	// RequirePQKeyExchange and RequirePQAuth mirror --require-pq-kex and
	// --require-pq-auth.
	RequirePQKeyExchange bool `json:"require_pq_kex"`
	RequirePQAuth        bool `json:"require_pq_auth"`
	// KeyExchanges lists the enabled key exchange groups, or is omitted when
	// the crypto/tls defaults apply.
	KeyExchanges []string `json:"key_exchanges,omitempty"`
	// Identities describes the certificates Ghostunnel serves, in order of
	// preference. Omitted when there are none or the source cannot tell
	// (ACME).
	Identities []statusIdentity `json:"identities,omitempty"`
}

// statusIdentity describes one certificate Ghostunnel serves.
type statusIdentity struct {
	Subject            string    `json:"subject"`
	KeyAlgorithm       string    `json:"key_algorithm"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	NotAfter           time.Time `json:"not_after"`
}

type statusResponse struct {
	Ok             bool      `json:"ok"`
	Status         string    `json:"status"`
	ListenAddress  string    `json:"listen_address"`
	ForwardAddress string    `json:"forward_address"`
	BackendOk      bool      `json:"backend_ok"`
	BackendStatus  string    `json:"backend_status"`
	BackendError   string    `json:"backend_error,omitempty"`
	Time           time.Time `json:"time"`
	LastReload     time.Time `json:"last_reload"`
	Hostname       string    `json:"hostname,omitempty"`
	Message        string    `json:"message"`
	Revision       string    `json:"revision"`
	Compiler       string    `json:"compiler"`
	TLS            statusTLS `json:"tls"`
}

// newStatusTLS describes the post-quantum settings from the flags, which were
// validated at startup.
func newStatusTLS() statusTLS {
	out := statusTLS{
		RequirePQKeyExchange: *requirePQKeyExchange,
		RequirePQAuth:        *requirePQAuth,
	}
	groups, _, err := resolveKeyExchanges(*keyExchanges, *requirePQKeyExchange)
	if err == nil {
		for _, group := range groups {
			out.KeyExchanges = append(out.KeyExchanges, group.String())
		}
	}
	return out
}

// SetIdentities sets the function the status endpoint calls to list the
// certificates Ghostunnel currently serves (see certloader.Identities).
func (s *statusHandler) SetIdentities(identities func() []*x509.Certificate) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.identities = identities
}

func newStatusHandler(dial proxy.DialFunc, command, listenAddress, forwardAddress, statusTargetAddress string) *statusHandler {
	client := http.Client{
		Transport: &http.Transport{
			DialContext: statusDialer{dial}.DialContext,
		},
	}
	status := &statusHandler{
		mu:                  &sync.Mutex{},
		dial:                dial,
		client:              &client,
		command:             command,
		listenAddress:       listenAddress,
		forwardAddress:      forwardAddress,
		statusTargetAddress: statusTargetAddress,
		listening:           false,
		reloading:           false,
		stopping:            false,
		lastReload:          time.Time{},
		tls:                 newStatusTLS(),
	}
	return status
}

func (s *statusHandler) Listening() {
	// Hold the lock across the notify calls so the stopping check and the
	// readiness notification are atomic with respect to Stopping(); otherwise
	// a timed reload racing shutdown could emit READY=1 after STOPPING=1.
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		// Once we're shutting down, don't resurrect healthy state or
		// re-notify readiness (e.g. a timed reload firing mid-drain).
		return
	}
	s.listening = true
	s.reloading = false

	notifyServiceReady()
	notifyServiceStatus(fmt.Sprintf("listening | %s proxying %s => %s", s.command, s.listenAddress, s.forwardAddress))
}

func (s *statusHandler) Reloading() {
	// Hold the lock across the notify calls so the stopping check and the
	// reload notification are atomic with respect to Stopping(); otherwise a
	// timed reload racing shutdown could emit RELOADING=1 after STOPPING=1.
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		// Once we're shutting down, a timed reload firing mid-drain must not
		// flip us back to reloading or re-emit RELOADING=1.
		return
	}
	s.reloading = true
	s.lastReload = time.Now()

	notifyServiceReloading()
	notifyServiceStatus(fmt.Sprintf("reloading | %s proxying %s => %s", s.command, s.listenAddress, s.forwardAddress))
}

func (s *statusHandler) Stopping() {
	// Set stopping and send the stop notification while holding the lock, so a
	// concurrent Listening()/Reloading() either runs fully before us or observes
	// stopping and skips its notify — no READY/RELOADING can follow STOPPING.
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listening = false
	s.reloading = false
	s.stopping = true

	notifyServiceStopping()
	notifyServiceStatus(fmt.Sprintf("stopping | %s proxying %s => %s", s.command, s.listenAddress, s.forwardAddress))
}

func (s *statusHandler) HandleWatchdog() {
	// TODO(cs): Figure out a better status check for the watchdog.
	// We don't want the backend check here, because restarting Ghostunnel
	// when the backend is down doesn't help much. But not clear what else
	// we can check that's useful inside the status handler. Right now,
	// this is good enough to report that we're not frozen.
	//nolint:errcheck
	go handleServiceWatchdog(func() bool { return true }, nil)
}

func (s *statusHandler) status(ctx context.Context) statusResponse {
	resp := statusResponse{
		Time: time.Now(),

		Revision:       version,
		Compiler:       runtime.Version(),
		ListenAddress:  s.listenAddress,
		ForwardAddress: s.forwardAddress,

		// Defaults. Will be overridden if checks fail.
		BackendOk:     true,
		BackendStatus: "ok",
	}

	if err := s.checkBackendStatus(ctx); err != nil {
		resp.BackendOk = false
		resp.BackendError = err.Error()
		resp.BackendStatus = "critical"
	}

	s.mu.Lock()
	resp.LastReload = s.lastReload
	resp.TLS = s.tls
	identities := s.identities
	resp.Ok = s.listening && resp.BackendOk
	if s.stopping {
		resp.Message = "stopping"
	} else if s.reloading {
		resp.Message = "reloading"
	} else if s.listening {
		resp.Message = "listening"
	} else {
		resp.Message = "initializing"
	}
	s.mu.Unlock()

	if resp.Ok && resp.BackendOk {
		resp.Status = "ok"
	} else {
		resp.Status = "critical"
	}

	if identities != nil {
		for _, cert := range identities() {
			resp.TLS.Identities = append(resp.TLS.Identities, statusIdentity{
				Subject:            cert.Subject.String(),
				KeyAlgorithm:       tlsinfo.KeyAlgorithmName(cert),
				SignatureAlgorithm: cert.SignatureAlgorithm.String(),
				NotAfter:           cert.NotAfter,
			})
		}
	}

	hostname, err := os.Hostname()
	if err == nil {
		resp.Hostname = hostname
	}

	return resp
}

func (s *statusHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	resp := s.status(r.Context())
	out, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if !resp.Ok {
		w.WriteHeader(http.StatusServiceUnavailable)
	}

	_, _ = w.Write(out)
}

func (s *statusHandler) checkBackendStatus(ctx context.Context) error {
	// If a statusTargetAddress was supplied attempt a HTTP status check.
	// Otherwise, fallback to a raw TCP status check.
	if s.statusTargetAddress != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.statusTargetAddress, nil)
		if err != nil {
			return err
		}
		resp, err := s.client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("target returned status: %d", resp.StatusCode)
		}
	} else {
		conn, err := s.dial(ctx)
		if err != nil {
			return err
		}
		conn.Close()
	}

	return nil
}

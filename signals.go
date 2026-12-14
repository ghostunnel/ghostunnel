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
	"os"
	"os/signal"
	"slices"
	"time"

	"github.com/ghostunnel/ghostunnel/proxy"
)

// statusShutdownTimeout bounds how long we wait for in-flight requests on the
// status port to complete before exiting, after the proxy has drained. It is
// short because connections that have yet to send a request count as in-flight
// too, and a health checker holding one open must not delay the exit.
const statusShutdownTimeout = 100 * time.Millisecond

// isShutdownSignal checks if the received signal is a shutdown signal
// and returns true if that's the case. Returns false if the signal is
// a refresh signal.
func isShutdownSignal(sig os.Signal) bool {
	return slices.Contains(shutdownSignals, sig)
}

// signalHandler listens for incoming shutdown or refresh signals. If we get
// a shutdown signal, we stop listening for new connections and gracefully
// terminate the process. If we get a refresh signal, reload certificates.
func (env *Environment) signalHandler(p *proxy.Proxy) {
	signals := make(chan os.Signal, 3)
	signal.Notify(signals, append(shutdownSignals, refreshSignals...)...)

	shutdownFunc := func() {
		// Stop delivering signals to our channel and make sure refresh signals
		// (SIGHUP/SIGUSR1) don't revert to their default disposition (terminate)
		// while we drain in-flight connections in p.Wait(). Ignore them instead.
		signal.Stop(signals)
		if len(refreshSignals) > 0 {
			signal.Ignore(refreshSignals...)
		}

		// The status listener stays open while we drain, so health checkers
		// get an explicit 503 from /_status instead of a refused connection.
		// It is closed by finishShutdown once the proxy has drained, or right
		// before the forced exit below.
		env.status.Stopping()

		// Force-exit after timeout
		env.forceExit = time.AfterFunc(env.shutdownTimeout, func() {
			// Graceful shutdown timeout reached. If we can't drain connections
			// to exit gracefully after this timeout, let's just exit.
			logger.Printf("graceful shutdown timeout: forcing exit")
			if env.statusHTTP != nil {
				// Close the listener so a status socket of ours (unix:PATH)
				// is unlinked rather than left behind.
				//nolint:errcheck
				env.statusHTTP.Close()
			}
			exitFunc(1)
		})

		p.Shutdown()
		logger.Printf("shutdown proxy, waiting for drain")
	}

	for {
		// Wait for a signal
		select {
		case <-env.shutdownChannel:
			logger.Printf("shutdown request processing")

			shutdownFunc()

			return
		case <-serviceShutdownChan(): // nil on non-Windows; nil channel blocks forever, disabling this case
			logger.Printf("Windows service stop requested, shutting down")

			shutdownFunc()

			return
		case sig := <-signals:
			if isShutdownSignal(sig) {
				logger.Printf("received %s, shutting down", sig.String())

				shutdownFunc()

				return
			}

			logger.Printf("received %s, reloading TLS configuration", sig.String())
			env.reload()
		}
	}
}

// finishShutdown is called once the proxy has drained. It disarms the forced
// exit, so that closing the status port cannot turn a clean drain into a
// timeout, and then shuts down the status HTTP server (if configured).
// In-flight requests, such as the response to the POST /_shutdown that started
// the shutdown, get statusShutdownTimeout to complete, so that a slow status
// client cannot hold up process exit.
func (env *Environment) finishShutdown() {
	if env.forceExit != nil {
		env.forceExit.Stop()
	}
	if env.statusHTTP == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), statusShutdownTimeout)
	defer cancel()
	if err := env.statusHTTP.Shutdown(ctx); err != nil {
		//nolint:errcheck
		env.statusHTTP.Close()
	}
}

func (env *Environment) reloadHandler(interval time.Duration) {
	if interval == 0 {
		return
	}
	for range time.Tick(interval) {
		env.reload()
	}
}

// reload re-reads the certificate and trust store, the proxy client
// certificate and trust store (if an HTTPS proxy is configured), and the OPA
// policy, then starts a new session generation so that no client can resume
// into the configuration we just replaced.
//
// The ordering matters in both directions:
//
//   - The generation is advanced after all reloads, so a connection accepted
//     on the new generation is guaranteed to have been evaluated against the
//     reloaded policy. A connection accepted while a reload is in flight may
//     still be evaluated against the old policy, but its ticket then belongs to
//     the old generation and stops resuming as soon as this returns.
//   - It is advanced before the status goes back to listening, so tests and
//     operators can treat a listening status as "the new generation is in
//     effect".
//
// It is advanced whether or not any reload succeeded. A reload that fails
// leaves the old certificate and trust store in place, which is the point of
// failing softly, but it must not also leave clients resuming sessions whose
// access decision predates a policy that did reload.
func (env *Environment) reload() {
	env.status.Reloading()
	if err := env.tlsConfigSource.Reload(); err != nil {
		logger.Printf("error reloading TLS configuration: %v", err)
	}
	if env.proxyTLSConfigSource != nil {
		if err := env.proxyTLSConfigSource.Reload(); err != nil {
			logger.Printf("error reloading proxy TLS configuration: %v", err)
		}
	}
	if env.regoPolicy != nil {
		if err := env.regoPolicy.Reload(); err != nil {
			logger.Printf("error reloading OPA policy: %v", err)
		}
	}
	env.sessionGeneration.Advance()
	logger.Printf("reloading configuration complete")
	env.status.Listening()
}

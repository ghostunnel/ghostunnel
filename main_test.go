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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ghostunnel/ghostunnel/certloader"
	"github.com/ghostunnel/ghostunnel/proxy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	netproxy "golang.org/x/net/proxy"
)

func TestInitLoggerQuiet(t *testing.T) {
	originalLogger := logger
	err := initLogger(false, []string{"all"})
	assert.NoError(t, err)

	updatedLogger := logger
	assert.NotEqual(t, originalLogger, updatedLogger, "should have updated logger object")
	assert.NotNil(t, logger, "logger should never be nil after init")
}

func TestInitLoggerSystemLog(t *testing.T) {
	originalLogger := logger
	originalSystemLogActive := systemLogActive
	defer func() { logger, systemLogActive = originalLogger, originalSystemLogActive }()

	err := initLogger(true, []string{})
	assert.Equal(t, err == nil, systemLogActive, "systemLogActive must track whether the system logger was installed")
	if err != nil {
		// Tests running in containers often don't have access to syslog,
		// so we can't depend on syslog being available for testing. If we
		// get an error from the syslog setup we just warn and skip test.
		t.Logf("System log not available for test, skipping: %s", err)
		assert.NotNil(t, logger, "logger should never be nil even after error")
		t.SkipNow()
		return
	}
	assert.NotEqual(t, originalLogger, logger, "should have updated logger object")
	assert.NotNil(t, logger, "logger should never be nil after init")
}

func TestRedactURL(t *testing.T) {
	redacted, ok := redactURL("https://user:secret@metrics.example.com/push")
	assert.True(t, ok)
	assert.NotContains(t, redacted, "secret")
	assert.Contains(t, redacted, "metrics.example.com")

	redacted, ok = redactURL("http://user:secret@host:99999x/")
	assert.False(t, ok, "unparseable URL must not be reported as redacted")
	assert.Empty(t, redacted)
}

func TestPanicOnError(t *testing.T) {
	defer func() {
		if err := recover(); err == nil {
			t.Error("panicOnError should panic, but did not")
		}
	}()

	panicOnError(errors.New("error"))
}

func TestFlagValidation(t *testing.T) {
	// reset establishes a valid baseline so each case toggles exactly one thing.
	reset := func() {
		*enableProf = false
		*enableShutdown = false
		*statusAddress = ""
		*metricsURL = ""
		*serverStatusTargetAddress = ""
		*connectTimeout = 10 * time.Second
		*useWorkloadAPITimeout = 10 * time.Minute
		*alpn = ""
		*minTLSVersion = ""
		*maxTLSVersion = ""
		*requirePQKeyExchange = false
	}
	defer reset()

	reset()
	*enableProf = true
	assert.Error(t, validateFlags(nil), "--enable-pprof implies --status")

	reset()
	*enableShutdown = true
	assert.Error(t, validateFlags(nil), "--enable-shutdown implies --status")

	reset()
	*metricsURL = "127.0.0.1"
	assert.Error(t, validateFlags(nil), "invalid --metrics-url should be rejected")

	reset()
	*serverStatusTargetAddress = "127.0.0.1:8000"
	assert.Error(t, validateFlags(nil), "--target-status should start with http:// or https://")

	reset()
	*connectTimeout = 0
	assert.Error(t, validateFlags(nil), "invalid --connect-timeout should be rejected")

	reset()
	*useWorkloadAPITimeout = -1
	assert.Error(t, validateFlags(nil), "negative --use-workload-api-timeout should be rejected")

	reset()
	*useWorkloadAPITimeout = 0
	assert.NoError(t, validateFlags(nil), "zero --use-workload-api-timeout (wait indefinitely) should be accepted")

	// Parse-rule details are covered in tls_test.go; these two cases just
	// prove that validateFlags wires in validateALPN.
	reset()
	*alpn = "h2, http/1.1"
	assert.NoError(t, validateFlags(nil), "valid --alpn should be accepted")

	reset()
	*alpn = "h2,,http/1.1"
	assert.Error(t, validateFlags(nil), "--alpn with an empty entry should be rejected")

	// Version-rule details are covered in tls_test.go; these cases prove that
	// validateFlags wires in validateTLSVersions.
	reset()
	*minTLSVersion = "TLS1.3"
	assert.NoError(t, validateFlags(nil), "valid --min-tls-version should be accepted")

	reset()
	*minTLSVersion = "TLS1.1"
	assert.Error(t, validateFlags(nil), "unsupported --min-tls-version should be rejected")

	reset()
	*minTLSVersion = "TLS1.3"
	*maxTLSVersion = "TLS1.2"
	assert.Error(t, validateFlags(nil), "--max-tls-version below --min-tls-version should be rejected")

	reset()
	*requirePQKeyExchange = true
	assert.NoError(t, validateFlags(nil), "--require-pq-kex alone should be accepted")

	reset()
	*requirePQKeyExchange = true
	*maxTLSVersion = "TLS1.2"
	assert.Error(t, validateFlags(nil), "--require-pq-kex with --max-tls-version TLS1.2 should be rejected")
}

func TestServerFlagValidation(t *testing.T) {
	// reset establishes a fully valid server config (keystore credential,
	// --allow-all, safe local target) so each case toggles exactly one thing.
	// Building each case from a known-good baseline avoids the trap where an
	// assertion passes for the wrong reason (e.g. failing credential validation
	// before ever reaching the access-control check it claims to exercise).
	reset := func() {
		*serverAllowAll = true
		*serverAllowedCNs = nil
		*serverAllowedOUs = nil
		*serverAllowedDNSs = nil
		*serverAllowedIPs = nil
		*serverAllowedURIs = nil
		*serverAllowPolicy = ""
		*serverAllowQuery = ""
		*serverAllowSpkiPin = nil
		*serverDisableAuth = false
		*useWorkloadAPI = false
		*keystorePaths = []string{"file"}
		*keystorePasses = nil
		*certPaths = nil
		*keyPaths = nil
		keychainIdentity = nil
		keychainIssuer = nil
		*serverAutoACMEFQDN = ""
		*serverForwardAddress = "127.0.0.1:8080"
		*serverUnsafeTarget = false
		*serverProxyProtocol = false
		*serverProxyProtocolMode = ""
		*enabledCipherSuites = "AES,CHACHA"
		decodedServerPins = nil
		*requirePQAuth = false
	}
	defer reset()

	// Sanity: the baseline itself is valid.
	reset()
	assert.NoError(t, serverValidateFlags(), "baseline server config should be valid")

	// Several identities are served in order of preference ...
	reset()
	*keystorePaths = []string{"pq.p12", "classical.p12"}
	assert.NoError(t, serverValidateFlags(), "two keystores should be valid")

	// ... but not alongside ACME, which manages its own certificate.
	reset()
	*serverAutoACMEFQDN = "example.com"
	assert.Error(t, serverValidateFlags(), "keystore with --auto-acme-cert should be rejected")

	// --require-pq-auth needs a client certificate to apply to.
	reset()
	*requirePQAuth = true
	assert.NoError(t, serverValidateFlags(), "--require-pq-auth with client auth should be accepted")

	reset()
	*requirePQAuth = true
	*serverDisableAuth = true
	assert.Error(t, serverValidateFlags(), "--require-pq-auth with --disable-authentication should be rejected")

	// No access control mechanism at all is rejected.
	reset()
	*serverAllowAll = false
	assert.Error(t, serverValidateFlags(), "at least one access control flag is required")

	// --allow-all is mutually exclusive with every other access control flag.
	for name, set := range map[string]func(){
		"--allow-cn":  func() { *serverAllowedCNs = []string{"test"} },
		"--allow-ou":  func() { *serverAllowedOUs = []string{"test"} },
		"--allow-dns": func() { *serverAllowedDNSs = []string{"test"} },
		"--allow-ip":  func() { *serverAllowedIPs = []net.IP{net.IPv4(0, 0, 0, 0)} },
		"--allow-uri": func() { *serverAllowedURIs = []string{"spiffe://example.com/*"} },
	} {
		reset()
		set()
		assert.Error(t, serverValidateFlags(), "--allow-all is mutually exclusive with "+name)
	}

	// --allow-all is mutually exclusive with the OPA flags.
	reset()
	*serverAllowPolicy = "policy"
	*serverAllowQuery = "query"
	assert.Error(t, serverValidateFlags(), "--allow-all is mutually exclusive with OPA flags")

	// The OPA flags must be supplied together.
	reset()
	*serverAllowAll = false
	*serverAllowPolicy = "policy"
	assert.Error(t, serverValidateFlags(), "--allow-policy needs --allow-query")

	reset()
	*serverAllowAll = false
	*serverAllowQuery = "query"
	assert.Error(t, serverValidateFlags(), "--allow-query needs --allow-policy")

	// OPA flags MAY be combined with the --allow-* subject flags (they are
	// OR'd together at authorization time), on the server just as on the client.
	for name, set := range map[string]func(){
		"--allow-cn":  func() { *serverAllowedCNs = []string{"test"} },
		"--allow-ou":  func() { *serverAllowedOUs = []string{"test"} },
		"--allow-dns": func() { *serverAllowedDNSs = []string{"test"} },
		"--allow-ip":  func() { *serverAllowedIPs = []net.IP{net.IPv4(0, 0, 0, 0)} },
		"--allow-uri": func() { *serverAllowedURIs = []string{"spiffe://example.com/*"} },
	} {
		reset()
		*serverAllowAll = false
		*serverAllowPolicy = "policy"
		*serverAllowQuery = "query"
		set()
		assert.NoError(t, serverValidateFlags(), "OPA flags may be combined with "+name)
	}

	// --disable-authentication is a valid standalone access mode, but conflicts
	// with any other access control flag.
	reset()
	*serverAllowAll = false
	*serverDisableAuth = true
	assert.NoError(t, serverValidateFlags(), "--disable-authentication alone should be valid")

	reset()
	*serverDisableAuth = true // baseline still has --allow-all set
	assert.Error(t, serverValidateFlags(), "--disable-authentication is mutually exclusive with --allow-all")

	reset()
	*serverAllowAll = false
	*serverDisableAuth = true
	*serverAllowedCNs = []string{"test"}
	assert.Error(t, serverValidateFlags(), "--disable-authentication is mutually exclusive with --allow-cn")

	// Credential validation.
	reset()
	*keystorePaths = nil
	err := serverValidateFlags()
	assert.Error(t, err, "at least one credential source is required")
	assert.Contains(t, err.Error(), "at least one of")

	reset()
	*keystorePaths = nil
	*keyPaths = []string{"file"}
	assert.Error(t, serverValidateFlags(), "--key without --cert should be rejected")

	reset()
	*keystorePaths = nil
	*certPaths = []string{"file"}
	assert.Error(t, serverValidateFlags(), "--cert without --key should be rejected")

	reset()
	*certPaths = []string{"file"}
	*keyPaths = []string{"file"}
	assert.Error(t, serverValidateFlags(), "--keystore and --cert/--key are mutually exclusive")

	reset()
	test := "test"
	keychainIdentity = &test
	assert.Error(t, serverValidateFlags(), "--keystore and --keychain-identity are mutually exclusive")

	reset()
	keychainIssuer = &test
	assert.Error(t, serverValidateFlags(), "--keystore and --keychain-issuer are mutually exclusive")

	// Target validation: non-local targets are rejected unless --unsafe-target.
	reset()
	*serverForwardAddress = "example.com:443"
	assert.Error(t, serverValidateFlags(), "should reject non-local address if --unsafe-target not set")

	// Cipher suite validation.
	reset()
	*enabledCipherSuites = "ABC"
	assert.Error(t, serverValidateFlags(), "invalid cipher suite option should be rejected")

	// PROXY protocol flags are mutually exclusive; either alone is fine.
	reset()
	*serverProxyProtocol = true
	*serverProxyProtocolMode = "tls"
	assert.Error(t, serverValidateFlags(), "--proxy-protocol and --proxy-protocol-mode are mutually exclusive")

	reset()
	*serverProxyProtocolMode = "tls"
	assert.NoError(t, serverValidateFlags(), "--proxy-protocol-mode alone should be valid")
}

func TestClientFlagValidation(t *testing.T) {
	// reset establishes a fully valid client config (keystore credential, safe
	// listen, valid target) so each case toggles exactly one thing.
	reset := func() {
		*keystorePaths = []string{"file"}
		*keystorePasses = nil
		*certPaths = nil
		*keyPaths = nil
		keychainIdentity = nil
		keychainIssuer = nil
		*clientDisableAuth = false
		*useWorkloadAPI = false
		*clientUnsafeListen = false
		*clientListenAddress = "127.0.0.1:8080"
		*clientForwardAddress = "localhost:8443"
		*enabledCipherSuites = "AES,CHACHA"
		*clientAllowPolicy = ""
		*clientAllowQuery = ""
		*clientVerifySpkiPin = nil
		decodedClientPins = nil
		*clientProxy = nil
		*clientProxyKeystorePath = ""
		*clientProxyStorePass = ""
		*clientProxyCertPath = ""
		*clientProxyKeyPath = ""
		*clientProxyCABundlePath = ""
	}
	defer reset()

	// Sanity: the baseline itself is valid.
	reset()
	assert.NoError(t, clientValidateFlags(), "baseline client config should be valid")

	// The shape of the repeatable identity flags (one --key per --cert, at
	// most one --storepass per --keystore) is checked by the credential
	// validators of both modes; exercise it against the client baseline.
	reset()
	*keystorePaths = nil
	*certPaths = []string{"pq.crt", "classical.crt"}
	*keyPaths = []string{"pq.key", "classical.key"}
	assert.NoError(t, clientValidateFlags(), "two cert/key pairs should be valid")

	reset()
	*keystorePaths = nil
	*certPaths = []string{"pq.crt", "classical.crt"}
	*keyPaths = []string{"pq.key"}
	assert.Error(t, clientValidateFlags(), "two --cert with one --key should be rejected")

	reset()
	*keystorePaths = nil
	*certPaths = []string{"pq.crt"}
	assert.Error(t, clientValidateFlags(), "--cert without --key should be rejected")

	reset()
	*certPaths = []string{"pq.crt"}
	*keyPaths = []string{"pq.key"}
	assert.Error(t, clientValidateFlags(), "--keystore with --cert/--key should be rejected")

	reset()
	*keystorePaths = []string{"pq.p12", "classical.p12"}
	*keystorePasses = []string{"pq-secret"}
	assert.NoError(t, clientValidateFlags(), "fewer --storepass than --keystore should be valid")
	*keystorePasses = []string{"pq-secret", "classical-secret", "extra"}
	assert.Error(t, clientValidateFlags(), "more --storepass than --keystore should be rejected")

	reset()
	*keystorePaths = nil
	*clientDisableAuth = true
	*keystorePasses = []string{"secret"}
	assert.NoError(t, clientValidateFlags(), "a single --storepass without --keystore is tolerated")

	reset()
	*keystorePaths = nil
	*useWorkloadAPI = true
	*keystorePaths = []string{"a.p12"}
	assert.Error(t, clientValidateFlags(), "keystore with --use-workload-api should be rejected")

	reset()
	*clientListenAddress = "0.0.0.0:8080"
	assert.Error(t, clientValidateFlags(), "unsafe listen should be rejected")

	// Credential source is exactly one of keystore / cert-key / keychain /
	// disable-authentication.
	reset()
	*clientDisableAuth = true
	assert.Error(t, clientValidateFlags(), "--keystore can't be used with --disable-authentication")

	reset()
	*keystorePaths = nil
	*certPaths = []string{"file"}
	*keyPaths = []string{"file"}
	*clientDisableAuth = true
	assert.Error(t, clientValidateFlags(), "--cert/--key can't be used with --disable-authentication")

	reset()
	*certPaths = []string{"file"}
	*keyPaths = []string{"file"}
	assert.Error(t, clientValidateFlags(), "--keystore can't be used with --cert/--key")

	reset()
	test := "test"
	keychainIdentity = &test
	assert.Error(t, clientValidateFlags(), "--keystore can't be used with --keychain-identity")

	reset()
	*keystorePaths = nil
	assert.Error(t, clientValidateFlags(), "one of --keystore or --disable-authentication is required")

	reset()
	*keystorePaths = nil
	*certPaths = []string{"file"}
	assert.Error(t, clientValidateFlags(), "--cert without --key should be rejected")

	reset()
	*keystorePaths = nil
	*keyPaths = []string{"file"}
	assert.Error(t, clientValidateFlags(), "--key without --cert should be rejected")

	reset()
	*enabledCipherSuites = "ABC"
	assert.Error(t, clientValidateFlags(), "invalid cipher suite option should be rejected")

	// OPA flags must be used together, and either-neither is valid.
	reset()
	*clientAllowPolicy = "policy"
	assert.Error(t, clientValidateFlags(), "--verify-policy needs --verify-query")

	reset()
	*clientAllowQuery = "query"
	assert.Error(t, clientValidateFlags(), "--verify-query needs --verify-policy")

	reset()
	*clientAllowPolicy = "policy"
	*clientAllowQuery = "query"
	assert.NoError(t, clientValidateFlags(), "--verify-policy and --verify-query together should be valid")

	reset()
	assert.NoError(t, clientValidateFlags(), "neither OPA flag set should be valid")
}

func TestValidateServerAccessControlSpkiPin(t *testing.T) {
	reset := func() {
		*serverAllowAll = false
		*serverDisableAuth = false
		*useWorkloadAPI = false
	}
	defer reset()

	// --allow-spki-pin on its own is a valid access control mechanism.
	reset()
	require.NoError(t, validateServerAccessControl(false, true, false), "--allow-spki-pin alone should be valid")

	// Combining --allow-spki-pin with any other mechanism is rejected. The
	// message varies by which branch fires (allow-all / disable-auth take
	// precedence), so we only assert that an error is returned.
	reset()
	require.Error(t, validateServerAccessControl(true, true, false), "--allow-spki-pin and other --allow-* flags are mutually exclusive")

	reset()
	require.Error(t, validateServerAccessControl(false, true, true), "--allow-spki-pin and OPA flags are mutually exclusive")

	reset()
	*serverAllowAll = true
	require.Error(t, validateServerAccessControl(false, true, false), "--allow-spki-pin and --allow-all are mutually exclusive")

	reset()
	*serverDisableAuth = true
	require.Error(t, validateServerAccessControl(false, true, false), "--allow-spki-pin and --disable-authentication are mutually exclusive")

	// --allow-spki-pin cannot be combined with the SPIFFE Workload API source.
	reset()
	*useWorkloadAPI = true
	err := validateServerAccessControl(false, true, false)
	if assert.Error(t, err, "--allow-spki-pin and --use-workload-api are mutually exclusive") {
		assert.Contains(t, err.Error(), "--use-workload-api")
	}

	// Sanity: with no mechanism at all, at least one flag is required.
	reset()
	require.Error(t, validateServerAccessControl(false, false, false), "at least one access control flag is required")
}

func TestValidateServerSpkiPinParsing(t *testing.T) {
	validPin := "sha256:" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	// A minimally-valid server config so serverValidateFlags reaches the pin
	// decode/store path: file-based credentials, a safe target, and no other
	// access control flags (pin mode is mutually exclusive with them).
	reset := func() {
		*serverAllowSpkiPin = nil
		*certPaths = []string{"server.crt"}
		*keyPaths = []string{"server.key"}
		*keystorePaths = nil
		*useWorkloadAPI = false
		*serverAutoACMEFQDN = ""
		*serverForwardAddress = "localhost:8080"
		*serverUnsafeTarget = false
		*serverAllowAll = false
		*serverDisableAuth = false
		*serverAllowedCNs = nil
		*serverAllowedOUs = nil
		*serverAllowedDNSs = nil
		*serverAllowedIPs = nil
		*serverAllowedURIs = nil
		*serverAllowPolicy = ""
		*serverAllowQuery = ""
		*serverProxyProtocol = false
		*serverProxyProtocolMode = ""
		decodedServerPins = nil
	}
	defer reset()

	// Valid pins are decoded and stored in decodedServerPins.
	reset()
	*serverAllowSpkiPin = []string{validPin, validPin}
	assert.NoError(t, serverValidateFlags(), "valid --allow-spki-pin should be accepted")
	assert.Len(t, decodedServerPins, 2, "validation should decode the pins into decodedServerPins")

	// A malformed pin fails validation and leaves decodedServerPins nil.
	reset()
	*serverAllowSpkiPin = []string{"sha256:not valid base64 @@@"}
	err := serverValidateFlags()
	if assert.Error(t, err, "malformed --allow-spki-pin should be rejected at validation") {
		assert.Contains(t, err.Error(), "--allow-spki-pin", "error should name the offending flag")
	}
	assert.Nil(t, decodedServerPins, "no pins should be stored on validation failure")

	// A successful decode must not leak into a later in-process run that omits
	// --allow-spki-pin: validateServerPin resets decodedServerPins itself, so
	// this holds even without the test's own reset() clearing it.
	reset()
	*serverAllowSpkiPin = []string{validPin, validPin}
	assert.NoError(t, serverValidateFlags(), "valid --allow-spki-pin should be accepted")
	assert.Len(t, decodedServerPins, 2)
	*serverAllowSpkiPin = nil
	*serverAllowAll = true
	assert.NoError(t, serverValidateFlags(), "baseline without --allow-spki-pin should be accepted")
	assert.Nil(t, decodedServerPins, "decodedServerPins from the earlier run should not leak into this one")
}

func TestValidateClientSpkiPin(t *testing.T) {
	validPin := "sha256:" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	reset := func() {
		*clientVerifySpkiPin = nil
		*clientAllowedCNs = nil
		*clientAllowedOUs = nil
		*clientAllowedDNSs = nil
		*clientAllowedIPs = nil
		*clientAllowedURIs = nil
		*clientAllowPolicy = ""
		*clientAllowQuery = ""
		*clientDisableAuth = false
		*useWorkloadAPI = false
		decodedClientPins = nil
	}
	defer reset()

	reset()
	assert.NoError(t, validateClientPin(), "no --verify-spki-pin should be valid")

	reset()
	*clientVerifySpkiPin = []string{validPin}
	assert.NoError(t, validateClientPin(), "--verify-spki-pin alone should be valid")

	reset()
	*clientVerifySpkiPin = []string{validPin, validPin}
	assert.NoError(t, validateClientPin(), "multiple --verify-spki-pin should be valid")
	assert.Len(t, decodedClientPins, 2, "validation should decode the pins into decodedClientPins")

	// --disable-authentication may be combined with --verify-spki-pin on the
	// client: it only suppresses the client's own certificate, while the pin
	// still authenticates the server (the DoT-style no-client-cert deployment).
	reset()
	*clientVerifySpkiPin = []string{validPin}
	*clientDisableAuth = true
	assert.NoError(t, validateClientPin(), "--verify-spki-pin with --disable-authentication should be valid")

	// Malformed pins are rejected at validation time (before listen/dial).
	reset()
	*clientVerifySpkiPin = []string{"sha256:not valid base64 @@@"}
	assert.Error(t, validateClientPin(), "malformed --verify-spki-pin should be rejected at validation")
	assert.Nil(t, decodedClientPins, "no pins should be stored on validation failure")

	// A successful decode must not leak into a later in-process run that omits
	// --verify-spki-pin: validateClientPin resets decodedClientPins itself, so
	// this holds even without the test's own reset() clearing it.
	reset()
	*clientVerifySpkiPin = []string{validPin, validPin}
	assert.NoError(t, validateClientPin(), "valid --verify-spki-pin should be accepted")
	assert.Len(t, decodedClientPins, 2)
	*clientVerifySpkiPin = nil
	assert.NoError(t, validateClientPin(), "baseline without --verify-spki-pin should be accepted")
	assert.Nil(t, decodedClientPins, "decodedClientPins from the earlier run should not leak into this one")

	conflicts := map[string]func(){
		"--verify-cn":        func() { *clientAllowedCNs = []string{"test"} },
		"--verify-ou":        func() { *clientAllowedOUs = []string{"test"} },
		"--verify-dns-san":   func() { *clientAllowedDNSs = []string{"test"} },
		"--verify-ip-san":    func() { *clientAllowedIPs = []net.IP{net.IPv4(0, 0, 0, 0)} },
		"--verify-uri-san":   func() { *clientAllowedURIs = []string{"spiffe://example.com/*"} },
		"--verify-policy":    func() { *clientAllowPolicy = "policy" },
		"--verify-query":     func() { *clientAllowQuery = "query" },
		"--use-workload-api": func() { *useWorkloadAPI = true },
	}
	for name, set := range conflicts {
		reset()
		*clientVerifySpkiPin = []string{validPin}
		set()
		err := validateClientPin()
		if assert.Error(t, err, "--verify-spki-pin must be mutually exclusive with "+name) {
			assert.Contains(t, err.Error(), "--verify-spki-pin is mutually exclusive")
		}
	}
}

func TestAllowsLocalhost(t *testing.T) {
	*serverUnsafeTarget = false
	assert.True(t, consideredSafe("localhost:1234"), "localhost should be allowed")
	assert.True(t, consideredSafe("127.0.0.1:1234"), "127.0.0.1 should be allowed")
	assert.True(t, consideredSafe("[::1]:1234"), "[::1] should be allowed")
	assert.True(t, consideredSafe("unix:/tmp/foo"), "unix:/tmp/foo should be allowed")
	assert.True(t, consideredSafe("systemd:foo"), "systemd:foo should be allowed")
	assert.True(t, consideredSafe("launchd:foo"), "launchd:foo should be allowed")
}

func TestDisallowsFooDotCom(t *testing.T) {
	*serverUnsafeTarget = false
	assert.False(t, consideredSafe("foo.com:1234"), "foo.com should be disallowed")
	assert.False(t, consideredSafe("alocalhost.com:1234"), "alocalhost.com should be disallowed")
	assert.False(t, consideredSafe("localhost.com.foo.com:1234"), "localhost.com.foo.com should be disallowed")
	assert.False(t, consideredSafe("74.122.190.83:1234"), "random ip address should be disallowed")
}

func TestServerBackendDialerError(t *testing.T) {
	original := *serverForwardAddress
	defer func() { *serverForwardAddress = original }()

	*serverForwardAddress = "invalid"
	_, err := serverBackendDialer()
	assert.Error(t, err, "invalid forward address should not have dialer")
}

func TestValidateServerTargetRejectsSystemd(t *testing.T) {
	original := *serverForwardAddress
	defer func() { *serverForwardAddress = original }()

	*serverForwardAddress = "systemd:foo"
	err := validateServerTarget()
	assert.Error(t, err, "systemd: target should be rejected")
	if err != nil {
		assert.Contains(t, err.Error(), "systemd", "error message should mention the offending network")
	}
}

func TestValidateServerTargetRejectsLaunchd(t *testing.T) {
	original := *serverForwardAddress
	defer func() { *serverForwardAddress = original }()

	*serverForwardAddress = "launchd:foo"
	err := validateServerTarget()
	assert.Error(t, err, "launchd: target should be rejected")
	if err != nil {
		assert.Contains(t, err.Error(), "launchd", "error message should mention the offending network")
	}
}

func TestValidateServerTargetAcceptsUnix(t *testing.T) {
	original := *serverForwardAddress
	defer func() { *serverForwardAddress = original }()

	*serverForwardAddress = "unix:/tmp/ghostunnel-target-test.sock"
	assert.NoError(t, validateServerTarget(), "unix: target should be accepted")
}

func TestServerBackendDialerAcceptsUnix(t *testing.T) {
	original := *serverForwardAddress
	defer func() { *serverForwardAddress = original }()

	*serverForwardAddress = "unix:/tmp/ghostunnel-target-test.sock"
	dial, err := serverBackendDialer()
	assert.NoError(t, err, "unix: target should be accepted")
	assert.NotNil(t, dial, "unix: target should produce a dialer")
}

func TestValidateClientTargetAcceptsUnix(t *testing.T) {
	original := *clientForwardAddress
	defer func() { *clientForwardAddress = original }()

	*clientForwardAddress = "unix:/tmp/ghostunnel-target-test.sock"
	assert.NoError(t, validateClientTarget(), "unix: target should be accepted for client mode")
}

func TestValidateClientTargetRejectsSystemd(t *testing.T) {
	original := *clientForwardAddress
	defer func() { *clientForwardAddress = original }()

	*clientForwardAddress = "systemd:foo"
	err := validateClientTarget()
	assert.Error(t, err, "systemd: target should be rejected for client mode")
	if err != nil {
		assert.Contains(t, err.Error(), "systemd", "error message should mention the offending network")
	}
}

func TestValidateClientTargetRejectsLaunchd(t *testing.T) {
	original := *clientForwardAddress
	defer func() { *clientForwardAddress = original }()

	*clientForwardAddress = "launchd:foo"
	err := validateClientTarget()
	assert.Error(t, err, "launchd: target should be rejected for client mode")
	if err != nil {
		assert.Contains(t, err.Error(), "launchd", "error message should mention the offending network")
	}
}

func TestValidateClientTargetAcceptsTCP(t *testing.T) {
	original := *clientForwardAddress
	defer func() { *clientForwardAddress = original }()

	*clientForwardAddress = "localhost:8443"
	assert.NoError(t, validateClientTarget(), "localhost:PORT target should be accepted for client mode")
}

func TestValidateClientTargetRejectsMalformed(t *testing.T) {
	original := *clientForwardAddress
	defer func() { *clientForwardAddress = original }()

	*clientForwardAddress = "no-port-here"
	err := validateClientTarget()
	assert.Error(t, err, "malformed target should be rejected")
	if err != nil {
		assert.Contains(t, err.Error(), "invalid --target address", "error should identify the bad flag")
	}
}

func TestValidateServerTargetRejectsMalformed(t *testing.T) {
	originalAddr := *serverForwardAddress
	originalUnsafe := *serverUnsafeTarget
	defer func() {
		*serverForwardAddress = originalAddr
		*serverUnsafeTarget = originalUnsafe
	}()

	// --unsafe-target bypasses the consideredSafe gate so the parse path
	// runs on a malformed input.
	*serverUnsafeTarget = true
	*serverForwardAddress = "no-port-here"
	err := validateServerTarget()
	assert.Error(t, err, "malformed target should be rejected even with --unsafe-target")
	if err != nil {
		assert.Contains(t, err.Error(), "invalid --target address", "error should identify the bad flag")
	}
}

func TestValidateStatusAddress(t *testing.T) {
	original := *statusAddress
	defer func() { *statusAddress = original }()

	cases := []struct {
		input     string
		wantErr   bool
		errSubstr string
	}{
		{input: "", wantErr: false},
		{input: "localhost:8080", wantErr: false},
		{input: "http://localhost:8080", wantErr: false},
		{input: "https://localhost:8080", wantErr: false},
		{input: "unix:/tmp/foo", wantErr: false},
		{input: "systemd:status", wantErr: false},
		{input: "launchd:status", wantErr: false},
		{input: "http://unix:/tmp/foo", wantErr: true, errSubstr: "unix"},
		{input: "http://systemd:status", wantErr: true, errSubstr: "systemd"},
		{input: "http://launchd:status", wantErr: true, errSubstr: "launchd"},
		{input: "https://unix:/tmp/foo", wantErr: true, errSubstr: "unix"},
		{input: "https://systemd:status", wantErr: true, errSubstr: "systemd"},
		{input: "https://launchd:status", wantErr: true, errSubstr: "launchd"},
		{input: "garbage", wantErr: true},
	}
	for _, c := range cases {
		*statusAddress = c.input
		err := validateStatusAddress()
		if c.wantErr {
			assert.Error(t, err, "input %q should be rejected", c.input)
			if err != nil && c.errSubstr != "" {
				assert.Contains(t, err.Error(), c.errSubstr, "error for %q should mention %q", c.input, c.errSubstr)
			}
		} else {
			assert.NoError(t, err, "input %q should be accepted", c.input)
		}
	}
}

func TestInvalidCABundle(t *testing.T) {
	cmd := []string{
		"server",
		"--cacert", "/dev/null",
		"--target", "localhost:8080",
		"--keystore", "keystore.p12",
		"--listen", "localhost:8080",
	}
	if runtime.GOOS == "linux" {
		// Disable landlock so we don't inadvertently affect later unit tests.
		cmd = append(cmd, "--disable-landlock")
	}
	err := run(cmd)
	assert.Error(t, err, "invalid CA bundle should exit with error")
}

func TestProxyLoggingFlags(t *testing.T) {
	assert.Equal(t, proxy.LogEverything, proxyLoggerFlags([]string{""}))
	assert.Equal(t, proxy.LogEverything & ^proxy.LogConnections, proxyLoggerFlags([]string{"conns"}))
	assert.Equal(t, proxy.LogEverything & ^proxy.LogConnectionErrors, proxyLoggerFlags([]string{"conn-errs"}))
	assert.Equal(t, proxy.LogEverything & ^proxy.LogHandshakeErrors, proxyLoggerFlags([]string{"handshake-errs"}))
	assert.Equal(t, proxy.LogConnectionErrors, proxyLoggerFlags([]string{"conns", "handshake-errs"}))
	assert.Equal(t, proxy.LogConnections, proxyLoggerFlags([]string{"conn-errs", "handshake-errs"}))
	assert.Equal(t, proxy.LogHandshakeErrors, proxyLoggerFlags([]string{"conns", "conn-errs"}))
}

func TestServerProxyProtoMode(t *testing.T) {
	// Save and restore globals
	origProto := *serverProxyProtocol
	origMode := *serverProxyProtocolMode
	defer func() {
		*serverProxyProtocol = origProto
		*serverProxyProtocolMode = origMode
	}()

	// Neither flag set → Off
	*serverProxyProtocol = false
	*serverProxyProtocolMode = ""
	assert.Equal(t, proxy.ProxyProtocolOff, serverProxyProtoMode())

	// Only --proxy-protocol → Conn
	*serverProxyProtocol = true
	*serverProxyProtocolMode = ""
	assert.Equal(t, proxy.ProxyProtocolConn, serverProxyProtoMode())

	// Only --proxy-protocol-mode=tls → TLS
	*serverProxyProtocol = false
	*serverProxyProtocolMode = "tls"
	assert.Equal(t, proxy.ProxyProtocolTLS, serverProxyProtoMode())

	// Only --proxy-protocol-mode=tls-full → TLSFull
	*serverProxyProtocol = false
	*serverProxyProtocolMode = "tls-full"
	assert.Equal(t, proxy.ProxyProtocolTLSFull, serverProxyProtoMode())

	// Only --proxy-protocol-mode=conn → Conn
	*serverProxyProtocol = false
	*serverProxyProtocolMode = "conn"
	assert.Equal(t, proxy.ProxyProtocolConn, serverProxyProtoMode())

	// Both set: validation rejects this combination
	*serverProxyProtocol = true
	*serverProxyProtocolMode = "tls-full"
	err := validateServerProxyProtocol()
	assert.ErrorContains(t, err, "mutually exclusive")
}

// failingTLSConfigSource is a mock TLSConfigSource that always returns errors
type failingTLSConfigSource struct{}

func (f *failingTLSConfigSource) Reload() error {
	return nil
}

func (f *failingTLSConfigSource) CanServe() bool {
	return false
}

func (f *failingTLSConfigSource) GetClientConfig(base *tls.Config) (certloader.TLSClientConfig, error) {
	return nil, errors.New("test error: GetClientConfig failed")
}

func (f *failingTLSConfigSource) GetServerConfig(base *tls.Config) (certloader.TLSServerConfig, error) {
	return nil, errors.New("test error: GetServerConfig failed")
}

func TestGetServerConfigReturnsError(t *testing.T) {
	source := &failingTLSConfigSource{}
	_, err := getServerConfig(source, nil)
	if err == nil {
		t.Error("expected error when GetServerConfig fails")
	}
}

func TestGetClientConfigReturnsError(t *testing.T) {
	source := &failingTLSConfigSource{}
	_, err := getClientConfig(source, nil)
	if err == nil {
		t.Error("expected error when GetClientConfig fails")
	}
}

// writeTempFile creates a temp file with the given content and returns its path.
// The caller should defer os.Remove on the returned path.
func writeTempFile(t *testing.T, prefix string, content []byte) string {
	t.Helper()
	f, err := os.CreateTemp("", prefix)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(content); err != nil {
		t.Fatal(err)
	}
	f.Sync()
	f.Close()
	return f.Name()
}

func TestGetTLSConfigSourceCertPath(t *testing.T) {
	certFile := writeTempFile(t, "test-cert-*.pem", []byte(testKeystoreCertOnly))
	defer os.Remove(certFile)
	keyFile := writeTempFile(t, "test-key-*.pem", []byte(testKeystoreKeyPath))
	defer os.Remove(keyFile)
	caFile := writeTempFile(t, "test-ca-*.pem", []byte(testCertificate))
	defer os.Remove(caFile)

	// Save and restore global flag state
	origKeystorePath := *keystorePaths
	origCertPath := *certPaths
	origKeyPath := *keyPaths
	origCaBundlePath := *caBundlePath
	origUseWorkloadAPI := *useWorkloadAPI
	origServerAutoACMEFQDN := *serverAutoACMEFQDN
	defer func() {
		*keystorePaths = origKeystorePath
		*certPaths = origCertPath
		*keyPaths = origKeyPath
		*caBundlePath = origCaBundlePath
		*useWorkloadAPI = origUseWorkloadAPI
		*serverAutoACMEFQDN = origServerAutoACMEFQDN
	}()

	*useWorkloadAPI = false
	*serverAutoACMEFQDN = ""
	*keystorePaths = nil
	*certPaths = []string{certFile}
	*keyPaths = []string{keyFile}
	*caBundlePath = caFile

	source, err := getTLSConfigSource(false)
	assert.NoError(t, err, "should be able to create TLS config source from cert/key files")
	assert.NotNil(t, source, "TLS config source should not be nil")
}

func TestGetTLSConfigSourceKeystore(t *testing.T) {
	ksFile := writeTempFile(t, "test-ks-*.p12", testKeystore)
	defer os.Remove(ksFile)
	caFile := writeTempFile(t, "test-ca-*.pem", []byte(testCertificate))
	defer os.Remove(caFile)

	origKeystorePath := *keystorePaths
	origCertPath := *certPaths
	origKeyPath := *keyPaths
	origCaBundlePath := *caBundlePath
	origUseWorkloadAPI := *useWorkloadAPI
	origServerAutoACMEFQDN := *serverAutoACMEFQDN
	origKeystorePass := *keystorePasses
	defer func() {
		*keystorePaths = origKeystorePath
		*certPaths = origCertPath
		*keyPaths = origKeyPath
		*caBundlePath = origCaBundlePath
		*useWorkloadAPI = origUseWorkloadAPI
		*serverAutoACMEFQDN = origServerAutoACMEFQDN
		*keystorePasses = origKeystorePass
	}()

	*useWorkloadAPI = false
	*serverAutoACMEFQDN = ""
	*keystorePaths = []string{ksFile}
	*certPaths = nil
	*keyPaths = nil
	*caBundlePath = caFile
	*keystorePasses = []string{testKeystorePassword}

	source, err := getTLSConfigSource(false)
	assert.NoError(t, err, "should be able to create TLS config source from keystore")
	assert.NotNil(t, source, "TLS config source should not be nil")
}

func TestGetTLSConfigSourceInvalidCert(t *testing.T) {
	origKeystorePath := *keystorePaths
	origCertPath := *certPaths
	origKeyPath := *keyPaths
	origCaBundlePath := *caBundlePath
	origUseWorkloadAPI := *useWorkloadAPI
	origServerAutoACMEFQDN := *serverAutoACMEFQDN
	defer func() {
		*keystorePaths = origKeystorePath
		*certPaths = origCertPath
		*keyPaths = origKeyPath
		*caBundlePath = origCaBundlePath
		*useWorkloadAPI = origUseWorkloadAPI
		*serverAutoACMEFQDN = origServerAutoACMEFQDN
	}()

	caFile := writeTempFile(t, "test-ca-*.pem", []byte(testCertificate))
	defer os.Remove(caFile)

	*useWorkloadAPI = false
	*serverAutoACMEFQDN = ""
	*keystorePaths = []string{"nonexistent-keystore.p12"}
	*certPaths = nil
	*keyPaths = nil
	*caBundlePath = caFile

	_, err := getTLSConfigSource(false)
	assert.Error(t, err, "should fail with invalid cert path")
}

func TestGetTLSConfigSourceNoCert(t *testing.T) {
	origKeystorePath := *keystorePaths
	origCertPath := *certPaths
	origKeyPath := *keyPaths
	origCaBundlePath := *caBundlePath
	origUseWorkloadAPI := *useWorkloadAPI
	origServerAutoACMEFQDN := *serverAutoACMEFQDN
	defer func() {
		*keystorePaths = origKeystorePath
		*certPaths = origCertPath
		*keyPaths = origKeyPath
		*caBundlePath = origCaBundlePath
		*useWorkloadAPI = origUseWorkloadAPI
		*serverAutoACMEFQDN = origServerAutoACMEFQDN
	}()

	caFile := writeTempFile(t, "test-ca-*.pem", []byte(testCertificate))
	defer os.Remove(caFile)

	*useWorkloadAPI = false
	*serverAutoACMEFQDN = ""
	*keystorePaths = nil
	*certPaths = nil
	*keyPaths = nil
	*caBundlePath = caFile

	source, err := getTLSConfigSource(false)
	assert.NoError(t, err, "should be able to create TLS config source with no cert")
	assert.NotNil(t, source, "TLS config source should not be nil")
}

func TestServerValidateFlagsACMEMissingEmail(t *testing.T) {
	origServerAutoACMEFQDN := *serverAutoACMEFQDN
	origServerAutoACMEEmail := *serverAutoACMEEmail
	origServerAutoACMEAgreedTOS := *serverAutoACMEAgreedTOS
	origKeystorePath := *keystorePaths
	origCertPath := *certPaths
	origKeyPath := *keyPaths
	origServerDisableAuth := *serverDisableAuth
	origServerAllowAll := *serverAllowAll
	origServerAllowedCNs := *serverAllowedCNs
	origServerAllowedOUs := *serverAllowedOUs
	origServerAllowedDNSs := *serverAllowedDNSs
	origServerAllowedIPs := *serverAllowedIPs
	origServerAllowedURIs := *serverAllowedURIs
	origServerAllowPolicy := *serverAllowPolicy
	origServerAllowQuery := *serverAllowQuery
	origServerForwardAddress := *serverForwardAddress
	origServerUnsafeTarget := *serverUnsafeTarget
	origEnabledCipherSuites := *enabledCipherSuites
	defer func() {
		*serverAutoACMEFQDN = origServerAutoACMEFQDN
		*serverAutoACMEEmail = origServerAutoACMEEmail
		*serverAutoACMEAgreedTOS = origServerAutoACMEAgreedTOS
		*keystorePaths = origKeystorePath
		*certPaths = origCertPath
		*keyPaths = origKeyPath
		*serverDisableAuth = origServerDisableAuth
		*serverAllowAll = origServerAllowAll
		*serverAllowedCNs = origServerAllowedCNs
		*serverAllowedOUs = origServerAllowedOUs
		*serverAllowedDNSs = origServerAllowedDNSs
		*serverAllowedIPs = origServerAllowedIPs
		*serverAllowedURIs = origServerAllowedURIs
		*serverAllowPolicy = origServerAllowPolicy
		*serverAllowQuery = origServerAllowQuery
		*serverForwardAddress = origServerForwardAddress
		*serverUnsafeTarget = origServerUnsafeTarget
		*enabledCipherSuites = origEnabledCipherSuites
	}()

	// ACME is the only credential source
	*keystorePaths = nil
	*certPaths = nil
	*keyPaths = nil
	*serverAutoACMEFQDN = "example.com"
	*serverAutoACMEEmail = ""
	*serverAutoACMEAgreedTOS = true
	// Use disable-authentication to bypass access control checks
	*serverDisableAuth = true
	*serverAllowAll = false
	*serverAllowedCNs = nil
	*serverAllowedOUs = nil
	*serverAllowedDNSs = nil
	*serverAllowedIPs = nil
	*serverAllowedURIs = nil
	*serverAllowPolicy = ""
	*serverAllowQuery = ""
	*serverForwardAddress = "localhost:8080"
	*serverUnsafeTarget = false
	*enabledCipherSuites = "AES,CHACHA"

	err := serverValidateFlags()
	assert.Error(t, err, "ACME without email should be rejected")
	assert.Contains(t, err.Error(), "auto-acme-email", "error should mention missing email")
}

func TestServerValidateFlagsACMEMissingTOS(t *testing.T) {
	origServerAutoACMEFQDN := *serverAutoACMEFQDN
	origServerAutoACMEEmail := *serverAutoACMEEmail
	origServerAutoACMEAgreedTOS := *serverAutoACMEAgreedTOS
	origKeystorePath := *keystorePaths
	origCertPath := *certPaths
	origKeyPath := *keyPaths
	origServerDisableAuth := *serverDisableAuth
	origServerAllowAll := *serverAllowAll
	origServerAllowedCNs := *serverAllowedCNs
	origServerAllowedOUs := *serverAllowedOUs
	origServerAllowedDNSs := *serverAllowedDNSs
	origServerAllowedIPs := *serverAllowedIPs
	origServerAllowedURIs := *serverAllowedURIs
	origServerAllowPolicy := *serverAllowPolicy
	origServerAllowQuery := *serverAllowQuery
	origServerForwardAddress := *serverForwardAddress
	origServerUnsafeTarget := *serverUnsafeTarget
	origEnabledCipherSuites := *enabledCipherSuites
	defer func() {
		*serverAutoACMEFQDN = origServerAutoACMEFQDN
		*serverAutoACMEEmail = origServerAutoACMEEmail
		*serverAutoACMEAgreedTOS = origServerAutoACMEAgreedTOS
		*keystorePaths = origKeystorePath
		*certPaths = origCertPath
		*keyPaths = origKeyPath
		*serverDisableAuth = origServerDisableAuth
		*serverAllowAll = origServerAllowAll
		*serverAllowedCNs = origServerAllowedCNs
		*serverAllowedOUs = origServerAllowedOUs
		*serverAllowedDNSs = origServerAllowedDNSs
		*serverAllowedIPs = origServerAllowedIPs
		*serverAllowedURIs = origServerAllowedURIs
		*serverAllowPolicy = origServerAllowPolicy
		*serverAllowQuery = origServerAllowQuery
		*serverForwardAddress = origServerForwardAddress
		*serverUnsafeTarget = origServerUnsafeTarget
		*enabledCipherSuites = origEnabledCipherSuites
	}()

	// ACME is the only credential source
	*keystorePaths = nil
	*certPaths = nil
	*keyPaths = nil
	*serverAutoACMEFQDN = "example.com"
	*serverAutoACMEEmail = "test@example.com"
	*serverAutoACMEAgreedTOS = false
	// Use disable-authentication to bypass access control checks
	*serverDisableAuth = true
	*serverAllowAll = false
	*serverAllowedCNs = nil
	*serverAllowedOUs = nil
	*serverAllowedDNSs = nil
	*serverAllowedIPs = nil
	*serverAllowedURIs = nil
	*serverAllowPolicy = ""
	*serverAllowQuery = ""
	*serverForwardAddress = "localhost:8080"
	*serverUnsafeTarget = false
	*enabledCipherSuites = "AES,CHACHA"

	err := serverValidateFlags()
	assert.Error(t, err, "ACME without TOS agreement should be rejected")
	assert.Contains(t, err.Error(), "auto-acme-agree-to-tos", "error should mention missing TOS")
}

func TestClientBackendDialerWithOPA(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on windows")
	}

	origKeystorePath := *keystorePaths
	origCertPath := *certPaths
	origKeyPath := *keyPaths
	origCaBundlePath := *caBundlePath
	origClientServerName := *clientServerName
	origClientAllowedURIs := *clientAllowedURIs
	origClientAllowPolicy := *clientAllowPolicy
	origClientAllowQuery := *clientAllowQuery
	origConnectTimeout := *connectTimeout
	origEnabledCipherSuites := *enabledCipherSuites
	defer func() {
		*keystorePaths = origKeystorePath
		*certPaths = origCertPath
		*keyPaths = origKeyPath
		*caBundlePath = origCaBundlePath
		*clientServerName = origClientServerName
		*clientAllowedURIs = origClientAllowedURIs
		*clientAllowPolicy = origClientAllowPolicy
		*clientAllowQuery = origClientAllowQuery
		*connectTimeout = origConnectTimeout
		*enabledCipherSuites = origEnabledCipherSuites
	}()

	certFile := writeTempFile(t, "test-cert-*.pem", []byte(testKeystoreCertOnly))
	defer os.Remove(certFile)
	keyFile := writeTempFile(t, "test-key-*.pem", []byte(testKeystoreKeyPath))
	defer os.Remove(keyFile)
	caFile := writeTempFile(t, "test-ca-*.pem", []byte(testCertificate))
	defer os.Remove(caFile)

	// Create a temp OPA policy file
	policyFile, err := os.CreateTemp("", "test-policy-*.rego")
	assert.NoError(t, err)
	defer os.Remove(policyFile.Name())

	_, err = policyFile.WriteString(`package policy
import input
default allow := true
`)
	assert.NoError(t, err)
	policyFile.Sync()
	policyFile.Close()

	*keystorePaths = nil
	*certPaths = []string{certFile}
	*keyPaths = []string{keyFile}
	*caBundlePath = caFile
	*clientServerName = "localhost"
	*clientAllowedURIs = []string{"spiffe://ghostunnel/*"}
	*clientAllowPolicy = policyFile.Name()
	*clientAllowQuery = "data.policy.allow"
	*connectTimeout = 10 * time.Second
	*enabledCipherSuites = "AES,CHACHA"

	source, err := getTLSConfigSource(false)
	assert.NoError(t, err, "should create TLS config source")

	dial, regoPolicy, _, err := clientBackendDialer(source, "tcp", "localhost:8443", "localhost")
	assert.NoError(t, err, "should create client backend dialer with OPA")
	assert.NotNil(t, dial, "dialer should not be nil")
	assert.NotNil(t, regoPolicy, "rego policy should not be nil")
}

func TestClientBackendDialerWithServerNameOverride(t *testing.T) {
	origKeystorePath := *keystorePaths
	origCertPath := *certPaths
	origKeyPath := *keyPaths
	origCaBundlePath := *caBundlePath
	origClientServerName := *clientServerName
	origClientAllowedURIs := *clientAllowedURIs
	origClientAllowPolicy := *clientAllowPolicy
	origClientAllowQuery := *clientAllowQuery
	origConnectTimeout := *connectTimeout
	origEnabledCipherSuites := *enabledCipherSuites
	defer func() {
		*keystorePaths = origKeystorePath
		*certPaths = origCertPath
		*keyPaths = origKeyPath
		*caBundlePath = origCaBundlePath
		*clientServerName = origClientServerName
		*clientAllowedURIs = origClientAllowedURIs
		*clientAllowPolicy = origClientAllowPolicy
		*clientAllowQuery = origClientAllowQuery
		*connectTimeout = origConnectTimeout
		*enabledCipherSuites = origEnabledCipherSuites
	}()

	certFile := writeTempFile(t, "test-cert-*.pem", []byte(testKeystoreCertOnly))
	defer os.Remove(certFile)
	keyFile := writeTempFile(t, "test-key-*.pem", []byte(testKeystoreKeyPath))
	defer os.Remove(keyFile)
	caFile := writeTempFile(t, "test-ca-*.pem", []byte(testCertificate))
	defer os.Remove(caFile)

	*keystorePaths = nil
	*certPaths = []string{certFile}
	*keyPaths = []string{keyFile}
	*caBundlePath = caFile
	*clientServerName = "override.example.com"
	*clientAllowedURIs = nil
	*clientAllowPolicy = ""
	*clientAllowQuery = ""
	*connectTimeout = 10 * time.Second
	*enabledCipherSuites = "AES,CHACHA"

	source, err := getTLSConfigSource(false)
	assert.NoError(t, err, "should create TLS config source")

	dial, regoPolicy, _, err := clientBackendDialer(source, "tcp", "localhost:8443", "localhost")
	assert.NoError(t, err, "should create client backend dialer with server name override")
	assert.NotNil(t, dial, "dialer should not be nil")
	assert.Nil(t, regoPolicy, "rego policy should be nil when not configured")
}

func TestClientBackendDialerInvalidURI(t *testing.T) {
	origKeystorePath := *keystorePaths
	origCertPath := *certPaths
	origKeyPath := *keyPaths
	origCaBundlePath := *caBundlePath
	origClientServerName := *clientServerName
	origClientAllowedURIs := *clientAllowedURIs
	origClientAllowPolicy := *clientAllowPolicy
	origClientAllowQuery := *clientAllowQuery
	origConnectTimeout := *connectTimeout
	origEnabledCipherSuites := *enabledCipherSuites
	defer func() {
		*keystorePaths = origKeystorePath
		*certPaths = origCertPath
		*keyPaths = origKeyPath
		*caBundlePath = origCaBundlePath
		*clientServerName = origClientServerName
		*clientAllowedURIs = origClientAllowedURIs
		*clientAllowPolicy = origClientAllowPolicy
		*clientAllowQuery = origClientAllowQuery
		*connectTimeout = origConnectTimeout
		*enabledCipherSuites = origEnabledCipherSuites
	}()

	certFile := writeTempFile(t, "test-cert-*.pem", []byte(testKeystoreCertOnly))
	defer os.Remove(certFile)
	keyFile := writeTempFile(t, "test-key-*.pem", []byte(testKeystoreKeyPath))
	defer os.Remove(keyFile)
	caFile := writeTempFile(t, "test-ca-*.pem", []byte(testCertificate))
	defer os.Remove(caFile)

	*keystorePaths = nil
	*certPaths = []string{certFile}
	*keyPaths = []string{keyFile}
	*caBundlePath = caFile
	*clientServerName = ""
	// An empty string is the only invalid URI pattern for the wildcard compiler
	*clientAllowedURIs = []string{""}
	*clientAllowPolicy = ""
	*clientAllowQuery = ""
	*connectTimeout = 10 * time.Second
	*enabledCipherSuites = "AES,CHACHA"

	source, err := getTLSConfigSource(false)
	assert.NoError(t, err, "should create TLS config source")

	_, _, _, err = clientBackendDialer(source, "tcp", "localhost:8443", "localhost")
	assert.Error(t, err, "should fail with empty URI pattern")
}

func TestClientBackendDialerInvalidOPAPolicy(t *testing.T) {
	origKeystorePath := *keystorePaths
	origCertPath := *certPaths
	origKeyPath := *keyPaths
	origCaBundlePath := *caBundlePath
	origClientServerName := *clientServerName
	origClientAllowedURIs := *clientAllowedURIs
	origClientAllowPolicy := *clientAllowPolicy
	origClientAllowQuery := *clientAllowQuery
	origConnectTimeout := *connectTimeout
	origEnabledCipherSuites := *enabledCipherSuites
	defer func() {
		*keystorePaths = origKeystorePath
		*certPaths = origCertPath
		*keyPaths = origKeyPath
		*caBundlePath = origCaBundlePath
		*clientServerName = origClientServerName
		*clientAllowedURIs = origClientAllowedURIs
		*clientAllowPolicy = origClientAllowPolicy
		*clientAllowQuery = origClientAllowQuery
		*connectTimeout = origConnectTimeout
		*enabledCipherSuites = origEnabledCipherSuites
	}()

	certFile := writeTempFile(t, "test-cert-*.pem", []byte(testKeystoreCertOnly))
	defer os.Remove(certFile)
	keyFile := writeTempFile(t, "test-key-*.pem", []byte(testKeystoreKeyPath))
	defer os.Remove(keyFile)
	caFile := writeTempFile(t, "test-ca-*.pem", []byte(testCertificate))
	defer os.Remove(caFile)

	*keystorePaths = nil
	*certPaths = []string{certFile}
	*keyPaths = []string{keyFile}
	*caBundlePath = caFile
	*clientServerName = ""
	*clientAllowedURIs = nil
	*clientAllowPolicy = "/nonexistent/policy.rego"
	*clientAllowQuery = "data.policy.allow"
	*connectTimeout = 10 * time.Second
	*enabledCipherSuites = "AES,CHACHA"

	source, err := getTLSConfigSource(false)
	assert.NoError(t, err, "should create TLS config source")

	_, _, _, err = clientBackendDialer(source, "tcp", "localhost:8443", "localhost")
	assert.Error(t, err, "should fail with invalid OPA policy path")
}

func TestGetTLSConfigSourceWorkloadAPI(t *testing.T) {
	origKeystorePath := *keystorePaths
	origCertPath := *certPaths
	origKeyPath := *keyPaths
	origCaBundlePath := *caBundlePath
	origUseWorkloadAPI := *useWorkloadAPI
	origUseWorkloadAPIAddr := *useWorkloadAPIAddr
	origServerAutoACMEFQDN := *serverAutoACMEFQDN
	defer func() {
		*keystorePaths = origKeystorePath
		*certPaths = origCertPath
		*keyPaths = origKeyPath
		*caBundlePath = origCaBundlePath
		*useWorkloadAPI = origUseWorkloadAPI
		*useWorkloadAPIAddr = origUseWorkloadAPIAddr
		*serverAutoACMEFQDN = origServerAutoACMEFQDN
	}()

	// SPIFFE client creation succeeds even with unreachable address (lazy connect).
	// This test exercises the SPIFFE branch in getTLSConfigSource (main.go:908-914).
	*useWorkloadAPI = true
	*useWorkloadAPIAddr = "tcp://127.0.0.1:1"
	*serverAutoACMEFQDN = ""
	*keystorePaths = nil
	*certPaths = nil
	*keyPaths = nil

	source, err := getTLSConfigSource(false)
	assert.NoError(t, err, "SPIFFE source creation should succeed (lazy connection)")
	assert.NotNil(t, source, "should return a TLS config source from workload API")
}

func TestGetTLSConfigSourceACMEError(t *testing.T) {
	acmeConfig := certloader.ACMEConfig{
		FQDN:        "test.example.com",
		Email:       "test@example.com",
		TOSAgreed:   true,
		TestCAURL:   "https://127.0.0.1:1/directory",
		MaxAttempts: 1,
	}

	_, err := certloader.TLSConfigSourceFromACME(&acmeConfig)
	assert.Error(t, err, "should fail to obtain ACME cert from unreachable CA")
}

func TestValidateCipherSuitesUnsafe(t *testing.T) {
	origEnabledCipherSuites := *enabledCipherSuites
	origAllowUnsafeCipherSuites := *allowUnsafeCipherSuites
	defer func() {
		*enabledCipherSuites = origEnabledCipherSuites
		*allowUnsafeCipherSuites = origAllowUnsafeCipherSuites
	}()

	*enabledCipherSuites = "UNSAFE-AZURE"
	*allowUnsafeCipherSuites = false
	err := validateCipherSuites()
	assert.Error(t, err, "should reject unsafe cipher suites without flag")

	*allowUnsafeCipherSuites = true
	err = validateCipherSuites()
	assert.NoError(t, err, "should allow unsafe cipher suites with flag")
}

func TestValidateServerOPANoFlags(t *testing.T) {
	err := validateServerOPA(false)
	assert.NoError(t, err, "validateServerOPA must return nil when no OPA flags are set")
}

// TestGetTLSConfigSourceSpiffeError exercises the SPIFFE branch error path
// in getTLSConfigSource. Using a hostname (not an IP) in the workload-API
// address fails synchronously inside spiffeApi.New -> setAddress ->
// parseTargetFromURLAddr (the host component must be an IP literal).
func TestGetTLSConfigSourceSpiffeError(t *testing.T) {
	origUse := *useWorkloadAPI
	origAddr := *useWorkloadAPIAddr
	origACME := *serverAutoACMEFQDN
	origKeystore := *keystorePaths
	origCert := *certPaths
	origKey := *keyPaths
	defer func() {
		*useWorkloadAPI = origUse
		*useWorkloadAPIAddr = origAddr
		*serverAutoACMEFQDN = origACME
		*keystorePaths = origKeystore
		*certPaths = origCert
		*keyPaths = origKey
	}()

	*useWorkloadAPI = true
	// Hostname (not an IP) is rejected by SPIFFE address validation in
	// spiffeApi.New -> setAddress -> parseTargetFromURLAddr.
	*useWorkloadAPIAddr = "tcp://example.com:8081"
	*serverAutoACMEFQDN = ""
	*keystorePaths = nil
	*certPaths = nil
	*keyPaths = nil

	source, err := getTLSConfigSource(false)
	assert.Error(t, err, "expected SPIFFE init failure on invalid address")
	assert.Nil(t, source)
}

// TestUseWorkloadAPIAddrImpliesUseWorkloadAPI: --use-workload-api-addr alone
// must enable --use-workload-api. Otherwise users have to set both flags.
func TestUseWorkloadAPIAddrImpliesUseWorkloadAPI(t *testing.T) {
	origUse := *useWorkloadAPI
	origAddr := *useWorkloadAPIAddr
	defer func() {
		*useWorkloadAPI = origUse
		*useWorkloadAPIAddr = origAddr
	}()

	*useWorkloadAPI = false
	*useWorkloadAPIAddr = "tcp://127.0.0.1:1"

	applyFlagImplications()
	assert.True(t, *useWorkloadAPI, "setting --use-workload-api-addr must imply --use-workload-api")
}

// TestCheckBackendStatusInvalidURLNonStatus is intentionally absent — the
// equivalent test is in status_test.go (TestCheckBackendStatusInvalidURL).
//
// TestSignalHandlerReloadAndShutdown lives in unix_test.go because it relies
// on POSIX signal delivery (SIGHUP) which is unavailable on Windows.

// TestServerListenEarlyErrors covers two early-return failure paths in
// serverListen that occur before any listener is opened:
//  1. buildServerConfig fails on a bad cipher suite.
//  2. wildcard.CompileList fails on an invalid URI pattern.
//
// Both return before serverListen dereferences env, so a zero-value
// *Environment is sufficient. The previously-tested policy.LoadFromPath
// failure path now lives in run() (loaded before serverListen is called),
// so it is no longer exercised here.
func TestServerListenEarlyErrors(t *testing.T) {
	origPolicy := *serverAllowPolicy
	origQuery := *serverAllowQuery
	origURIs := *serverAllowedURIs
	origAllowAll := *serverAllowAll
	origCiphers := *enabledCipherSuites
	origMaxTLS := *maxTLSVersion
	defer func() {
		*serverAllowPolicy = origPolicy
		*serverAllowQuery = origQuery
		*serverAllowedURIs = origURIs
		*serverAllowAll = origAllowAll
		*enabledCipherSuites = origCiphers
		*maxTLSVersion = origMaxTLS
	}()

	cases := []struct {
		name       string
		setup      func()
		wantSubstr string // matched case-insensitively; "" means any non-nil error
	}{
		{
			name: "bad cipher suite",
			setup: func() {
				*enabledCipherSuites = "BOGUS-SUITE"
				*maxTLSVersion = ""
				*serverAllowedURIs = nil
				*serverAllowPolicy = ""
				*serverAllowQuery = ""
				*serverAllowAll = true
			},
			wantSubstr: "cipher suite",
		},
		{
			name: "invalid URI pattern",
			setup: func() {
				*enabledCipherSuites = "AES,CHACHA"
				*maxTLSVersion = ""
				*serverAllowedURIs = []string{""} // empty pattern fails wildcard.Compile
				*serverAllowPolicy = ""
				*serverAllowQuery = ""
				*serverAllowAll = false
			},
			wantSubstr: "",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.setup()
			env := &Environment{}
			err := serverListen(env, nil)
			assert.Error(t, err, "expected non-nil error from serverListen")
			if c.wantSubstr != "" && err != nil {
				assert.Contains(t, strings.ToLower(err.Error()), c.wantSubstr)
			}
		})
	}
}

// TestClientListenSocketOpenFails covers the clientListen early-return path
// when socket.ParseAndOpen fails. Using a unix socket whose parent directory
// does not exist exercises the failure inside socket.Open (after ParseAddress
// succeeds), driving the err branch of clientListen.
func TestClientListenSocketOpenFails(t *testing.T) {
	orig := *clientListenAddress
	t.Cleanup(func() { *clientListenAddress = orig })

	*clientListenAddress = "unix:/nonexistent/dir/sock.sock"

	err := clientListen(&Environment{})
	assert.Error(t, err, "expected error for invalid socket address")
	if err != nil {
		// Loose assertion to stay resilient to error wording across OSes.
		msg := strings.ToLower(err.Error())
		assert.True(t,
			strings.Contains(msg, "no such") ||
				strings.Contains(msg, "socket") ||
				strings.Contains(msg, "listen") ||
				strings.Contains(msg, "directory"),
			"unexpected error: %q", err.Error())
	}
}

// fakeNonContextDialer is a netproxy.Dialer that intentionally does NOT
// implement netproxy.ContextDialer. Used to exercise the type-assertion
// failure branch in clientBackendDialer.
type fakeNonContextDialer struct{ forward netproxy.Dialer }

func (d *fakeNonContextDialer) Dial(network, addr string) (net.Conn, error) {
	return d.forward.Dial(network, addr)
}

// TestClientBackendDialerProxyNotContextDialer covers the branch in
// clientBackendDialer (~main.go:964-969) where the dialer returned by
// netproxy.FromURL does not implement netproxy.ContextDialer, producing the
// "did not implement context dialing" error before any actual dialing.
func TestClientBackendDialerProxyNotContextDialer(t *testing.T) {
	origKeystorePath := *keystorePaths
	origCertPath := *certPaths
	origKeyPath := *keyPaths
	origCaBundlePath := *caBundlePath
	origClientServerName := *clientServerName
	origClientAllowedURIs := *clientAllowedURIs
	origClientAllowPolicy := *clientAllowPolicy
	origClientAllowQuery := *clientAllowQuery
	origConnectTimeout := *connectTimeout
	origEnabledCipherSuites := *enabledCipherSuites
	origClientProxy := *clientProxy
	defer func() {
		*keystorePaths = origKeystorePath
		*certPaths = origCertPath
		*keyPaths = origKeyPath
		*caBundlePath = origCaBundlePath
		*clientServerName = origClientServerName
		*clientAllowedURIs = origClientAllowedURIs
		*clientAllowPolicy = origClientAllowPolicy
		*clientAllowQuery = origClientAllowQuery
		*connectTimeout = origConnectTimeout
		*enabledCipherSuites = origEnabledCipherSuites
		*clientProxy = origClientProxy
	}()

	certFile := writeTempFile(t, "test-cert-*.pem", []byte(testKeystoreCertOnly))
	defer os.Remove(certFile)
	keyFile := writeTempFile(t, "test-key-*.pem", []byte(testKeystoreKeyPath))
	defer os.Remove(keyFile)
	caFile := writeTempFile(t, "test-ca-*.pem", []byte(testCertificate))
	defer os.Remove(caFile)

	*keystorePaths = nil
	*certPaths = []string{certFile}
	*keyPaths = []string{keyFile}
	*caBundlePath = caFile
	*clientServerName = "localhost"
	*clientAllowedURIs = nil
	*clientAllowPolicy = ""
	*clientAllowQuery = ""
	*connectTimeout = 5 * time.Second
	*enabledCipherSuites = "AES,CHACHA"

	// Register a custom proxy scheme whose factory returns a Dial-only dialer.
	// The golang.org/x/net/proxy registry has no remove API, so re-registration
	// in the same process is idempotent overwrite. Using a unique scheme name
	// avoids interference with other tests.
	netproxy.RegisterDialerType("testnoctx", func(u *url.URL, fwd netproxy.Dialer) (netproxy.Dialer, error) {
		return &fakeNonContextDialer{fwd}, nil
	})

	proxyURL, err := url.Parse("testnoctx://dummy:9999")
	assert.NoError(t, err)
	*clientProxy = proxyURL

	src, err := getTLSConfigSource(false)
	assert.NoError(t, err, "should create TLS config source")

	_, _, _, err = clientBackendDialer(src, "tcp", "localhost:8443", "localhost")
	assert.Error(t, err, "should error when proxy dialer is not a ContextDialer")
	if err != nil {
		assert.Contains(t, err.Error(), "did not implement context dialing")
	}
}

// TestValidateServerOPA exercises the partial-OPA-flag and mutual-exclusivity
// branches of validateServerOPA directly. The early-return path is covered by
// TestValidateServerOPANoFlags above.
func TestValidateServerOPA(t *testing.T) {
	origPolicy, origQuery := *serverAllowPolicy, *serverAllowQuery
	t.Cleanup(func() {
		*serverAllowPolicy = origPolicy
		*serverAllowQuery = origQuery
	})

	cases := []struct {
		name          string
		hasOPAFlags   bool
		policy, query string
		wantErrSubstr string // "" means expect nil
	}{
		{"no flags", false, "", "", ""},
		{"OPA only - missing query", true, "policy", "", "have to be used together"},
		{"OPA only - missing policy", true, "", "query", "have to be used together"},
		{"OPA combined with access flags", true, "policy", "query", ""},
		{"OPA only - both set", true, "policy", "query", ""},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			*serverAllowPolicy = c.policy
			*serverAllowQuery = c.query

			err := validateServerOPA(c.hasOPAFlags)
			if c.wantErrSubstr == "" {
				assert.NoError(t, err)
				return
			}
			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), c.wantErrSubstr)
			}
		})
	}
}

// TestShutdownHandlerRejectsNonPost verifies that requests other than POST
// return 405 Method Not Allowed and do not signal the shutdown channel.
func TestShutdownHandlerRejectsNonPost(t *testing.T) {
	env := &Environment{
		shutdownChannel: make(chan bool, 1),
	}

	req := httptest.NewRequest(http.MethodGet, "/_shutdown", nil)
	rec := httptest.NewRecorder()
	env.shutdownHandler(rec, req)

	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code, "GET should not be allowed")

	select {
	case <-env.shutdownChannel:
		t.Fatal("non-POST request should not signal shutdown")
	default:
	}
}

// TestShutdownHandlerSignalsOnce verifies that a POST signals the shutdown
// channel exactly once and returns 200 OK.
func TestShutdownHandlerSignalsOnce(t *testing.T) {
	env := &Environment{
		shutdownChannel: make(chan bool, 1),
	}

	req := httptest.NewRequest(http.MethodPost, "/_shutdown", nil)
	rec := httptest.NewRecorder()
	env.shutdownHandler(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)

	select {
	case <-env.shutdownChannel:
		// expected
	default:
		t.Fatal("POST should have signalled shutdown channel")
	}
}

// TestShutdownHandlerConcurrentPosts ensures that concurrent POSTs to the
// shutdown handler all return promptly even though the channel buffer can
// only absorb one value and there is no reader. Without the non-blocking
// send, surplus handler goroutines would block forever on the channel,
// stalling graceful shutdown of the status HTTP server.
func TestShutdownHandlerConcurrentPosts(t *testing.T) {
	env := &Environment{
		// Capacity 1 mirrors the production setup. No goroutine reads from
		// it, so after the first send the buffer is full and a blocking
		// send would deadlock.
		shutdownChannel: make(chan bool, 1),
	}

	const concurrent = 16

	var wg sync.WaitGroup
	wg.Add(concurrent)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	for range concurrent {
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/_shutdown", nil)
			rec := httptest.NewRecorder()
			env.shutdownHandler(rec, req)
			assert.Equal(t, http.StatusOK, rec.Code)
		}()
	}

	select {
	case <-done:
		// All handler goroutines returned promptly.
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown handler blocked on channel send: at least one of the concurrent POSTs did not return promptly")
	}

	// The channel must contain exactly one value: the first POST that won
	// the race; all subsequent sends should have been dropped by the
	// non-blocking select.
	select {
	case <-env.shutdownChannel:
	default:
		t.Fatal("expected exactly one buffered shutdown signal")
	}
	select {
	case <-env.shutdownChannel:
		t.Fatal("expected at most one buffered shutdown signal, got more")
	default:
	}
}

// TestLoadOPAPolicy covers the helper that compiles a rego policy from a
// (path, query) flag pair. The helper is the single point used by both
// server (run()) and client (clientBackendDialer()) code paths, so its
// failure modes are not otherwise exercised by serverListen tests.
//
// OPA's file loader supports a "prefix:path" syntax, which means Windows
// absolute paths (C:\...) get mis-parsed (the drive letter is treated as
// the prefix). To keep this test cross-platform we chdir into the temp
// dir and pass relative paths, which contain no ':'.
func TestLoadOPAPolicy(t *testing.T) {
	tempDir := t.TempDir()

	const validName = "valid.rego"
	const garbageName = "garbage.rego"

	if err := os.WriteFile(filepath.Join(tempDir, validName), []byte(`package policy
import input
default allow := true
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tempDir, garbageName), []byte(`this is not valid rego`), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Chdir(tempDir)

	cases := []struct {
		name       string
		path       string
		query      string
		wantPolicy bool
		wantErr    bool
	}{
		{"both empty disables OPA", "", "", false, false},
		{"only path empty disables OPA", "", "data.policy.allow", false, false},
		{"only query empty disables OPA", validName, "", false, false},
		{"missing file returns error", "nonexistent.rego", "data.policy.allow", false, true},
		{"invalid rego returns error", garbageName, "data.policy.allow", false, true},
		{"valid policy returns non-nil", validName, "data.policy.allow", true, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := loadOPAPolicy(c.path, c.query)
			if c.wantErr {
				assert.Error(t, err)
				assert.Nil(t, p, "policy must be nil when an error is returned")
				return
			}
			assert.NoError(t, err)
			if c.wantPolicy {
				assert.NotNil(t, p, "expected a compiled policy")
			} else {
				assert.Nil(t, p, "expected nil policy (OPA disabled)")
			}
		})
	}
}

// TestSetupMetricsGate pins the metrics-collection gate: live handles bound to
// a registry when at least one sink (--status, --metrics-graphite,
// --metrics-url) is configured, no-op handles and no registry otherwise.
func TestSetupMetricsGate(t *testing.T) {
	// setupMetrics reads package-global flags; save and restore them.
	origStatus, origGraphite, origURL := *statusAddress, *metricsGraphite, *metricsURL
	origPrefix, origInterval, origCA := *metricsPrefix, *metricsInterval, *caBundlePath
	defer func() {
		*statusAddress, *metricsGraphite, *metricsURL = origStatus, origGraphite, origURL
		*metricsPrefix, *metricsInterval, *caBundlePath = origPrefix, origInterval, origCA
	}()

	*metricsPrefix = "ghostunnel"
	*metricsInterval = time.Hour // keep background loops idle during the test
	*metricsGraphite = nil
	*metricsURL = ""
	*caBundlePath = ""

	// No sink configured: collection is skipped entirely.
	*statusAddress = ""
	m, registry, err := setupMetrics()
	assert.NoError(t, err)
	assert.Nil(t, registry, "no sink must mean no registry (collection skipped)")
	assert.NotNil(t, m, "proxy must still get no-op metrics handles")
	m.TotalCounter.Inc(1) // no-op handles must be callable

	// The pull surface alone enables collection, with live handles.
	*statusAddress = "localhost:0"
	m, registry, err = setupMetrics()
	assert.NoError(t, err)
	assert.NotNil(t, registry, "--status must enable metrics collection")
	m.TotalCounter.Inc(1)
	total, ok := registry.SingleValue("accept.total")
	assert.True(t, ok, "live handles must be bound to the returned registry")
	assert.Equal(t, int64(1), total)

	// A push sink alone (no --status) must also enable collection.
	*statusAddress = ""
	*metricsURL = "https://metrics.invalid/post"
	_, registry, err = setupMetrics()
	assert.NoError(t, err)
	assert.NotNil(t, registry, "--metrics-url alone must enable metrics collection")

	// An unreadable CA bundle for the POST client is a startup error.
	*caBundlePath = filepath.Join(t.TempDir(), "missing.pem")
	_, _, err = setupMetrics()
	assert.Error(t, err, "a missing CA bundle must fail setup")
}

// TestSetupMetricsRejectsNonPositiveInterval guards the validation that keeps a
// non-positive --metrics-interval from reaching time.NewTicker (which panics on
// a non-positive duration). The check must only fire when metrics are actually
// collected.
func TestSetupMetricsRejectsNonPositiveInterval(t *testing.T) {
	origStatus, origGraphite, origURL := *statusAddress, *metricsGraphite, *metricsURL
	origInterval := *metricsInterval
	defer func() {
		*statusAddress, *metricsGraphite, *metricsURL = origStatus, origGraphite, origURL
		*metricsInterval = origInterval
	}()

	*metricsGraphite = nil
	*metricsURL = ""

	// A non-positive interval is rejected once a sink makes metrics live.
	*statusAddress = "localhost:0"
	for _, bad := range []time.Duration{0, -1 * time.Second} {
		*metricsInterval = bad
		_, _, err := setupMetrics()
		assert.Error(t, err, "--metrics-interval %s must be rejected", bad)
	}

	// A positive interval is accepted.
	*metricsInterval = 30 * time.Second
	_, registry, err := setupMetrics()
	assert.NoError(t, err, "a positive --metrics-interval must be accepted")
	assert.NotNil(t, registry)

	// When no sink is configured the interval is never used, so a non-positive
	// value must not error (collection is skipped entirely).
	*statusAddress = ""
	*metricsInterval = 0
	_, registry, err = setupMetrics()
	assert.NoError(t, err, "interval is irrelevant when metrics are disabled")
	assert.Nil(t, registry)
}

// TestNewMetricsPostClientHasTimeout pins that the --metrics-url HTTP client is
// built with a timeout (so a hung receiver can't stall the push loop), a
// TLS 1.2 floor by default, and the same protocol requirements as every other
// TLS connection (--require-pq-kex, --min-tls-version) when they are set.
func TestNewMetricsPostClientHasTimeout(t *testing.T) {
	origCipherSuites, origRequirePQ, origMinVersion := *enabledCipherSuites, *requirePQKeyExchange, *minTLSVersion
	t.Cleanup(func() {
		*enabledCipherSuites, *requirePQKeyExchange, *minTLSVersion = origCipherSuites, origRequirePQ, origMinVersion
	})
	*enabledCipherSuites = "AES,CHACHA"
	*requirePQKeyExchange = false
	*minTLSVersion = ""

	client, err := newMetricsPostClient(nil, 42*time.Second)
	require.NoError(t, err)
	assert.Equal(t, 42*time.Second, client.Timeout, "POST client must bound each request")

	transport, ok := client.Transport.(*http.Transport)
	if assert.True(t, ok, "expected an *http.Transport") {
		assert.Equal(t, uint16(tls.VersionTLS12), transport.TLSClientConfig.MinVersion)
		assert.Nil(t, transport.TLSClientConfig.CurvePreferences)
		assert.Nil(t, transport.TLSClientConfig.NextProtos, "ALPN describes the tunnel target, not the receiver")
	}

	*requirePQKeyExchange = true
	client, err = newMetricsPostClient(nil, 42*time.Second)
	require.NoError(t, err)
	transport = client.Transport.(*http.Transport)
	assert.Equal(t, uint16(tls.VersionTLS13), transport.TLSClientConfig.MinVersion, "--require-pq-kex implies TLS 1.3 for the metrics receiver too")
	assert.Equal(t, postQuantumKeyExchanges, transport.TLSClientConfig.CurvePreferences)
	assert.Nil(t, transport.TLSClientConfig.VerifyPeerCertificate, "without --require-pq-auth the receiver's chain is only verified by crypto/tls")
}

// --require-pq-auth applies to the --metrics-url receiver like to every other
// peer Ghostunnel verifies: a classical receiver certificate is rejected.
func TestNewMetricsPostClientRequiresPostQuantumAuth(t *testing.T) {
	origRequirePQAuth, origCipherSuites := *requirePQAuth, *enabledCipherSuites
	t.Cleanup(func() { *requirePQAuth, *enabledCipherSuites = origRequirePQAuth, origCipherSuites })
	*enabledCipherSuites = "AES,CHACHA"
	*requirePQAuth = true

	client, err := newMetricsPostClient(nil, time.Second)
	require.NoError(t, err)
	verify := client.Transport.(*http.Transport).TLSClientConfig.VerifyPeerCertificate
	require.NotNil(t, verify, "--require-pq-auth must install the post-quantum check on the receiver")

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "metrics.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	err = verify([][]byte{der}, [][]*x509.Certificate{{leaf}})
	require.Error(t, err, "a classical receiver certificate must be rejected")
	assert.Contains(t, err.Error(), "post-quantum (ML-DSA) key is required")
}

func TestClientProxyFlagValidation(t *testing.T) {
	// reset establishes a fully valid client config (see TestClientFlagValidation)
	// with no proxy, so each case toggles only the proxy-related flags.
	reset := func() {
		*keystorePaths = []string{"file"}
		*keystorePasses = nil
		*certPaths = nil
		*keyPaths = nil
		keychainIdentity = nil
		keychainIssuer = nil
		*clientDisableAuth = false
		*useWorkloadAPI = false
		*clientUnsafeListen = false
		*clientListenAddress = "127.0.0.1:8080"
		*clientForwardAddress = "localhost:8443"
		*enabledCipherSuites = "AES,CHACHA"
		*clientAllowPolicy = ""
		*clientAllowQuery = ""
		*clientVerifySpkiPin = nil
		decodedClientPins = nil
		*clientProxy = nil
		*clientProxyKeystorePath = ""
		*clientProxyStorePass = ""
		*clientProxyCertPath = ""
		*clientProxyKeyPath = ""
		*clientProxyCABundlePath = ""
	}
	defer reset()

	httpsURL, _ := url.Parse("https://proxy.example.com:8443")
	httpURL, _ := url.Parse("http://proxy.example.com:8080")
	socksURL, _ := url.Parse("socks5://proxy.example.com:1080")

	tests := []struct {
		name    string
		proxy   *url.URL
		flags   func()
		wantErr string
	}{
		{name: "no proxy", proxy: nil, flags: func() {}},
		{name: "http proxy without proxy TLS flags", proxy: httpURL, flags: func() {}},
		{name: "https proxy without proxy TLS flags", proxy: httpsURL, flags: func() {}},
		{name: "https proxy with cert/key", proxy: httpsURL, flags: func() {
			*clientProxyCertPath = "cert.pem"
			*clientProxyKeyPath = "key.pem"
		}},
		{name: "https proxy with keystore", proxy: httpsURL, flags: func() {
			*clientProxyKeystorePath = "keystore.p12"
		}},
		{name: "https proxy with keystore and password", proxy: httpsURL, flags: func() {
			*clientProxyKeystorePath = "keystore.p12"
			*clientProxyStorePass = "secret"
		}},
		{name: "https proxy with cacert only", proxy: httpsURL, flags: func() {
			*clientProxyCABundlePath = "proxy-ca.pem"
		}},
		{name: "https proxy with keystore and cacert", proxy: httpsURL, flags: func() {
			*clientProxyKeystorePath = "keystore.p12"
			*clientProxyCABundlePath = "proxy-ca.pem"
		}},
		{name: "cert without key", proxy: httpsURL, flags: func() {
			*clientProxyCertPath = "cert.pem"
		}, wantErr: "--proxy-cert and --proxy-key must be set together"},
		{name: "key without cert", proxy: httpsURL, flags: func() {
			*clientProxyKeyPath = "key.pem"
		}, wantErr: "--proxy-cert and --proxy-key must be set together"},
		{name: "keystore with cert", proxy: httpsURL, flags: func() {
			*clientProxyKeystorePath = "keystore.p12"
			*clientProxyCertPath = "cert.pem"
		}, wantErr: "--proxy-keystore and --proxy-cert/--proxy-key are mutually exclusive"},
		{name: "keystore with key", proxy: httpsURL, flags: func() {
			*clientProxyKeystorePath = "keystore.p12"
			*clientProxyKeyPath = "key.pem"
		}, wantErr: "--proxy-keystore and --proxy-cert/--proxy-key are mutually exclusive"},
		{name: "cert/key without proxy", proxy: nil, flags: func() {
			*clientProxyCertPath = "cert.pem"
			*clientProxyKeyPath = "key.pem"
		}, wantErr: "require --proxy"},
		{name: "keystore without proxy", proxy: nil, flags: func() {
			*clientProxyKeystorePath = "keystore.p12"
		}, wantErr: "require --proxy"},
		{name: "cacert without proxy", proxy: nil, flags: func() {
			*clientProxyCABundlePath = "proxy-ca.pem"
		}, wantErr: "require --proxy"},
		{name: "cert/key with http proxy", proxy: httpURL, flags: func() {
			*clientProxyCertPath = "cert.pem"
			*clientProxyKeyPath = "key.pem"
		}, wantErr: "require an HTTPS proxy, but --proxy scheme is \"http\""},
		{name: "keystore with socks5 proxy", proxy: socksURL, flags: func() {
			*clientProxyKeystorePath = "keystore.p12"
		}, wantErr: "require an HTTPS proxy, but --proxy scheme is \"socks5\""},
		{name: "cacert with http proxy", proxy: httpURL, flags: func() {
			*clientProxyCABundlePath = "proxy-ca.pem"
		}, wantErr: "require an HTTPS proxy, but --proxy scheme is \"http\""},
		{name: "storepass without keystore", proxy: httpsURL, flags: func() {
			*clientProxyStorePass = "secret"
		}, wantErr: "--proxy-storepass requires --proxy-keystore"},
		{name: "storepass with cert/key", proxy: httpsURL, flags: func() {
			*clientProxyCertPath = "cert.pem"
			*clientProxyKeyPath = "key.pem"
			*clientProxyStorePass = "secret"
		}, wantErr: "--proxy-storepass requires --proxy-keystore"},
		{name: "storepass without proxy", proxy: nil, flags: func() {
			*clientProxyStorePass = "secret"
		}, wantErr: "--proxy-storepass requires --proxy-keystore"},
		{name: "keystore and storepass with http proxy", proxy: httpURL, flags: func() {
			*clientProxyKeystorePath = "keystore.p12"
			*clientProxyStorePass = "secret"
		}, wantErr: "require an HTTPS proxy, but --proxy scheme is \"http\""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reset()
			*clientProxy = tt.proxy
			tt.flags()
			err := clientValidateFlags()
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.Error(t, err)
			if err != nil {
				assert.Contains(t, err.Error(), tt.wantErr)
			}
		})
	}
}

func TestBuildProxyCertificate(t *testing.T) {
	certFile := writeTempFile(t, "test-proxy-cert-*.pem", []byte(testKeystoreCertOnly))
	defer os.Remove(certFile)
	keyFile := writeTempFile(t, "test-proxy-key-*.pem", []byte(testKeystoreKeyPath))
	defer os.Remove(keyFile)
	ksFile := writeTempFile(t, "test-proxy-ks-*.p12", testKeystore)
	defer os.Remove(ksFile)
	combinedFile := writeTempFile(t, "test-proxy-combined-*.pem", []byte(testKeystoreCertOnly+"\n"+testKeystoreKeyPath))
	defer os.Remove(combinedFile)
	caFile := writeTempFile(t, "test-proxy-ca-*.pem", []byte(testCertificate))
	defer os.Remove(caFile)

	// Neither cert nor keystore: trust bundle only, no client certificate
	cert, err := buildProxyCertificate("", "", "", "", caFile, logger)
	assert.NoError(t, err)
	assert.NotNil(t, cert)
	assert.Empty(t, cert.GetIdentifier())
	assert.NotNil(t, cert.GetTrustStore())

	// Neither cert nor keystore, with an unreadable CA bundle
	_, err = buildProxyCertificate("", "", "", "", "/nonexistent/ca.pem", logger)
	assert.Error(t, err)

	// Cert and key PEM files
	cert, err = buildProxyCertificate("", certFile, keyFile, "", caFile, logger)
	assert.NoError(t, err)
	assert.NotNil(t, cert)
	id := cert.GetIdentifier()
	assert.Equal(t, "CN=fluent-bit-forward-ca,O=cert-manager", id)

	// PKCS#12 keystore
	cert, err = buildProxyCertificate(ksFile, "", "", testKeystorePassword, caFile, logger)
	assert.NoError(t, err)
	assert.NotNil(t, cert)
	assert.Equal(t, "CN=localhost,OU=test", cert.GetIdentifier())

	// Combined PEM keystore
	cert, err = buildProxyCertificate(combinedFile, "", "", "", caFile, logger)
	assert.NoError(t, err)
	assert.NotNil(t, cert)
	assert.Equal(t, "CN=fluent-bit-forward-ca,O=cert-manager", cert.GetIdentifier())
}

func TestClientBackendDialerWithHTTPSProxy(t *testing.T) {
	origKeystorePath := *keystorePaths
	origCertPath := *certPaths
	origKeyPath := *keyPaths
	origCaBundlePath := *caBundlePath
	origClientProxy := *clientProxy
	origClientProxyKeystorePath := *clientProxyKeystorePath
	origClientProxyStorePass := *clientProxyStorePass
	origClientProxyCertPath := *clientProxyCertPath
	origClientProxyKeyPath := *clientProxyKeyPath
	origClientProxyCABundlePath := *clientProxyCABundlePath
	origConnectTimeout := *connectTimeout
	origEnabledCipherSuites := *enabledCipherSuites
	t.Cleanup(func() {
		*keystorePaths = origKeystorePath
		*certPaths = origCertPath
		*keyPaths = origKeyPath
		*caBundlePath = origCaBundlePath
		*clientProxy = origClientProxy
		*clientProxyKeystorePath = origClientProxyKeystorePath
		*clientProxyStorePass = origClientProxyStorePass
		*clientProxyCertPath = origClientProxyCertPath
		*clientProxyKeyPath = origClientProxyKeyPath
		*clientProxyCABundlePath = origClientProxyCABundlePath
		*connectTimeout = origConnectTimeout
		*enabledCipherSuites = origEnabledCipherSuites
	})

	certFile := writeTempFile(t, "test-cert-*.pem", []byte(testKeystoreCertOnly))
	keyFile := writeTempFile(t, "test-key-*.pem", []byte(testKeystoreKeyPath))
	ksFile := writeTempFile(t, "test-ks-*.p12", testKeystore)
	caFile := writeTempFile(t, "test-ca-*.pem", []byte(testCertificate))

	*keystorePaths = nil
	*certPaths = []string{certFile}
	*keyPaths = []string{keyFile}
	*caBundlePath = caFile
	*connectTimeout = 5 * time.Second
	*enabledCipherSuites = "AES,CHACHA"

	proxyURL, err := url.Parse("https://127.0.0.1:8443")
	assert.NoError(t, err)
	*clientProxy = proxyURL

	source, err := getTLSConfigSource(false)
	assert.NoError(t, err)

	// HTTPS proxy with a keystore credential
	*clientProxyKeystorePath = ksFile
	*clientProxyStorePass = testKeystorePassword
	*clientProxyCABundlePath = ""

	dial, policy, proxySource, err := clientBackendDialer(source, "tcp", "localhost:8443", "localhost")
	assert.NoError(t, err)
	assert.NotNil(t, dial)
	assert.Nil(t, policy)
	assert.NotNil(t, proxySource)
	assert.NoError(t, proxySource.Reload())

	// HTTPS proxy without a credential still gets a reloadable trust bundle
	*clientProxyKeystorePath = ""
	*clientProxyStorePass = ""

	_, _, proxySource, err = clientBackendDialer(source, "tcp", "localhost:8443", "localhost")
	assert.NoError(t, err)
	assert.NotNil(t, proxySource)
	assert.False(t, proxySource.CanServe(), "trust bundle only source should not be able to serve")

	// A separate --proxy-cacert is honored, and a bad one fails at startup
	*clientProxyCABundlePath = caFile
	_, _, proxySource, err = clientBackendDialer(source, "tcp", "localhost:8443", "localhost")
	assert.NoError(t, err)
	assert.NotNil(t, proxySource)

	*clientProxyCABundlePath = "/nonexistent/proxy-ca.pem"
	_, _, _, err = clientBackendDialer(source, "tcp", "localhost:8443", "localhost")
	assert.Error(t, err)

	// Plain HTTP proxy: no TLS to the proxy, so no proxy TLS config source
	*clientProxyCABundlePath = ""
	httpProxyURL, err := url.Parse("http://127.0.0.1:8080")
	assert.NoError(t, err)
	*clientProxy = httpProxyURL

	_, _, proxySource, err = clientBackendDialer(source, "tcp", "localhost:8443", "localhost")
	assert.NoError(t, err)
	assert.Nil(t, proxySource)
}

// writeSelfSignedPEM generates a self-signed certificate with the given
// common name and writes it and its private key to temporary PEM files.
func writeSelfSignedPEM(t *testing.T, cn string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	assert.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	assert.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	assert.NoError(t, err)
	certFile = writeTempFile(t, "test-cert-*.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	keyFile = writeTempFile(t, "test-key-*.pem", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certFile, keyFile
}

// TestClientProxyDialerRequirePQAuth: --require-pq-auth applies to the HTTPS
// proxy like to any verified peer. A proxy with a classical certificate is
// refused during the TLS handshake, before any CONNECT request is sent, even
// though its certificate chains to the trusted proxy CA.
func TestClientProxyDialerRequirePQAuth(t *testing.T) {
	origRequirePQAuth := *requirePQAuth
	origClientProxyCABundlePath := *clientProxyCABundlePath
	origClientProxyKeystorePath := *clientProxyKeystorePath
	origClientProxyCertPath := *clientProxyCertPath
	origClientProxyKeyPath := *clientProxyKeyPath
	origConnectTimeout := *connectTimeout
	origEnabledCipherSuites := *enabledCipherSuites
	t.Cleanup(func() {
		*requirePQAuth = origRequirePQAuth
		*clientProxyCABundlePath = origClientProxyCABundlePath
		*clientProxyKeystorePath = origClientProxyKeystorePath
		*clientProxyCertPath = origClientProxyCertPath
		*clientProxyKeyPath = origClientProxyKeyPath
		*connectTimeout = origConnectTimeout
		*enabledCipherSuites = origEnabledCipherSuites
	})

	// A self-signed ECDSA proxy certificate for 127.0.0.1, trusted as the
	// proxy CA, so that the only thing standing in the way is the post-quantum
	// requirement.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "proxy"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	certFile := writeTempFile(t, "test-proxy-cert-*.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	proxyCert := tls.Certificate{Certificate: [][]byte{certDER}, PrivateKey: key}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{proxyCert},
		MinVersion:   tls.VersionTLS12,
	})
	require.NoError(t, err)
	defer ln.Close()
	connects := make(chan struct{}, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 1)
				if _, err := c.Read(buf); err == nil {
					connects <- struct{}{} // handshake completed and bytes arrived
				}
			}()
		}
	}()

	*clientProxyCABundlePath = certFile
	*clientProxyKeystorePath, *clientProxyCertPath, *clientProxyKeyPath = "", "", ""
	*connectTimeout = 5 * time.Second
	*enabledCipherSuites = "AES,CHACHA"
	proxyURL, err := url.Parse("https://" + ln.Addr().String())
	require.NoError(t, err)

	dialThrough := func() error {
		dialer, _, err := clientProxyDialer(proxyURL)
		require.NoError(t, err)
		_, err = dialer.DialContext(t.Context(), "tcp", "target.invalid:443")
		return err
	}

	*requirePQAuth = true
	err = dialThrough()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "post-quantum (ML-DSA) key is required")
	select {
	case <-connects:
		t.Fatal("no CONNECT request may reach a proxy that fails the post-quantum check")
	case <-time.After(200 * time.Millisecond):
	}

	// Without the flag the same proxy passes verification and receives the
	// CONNECT request (which this fake proxy never answers, so the dial fails
	// later on the response, not on the handshake).
	*requirePQAuth = false
	err = dialThrough()
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "post-quantum")
	select {
	case <-connects:
	case <-time.After(5 * time.Second):
		t.Fatal("the CONNECT request should have reached the proxy")
	}
}

func TestEnvironmentReloadProxyTLSConfigSource(t *testing.T) {
	caFile := writeTempFile(t, "test-ca-*.pem", []byte(testCertificate))
	mainCertFile := writeTempFile(t, "test-cert-*.pem", []byte(testKeystoreCertOnly))
	mainKeyFile := writeTempFile(t, "test-key-*.pem", []byte(testKeystoreKeyPath))

	mainCert, err := certloader.CertificateFromPEMFiles(mainCertFile, mainKeyFile, caFile)
	assert.NoError(t, err)
	mainSource := certloader.TLSConfigSourceFromCertificate(mainCert, logger)

	proxyCertFile, proxyKeyFile := writeSelfSignedPEM(t, "proxy-client-1")
	proxyCert, err := certloader.CertificateFromPEMFiles(proxyCertFile, proxyKeyFile, caFile)
	assert.NoError(t, err)
	assert.Equal(t, "CN=proxy-client-1", proxyCert.GetIdentifier())
	proxySource := certloader.TLSConfigSourceFromCertificate(proxyCert, logger)

	status := newStatusHandler(nil, "client", "localhost:8080", "localhost:8443", "")
	env := &Environment{
		status:               status,
		tlsConfigSource:      mainSource,
		proxyTLSConfigSource: proxySource,
	}

	// Replace the proxy credential on disk: reload() must pick it up.
	newCertFile, newKeyFile := writeSelfSignedPEM(t, "proxy-client-2")
	for _, f := range [][2]string{{newCertFile, proxyCertFile}, {newKeyFile, proxyKeyFile}} {
		content, err := os.ReadFile(f[0])
		assert.NoError(t, err)
		assert.NoError(t, os.WriteFile(f[1], content, 0600))
	}
	env.reload()
	assert.Equal(t, "CN=proxy-client-2", proxyCert.GetIdentifier())
	assert.Equal(t, "CN=fluent-bit-forward-ca,O=cert-manager", mainCert.GetIdentifier())

	// A broken proxy credential on disk must not replace the loaded one, and
	// must not prevent the rest of the reload from completing.
	assert.NoError(t, os.WriteFile(proxyCertFile, []byte("not a certificate"), 0600))
	env.reload()
	assert.Equal(t, "CN=proxy-client-2", proxyCert.GetIdentifier())
	assert.True(t, status.listening, "status should be back to listening after reload")
	assert.False(t, status.reloading, "status should not be stuck in reloading")
}

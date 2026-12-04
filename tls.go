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
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"

	"github.com/ghostunnel/ghostunnel/certloader"
)

// Unsafe cipher suites available for compatibility reasons. To unlock these
// cipher suites you must use the (hidden) --allow-unsafe-cipher-suites flag.
// New cipher suites will be added here only if personally requested through a
// GitHub issue, and only to work around compatibility problems with large
// providers.
var unsafeCipherSuites = map[string][]uint16{
	// Needed for 'Azure Cache for Redis', see PR #239 on square/ghostunnel.
	"UNSAFE-AZURE": {
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
	},
}

var cipherSuites = map[string][]uint16{
	"AES": {
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	},
	"CHACHA": {
		tls.TLS_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
	},
}

// buildCertificate builds the reloadable certificate source from the identity
// flags. PKCS#11 tokens and keychain identities are single identities; the
// file-based sources (--keystore or --cert/--key, both repeatable) are served
// as an ordered certloader.CertificateList that offers each peer the first
// identity it supports. The flags are positional: keyPaths[i] belongs to
// certPaths[i] and keystorePasses[i] to keystorePaths[i], with missing
// trailing passwords read as empty (validateIdentityFlags checks the shape).
func buildCertificate(keystorePaths, certPaths, keyPaths, keystorePasses []string, caBundlePath string, logger *log.Logger) (certloader.Certificate, error) {
	if hasPKCS11() {
		logger.Printf("using PKCS#11 module as certificate source")
		switch {
		case len(keystorePaths) > 0:
			return buildCertificateFromPKCS11(keystorePaths[0], caBundlePath, logger)
		case len(certPaths) > 0:
			return buildCertificateFromPKCS11(certPaths[0], caBundlePath, logger)
		default:
			return nil, errors.New("PKCS#11 requires the certificate chain from --cert or --keystore")
		}
	}
	if hasKeychainIdentity() {
		logger.Printf("using operating system keychain as certificate source")
		return certloader.CertificateFromKeychainIdentity(*keychainIdentity, *keychainIssuer, caBundlePath, *keychainRequireToken, logger)
	}

	var identities []certloader.Certificate
	for i, certPath := range certPaths {
		identity, err := certloader.IdentityFromPEMFiles(certPath, keyPaths[i])
		if err != nil {
			return nil, err
		}
		identities = append(identities, identity)
	}
	for i, keystorePath := range keystorePaths {
		var password string
		if i < len(keystorePasses) {
			password = keystorePasses[i]
		}
		identity, err := certloader.IdentityFromKeystore(keystorePath, password)
		if err != nil {
			return nil, err
		}
		identities = append(identities, identity)
	}

	switch {
	case len(identities) == 0:
		logger.Printf("no cert source configured -- running without certificate")
		return certloader.NoCertificate(caBundlePath)
	case len(certPaths) > 0:
		logger.Printf("using %s on disk as certificate source", plural(len(identities), "cert/key file pair"))
	default:
		logger.Printf("using %s on disk as certificate source", plural(len(identities), "keystore file"))
	}
	return certloader.CertificateList(caBundlePath, logger, identities...)
}

// plural formats a count with a noun, e.g. "1 keystore file", "2 keystore files".
func plural(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// Build reloadable certificate for authenticating to an HTTPS proxy. Unlike
// buildCertificate, only file-based sources are supported; PKCS#11, keychain
// and SPIFFE credentials are reserved for the target. Without a configured
// source the result carries only the trust bundle used to verify the proxy.
func buildProxyCertificate(keystorePath, certPath, keyPath, keystorePass, caBundlePath string, logger *log.Logger) (certloader.Certificate, error) {
	if keyPath != "" && certPath != "" {
		logger.Printf("using cert/key files on disk as proxy certificate source")
		return certloader.CertificateFromPEMFiles(certPath, keyPath, caBundlePath)
	}
	if keystorePath != "" {
		logger.Printf("using keystore file on disk as proxy certificate source")
		return certloader.CertificateFromKeystore(keystorePath, keystorePass, caBundlePath)
	}
	logger.Printf("no proxy cert source configured -- connecting to proxy without client certificate")
	return certloader.NoCertificate(caBundlePath)
}

func buildCertificateFromPKCS11(certificatePath, caBundlePath string, logger *log.Logger) (certloader.Certificate, error) {
	return certloader.CertificateFromPKCS11Module(certificatePath, caBundlePath, *pkcs11Module, *pkcs11TokenLabel, *pkcs11PIN, logger)
}

func hasPKCS11() bool {
	return pkcs11Module != nil && *pkcs11Module != ""
}

func hasKeychainIdentity() bool {
	return (keychainIdentity != nil && *keychainIdentity != "") || (keychainIssuer != nil && *keychainIssuer != "")
}

// parseTLSVersion converts a TLS version string to the corresponding crypto/tls constant
func parseTLSVersion(version string) (uint16, error) {
	switch strings.ToUpper(version) {
	case "TLS1.2":
		return tls.VersionTLS12, nil
	case "TLS1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("%q is not supported (expected TLS1.2 or TLS1.3)", version)
	}
}

// resolveCipherSuites parses a comma-separated list of cipher-suite group
// names (e.g. "AES,CHACHA") and returns the concatenated list of underlying
// tls cipher-suite IDs. If allowUnsafe is true, names from unsafeCipherSuites
// are also accepted as a fallback.
//
// This helper is the single source of truth shared by validateCipherSuites
// (early validation at flag-parse time) and buildConfig (used to construct
// the runtime tls.Config). Keeping the lookup in one place ensures the two
// call sites cannot drift apart.
func resolveCipherSuites(spec string, allowUnsafe bool) ([]uint16, error) {
	suites := []uint16{}
	for suite := range strings.SplitSeq(spec, ",") {
		name := strings.TrimSpace(suite)
		ciphers, ok := cipherSuites[name]
		if !ok && allowUnsafe {
			ciphers, ok = unsafeCipherSuites[name]
		}
		if !ok {
			return nil, fmt.Errorf("invalid cipher suite %q selected", name)
		}

		suites = append(suites, ciphers...)
	}
	return suites, nil
}

// acmeALPNProtocol is the ALPN protocol name reserved for the ACME
// TLS-ALPN-01 challenge (RFC 8737). It's rejected in --alpn because the proxy
// treats any connection that negotiates it as a challenge probe and closes it
// without dialing the backend, so listing it would silently blackhole
// fully-authenticated connections. When ACME is enabled, certloader advertises
// it automatically.
const acmeALPNProtocol = "acme-tls/1"

// maxALPNProtocolLength is the maximum length of a single ALPN protocol name.
// The ALPN extension encodes each name with a one-byte length prefix (RFC 7301),
// so anything longer cannot be put on the wire.
const maxALPNProtocolLength = 255

// parseALPN parses a comma-separated list of ALPN protocol names (e.g.
// "h2,http/1.1") and returns them in the order given, which is the order of
// preference. Surrounding whitespace on each entry is trimmed, so
// "h2, http/1.1" and "h2,http/1.1" are equivalent. An empty spec yields a nil
// list, leaving tls.Config.NextProtos unset (ALPN disabled).
//
// Like resolveCipherSuites, this helper is the single source of truth shared by
// validateALPN (early validation at flag-parse time) and buildConfig (used to
// construct the runtime tls.Config), so the two cannot drift apart.
//
// Rejecting malformed entries up front matters because the two sides fail very
// differently at runtime. A client with an empty or over-long NextProtos entry
// is rejected by crypto/tls on every single handshake ("tls: invalid NextProtos
// value"), so the process starts fine and then no connection ever works. A
// server never validates at all: a malformed entry simply never matches what a
// client offers, so negotiation quietly misbehaves. Failing at startup turns
// both into an obvious flag error.
func parseALPN(spec string) ([]string, error) {
	if spec == "" {
		return nil, nil
	}

	protos := []string{}
	for proto := range strings.SplitSeq(spec, ",") {
		name := strings.TrimSpace(proto)
		if name == "" {
			return nil, errors.New("--alpn must not contain empty protocol names")
		}
		if len(name) > maxALPNProtocolLength {
			return nil, fmt.Errorf("--alpn protocol %q is longer than the maximum of %d bytes", name, maxALPNProtocolLength)
		}
		if name == acmeALPNProtocol {
			return nil, fmt.Errorf("--alpn must not contain %q: it is reserved for the ACME TLS-ALPN-01 challenge and is advertised automatically when ACME is in use", acmeALPNProtocol)
		}

		protos = append(protos, name)
	}
	return protos, nil
}

// postQuantumKeyExchanges lists the key exchange mechanisms that provide
// post-quantum security: the ML-KEM hybrids and pure ML-KEM. Hybrids count as
// post-quantum because their shared secret is derived from both components, so
// breaking the classical half does not help an attacker who cannot also break
// ML-KEM. This is the set --require-pq-kex restricts negotiation to.
var postQuantumKeyExchanges = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.MLKEM1024,
}

// classicalKeyExchanges lists the classical (elliptic curve Diffie-Hellman)
// key exchange groups crypto/tls supports.
var classicalKeyExchanges = []tls.CurveID{
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
	tls.CurveP521,
}

// keyExchangeNames maps the names accepted by --key-exchanges, in lower case,
// to their groups. The names are crypto/tls's, which are also the ones
// Ghostunnel logs and reports in the conn.key_exchange metric.
var keyExchangeNames = func() map[string]tls.CurveID {
	names := map[string]tls.CurveID{}
	for _, id := range slices.Concat(postQuantumKeyExchanges, classicalKeyExchanges) {
		names[strings.ToLower(id.String())] = id
	}
	return names
}()

// resolveKeyExchanges parses the --key-exchanges spec, a comma-separated list
// of group names (case-insensitive), and combines it with --require-pq-kex.
// It returns the groups to set as tls.Config.CurvePreferences (nil for the
// crypto/tls defaults) and whether only post-quantum groups can be negotiated,
// in which case TLS 1.2 must be disabled (see resolveTLSVersions).
//
// With --require-pq-kex and no list, the groups are postQuantumKeyExchanges.
// With both, the list must only name post-quantum groups: silently dropping
// the classical ones would hide a contradiction in the configuration.
func resolveKeyExchanges(spec string, requirePQ bool) ([]tls.CurveID, bool, error) {
	if spec == "" {
		if requirePQ {
			return slices.Clone(postQuantumKeyExchanges), true, nil
		}
		return nil, false, nil
	}

	var groups []tls.CurveID
	pqOnly := true
	for entry := range strings.SplitSeq(spec, ",") {
		name := strings.TrimSpace(entry)
		if name == "" {
			return nil, false, errors.New("--key-exchanges must not contain empty names")
		}
		id, ok := keyExchangeNames[strings.ToLower(name)]
		if !ok {
			return nil, false, fmt.Errorf("unknown key exchange %q in --key-exchanges (supported: %s)", name, supportedKeyExchanges())
		}
		if slices.Contains(groups, id) {
			return nil, false, fmt.Errorf("key exchange %q listed twice in --key-exchanges", name)
		}
		if !slices.Contains(postQuantumKeyExchanges, id) {
			if requirePQ {
				return nil, false, fmt.Errorf("--key-exchanges lists %s, which is not post-quantum, but --require-pq-kex is set", id)
			}
			pqOnly = false
		}
		groups = append(groups, id)
	}
	return groups, pqOnly, nil
}

// supportedKeyExchanges lists the names --key-exchanges accepts, post-quantum
// groups first.
func supportedKeyExchanges() string {
	names := make([]string, 0, len(postQuantumKeyExchanges)+len(classicalKeyExchanges))
	for _, id := range slices.Concat(postQuantumKeyExchanges, classicalKeyExchanges) {
		names = append(names, id.String())
	}
	return strings.Join(names, ", ")
}

// tlsOptions collects the TLS protocol settings that are shared by every
// tls.Config Ghostunnel builds (tunnel listener, tunnel dialer, proxy dialer,
// status port). It is filled from flags by tlsOptionsFromFlags.
type tlsOptions struct {
	// cipherSuites is the --cipher-suites spec (TLS 1.2 only; see resolveCipherSuites).
	cipherSuites string
	// allowUnsafeCipherSuites unlocks unsafeCipherSuites in the spec.
	allowUnsafeCipherSuites bool
	// minVersion and maxVersion are the --min-tls-version/--max-tls-version
	// values; empty leaves the default (TLS 1.2 minimum, no explicit maximum).
	minVersion string
	maxVersion string
	// requirePQKeyExchange restricts key exchange to postQuantumKeyExchanges
	// and, since none of those exist in TLS 1.2, raises the minimum version to
	// TLS 1.3.
	requirePQKeyExchange bool
	// keyExchanges is the --key-exchanges spec; empty leaves the crypto/tls
	// defaults (see resolveKeyExchanges).
	keyExchanges string
	// alpn is the --alpn spec; empty disables ALPN.
	alpn string
}

// tlsOptionsFromFlags builds the tlsOptions for the tunnel itself (the server
// listener or the client's target dialer) from the global flags. The other TLS
// peers (status port, HTTPS proxy) derive theirs with withoutALPN.
func tlsOptionsFromFlags() tlsOptions {
	return tlsOptions{
		cipherSuites:            *enabledCipherSuites,
		allowUnsafeCipherSuites: *allowUnsafeCipherSuites,
		minVersion:              *minTLSVersion,
		maxVersion:              *maxTLSVersion,
		requirePQKeyExchange:    *requirePQKeyExchange,
		keyExchanges:            *keyExchanges,
		alpn:                    *alpn,
	}
}

// withoutALPN returns the options for a TLS peer that is not the tunnel
// target: the status port, which always serves HTTPS (a tunnel configured for,
// say, --alpn=postgresql would otherwise lock out monitoring clients), and the
// HTTPS proxy, with which --alpn is not negotiated because it applies to the
// target inside the tunnel. Everything else, --min-tls-version and
// --require-pq-kex included, applies to these peers as it does to the tunnel:
// a requirement is a requirement for every TLS connection Ghostunnel makes or
// accepts.
func (o tlsOptions) withoutALPN() tlsOptions {
	o.alpn = ""
	return o
}

// resolveTLSVersions turns the --min-tls-version/--max-tls-version flags into
// crypto/tls version constants. An empty minimum means TLS 1.2 and an empty
// maximum means "no explicit maximum" (returned as zero, which crypto/tls
// treats as its own default). Post-quantum-only key exchange (pqOnly, from
// --require-pq-kex or a --key-exchanges list of post-quantum groups) raises
// the minimum to TLS 1.3, because TLS 1.2 has no post-quantum key exchange at
// all: leaving TLS 1.2 negotiable would make the restriction trivially
// bypassable by any peer that simply does not offer TLS 1.3. A maximum below
// the resulting minimum is rejected so the misconfiguration fails at startup
// rather than on every handshake.
func resolveTLSVersions(minVersion, maxVersion string, pqOnly bool) (uint16, uint16, error) {
	minVer := uint16(tls.VersionTLS12)
	if minVersion != "" {
		v, err := parseTLSVersion(minVersion)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid min TLS version: %w", err)
		}
		minVer = v
	}
	if pqOnly {
		minVer = max(minVer, tls.VersionTLS13)
	}

	var maxVer uint16
	if maxVersion != "" {
		v, err := parseTLSVersion(maxVersion)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid max TLS version: %w", err)
		}
		maxVer = v
	}

	if maxVer != 0 && maxVer < minVer {
		if pqOnly && maxVer < tls.VersionTLS13 {
			return 0, 0, fmt.Errorf("--max-tls-version %s is incompatible with post-quantum-only key exchange (--require-pq-kex or --key-exchanges), which needs TLS 1.3", tls.VersionName(maxVer))
		}
		return 0, 0, fmt.Errorf("--max-tls-version %s is lower than --min-tls-version %s", tls.VersionName(maxVer), tls.VersionName(minVer))
	}
	return minVer, maxVer, nil
}

// buildConfig builds a generic tls.Config
func buildConfig(opts tlsOptions) (*tls.Config, error) {
	// List of cipher suite preferences:
	// * We list ECDSA ahead of RSA to prefer ECDSA for multi-cert setups.
	// * We list AES-128 ahead of AES-256 for performance reasons.

	suites, err := resolveCipherSuites(opts.cipherSuites, opts.allowUnsafeCipherSuites)
	if err != nil {
		return nil, err
	}

	groups, pqOnly, err := resolveKeyExchanges(opts.keyExchanges, opts.requirePQKeyExchange)
	if err != nil {
		return nil, err
	}

	minVer, maxVer, err := resolveTLSVersions(opts.minVersion, opts.maxVersion, pqOnly)
	if err != nil {
		return nil, err
	}

	config := &tls.Config{
		MinVersion:   minVer,
		MaxVersion:   maxVer,
		CipherSuites: suites,
		// nil keeps the crypto/tls defaults. crypto/tls ignores the order of
		// this list and applies its own preference order, which puts the
		// hybrids first.
		CurvePreferences: groups,
	}

	protos, err := parseALPN(opts.alpn)
	if err != nil {
		return nil, err
	}
	config.NextProtos = protos

	return config, nil
}

// buildClientConfig builds a tls.Config for clients
func buildClientConfig(opts tlsOptions) (*tls.Config, error) {
	// At the moment, we don't apply any extra settings on top of the generic
	// config for client contexts
	return buildConfig(opts)
}

// buildServerConfig builds a tls.Config for servers
func buildServerConfig(opts tlsOptions) (*tls.Config, error) {
	config, err := buildConfig(opts)
	if err != nil {
		return nil, err
	}

	// Require client cert by default
	config.ClientAuth = tls.RequireAndVerifyClientCert

	return config, nil
}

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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/pprof"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/ghostunnel/ghostunnel/auth"
	"github.com/ghostunnel/ghostunnel/certloader"
	"github.com/ghostunnel/ghostunnel/metrics"
	"github.com/ghostunnel/ghostunnel/policy"
	"github.com/ghostunnel/ghostunnel/proxy"
	"github.com/ghostunnel/ghostunnel/socket"
	"github.com/ghostunnel/ghostunnel/wildcard"

	kingpin "github.com/alecthomas/kingpin/v2"
	netproxy "golang.org/x/net/proxy"
)

var (
	version              = "master"
	defaultMetricsPrefix = "ghostunnel"
)

// Optional flags (enabled conditionally based on build)
var (
	keychainIdentity     *string //nolint:unused
	keychainIssuer       *string //nolint:unused
	keychainRequireToken *bool   //nolint:unused
	pkcs11Module         *string //nolint:unused
	pkcs11TokenLabel     *string //nolint:unused
	pkcs11PIN            *string //nolint:unused
	disableLandlock      *bool   //nolint:unused
)

// Main flags (always supported)
var (
	app = kingpin.New("ghostunnel", "A simple TLS proxy with mutual authentication for securing non-TLS services.")

	// Server flags
	serverCommand             = app.Command("server", "Server mode (TLS listener -> plain TCP/UNIX target).")
	serverListenAddress       = serverCommand.Flag("listen", "Address and port to listen on (can be HOST:PORT, unix:PATH, systemd:NAME or launchd:NAME).").PlaceHolder("ADDR").Required().String()
	serverForwardAddress      = serverCommand.Flag("target", "Address to forward connections to (can be HOST:PORT or unix:PATH).").PlaceHolder("ADDR").Required().String()
	serverStatusTargetAddress = serverCommand.Flag("target-status", "Address to target for status checking downstream healthchecks. Defaults to a TCP healthcheck if this flag is not passed.").Default("").String()
	serverProxyProtocol       = serverCommand.Flag("proxy-protocol", "Enable PROXY protocol v2 (connection info only, equivalent to --proxy-protocol-mode=conn).").Bool()
	serverProxyProtocolMode   = serverCommand.Flag("proxy-protocol-mode", "PROXY protocol v2 mode: conn (connection info only), tls (add TLS version/ALPN/SNI metadata), tls-full (add TLS metadata and client certificate). Mutually exclusive with --proxy-protocol.").Enum("conn", "tls", "tls-full")
	serverUnsafeTarget        = serverCommand.Flag("unsafe-target", "If set, does not limit target to localhost, 127.0.0.1, [::1], or UNIX sockets.").Bool()
	serverAllowAll            = serverCommand.Flag("allow-all", "Allow all clients, do not check client cert subject.").Bool()
	serverAllowedCNs          = serverCommand.Flag("allow-cn", "Allow clients with given common name (can be repeated).").PlaceHolder("CN").Strings()
	serverAllowedOUs          = serverCommand.Flag("allow-ou", "Allow clients with given organizational unit name (can be repeated).").PlaceHolder("OU").Strings()
	serverAllowedDNSs         = serverCommand.Flag("allow-dns", "Allow clients with given DNS subject alternative name (can be repeated).").PlaceHolder("DNS").Strings()
	serverAllowedIPs          = serverCommand.Flag("allow-ip", "").Hidden().PlaceHolder("SAN").IPList()
	serverAllowedURIs         = serverCommand.Flag("allow-uri", "Allow clients with given URI subject alternative name (can be repeated).").PlaceHolder("URI").Strings()
	serverAllowSpkiPin        = serverCommand.Flag("allow-spki-pin", "Allow clients matching the given SPKI pin of the form <algo>:<base64-digest> (repeatable, e.g. sha256:...). This is out-of-band key pinning: the client is authenticated by the pin alone. Its certificate chain, validity period, and hostname are not verified. Mutually exclusive with other access control flags.").PlaceHolder("PIN").Strings()
	serverAllowPolicy         = serverCommand.Flag("allow-policy", "Allow passing the location of an OPA bundle.").PlaceHolder("BUNDLE").String()
	serverAllowQuery          = serverCommand.Flag("allow-query", "Allow defining a query to validate against the client certificate and the Rego policy.").PlaceHolder("QUERY").String()
	serverDisableAuth         = serverCommand.Flag("disable-authentication", "Disable client authentication, no client certificate will be required.").Default("false").Bool()
	serverAutoACMEFQDN        = serverCommand.Flag("auto-acme-cert", "Automatically obtain a certificate via ACME for the specified FQDN").PlaceHolder("FQDN").String()
	serverAutoACMEEmail       = serverCommand.Flag("auto-acme-email", "Email address associated with all ACME requests").PlaceHolder("EMAIL").String()
	serverAutoACMEAgreedTOS   = serverCommand.Flag("auto-acme-agree-to-tos", "Agree to the Terms of Service of the ACME CA").Default("false").Bool()
	serverAutoACMEProdCA      = serverCommand.Flag("auto-acme-ca", "Specify the URL to the ACME CA. Defaults to Let's Encrypt if not specified.").PlaceHolder("https://some-acme-ca.example.com/").String()
	serverAutoACMETestCA      = serverCommand.Flag("auto-acme-testca", "Specify the URL to the ACME CA's Test/Staging environment. If set, all requests will go to this CA and --auto-acme-ca will be ignored.").PlaceHolder("https://testing.some-acme-ca.example.com/").String()
	// Hidden: override certmagic's background renewal-check interval. Only
	// used by the ACME integration test to observe renewal within seconds.
	serverAutoACMERenewCheckInterval = serverCommand.Flag("auto-acme-renew-check-interval", "").Hidden().Duration()
	// Hidden: override the port certmagic binds for TLS-ALPN-01 during
	// initial issuance. Production should use 443 so the public ACME CA can
	// reach it; the integration test sets this so it can run without root.
	serverAutoACMEAltTLSALPNPort = serverCommand.Flag("auto-acme-alt-tls-alpn-port", "").Hidden().Int()

	// Client flags
	clientCommand       = app.Command("client", "Client mode (plain TCP/UNIX listener -> TLS target).")
	clientListenAddress = clientCommand.Flag("listen", "Address and port to listen on (can be HOST:PORT, unix:PATH, systemd:NAME or launchd:NAME).").PlaceHolder("ADDR").Required().String()
	// Note: can't use .TCP() for clientForwardAddress because we need to set the original string in tls.Config.ServerName.
	clientForwardAddress = clientCommand.Flag("target", "Address to forward connections to (can be HOST:PORT or unix:PATH).").PlaceHolder("ADDR").Required().String()
	clientUnsafeListen   = clientCommand.Flag("unsafe-listen", "If set, does not limit listen to localhost, 127.0.0.1, [::1], or UNIX sockets.").Bool()
	clientServerName     = clientCommand.Flag("override-server-name", "If set, overrides the server name used for hostname verification.").PlaceHolder("NAME").String()
	clientProxy          = clientCommand.Flag("proxy", "If set, connect to target over given proxy (HTTP CONNECT, HTTPS CONNECT or SOCKS5). Must be a proxy URL.").PlaceHolder("URL").URL()
	clientAllowedCNs     = clientCommand.Flag("verify-cn", "Allow servers with given common name (can be repeated).").PlaceHolder("CN").Strings()
	clientAllowedOUs     = clientCommand.Flag("verify-ou", "Allow servers with given organizational unit name (can be repeated).").PlaceHolder("OU").Strings()
	clientAllowedDNSs    = clientCommand.Flag("verify-dns", "Allow servers with given DNS subject alternative name (can be repeated).").PlaceHolder("DNS").Strings()
	clientAllowedIPs     = clientCommand.Flag("verify-ip", "").Hidden().PlaceHolder("SAN").IPList()
	clientAllowedURIs    = clientCommand.Flag("verify-uri", "Allow servers with given URI subject alternative name (can be repeated).").PlaceHolder("URI").Strings()
	clientVerifySpkiPin  = clientCommand.Flag("verify-spki-pin", "Verify the server matches the given SPKI pin of the form <algo>:<base64-digest> (repeatable, e.g. sha256:...). This is out-of-band key pinning: the server is authenticated by the pin alone. Its certificate chain, validity period, and hostname are not verified. Mutually exclusive with other verification flags.").PlaceHolder("PIN").Strings()
	clientAllowPolicy    = clientCommand.Flag("verify-policy", "Allow passing the location of an OPA bundle.").PlaceHolder("BUNDLE").String()
	clientAllowQuery     = clientCommand.Flag("verify-query", "Rego query to evaluate against the server certificate and the policy.").PlaceHolder("QUERY").String()
	clientDisableAuth    = clientCommand.Flag("disable-authentication", "Disable client authentication, no certificate will be provided to the server.").Default("false").Bool()

	// Proxy TLS options (HTTPS CONNECT proxies only). These mirror the global
	// --keystore/--cert/--key/--storepass/--cacert flags, but apply to the TLS
	// connection to the proxy rather than to the target.
	clientProxyKeystorePath = clientCommand.Flag("proxy-keystore", "Path to keystore with client certificate for authenticating to an HTTPS proxy (combined PEM with cert/key, PKCS#12 keystore, or JCEKS keystore).").PlaceHolder("PATH").Envar("PROXY_KEYSTORE_PATH").String()
	clientProxyCertPath     = clientCommand.Flag("proxy-cert", "Path to client certificate for authenticating to an HTTPS proxy (PEM with certificate chain).").PlaceHolder("PATH").Envar("PROXY_CERT_PATH").String()
	clientProxyKeyPath      = clientCommand.Flag("proxy-key", "Path to private key for the proxy client certificate (PEM with private key).").PlaceHolder("PATH").Envar("PROXY_KEY_PATH").String()
	clientProxyStorePass    = clientCommand.Flag("proxy-storepass", "Password for proxy keystore (PKCS#12 or JCEKS; optional for PKCS#12).").PlaceHolder("PASS").Envar("PROXY_KEYSTORE_PASS").String()
	clientProxyCABundlePath = clientCommand.Flag("proxy-cacert", "Path to CA bundle file (PEM/X509) for verifying an HTTPS proxy. Uses --cacert by default.").PlaceHolder("PATH").Envar("PROXY_CACERT_PATH").String()

	// TLS options
	keystorePaths         = app.Flag("keystore", "Path to keystore (combined PEM with cert/key, PKCS#12 keystore, or JCEKS keystore). May be repeated to serve several identities, in order of preference: a peer gets the first one it supports (e.g. an ML-DSA certificate first and a classical one for peers that cannot use it).").PlaceHolder("PATH").Envar("KEYSTORE_PATH").Strings()
	certPaths             = app.Flag("cert", "Path to certificate (PEM with certificate chain). May be repeated, together with --key, to serve several identities in order of preference (see --keystore).").PlaceHolder("PATH").Envar("CERT_PATH").Strings()
	keyPaths              = app.Flag("key", "Path to certificate private key (PEM with private key). Repeat once per --cert, in the same order.").PlaceHolder("PATH").Envar("KEY_PATH").Strings()
	keystorePasses        = app.Flag("storepass", "Password for keystore (PKCS#12 or JCEKS; optional for PKCS#12). With several keystores, repeat in the same order as --keystore; trailing keystores without a password may be left out. In the KEYSTORE_PASS environment variable, one password per line.").PlaceHolder("PASS").Envar("KEYSTORE_PASS").Strings()
	caBundlePath          = app.Flag("cacert", "Path to CA bundle file (PEM/X509). Uses system trust store by default.").Envar("CACERT_PATH").String()
	useWorkloadAPI        = app.Flag("use-workload-api", "If true, certificate and root CAs are retrieved via the SPIFFE Workload API").Bool()
	useWorkloadAPIAddr    = app.Flag("use-workload-api-addr", "If set, certificates and root CAs are retrieved via the SPIFFE Workload API at the specified address (implies --use-workload-api)").Envar("SPIFFE_ENDPOINT_SOCKET").PlaceHolder("ADDR").String()
	useWorkloadAPITimeout = app.Flag("use-workload-api-timeout", "Timeout for the initial certificate fetch from the SPIFFE Workload API at startup (set to 0 to wait indefinitely)").Default("10m").Duration()
	alpn                  = app.Flag("alpn", "Set of protocols to negotiate via ALPN, comma-separated, in order of preference (e.g. h2,http/1.1).").PlaceHolder("PROTOS").String()

	minTLSVersion        = app.Flag("min-tls-version", "Minimum TLS version to negotiate (TLS1.2, TLS1.3). Defaults to TLS1.2.").PlaceHolder("VERSION").String()
	requirePQKeyExchange = app.Flag("require-pq-kex", "Only negotiate post-quantum (ML-KEM hybrid or pure ML-KEM) key exchange, on every TLS connection including the status port and HTTPS proxy. Implies a minimum TLS version of TLS1.3.").Default("false").Bool()
	keyExchanges         = app.Flag("key-exchanges", "Key exchange groups to enable, comma-separated (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024, X25519, CurveP256, CurveP384, CurveP521). Defaults to the Go defaults. A list of post-quantum groups only implies a minimum TLS version of TLS1.3.").PlaceHolder("GROUPS").String()
	requirePQAuth        = app.Flag("require-pq-auth", "Require the peer's certificate chain to use post-quantum (ML-DSA) keys and signatures only, for every verified peer including an HTTPS proxy. Applies in addition to the access control flags.").Default("false").Bool()

	// Deprecated cipher suite flags
	enabledCipherSuites     = app.Flag("cipher-suites", "Set of cipher suites to enable, comma-separated, in order of preference (AES, CHACHA).").Hidden().Default("AES,CHACHA").String()
	allowUnsafeCipherSuites = app.Flag("allow-unsafe-cipher-suites", "Allow cipher suites deemed to be unsafe to be enabled via the cipher-suites flag.").Hidden().Default("false").Bool()
	maxTLSVersion           = app.Flag("max-tls-version", "Maximum SSL/TLS version to use (TLS1.2, TLS1.3). If unset, uses the Go default.").Default("").Hidden().String()

	// Reloading and timeouts
	timedReload            = app.Flag("timed-reload", "Reload keystores every given interval (e.g. 300s), refresh listener/client on changes.").PlaceHolder("DURATION").Duration()
	processShutdownTimeout = app.Flag("shutdown-timeout", "Process shutdown timeout. Terminates after timeout even if connections still open.").Default("5m").Duration()
	connectTimeout         = app.Flag("connect-timeout", "Timeout for establishing connections, handshakes.").Default("10s").Duration()
	closeTimeout           = app.Flag("close-timeout", "Close a half-closed connection after this long with no data transferred. Zero closes it immediately.").Default("60s").Duration()
	idleTimeout            = app.Flag("idle-timeout", "Close a connection when no data is transferred in either direction for this long. Any byte transferred in either direction resets the clock. Zero means no idle timeout.").Default("0s").Duration()
	maxConnLifetime        = app.Flag("max-conn-lifetime", "Maximum lifetime for connections post handshake, no matter what. Zero means infinite.").Default("0s").Duration()
	maxConcurrentConns     = app.Flag("max-concurrent-conns", "Maximum number of concurrent connections to handle in the proxy. Zero means infinite.").Default("0").Uint32()

	// Metrics options
	metricsGraphite = app.Flag("metrics-graphite", "Collect metrics and report them to the given graphite instance (raw TCP).").PlaceHolder("ADDR").TCP()
	metricsURL      = app.Flag("metrics-url", "Collect metrics and POST them periodically to the given URL (via HTTP/JSON).").PlaceHolder("URL").String()
	metricsPrefix   = app.Flag("metrics-prefix", fmt.Sprintf("Set prefix string for all reported metrics (default: %s).", defaultMetricsPrefix)).PlaceHolder("PREFIX").Default(defaultMetricsPrefix).String()
	metricsInterval = app.Flag("metrics-interval", "Collect (and post/send) metrics every specified interval.").Default("30s").Duration()

	// Status, logging & other
	statusAddress  = app.Flag("status", "Enable serving /_status and /_metrics on given [http(s)://]HOST:PORT, unix:PATH, systemd:NAME or launchd:NAME.").PlaceHolder("ADDR").String()
	enableProf     = app.Flag("enable-pprof", "Enable serving /debug/pprof endpoints alongside /_status (for profiling).").Bool()
	enableShutdown = app.Flag("enable-shutdown", "Enable serving a /_shutdown endpoint alongside /_status to allow terminating via HTTP POST request.").Default("false").Bool()
	quiet          = app.Flag("quiet", "Silence log messages (can be all, conns, conn-errs, handshake-errs; repeat flag for more than one)").Default("").Enums("", "all", "conns", "handshake-errs", "conn-errs")
	skipResolve    = app.Flag("skip-resolve", "Skip resolving target host on startup (useful to start Ghostunnel before network is up).").Default("false").Bool()

	// Man page /help
	_ = app.Flag("help-custom-man", "Generate a man page.").Hidden().PreAction(generateManPage).Bool()
)

func init() {
	// Optional keychain identity flag, if compiled for a supported platform
	if certloader.SupportsKeychain() {
		keychainIdentity = app.Flag("keychain-identity", "Use local keychain identity with given serial/common name (instead of keystore file).").PlaceHolder("CN").String()
		keychainIssuer = app.Flag("keychain-issuer", "Use local keychain identity with given issuer name (instead of keystore file).").PlaceHolder("CN").String()
		if runtime.GOOS == "darwin" {
			keychainRequireToken = app.Flag("keychain-require-token", "Require keychain identity to be from a physical token (sets 'access group' to 'token', macOS only).").Bool()
		} else {
			// The "require token" flag doesn't do anything on Windows/Linux, so we hide it.
			isFalse := false
			keychainRequireToken = &isFalse
		}
	}

	// Optional PKCS#11 flags, if compiled with CGO enabled
	if certloader.SupportsPKCS11() {
		pkcs11Module = app.Flag("pkcs11-module", "Path to PKCS11 module (SO) file (optional).").Envar("PKCS11_MODULE").PlaceHolder("PATH").ExistingFile()
		pkcs11TokenLabel = app.Flag("pkcs11-token-label", "Token label for slot/key in PKCS11 module (optional).").Envar("PKCS11_TOKEN_LABEL").PlaceHolder("LABEL").String()
		pkcs11PIN = app.Flag("pkcs11-pin", "PIN code for slot/key in PKCS11 module (optional).").Envar("PKCS11_PIN").PlaceHolder("PIN").String()
	}

	if runtime.GOOS == "linux" {
		// Deprecated flag: Landlock is now enabled by default.
		app.Flag("use-landlock", "").Hidden().Bool()

		// Flag to disable use of landlock if necessary. Note that landlock is automatically disabled when PKCS#11 is used.
		disableLandlock = app.Flag("disable-landlock", "Disable the best-effort landlock sandboxing.").Bool()
	}

	// Aliases for flags that were renamed to be backwards-compatible
	serverCommand.Flag("allow-dns-san", "").Hidden().StringsVar(serverAllowedDNSs)
	serverCommand.Flag("allow-ip-san", "").Hidden().IPListVar(serverAllowedIPs)
	serverCommand.Flag("allow-uri-san", "").Hidden().StringsVar(serverAllowedURIs)
	clientCommand.Flag("verify-dns-san", "").Hidden().StringsVar(clientAllowedDNSs)
	clientCommand.Flag("verify-ip-san", "").Hidden().IPListVar(clientAllowedIPs)
	clientCommand.Flag("verify-uri-san", "").Hidden().StringsVar(clientAllowedURIs)
	clientCommand.Flag("connect-proxy", "").Hidden().URLVar(clientProxy)
}

// exitFunc is the single sanctioned reference to os.Exit; all process exits go
// through it so exit hooks can wrap it to flush coverage counters and so exits
// stay testable.
var exitFunc = os.Exit //nolint:forbidigo // the one allowed os.Exit indirection

// extraRWPaths collects additional filesystem paths that should be
// read-writable under landlock. Populated by init() hooks (e.g. the
// coverage build tag registers GOCOVERDIR here) and consumed by the
// linux landlock setup. Read/written only behind build tags, hence the
// nolint directive.
var extraRWPaths []string //nolint:unused

// Environment groups listening context data together.
type Environment struct {
	status               *statusHandler
	statusHTTP           *http.Server
	shutdownChannel      chan bool
	shutdownTimeout      time.Duration
	dial                 proxy.DialFunc
	metrics              *metrics.Registry
	proxyMetrics         *metrics.Metrics
	tlsConfigSource      certloader.TLSConfigSource
	proxyTLSConfigSource certloader.TLSConfigSource
	regoPolicy           policy.Policy
	// sessionGeneration bounds how long a resumed TLS connection may keep
	// reusing the access control decision from its original full handshake. It
	// is advanced on every reload, which invalidates all outstanding sessions.
	// A value rather than a pointer so it cannot be left uninitialized: an
	// Environment built without it would silently never invalidate anything.
	// Only the server listener reads it; client mode advances it harmlessly.
	sessionGeneration certloader.SessionGeneration
}

// Global logger instance
var logger = log.New(os.Stdout, "", log.LstdFlags|log.Lmicroseconds)

// systemLogActive records whether logger was redirected to the platform system
// logger (syslog or the Windows event log). main() uses it to decide whether a
// fatal error must be sent to the logger in addition to stderr.
var systemLogActive bool

func initLogger(systemLog bool, flags []string) (err error) {
	// If user has indicated request for system log (syslog on Unix, event
	// log on Windows), override default stdout logger with the platform
	// system logger instead. This can fail, e.g. in containers that don't
	// have syslog available.
	if slices.Contains(flags, "all") {
		// If --quiet=all if passed, disable all logging
		logger = log.New(io.Discard, "", 0)
		return
	}
	if systemLog {
		err = initSystemLogger()
		systemLogActive = err == nil
	}
	return
}

// panicOnError panics if err is not nil
func panicOnError(err error) {
	if err != nil {
		panic(err)
	}
}

// Validate flags for both, server and client mode
func validateFlags(app *kingpin.Application) error {
	if *statusAddress == "" {
		if *enableProf {
			return errors.New("--enable-pprof requires --status to be set")
		}
		if *enableShutdown {
			return errors.New("--enable-shutdown requires --status to be set")
		}
	}
	if *metricsURL != "" && !strings.HasPrefix(*metricsURL, "http://") && !strings.HasPrefix(*metricsURL, "https://") {
		return errors.New("--metrics-url should start with http:// or https://")
	}
	if *serverStatusTargetAddress != "" && !strings.HasPrefix(*serverStatusTargetAddress, "http://") && !strings.HasPrefix(*serverStatusTargetAddress, "https://") {
		return errors.New("--target-status should start with http:// or https://")
	}
	if err := validateStatusAddress(); err != nil {
		return err
	}
	if *connectTimeout == 0 {
		return errors.New("--connect-timeout duration must not be zero")
	}
	if *useWorkloadAPITimeout < 0 {
		return errors.New("--use-workload-api-timeout duration must not be negative (use 0 to wait indefinitely)")
	}
	if err := validateALPN(); err != nil {
		return err
	}
	return validateTLSVersions()
}

// hasKeystore and hasCertKey report whether the file-based identity flags
// were given at all; the per-identity shape is checked by validateIdentityFlags,
// which validateServerCredentials and validateClientCredentials run last.
func hasKeystore() bool { return len(*keystorePaths) > 0 }
func hasCertKey() bool  { return len(*certPaths) > 0 || len(*keyPaths) > 0 }

// validateIdentityFlags checks the shape of the repeatable --keystore,
// --cert/--key and --storepass flags, which are positional: the n-th --key and
// --storepass belong to the n-th --cert and --keystore respectively. Several
// identities are served in the order given (see certloader.CertificateList),
// which only file-based sources support: a PKCS#11 token or keychain identity
// is always a single identity.
func validateIdentityFlags() error {
	if hasPKCS11() {
		if *useWorkloadAPI || *serverAutoACMEFQDN != "" {
			return errors.New("--pkcs11-module cannot be used with --use-workload-api or --auto-acme-cert, which provide the private key themselves")
		}
		if len(*keystorePaths)+len(*certPaths) != 1 {
			return errors.New("PKCS#11 requires exactly one --keystore or --cert for the certificate chain")
		}
		if len(*keyPaths) > 0 {
			return errors.New("--key cannot be used with PKCS#11, which holds the private key")
		}
	} else if len(*certPaths) != len(*keyPaths) {
		return errors.New("--cert/--key must be set together (once per identity), unless using PKCS#11 for the private key")
	}
	if len(*keystorePasses) > max(len(*keystorePaths), 1) {
		return errors.New("more --storepass values than --keystore paths")
	}
	return nil
}

// validateTLSVersions rejects malformed or contradictory --min-tls-version,
// --max-tls-version, --key-exchanges and --require-pq-kex combinations at
// flag-parse time. See resolveKeyExchanges and resolveTLSVersions for the
// rules.
func validateTLSVersions() error {
	_, pqOnly, err := resolveKeyExchanges(*keyExchanges, *requirePQKeyExchange)
	if err != nil {
		return err
	}
	_, _, err = resolveTLSVersions(*minTLSVersion, *maxTLSVersion, pqOnly)
	return err
}

// postQuantumOnlyKeyExchange reports whether only post-quantum key exchange
// can be negotiated, from --require-pq-kex or a --key-exchanges list of
// post-quantum groups. The flags were validated at startup.
func postQuantumOnlyKeyExchange() bool {
	_, pqOnly, err := resolveKeyExchanges(*keyExchanges, *requirePQKeyExchange)
	return err == nil && pqOnly
}

// validateStatusAddress enforces the supported shapes of --status: TLS may
// only be served on TCP, so the http:// and https:// scheme prefixes are
// rejected for unix/systemd/launchd listeners (which always serve plain HTTP).
func validateStatusAddress() error {
	if *statusAddress == "" {
		return nil
	}
	_, addr := socket.ParseHTTPAddress(*statusAddress)
	network, _, _, err := socket.ParseAddress(addr, true)
	if err != nil {
		return fmt.Errorf("invalid --status address: %w", err)
	}
	hasScheme := strings.HasPrefix(*statusAddress, "http://") || strings.HasPrefix(*statusAddress, "https://")
	if hasScheme && network != "tcp" {
		return fmt.Errorf("invalid --status network %q: http(s):// scheme requires a HOST:PORT target", network)
	}
	return nil
}

// Validates that addr is "safe" and does not need --unsafe-listen (or --unsafe-target).
func consideredSafe(addr string) bool {
	safePrefixes := []string{
		"unix:",
		"systemd:",
		"launchd:",
		"127.0.0.1:",
		"[::1]:",
		"localhost:",
	}
	for _, prefix := range safePrefixes {
		if strings.HasPrefix(addr, prefix) {
			return true
		}
	}
	return false
}

func validateCredentials(creds []bool) int {
	count := 0
	for _, cred := range creds {
		if cred {
			count++
		}
	}
	return count
}

func validateCipherSuites() error {
	if _, err := resolveCipherSuites(*enabledCipherSuites, *allowUnsafeCipherSuites); err != nil {
		return err
	}
	return nil
}

// validateALPN rejects a malformed --alpn list at flag-parse time, so a typo
// such as "h2, ,http/1.1" surfaces as a startup error rather than as handshake
// failures (client mode) or protocols that silently never negotiate (server
// mode). See parseALPN for details.
func validateALPN() error {
	if _, err := parseALPN(*alpn); err != nil {
		return err
	}
	return nil
}

func validateServerCredentials() error {
	count := validateCredentials([]bool{
		hasKeystore(),
		hasKeychainIdentity(),
		hasCertKey(),
		*useWorkloadAPI,
		*serverAutoACMEFQDN != "",
	})
	if count == 0 {
		return errors.New("at least one of --keystore, --cert/--key, --auto-acme-cert, or --keychain-identity/issuer (if supported) flags is required")
	}
	if count > 1 {
		return errors.New("--keystore, --cert/--key, --auto-acme-cert, and --keychain-identity/issuer flags are mutually exclusive")
	}
	return validateIdentityFlags()
}

// validateServerPostQuantum rejects --require-pq-auth together with
// --disable-authentication in server mode: without a client certificate there
// is nothing the requirement could apply to, so accepting the combination
// would give a false sense of enforcement.
func validateServerPostQuantum() error {
	if *requirePQAuth && *serverDisableAuth {
		return errors.New("--require-pq-auth requires client authentication and is incompatible with --disable-authentication")
	}
	return nil
}

// warnIfNoPostQuantumAnchor logs a warning when --require-pq-auth is set but
// the trust store that verifies peer (a description such as "client") holds
// no ML-DSA certificate: no chain could then satisfy the requirement and
// every such peer would be rejected. Without --cacert the system roots are
// used; those cannot be enumerated and are expected to be classical. It never
// fails startup: the bundle may gain an ML-DSA root before the first peer
// arrives, and an unreadable bundle is reported when it is loaded.
func warnIfNoPostQuantumAnchor(caBundlePath, peer string) {
	if caBundlePath == "" {
		logger.Printf("warning: --require-pq-auth is set, but %s certificates are verified against the system trust store, which is unlikely to contain ML-DSA roots; every %s will be rejected unless it does (use --cacert to provide ML-DSA roots)", peer, peer)
		return
	}
	n, err := certloader.CountPostQuantumAnchors(caBundlePath)
	if err != nil || n > 0 {
		return
	}
	logger.Printf("warning: --require-pq-auth is set, but the CA bundle %q contains no ML-DSA certificate; every %s will be rejected until an ML-DSA root is added", caBundlePath, peer)
}

// warnIfClassicalIdentities logs a warning when post-quantum cryptography is
// required but none of the certificates Ghostunnel serves (identities, from
// certloader.Identities) has an ML-DSA key. With --require-pq-auth, peers that
// require post-quantum authentication as well will reject Ghostunnel; with
// post-quantum-only key exchange alone, the traffic is protected against
// future decryption but authentication remains classical, which is easily
// overlooked. Nothing is logged without identities: Ghostunnel then serves no
// certificate (a client without one) or cannot tell (ACME, whose keys are
// always classical, which the support matrix documents).
func warnIfClassicalIdentities(identities []*x509.Certificate) {
	if len(identities) == 0 {
		return
	}
	for _, cert := range identities {
		if cert.PublicKeyAlgorithm == x509.MLDSA {
			return
		}
	}
	switch {
	case *requirePQAuth:
		logger.Printf("warning: --require-pq-auth is set, but none of Ghostunnel's own certificates has an ML-DSA key; peers that also require post-quantum authentication will reject it")
	case postQuantumOnlyKeyExchange():
		logger.Printf("warning: post-quantum key exchange is required, but none of Ghostunnel's own certificates has an ML-DSA key, so authentication remains classical")
	}
}

func validateServerAccessControl(hasAccessFlags, hasPinFlag, hasOPAFlags bool) error {
	if !(*serverDisableAuth) && !(*serverAllowAll) && !hasAccessFlags && !hasPinFlag && !hasOPAFlags {
		return errors.New("at least one access control flag (--allow-{all,cn,ou,dns,uri,spki-pin}, or OPA flags, or --disable-authentication) is required")
	}
	if !(*serverDisableAuth) && *serverAllowAll && (hasAccessFlags || hasPinFlag || hasOPAFlags) {
		return errors.New("--allow-all is mutually exclusive with other access control flags")
	}
	if *serverDisableAuth && (*serverAllowAll || hasAccessFlags || hasPinFlag || hasOPAFlags) {
		return errors.New("--disable-authentication is mutually exclusive with other access control flags")
	}
	if hasPinFlag && (hasAccessFlags || *serverAllowAll || hasOPAFlags) {
		return errors.New("--allow-spki-pin is mutually exclusive with other access control flags")
	}
	// The SPIFFE Workload API source independently disables normal verification
	// and wraps VerifyPeerCertificate, which would conflict with pin-only auth.
	if hasPinFlag && *useWorkloadAPI {
		return errors.New("--allow-spki-pin is mutually exclusive with --use-workload-api")
	}
	return nil
}

func validateServerTarget() error {
	if !*serverUnsafeTarget && !consideredSafe(*serverForwardAddress) {
		return errors.New("--target must be unix:PATH or localhost:PORT (unless --unsafe-target is set)")
	}
	network, _, _, err := socket.ParseAddress(*serverForwardAddress, true)
	if err != nil {
		return fmt.Errorf("invalid --target address: %w", err)
	}
	if !socket.IsDialableNetwork(network) {
		return fmt.Errorf("invalid --target network %q: only tcp and unix targets are supported (systemd:/launchd: cannot be dialed)", network)
	}
	return nil
}

func validateServerACME() error {
	if *serverAutoACMEFQDN == "" {
		return nil
	}
	if *serverAutoACMEEmail == "" {
		return errors.New("--auto-acme-cert was specified but no email address was provided with --auto-acme-email")
	}
	if !*serverAutoACMEAgreedTOS {
		return errors.New("--auto-acme-agree-to-tos was not specified and is required if --auto-acme-cert is specified")
	}
	return nil
}

func validateServerOPA(hasOPAFlags bool) error {
	if !hasOPAFlags {
		return nil
	}
	if *serverAllowPolicy == "" || *serverAllowQuery == "" {
		return errors.New("--allow-policy and --allow-query have to be used together")
	}
	return nil
}

// Decoded SPKI pins, populated by decodeSPKIPins during flag validation from
// --allow-spki-pin / --verify-spki-pin so that malformed pins are rejected at
// startup rather than at listen/dial time.
var (
	decodedServerPins []auth.SPKIPin
	decodedClientPins []auth.SPKIPin
)

// decodeSPKIPins parses SPKI pin flag values, tagging any parse error with the
// flag name so the message is actionable. Used by both the server
// (--allow-spki-pin) and client (--verify-spki-pin) validators.
func decodeSPKIPins(values []string, flag string) ([]auth.SPKIPin, error) {
	pins, err := auth.ParseSPKIPins(values)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", flag, err)
	}
	return pins, nil
}

// Validate flags for server mode
func serverValidateFlags() error {
	if err := validateServerCredentials(); err != nil {
		return err
	}

	hasAccessFlags := len(*serverAllowedCNs) > 0 ||
		len(*serverAllowedOUs) > 0 ||
		len(*serverAllowedDNSs) > 0 ||
		len(*serverAllowedIPs) > 0 ||
		len(*serverAllowedURIs) > 0
	hasPinFlag := len(*serverAllowSpkiPin) > 0
	hasOPAFlags := len(*serverAllowPolicy) > 0 || len(*serverAllowQuery) > 0

	if err := validateServerAccessControl(hasAccessFlags, hasPinFlag, hasOPAFlags); err != nil {
		return err
	}
	if err := validateServerPin(); err != nil {
		return err
	}
	if err := validateServerTarget(); err != nil {
		return err
	}
	if err := validateServerACME(); err != nil {
		return err
	}
	if err := validateServerOPA(hasOPAFlags); err != nil {
		return err
	}
	if err := validateServerProxyProtocol(); err != nil {
		return err
	}
	if err := validateServerPostQuantum(); err != nil {
		return err
	}
	return validateCipherSuites()
}

// validateServerPin decodes --allow-spki-pin into decodedServerPins.
func validateServerPin() error {
	// Reset decodedServerPins first so repeated in-process validation (as unit
	// tests do) can't leak a previous run's decoded pins into a later run that
	// omits the flag or fails parsing.
	decodedServerPins = nil
	if len(*serverAllowSpkiPin) == 0 {
		return nil
	}
	pins, err := decodeSPKIPins(*serverAllowSpkiPin, "--allow-spki-pin")
	if err != nil {
		return err
	}
	decodedServerPins = pins
	return nil
}

func validateServerProxyProtocol() error {
	if *serverProxyProtocol && *serverProxyProtocolMode != "" {
		return errors.New("--proxy-protocol and --proxy-protocol-mode are mutually exclusive")
	}
	return nil
}

func validateClientCredentials() error {
	// --disable-authentication is mutex with file-based identity flags, but
	// may be combined with --use-workload-api for server verification only.
	disableAuthCounts := *clientDisableAuth && !*useWorkloadAPI
	count := validateCredentials([]bool{
		hasKeystore(),
		hasKeychainIdentity(),
		hasCertKey(),
		*useWorkloadAPI,
		disableAuthCounts,
	})
	if count == 0 {
		return errors.New("at least one of --keystore, --cert/--key, --keychain-identity/issuer (if supported), --use-workload-api or --disable-authentication flags is required")
	}
	if count > 1 {
		return errors.New("--keystore, --cert/--key, --keychain-identity/issuer, --use-workload-api and --disable-authentication flags are mutually exclusive")
	}
	return validateIdentityFlags()
}

func validateClientListen() error {
	if !*clientUnsafeListen && !consideredSafe(*clientListenAddress) {
		return errors.New("--listen must be unix:PATH, localhost:PORT, systemd:NAME or launchd:NAME (unless --unsafe-listen is set)")
	}
	return nil
}

func validateClientTarget() error {
	network, _, _, err := socket.ParseAddress(*clientForwardAddress, true)
	if err != nil {
		return fmt.Errorf("invalid --target address: %w", err)
	}
	if !socket.IsDialableNetwork(network) {
		return fmt.Errorf("invalid --target network %q: only tcp and unix targets are supported (systemd:/launchd: cannot be dialed)", network)
	}
	return nil
}

func validateClientOPA() error {
	hasOPAFlags := len(*clientAllowPolicy) > 0 || len(*clientAllowQuery) > 0
	if !hasOPAFlags {
		return nil
	}
	if *clientAllowPolicy == "" || *clientAllowQuery == "" {
		return errors.New("--verify-policy and --verify-query have to be used together")
	}
	return nil
}

// validateClientPin decodes --verify-spki-pin into decodedClientPins.
func validateClientPin() error {
	// Reset decodedClientPins first so repeated in-process validation (as
	// unit tests do) can't leak a previous run's decoded pins into a later run
	// that omits the flag or fails parsing.
	decodedClientPins = nil
	if len(*clientVerifySpkiPin) == 0 {
		return nil
	}
	// The SPIFFE Workload API source independently disables normal verification
	// and wraps VerifyPeerCertificate, which would conflict with pin-only auth.
	if *useWorkloadAPI {
		return errors.New("--verify-spki-pin is mutually exclusive with --use-workload-api")
	}
	hasVerifyFlags := len(*clientAllowedCNs) > 0 ||
		len(*clientAllowedOUs) > 0 ||
		len(*clientAllowedDNSs) > 0 ||
		len(*clientAllowedIPs) > 0 ||
		len(*clientAllowedURIs) > 0
	hasOPAFlags := len(*clientAllowPolicy) > 0 || len(*clientAllowQuery) > 0
	// --disable-authentication is deliberately NOT a conflict here: on the client
	// it only governs whether we present our own certificate to the server, not
	// how we verify the server.
	if hasVerifyFlags || hasOPAFlags {
		return errors.New("--verify-spki-pin is mutually exclusive with other verification flags")
	}
	pins, err := decodeSPKIPins(*clientVerifySpkiPin, "--verify-spki-pin")
	if err != nil {
		return err
	}
	decodedClientPins = pins
	return nil
}

// hasProxyAuth returns true if a client certificate for authenticating to the
// proxy (--proxy-keystore or --proxy-cert/--proxy-key) was configured.
func hasProxyAuth() bool {
	return *clientProxyKeystorePath != "" || *clientProxyCertPath != "" || *clientProxyKeyPath != ""
}

// Validate proxy TLS flags: a proxy client certificate and a proxy CA bundle
// only apply to the TLS connection to an HTTPS proxy.
func validateClientProxyFlags() error {
	hasCert := *clientProxyCertPath != ""
	hasKey := *clientProxyKeyPath != ""
	hasKeystore := *clientProxyKeystorePath != ""
	hasCABundle := *clientProxyCABundlePath != ""

	if hasKeystore && (hasCert || hasKey) {
		return errors.New("--proxy-keystore and --proxy-cert/--proxy-key are mutually exclusive")
	}
	if hasCert != hasKey {
		return errors.New("--proxy-cert and --proxy-key must be set together")
	}
	// --proxy-storepass only unlocks --proxy-keystore; requiring the keystore
	// also routes it through the HTTPS proxy checks below.
	if *clientProxyStorePass != "" && !hasKeystore {
		return errors.New("--proxy-storepass requires --proxy-keystore")
	}
	if !hasProxyAuth() && !hasCABundle {
		return nil
	}
	if *clientProxy == nil {
		return errors.New("--proxy-keystore, --proxy-cert/--proxy-key and --proxy-cacert require --proxy")
	}
	if (*clientProxy).Scheme != "https" {
		return fmt.Errorf("--proxy-keystore, --proxy-cert/--proxy-key and --proxy-cacert require an HTTPS proxy, but --proxy scheme is %q", (*clientProxy).Scheme)
	}
	return nil
}

// Validate flags for client mode
func clientValidateFlags() error {
	if err := validateClientCredentials(); err != nil {
		return err
	}
	if err := validateClientProxyFlags(); err != nil {
		return err
	}
	if err := validateClientListen(); err != nil {
		return err
	}
	if err := validateClientTarget(); err != nil {
		return err
	}
	if err := validateClientOPA(); err != nil {
		return err
	}
	if err := validateClientPin(); err != nil {
		return err
	}
	return validateCipherSuites()
}

// serverProxyProtoMode computes the ProxyProtocolMode from the
// --proxy-protocol and --proxy-protocol-mode flags.
func serverProxyProtoMode() proxy.ProxyProtocolMode {
	if *serverProxyProtocolMode != "" {
		switch *serverProxyProtocolMode {
		case "tls":
			return proxy.ProxyProtocolTLS
		case "tls-full":
			return proxy.ProxyProtocolTLSFull
		default:
			return proxy.ProxyProtocolConn
		}
	}
	if *serverProxyProtocol {
		return proxy.ProxyProtocolConn
	}
	return proxy.ProxyProtocolOff
}

// setupMetrics decides whether metrics are collected at all and wires up the
// configured sinks.
//
// Metrics are read through --status, --metrics-url or --metrics-graphite (see
// the metrics package for the formats). When none is set, nothing can
// observe the registry, so we skip metrics collection entirely: the proxy
// gets no-op handles (see metrics.NilMetrics) and no metrics background
// goroutine is started. The returned registry is nil in that case.
//
// NOTE: these flags are start-time-only; nothing reconfigures them at
// runtime (cert hot-reload does not touch them), so this predicate is
// decided once here and stays valid for the process lifetime. If that ever
// changes, this gate must be re-evaluated.
func setupMetrics() (*metrics.Metrics, *metrics.Registry, error) {
	metricsConsumed := *statusAddress != "" || *metricsGraphite != nil || *metricsURL != ""
	if !metricsConsumed {
		return metrics.NilMetrics(), nil, nil
	}

	// The interval drives time.NewTicker in the runtime collector and push
	// loops, which panics on a non-positive duration. Reject it here with a
	// clear error rather than crashing at startup.
	if *metricsInterval <= 0 {
		return nil, nil, fmt.Errorf("--metrics-interval must be positive, got %s", *metricsInterval)
	}

	// The returned Metrics give the connection hot path live handles on the
	// registry.
	registry := metrics.NewRegistry(*metricsPrefix)
	proxyMetrics := metrics.LiveMetrics(registry)

	// Background collector for runtime/GC gauges, refreshed at the
	// configured metrics interval.
	registry.StartRuntimeCollector(*metricsInterval)

	if *metricsGraphite != nil {
		logger.Printf("metrics enabled; reporting metrics via TCP to %s", *metricsGraphite)
		registry.StartGraphitePush(*metricsGraphite, *metricsInterval, logger)
	}

	if *metricsURL != "" {
		// The URL may carry credentials (user:password@), so only log a
		// redacted form, and omit it entirely if it does not parse.
		if redacted, ok := redactURL(*metricsURL); ok {
			logger.Printf("metrics enabled; reporting metrics via POST to %s", redacted)
		} else {
			logger.Printf("metrics enabled; reporting metrics via POST")
		}

		// Read CA bundle for the HTTP client used to POST metrics.
		ca, err := certloader.LoadTrustStore(*caBundlePath)
		if err != nil {
			return nil, nil, fmt.Errorf("unable to build TLS config for metrics POST client: %w", err)
		}

		client, err := newMetricsPostClient(ca, *metricsInterval)
		if err != nil {
			return nil, nil, fmt.Errorf("unable to build TLS config for metrics POST client: %w", err)
		}
		registry.StartPostLoop(*metricsURL, client, *metricsInterval, logger)
	}
	return proxyMetrics, registry, nil
}

// redactURL parses raw as a URL and returns it with any password replaced by
// "xxxxx" (see url.URL.Redacted). ok is false if raw does not parse, in which
// case callers should not log raw since it may still contain credentials.
func redactURL(raw string) (redacted string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	return u.Redacted(), true
}

// newMetricsPostClient builds the HTTP client used to POST metrics to
// --metrics-url. The timeout bounds each POST to a single interval so a hung
// receiver can't stall the push loop indefinitely (a request that outlives its
// cycle is already stalling). The receiver is a TLS peer like any other, so
// the protocol settings (--min-tls-version, --require-pq-kex) apply to it;
// only --alpn does not, as it describes the tunnel target.
func newMetricsPostClient(ca *x509.CertPool, timeout time.Duration) (*http.Client, error) {
	config, err := buildClientConfig(tlsOptionsFromFlags().withoutALPN())
	if err != nil {
		return nil, err
	}
	config.RootCAs = ca
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: config,
		},
	}, nil
}

func main() {
	if isRunningAsService() {
		runAsService()
		return
	}
	err := run(os.Args[1:])
	if err != nil {
		// Report fatal startup errors once, here. Failure sites and the
		// helpers run() calls wrap errors with context but do not log. The
		// error always goes to stderr so the invoking user sees it (even with
		// --quiet=all). When logs were redirected to syslog/eventlog it is
		// also sent there so operators see it; otherwise logger writes to
		// stdout, and logging it as well would print it twice on a terminal.
		if systemLogActive {
			logger.Printf("error: %v", err)
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		exitFunc(1)
	}
	exitFunc(0)
}

// applyFlagImplications applies implicit flag relationships after parsing.
// Setting --use-workload-api-addr implies --use-workload-api.
func applyFlagImplications() {
	if *useWorkloadAPIAddr != "" {
		*useWorkloadAPI = true
	}
}

func run(args []string) error {
	app.Version(fmt.Sprintf("rev %s built with %s (pkcs11: %v, keychain: %v)", version, runtime.Version(), certloader.SupportsPKCS11(), certloader.SupportsKeychain()))
	app.Validate(validateFlags)
	app.UsageTemplate(kingpin.LongHelpTemplate)

	command, parseErr := app.Parse(args)
	command = kingpin.MustParse(command, parseErr)

	if handled, err := runServiceCommand(command); handled {
		return err
	}

	applyFlagImplications()

	// Logger
	err := initLogger(useSystemLog(), *quiet)
	if err != nil {
		return fmt.Errorf("unable to set up logger: %w", err)
	}

	logger.SetPrefix(fmt.Sprintf("[%d] ", os.Getpid()))
	logger.Printf("starting ghostunnel in %s mode", command)

	// Landlock
	pkcs11Enabled := pkcs11Module != nil && *pkcs11Module != ""
	hasLandlock := runtime.GOOS == "linux" && !*disableLandlock

	if pkcs11Enabled && hasLandlock {
		logger.Printf("note: using pkcs11, skipping landlock setup (landlock is not compatible with pkcs11)")
	}
	if !pkcs11Enabled && hasLandlock {
		logger.Printf("setting up landlock rules to limit process privileges")

		// Continue even if landlock errs out. Landlock is a new-ish feature and
		// not supported on older kernels (net rules were added in v6.7, Jan 2024).
		// We may change this in a future version of Ghostunnel as we get more
		// comfortable with Landlock.
		err := setupLandlock()
		if err != nil {
			logger.Printf("warning: unable to set up landlock: %v", err)
		}
	}

	proxyMetrics, metricsRegistry, err := setupMetrics()
	if err != nil {
		return err
	}

	switch command {
	case serverCommand.FullCommand():
		if err := serverValidateFlags(); err != nil {
			return err
		}

		// Duplicating this call to getTLSConfigSource() in all switch cases
		// because we need to complete the validation of the command flags first.
		tlsConfigSource, err := getTLSConfigSource(*serverDisableAuth)
		if err != nil {
			return err
		}

		dial, err := serverBackendDialer()
		if err != nil {
			return fmt.Errorf("invalid target address: %w", err)
		}
		logger.Printf("using target address %s", *serverForwardAddress)

		// Compile the rego policy before constructing the Environment so the
		// reload goroutine (started below) does not race with a later
		// assignment to env.regoPolicy.
		regoPolicy, err := loadOPAPolicy(*serverAllowPolicy, *serverAllowQuery)
		if err != nil {
			return err
		}

		status := newStatusHandler(dial, command, *serverListenAddress, *serverForwardAddress, *serverStatusTargetAddress)
		status.SetIdentities(func() []*x509.Certificate { return certloader.Identities(tlsConfigSource) })
		env := &Environment{
			status:          status,
			shutdownChannel: make(chan bool, 1),
			shutdownTimeout: *processShutdownTimeout,
			dial:            dial,
			metrics:         metricsRegistry,
			proxyMetrics:    proxyMetrics,
			tlsConfigSource: tlsConfigSource,
			regoPolicy:      regoPolicy,
		}
		go env.reloadHandler(*timedReload)

		// Start listening
		return serverListen(env, regoPolicy)

	case clientCommand.FullCommand():
		if err := clientValidateFlags(); err != nil {
			return err
		}

		// Duplicating this call to getTLSConfigSource() in all switch cases
		// because we need to complete the validation of the command flags first.
		tlsConfigSource, err := getTLSConfigSource(*clientDisableAuth)
		if err != nil {
			return err
		}

		// Note: A target address given on the command line may not be resolvable
		// on our side if the connection is forwarded through a CONNECT proxy. Hence,
		// we ignore "no such host" errors when a proxy is set and trust that the
		// proxy will be able to find the target for us.
		skipRes := *skipResolve || *clientProxy != nil
		network, address, host, err := socket.ParseAddress(*clientForwardAddress, skipRes)
		if err != nil {
			return fmt.Errorf("invalid target address: %w", err)
		}
		logger.Printf("using target address %s", *clientForwardAddress)

		dial, policy, proxySource, err := clientBackendDialer(tlsConfigSource, network, address, host)
		if err != nil {
			return fmt.Errorf("unable to build dialer: %w", err)
		}

		// NOTE: We don't provide a target status address here because this handler
		// is for the client /_status endpoint, its target will be a Ghostunnel in
		// server mode, and thus this should be a (default) connect check via the
		// backend dialer (which handles both tcp and unix targets).
		status := newStatusHandler(dial, command, *clientListenAddress, *clientForwardAddress, "")
		status.SetIdentities(func() []*x509.Certificate { return certloader.Identities(tlsConfigSource) })
		env := &Environment{
			status:               status,
			shutdownChannel:      make(chan bool, 1),
			shutdownTimeout:      *processShutdownTimeout,
			dial:                 dial,
			metrics:              metricsRegistry,
			proxyMetrics:         proxyMetrics,
			tlsConfigSource:      tlsConfigSource,
			proxyTLSConfigSource: proxySource,
			regoPolicy:           policy,
		}
		go env.reloadHandler(*timedReload)

		// Start listening
		return clientListen(env)
	}

	return errors.New("unknown command")
}

// loadOPAPolicy compiles a rego policy from the given path+query. Returns
// (nil, nil) when either flag is empty (OPA disabled); otherwise loads the
// policy and returns it, or an error if compilation fails.
func loadOPAPolicy(allowPolicy, allowQuery string) (policy.Policy, error) {
	if len(allowPolicy) == 0 || len(allowQuery) == 0 {
		return nil, nil
	}
	p, err := policy.LoadFromPath(allowPolicy, allowQuery)
	if err != nil {
		return nil, fmt.Errorf("invalid rego policy or query: %w", err)
	}
	return p, nil
}

// Open listening socket in server mode. Take note that we create a
// "reusable port listener", meaning we pass SO_REUSEPORT to the kernel. This
// allows us to have multiple sockets listening on the same port and accept
// connections. This is useful for the purpose of replacing certificates
// in-place without having to take downtime, e.g. if a certificate is expiring.
func serverListen(env *Environment, regoPolicy policy.Policy) error {
	config, err := buildServerConfig(tlsOptionsFromFlags())
	if err != nil {
		return fmt.Errorf("unable to build server TLS config: %w", err)
	}

	allowedURIs, err := wildcard.CompileList(*serverAllowedURIs)
	if err != nil {
		return fmt.Errorf("invalid URI pattern in --allow-uri flag: %w", err)
	}

	serverACL := auth.ACL{
		AllowAll:           *serverAllowAll,
		AllowedCNs:         *serverAllowedCNs,
		AllowedOUs:         *serverAllowedOUs,
		AllowedDNSs:        *serverAllowedDNSs,
		AllowedIPs:         *serverAllowedIPs,
		AllowOPAQuery:      regoPolicy,
		AllowedURIs:        allowedURIs,
		OPAQueryTimeout:    *connectTimeout,
		AllowedPins:        decodedServerPins,
		RequirePostQuantum: *requirePQAuth,
	}

	if *serverDisableAuth {
		config.ClientAuth = tls.NoClientCert
	} else {
		if serverACL.PinningEnabled() {
			// SPKIPin-based verification: require a client cert but skip chain
			// validation. The ACL callback verifies the SPKI hash instead.
			config.ClientAuth = tls.RequireAnyClientCert
		}
		serverACL.ConfigureServer(config)
		if *requirePQAuth && !serverACL.PinningEnabled() && !*useWorkloadAPI {
			warnIfNoPostQuantumAnchor(*caBundlePath, "client")
		}
	}

	listener, err := socket.ParseAndOpen(*serverListenAddress)
	if err != nil {
		return fmt.Errorf("unable to listen: %w", err)
	}

	serverConfig, err := getServerConfig(env.tlsConfigSource, config)
	if err != nil {
		listener.Close()
		return fmt.Errorf("unable to get server TLS config: %w", err)
	}
	warnIfClassicalIdentities(certloader.Identities(env.tlsConfigSource))

	// crypto/tls skips VerifyPeerCertificate, and with it the ACL above, on a
	// resumed connection. Bind sessions to the reload generation so that a
	// reload is the outer bound on how long a client can keep resuming into a
	// decision made against configuration we have since replaced. This covers
	// every certificate source, including the SPIFFE Workload API, whose
	// configuration is otherwise built once and never rebuilt.
	//
	// The status listener is deliberately left unwrapped: it uses NoClientCert
	// and has no ACL, and in ACME mode WithoutACMEChallenge clones on every
	// call, which would defeat the wrapper's per-generation cache.
	tunnelConfig := certloader.BindSessionsToGeneration(serverConfig, &env.sessionGeneration)

	p := proxy.New(
		certloader.NewListener(listener, tunnelConfig),
		proxy.Timeouts{
			Connect:     *connectTimeout,
			Close:       *closeTimeout,
			Idle:        *idleTimeout,
			MaxLifetime: *maxConnLifetime,
		},
		int64(*maxConcurrentConns),
		env.dial,
		logger,
		proxyLoggerFlags(*quiet),
		serverProxyProtoMode(),
		env.proxyMetrics,
	)

	if *statusAddress != "" {
		err := env.serveStatus()
		if err != nil {
			listener.Close()
			return err
		}
	}

	logger.Printf("listening for connections on %s", *serverListenAddress)

	go p.Accept()

	env.status.Listening()
	env.status.HandleWatchdog()
	env.signalHandler(p)
	p.Wait()

	return nil
}

// Open listening socket in client mode.
func clientListen(env *Environment) error {
	listener, err := socket.ParseAndOpen(*clientListenAddress)
	if err != nil {
		return fmt.Errorf("unable to open socket: %w", err)
	}

	p := proxy.New(
		listener,
		proxy.Timeouts{
			Connect:     *connectTimeout,
			Close:       *closeTimeout,
			Idle:        *idleTimeout,
			MaxLifetime: *maxConnLifetime,
		},
		int64(*maxConcurrentConns),
		env.dial,
		logger,
		proxyLoggerFlags(*quiet),
		proxy.ProxyProtocolOff,
		env.proxyMetrics,
	)

	if *statusAddress != "" {
		err := env.serveStatus()
		if err != nil {
			listener.Close()
			return err
		}
	}

	logger.Printf("listening for connections on %s", *clientListenAddress)

	go p.Accept()

	env.status.Listening()
	env.status.HandleWatchdog()
	env.signalHandler(p)
	p.Wait()

	return nil
}

// shutdownHandler serves POST /_shutdown by signalling the shutdown channel.
// The send is non-blocking so repeated requests after shutdown has already
// been requested do not block the handler goroutine (which would stall
// graceful shutdown of the status HTTP server and leak goroutines until the
// shutdown timeout fires).
func (env *Environment) shutdownHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	logger.Printf("shutdown was requested via status endpoint")
	w.WriteHeader(http.StatusOK)

	// Non-blocking send: if a shutdown has already been requested (the
	// buffer is full or no reader is left), we drop this request rather
	// than block forever.
	select {
	case env.shutdownChannel <- true:
	default:
	}
}

// Serve /_status (if configured)
func (env *Environment) serveStatus() error {
	// Native Prometheus exposition served straight off our registry.
	promHandler := env.metrics.PrometheusHandler()

	mux := http.NewServeMux()
	mux.Handle("/_status", env.status)
	mux.HandleFunc("/_metrics/json", func(w http.ResponseWriter, r *http.Request) {
		env.metrics.ServeHTTP(w, r)
	})
	mux.HandleFunc("/_metrics/prometheus", func(w http.ResponseWriter, r *http.Request) {
		promHandler.ServeHTTP(w, r)
	})
	mux.HandleFunc("/_metrics", func(w http.ResponseWriter, r *http.Request) {
		params := r.URL.Query()
		format, ok := params["format"]
		if !ok || format[0] != "prometheus" {
			env.metrics.ServeHTTP(w, r)
			return
		}
		promHandler.ServeHTTP(w, r)
	})

	if *enableShutdown {
		mux.HandleFunc("/_shutdown", env.shutdownHandler)
	}

	if *enableProf {
		mux.Handle("/debug/pprof/", http.HandlerFunc(pprof.Index))
		mux.Handle("/debug/pprof/cmdline", http.HandlerFunc(pprof.Cmdline))
		mux.Handle("/debug/pprof/profile", http.HandlerFunc(pprof.Profile))
		mux.Handle("/debug/pprof/symbol", http.HandlerFunc(pprof.Symbol))
		mux.Handle("/debug/pprof/trace", http.HandlerFunc(pprof.Trace))
	}

	https, addr := socket.ParseHTTPAddress(*statusAddress)

	network, address, _, err := socket.ParseAddress(addr, true)
	if err != nil {
		return fmt.Errorf("invalid status address: %w", err)
	}

	listener, err := socket.Open(network, address)
	if err != nil {
		return fmt.Errorf("unable to bind on status port: %w", err)
	}

	if network == "tcp" && https && env.tlsConfigSource.CanServe() {
		// The status port serves HTTPS without --alpn; the other TLS settings
		// (--min-tls-version, --require-pq-kex) apply to it like to the tunnel.
		config, err := buildServerConfig(tlsOptionsFromFlags().withoutALPN())
		if err != nil {
			listener.Close()
			return fmt.Errorf("unable to build status TLS config: %w", err)
		}
		config.ClientAuth = tls.NoClientCert

		serverConfig, err := getServerConfig(env.tlsConfigSource, config)
		if err != nil {
			listener.Close()
			return fmt.Errorf("unable to get status TLS config: %w", err)
		}
		if *serverAutoACMEFQDN != "" {
			// The ACME source appends acme-tls/1 to every listener it serves,
			// which would leave this listener advertising only acme-tls/1 and
			// rejecting monitoring clients that offer ALPN (as browsers and
			// curl do by default). The TLS-ALPN-01 challenge only ever arrives
			// on the tunnel listener, so strip the challenge plumbing here.
			serverConfig = certloader.WithoutACMEChallenge(serverConfig)
		}
		listener = certloader.NewListener(listener, serverConfig)
	}

	env.statusHTTP = &http.Server{
		Handler:           mux,
		ErrorLog:          logger,
		ReadHeaderTimeout: *connectTimeout,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		err := env.statusHTTP.Serve(listener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Printf("error serving status port: %v", err)
		}
	}()

	return nil
}

// Get backend dialer function in server mode (connecting to a unix socket or tcp port)
func serverBackendDialer() (proxy.DialFunc, error) {
	backendNet, backendAddr, _, err := socket.ParseAddress(*serverForwardAddress, *skipResolve)
	if err != nil {
		return nil, err
	}

	return func(ctx context.Context) (net.Conn, error) {
		d := net.Dialer{Timeout: *connectTimeout}
		return d.DialContext(ctx, backendNet, backendAddr)
	}, nil
}

// Get backend dialer function in client mode (connecting to a TLS port)
func clientBackendDialer(
	tlsConfigSource certloader.TLSConfigSource,
	network, address, host string,
) (proxy.DialFunc, policy.Policy, certloader.TLSConfigSource, error) {
	config, err := buildClientConfig(tlsOptionsFromFlags())
	if err != nil {
		return nil, nil, nil, fmt.Errorf("unable to build client TLS config: %w", err)
	}

	if *clientServerName == "" {
		config.ServerName = host
	} else {
		config.ServerName = *clientServerName
	}

	allowedURIs, err := wildcard.CompileList(*clientAllowedURIs)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid URI pattern in --verify-uri flag: %w", err)
	}

	regoPolicy, err := loadOPAPolicy(*clientAllowPolicy, *clientAllowQuery)
	if err != nil {
		return nil, nil, nil, err
	}

	clientACL := auth.ACL{
		AllowedCNs:         *clientAllowedCNs,
		AllowedOUs:         *clientAllowedOUs,
		AllowedDNSs:        *clientAllowedDNSs,
		AllowedIPs:         *clientAllowedIPs,
		AllowedURIs:        allowedURIs,
		AllowOPAQuery:      regoPolicy,
		OPAQueryTimeout:    *connectTimeout,
		AllowedPins:        decodedClientPins,
		RequirePostQuantum: *requirePQAuth,
	}

	if clientACL.PinningEnabled() {
		// SPKIPin-based verification: skip chain and hostname validation.
		// The ACL callback will verify the SPKI hash.
		config.InsecureSkipVerify = true
	}

	clientACL.ConfigureClient(config)
	if *requirePQAuth && !clientACL.PinningEnabled() && !*useWorkloadAPI {
		warnIfNoPostQuantumAnchor(*caBundlePath, "server")
	}

	var dialer netproxy.ContextDialer = &net.Dialer{Timeout: *connectTimeout}
	var proxyTLSConfigSource certloader.TLSConfigSource

	if *clientProxy != nil {
		logger.Printf("using proxy %s", (*clientProxy).Redacted())
		dialer, proxyTLSConfigSource, err = clientProxyDialer(*clientProxy)
		if err != nil {
			return nil, nil, nil, err
		}
	}

	clientConfig, err := getClientConfig(tlsConfigSource, config)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("unable to get client TLS config: %w", err)
	}
	warnIfClassicalIdentities(certloader.Identities(tlsConfigSource))
	d := certloader.DialerWithCertificate(clientConfig, *connectTimeout, dialer)
	return func(ctx context.Context) (net.Conn, error) {
			return d.DialContext(ctx, network, address)
		},
		regoPolicy,
		proxyTLSConfigSource,
		nil
}

// clientProxyDialer builds the dialer that reaches the target through the
// proxy given by --proxy. http:// and https:// proxies are reached with HTTP
// CONNECT (see connectDialer); other schemes, such as socks5://, go through
// golang.org/x/net/proxy. For https:// proxies the connection to the proxy is
// wrapped in TLS: the proxy is verified against --proxy-cacert (falling back
// to --cacert) and, if configured, the proxy client certificate is presented.
// The returned TLSConfigSource is nil unless the proxy connection uses TLS;
// the caller must reload it alongside the main certificate so proxy
// credentials can rotate.
func clientProxyDialer(proxyURL *url.URL) (netproxy.ContextDialer, certloader.TLSConfigSource, error) {
	switch proxyURL.Scheme {
	case "http":
		return newConnectDialer(proxyURL, &net.Dialer{Timeout: *connectTimeout}), nil, nil
	case "https":
		// --alpn describes the target, not the proxy: it is negotiated inside
		// the tunnel. Everything else applies to the proxy as to any TLS peer:
		// the protocol settings (--min-tls-version, --require-pq-kex) and
		// --require-pq-auth, on top of the hostname verification against the
		// proxy CA bundle that crypto/tls performs itself.
		config, err := buildClientConfig(tlsOptionsFromFlags().withoutALPN())
		if err != nil {
			return nil, nil, fmt.Errorf("unable to build proxy client TLS config: %w", err)
		}
		config.ServerName = proxyURL.Hostname()
		if *requirePQAuth {
			// An otherwise empty ACL adds only the post-quantum requirement;
			// the --verify-* flags are checks on the target.
			proxyACL := auth.ACL{RequirePostQuantum: true}
			config.VerifyPeerCertificate = proxyACL.VerifyPeerCertificateClient //nolint:gosec // G123: client configs set no ClientSessionCache, so these connections never resume and the check always runs.
		}

		caBundle := *clientProxyCABundlePath
		if caBundle == "" {
			caBundle = *caBundlePath
		}
		if *requirePQAuth {
			warnIfNoPostQuantumAnchor(caBundle, "HTTPS proxy")
		}
		cert, err := buildProxyCertificate(*clientProxyKeystorePath, *clientProxyCertPath, *clientProxyKeyPath, *clientProxyStorePass, caBundle, logger)
		if err != nil {
			return nil, nil, fmt.Errorf("unable to load proxy certificates: %w", err)
		}
		proxyTLSConfigSource := certloader.TLSConfigSourceFromCertificate(cert, logger)

		clientConfig, err := getClientConfig(proxyTLSConfigSource, config)
		if err != nil {
			return nil, nil, fmt.Errorf("unable to get proxy client TLS config: %w", err)
		}
		forward := certloader.DialerWithCertificate(clientConfig, *connectTimeout, &net.Dialer{Timeout: *connectTimeout})
		return newConnectDialer(proxyURL, forward), proxyTLSConfigSource, nil
	}

	proxyDialer, err := netproxy.FromURL(proxyURL, &net.Dialer{Timeout: *connectTimeout})
	if err != nil {
		return nil, nil, fmt.Errorf("unable to configure proxy: %w", err)
	}

	dialer, ok := proxyDialer.(netproxy.ContextDialer)
	if !ok {
		return nil, nil, errors.New("unexpected: proxy dialer scheme did not implement context dialing, aborting")
	}
	return dialer, nil, nil
}

func proxyLoggerFlags(flags []string) int {
	out := proxy.LogEverything
	for _, flag := range flags {
		switch flag {
		case "all":
			// Disable all proxy logs
			out = 0
		case "conns":
			// Disable connection logs
			out = out & ^proxy.LogConnections
		case "conn-errs":
			// Disable connection errors logs
			out = out & ^proxy.LogConnectionErrors
		case "handshake-errs":
			// Disable handshake error logs
			out = out & ^proxy.LogHandshakeErrors
		}
	}
	return out
}

func getTLSConfigSource(disableAuth bool) (certloader.TLSConfigSource, error) {
	if *useWorkloadAPI {
		logger.Printf("using SPIFFE Workload API as certificate source")
		source, err := certloader.TLSConfigSourceFromWorkloadAPI(*useWorkloadAPIAddr, disableAuth, *useWorkloadAPITimeout, logger)
		if err != nil {
			return nil, fmt.Errorf("unable to create workload API TLS source: %w", err)
		}
		return source, nil
	}

	if *serverAutoACMEFQDN != "" {
		logger.Printf("using ACME server as certificate source")
		if postQuantumOnlyKeyExchange() {
			// The TLS-ALPN-01 challenge is answered on the tunnel listener's TLS
			// config, so the CA's validators must be able to do ML-KEM.
			logger.Printf("warning: post-quantum-only key exchange also applies to ACME TLS-ALPN-01 challenges; validation fails unless the CA's validators support ML-KEM key exchange")
		}
		acmeConfig := certloader.ACMEConfig{
			FQDN:               *serverAutoACMEFQDN,
			Email:              *serverAutoACMEEmail,
			TOSAgreed:          *serverAutoACMEAgreedTOS,
			ProdCAURL:          *serverAutoACMEProdCA,
			TestCAURL:          *serverAutoACMETestCA,
			CABundlePath:       *caBundlePath,
			RenewCheckInterval: *serverAutoACMERenewCheckInterval,
			AltTLSALPNPort:     *serverAutoACMEAltTLSALPNPort,
			Logger:             logger,
		}
		source, err := certloader.TLSConfigSourceFromACME(&acmeConfig)
		if err != nil {
			return nil, fmt.Errorf("unable to load or obtain ACME cert: %w", err)
		}
		return source, nil
	}

	cert, err := buildCertificate(*keystorePaths, *certPaths, *keyPaths, *keystorePasses, *caBundlePath, logger)
	if err != nil {
		return nil, fmt.Errorf("unable to load certificates: %w", err)
	}
	return certloader.TLSConfigSourceFromCertificate(cert, logger), nil
}

func getServerConfig(source certloader.TLSConfigSource, config *tls.Config) (certloader.TLSServerConfig, error) {
	return source.GetServerConfig(config)
}

func getClientConfig(source certloader.TLSConfigSource, config *tls.Config) (certloader.TLSClientConfig, error) {
	return source.GetClientConfig(config)
}

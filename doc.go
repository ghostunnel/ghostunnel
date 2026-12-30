// Command ghostunnel implements a simple TLS proxy with mutual
// authentication for securing non-TLS services. Ghostunnel in server mode
// runs in front of a backend server and accepts TLS-secured connections, which
// are then proxied to the (insecure) backend. A backend can be a TCP
// host/port or a UNIX domain socket. Ghostunnel in client mode accepts
// (insecure) connections through a TCP or UNIX domain socket and proxies them
// to a TLS-secured service.
package main

import (
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"text/template"

	kingpin "github.com/alecthomas/kingpin/v2"
)

// The man page is written in troff using the man(7) macros. Conventions used
// throughout the template, which the generator in magefile.go also relies on
// when converting the page to Markdown for the website with pandoc:
//
//   - Flags, environment variables and other literals are set in bold
//     constant-width (\f[CB]...\fR). Terminals render this as bold, and
//     pandoc turns it into a code span, so flags show up as `--flag` on the
//     website rather than as bold prose.
//   - Hyphens in literals are written as \- (an ASCII minus) so that groff
//     does not substitute typographic hyphens, which break copy/paste and
//     searching, and so that formatters never split a flag across lines.
//   - Each flag is a .TP entry: the flag on the tag line, the description
//     indented below it. pandoc renders this as a definition-style list.
var manPageTemplate = `{{- define "FormatFlags"}}
{{- range .Flags}}
{{- if not .Hidden}}
.TP
\f[CB]{{if .Short}}\-{{.Short|Char}}, {{end}}\-\-{{.Name|Man}}\fR{{if not .IsBoolFlag}}=\fI{{ManPlaceHolder .}}\fR{{end}}
{{.Help|Man}}{{with ManDefault .}}
.br
Default: \f[CB]{{.}}\fR{{end}}{{if .Envar}}
.br
Environment variable: \f[CB]{{.Envar|Man}}\fR{{end}}
{{- end}}
{{- end}}
{{- end}}
{{- define "FormatCommand"}}{{if .FlagSummary}} {{.FlagSummary|Man}}{{end}}{{range .Args}} {{if not .Required}}[{{end}}<{{.Name|Man}}{{if .Default}}*{{end}}>{{if .Value|IsCumulative}}...{{end}}{{if not .Required}}]{{end}}{{end}}{{end}}
{{- define "FormatCommands"}}
{{- range .FlattenedCommands}}
{{- if not .Hidden}}
.SS "{{.FullCommand|Man}}{{template "FormatCommand" .}}"
{{.Help|Man}}
{{- template "FormatFlags" .}}
{{- end}}
{{- end}}
{{- end}}
{{- define "FormatUsage"}}{{template "FormatCommand" .}}{{if .Commands}} <command> [<args> ...]{{end}}\fR{{end -}}
.TH GHOSTUNNEL 1 "{{ManDate}}" "ghostunnel {{ManVersion}}" "User Commands"
.SH "NAME"
{{.App.Name}} \- TLS proxy with mutual authentication for securing non\-TLS services
.SH "SYNOPSIS"
\f[CB]{{.App.Name}}{{template "FormatUsage" .App}}
.SH "DESCRIPTION"
{{.App.Help|Man}}

Ghostunnel supports two modes, client mode and server mode. Ghostunnel in
server mode runs in front of a backend server and accepts TLS-secured
connections, which are then proxied to the (insecure) backend. A backend can be
a TCP host/port or a UNIX domain socket. Ghostunnel in client mode accepts
(insecure) connections through a TCP or UNIX domain socket and proxies them to
a TLS-secured service.
.SH "CERTIFICATES & PRIVATE KEYS"
Ghostunnel supports multiple methods for loading certificates and private keys.

File-based formats:
.RS
The \f[CB]\-\-keystore\fR flag can take a PKCS#12 keystore or a combined PEM file
with the certificate chain and private key as input (format is auto-detected).
The \f[CB]\-\-cert\fR and \f[CB]\-\-key\fR flags can be used to load a certificate chain
and key from separate PEM files (instead of a combined one).
.RE

SPIFFE Workload API:
.RS
Ghostunnel can retrieve certificates and root CAs from the SPIFFE Workload API
using the \f[CB]\-\-use\-workload\-api\fR flag. This enables automatic certificate
rotation and is useful in service mesh deployments. The Workload API socket
location can be specified via the \f[CB]SPIFFE_ENDPOINT_SOCKET\fR environment
variable or the \f[CB]\-\-use\-workload\-api\-addr\fR flag.
.RE

ACME (Automatic Certificate Management):
.RS
In server mode, Ghostunnel can automatically obtain and renew public TLS
certificates using the ACME protocol (e.g., Let's Encrypt). Use
\f[CB]\-\-auto\-acme\-cert\fR with \f[CB]\-\-auto\-acme\-email\fR and
\f[CB]\-\-auto\-acme\-agree\-to\-tos\fR. This requires Ghostunnel to be accessible on
a public interface (tcp/443) with valid DNS records. The ACME CA URL can be
specified with \f[CB]\-\-auto\-acme\-ca\fR (defaults to Let's Encrypt).
.RE

PKCS#11 (Hardware Security Modules):
.RS
Private keys can be stored in PKCS#11-compatible hardware security modules
(HSMs). Use \f[CB]\-\-cert\fR to specify the certificate chain file, and
\f[CB]\-\-pkcs11\-module\fR, \f[CB]\-\-pkcs11\-token\-label\fR, and \f[CB]\-\-pkcs11\-pin\fR to
configure the HSM. PKCS#11 options can also be set via environment variables
(\f[CB]PKCS11_MODULE\fR, \f[CB]PKCS11_TOKEN_LABEL\fR, \f[CB]PKCS11_PIN\fR).
.RE

Keychain (macOS/Windows):
.RS
On macOS and Windows, Ghostunnel can load certificates from the system keychain
using \f[CB]\-\-keychain\-identity\fR (by subject CN/serial) or \f[CB]\-\-keychain\-issuer\fR
(by issuer CN). On macOS, \f[CB]\-\-keychain\-require\-token\fR can be used to
require certificates from physical tokens (e.g., Touch ID MacBooks).
.RE

.SH "EXAMPLE: SERVER MODE"
Start a ghostunnel in server mode to proxy connections from localhost:8443
to localhost:8080, while only allowing connections from client certificates
with CN=client:

.nf
ghostunnel server \\
    \-\-listen localhost:8443 \\
    \-\-target localhost:8080 \\
    \-\-keystore server\-keystore.p12 \\
    \-\-cacert cacert.pem \\
    \-\-allow\-cn client
.fi

To set allowed clients, you must specify at least one of \f[CB]\-\-allow\-all\fR,
\f[CB]\-\-allow\-cn\fR, \f[CB]\-\-allow\-ou\fR, \f[CB]\-\-allow\-dns\fR, \f[CB]\-\-allow\-uri\fR, or
\f[CB]\-\-allow\-policy\fR. All checks are made against the certificate of the client.
Multiple flags are treated as a logical disjunction (OR), meaning clients can
connect as long as any of the flags match. To disable requiring client
certificates, use \f[CB]\-\-disable\-authentication\fR.
.PP
Alternatively, \f[CB]\-\-allow\-spki\-pin\fR authenticates clients by out-of-band SPKI key
pinning (RFC 7858 section 4.2): only clients presenting a certificate whose
public key matches the given SPKI pin are allowed. A pin is of the form
\fI<algo>:<base64\-digest>\fR, e.g. \f[CB]sha256:...\fR; supported algorithms are
sha256, sha384, and sha512. The flag may be repeated to accept multiple keys
(e.g. for key rotation). Because the client is authenticated by the pin alone,
the certificate chain, validity period, and hostname are not verified.
\f[CB]\-\-allow\-spki\-pin\fR is mutually exclusive with the other access control flags.

.SH "EXAMPLE: CLIENT MODE"
Start a ghostunnel in client mode to proxy connections from localhost:8080
to localhost:8443, doing only hostname verification to validate the server
certificate:

.nf
ghostunnel client \\
    \-\-listen localhost:8080 \\
    \-\-target localhost:8443 \\
    \-\-cert client\-cert.pem \\
    \-\-key client\-key.pem \\
    \-\-cacert cacert.pem
.fi

Use \f[CB]\-\-override\-server\-name\fR to override the server name used for hostname
verification. Various access control flags exist to perform additional
verification (on top of the regular hostname verification) of server
certificates, such as \f[CB]\-\-verify\-cn\fR, \f[CB]\-\-verify\-ou\fR, \f[CB]\-\-verify\-dns\fR,
\f[CB]\-\-verify\-uri\fR, or \f[CB]\-\-verify\-policy\fR. Multiple flags are treated as a
logical disjunction (OR), meaning clients will connect to the server as long as
any of the flags match, assuming that hostname verification was also successful.
To disable sending client certificates, use \f[CB]\-\-disable\-authentication\fR.
.PP
Alternatively, \f[CB]\-\-verify\-spki\-pin\fR authenticates the server by out-of-band SPKI
key pinning (RFC 7858 section 4.2): the connection succeeds only if the server
presents a certificate whose public key matches the given SPKI pin. A pin is of
the form \fI<algo>:<base64\-digest>\fR, e.g. \f[CB]sha256:...\fR; supported
algorithms are sha256, sha384, and sha512. The flag may be repeated to accept
multiple keys (e.g. for key rotation). Unlike the other verification flags, the
server is authenticated by the pin alone, so regular hostname verification,
chain validation, and validity-period checks are not performed.
\f[CB]\-\-verify\-spki\-pin\fR is mutually exclusive with the other verification flags,
but may be combined with \f[CB]\-\-disable\-authentication\fR: the client then presents
no certificate of its own and authenticates the server by pin alone, as in a
DNS-over-TLS (DoT) style deployment.

.SH "EXAMPLE: UNIX SOCKETS"
Ghostunnel supports UNIX domain sockets for both listening and forwarding:

.nf
# Server mode with UNIX socket
ghostunnel server \\
    \-\-listen unix:/var/run/ghostunnel.sock \\
    \-\-target unix:/var/run/backend.sock \\
    \-\-keystore server\-keystore.p12 \\
    \-\-cacert cacert.pem \\
    \-\-allow\-cn client

# Client mode with UNIX socket listener
ghostunnel client \\
    \-\-listen unix:/var/run/client.sock \\
    \-\-target localhost:8443 \\
    \-\-keystore client\-keystore.p12 \\
    \-\-cacert cacert.pem
.fi

UNIX sockets provide secure local communication without network exposure.

.SH "EXAMPLE: STATUS AND METRICS"
Enable status and metrics endpoints for monitoring and health checks:

.nf
ghostunnel server \\
    \-\-listen localhost:8443 \\
    \-\-target localhost:8080 \\
    \-\-keystore server\-keystore.p12 \\
    \-\-cacert cacert.pem \\
    \-\-allow\-cn client \\
    \-\-status localhost:6060
.fi

Access status and metrics:
.nf
# Status information (JSON)
curl \-\-cacert cacert.pem https://localhost:6060/_status

# Metrics (Prometheus format)
curl \-\-cacert cacert.pem https://localhost:6060/_metrics/prometheus

# Metrics (JSON format)
curl \-\-cacert cacert.pem https://localhost:6060/_metrics/json
.fi

The status port can also use HTTP by prefixing with "http://" (e.g.,
\f[CB]\-\-status http://localhost:6060\fR). Profiling endpoints can be enabled
with \f[CB]\-\-enable\-pprof\fR.

.SH "EXAMPLE: MULTIPLE ACCESS CONTROL FLAGS"
Multiple access control flags can be combined using OR logic:

.nf
ghostunnel server \\
    \-\-listen localhost:8443 \\
    \-\-target localhost:8080 \\
    \-\-keystore server\-keystore.p12 \\
    \-\-cacert cacert.pem \\
    \-\-allow\-cn client1 \\
    \-\-allow\-cn client2 \\
    \-\-allow\-ou developers \\
    \-\-allow\-uri spiffe://example.com/*
.fi

Clients matching any of the specified criteria (CN=client1 or CN=client2 or
OU=developers or URI matching spiffe://example.com/*) will be allowed to
connect. The same OR logic applies to client mode verification flags
(\f[CB]\-\-verify\-cn\fR, \f[CB]\-\-verify\-ou\fR, \f[CB]\-\-verify\-dns\fR, \f[CB]\-\-verify\-uri\fR).

.SH "OPTIONS"
{{- template "FormatFlags" .App}}
{{- if .App.Commands}}
.SH "COMMANDS"
{{- template "FormatCommands" .App}}
{{- end}}

.SH "SIGNALS"
.TP
\f[CB]SIGHUP\fR, \f[CB]SIGUSR1\fR
Reload certificates, CA bundle, and OPA policies from disk. New connections
will use the reloaded configuration. Existing connections are not affected.
These signals are not available on Windows; use \f[CB]\-\-timed\-reload\fR instead.
.TP
\f[CB]SIGTERM\fR, \f[CB]SIGINT\fR
Initiate graceful shutdown. The listener is closed immediately, then
Ghostunnel waits up to \f[CB]\-\-shutdown\-timeout\fR (default: 5m) for in-flight
connections to drain before forcing exit.

.SH "EXIT STATUS"
.TP
\fB0\fR
Clean shutdown (all connections drained before timeout).
.TP
\fB1\fR
Error during startup, or graceful shutdown timed out before all connections
could drain.

.SH "SEE ALSO"
Website: \fIhttps://ghostunnel.dev\fR
.PP
Project on GitHub: \fIhttps://github.com/ghostunnel/ghostunnel\fR
`

// manTemplateFuncs are the extra functions available to the man page
// template, registered on the kingpin application so that the built-in
// --help-man flag renders our template with them.
var manTemplateFuncs = template.FuncMap{
	"Man":            manEscape,
	"ManPlaceHolder": manPlaceHolder,
	"ManDefault":     manDefault,
	"ManDate":        manDate,
	"ManVersion":     func() string { return manEscape(version) },
}

func init() {
	// Replace kingpin's own man page template with ours so that the standard
	// --help-man flag produces the page documented here.
	kingpin.ManPageTemplate = manPageTemplate
}

// manPageGOOSEnv names the environment variable that selects which platform's
// flags the man page documents. It is only honored when generating the man
// page (--help-man or --help-custom-man), so that the website's reference
// pages for every platform can be produced from a single binary. Normal runs,
// and man pages generated for the host platform, always register the flags the
// binary was actually built with; only a foreign platform's page is derived
// from the platformFeatures table below.
const manPageGOOSEnv = "GHOSTUNNEL_MANPAGE_GOOS"

// manPagePlatforms are the platforms a man page can be generated for.
var manPagePlatforms = []string{"linux", "darwin"}

// documentedGOOS returns the platform whose flags are registered: the host
// platform, or the one named by manPageGOOSEnv when generating the man page.
func documentedGOOS() string {
	goos := os.Getenv(manPageGOOSEnv)
	if goos == "" || !slices.ContainsFunc(os.Args[1:], func(arg string) bool {
		return arg == "--help-man" || arg == "--help-custom-man"
	}) {
		return runtime.GOOS
	}
	if !slices.Contains(manPagePlatforms, goos) {
		fmt.Fprintf(os.Stderr, "%s: unsupported platform %q (supported: %s)\n", manPageGOOSEnv, goos, strings.Join(manPagePlatforms, ", "))
		exitFunc(2)
		return runtime.GOOS // not reached outside tests, which stub exitFunc
	}
	// Flags declared in build-tagged files (--syslog, --eventlog) follow the
	// host, not the override, so only a host that is itself a documented
	// platform shares enough of the flag set to document the others.
	if !slices.Contains(manPagePlatforms, runtime.GOOS) {
		fmt.Fprintf(os.Stderr, "%s: man pages for other platforms can only be generated on %s, not %s\n", manPageGOOSEnv, strings.Join(manPagePlatforms, " or "), runtime.GOOS)
		exitFunc(2)
		return runtime.GOOS // not reached outside tests, which stub exitFunc
	}
	return goos
}

// platformFeatures reports whether the release build for the given platform
// supports the keychain and PKCS#11, which decide the optional flags the man
// page documents. The keychain exists on macOS and Windows; PKCS#11 needs cgo,
// which the Linux and macOS release builds enable (CGO_ENABLED=1 in
// .github/workflows/release.yml).
//
// KEEP IN SYNC: this table is a hand-written model of the platform-specific
// flags registered in init() in main.go. Update it, and the registration in
// init(), whenever you add or remove a flag that depends on the platform or
// the build configuration (runtime.GOOS, a build tag, certloader.Supports*),
// or change the release build matrix. Nothing else may register flags
// conditionally on the platform, or the pages generated for other platforms
// will silently omit them. Two checks catch drift: TestPlatformFeatures
// compares the table with the host's real build, and CI regenerates every
// platform's page natively (without this table) and fails if it differs
// from the checked-in docs/reference/manpage-<os>.md.
func platformFeatures(goos string) (keychain, pkcs11 bool) {
	return goos == "darwin" || goos == "windows", goos == "linux" || goos == "darwin"
}

// generateManPage writes the man page to stdout and exits. It backs the
// hidden --help-custom-man flag, which predates --help-man rendering this
// template and is kept as an alias for scripts that still use it.
func generateManPage(c *kingpin.ParseContext) error {
	app.Writer(os.Stdout)
	err := app.UsageForContextWithTemplate(c, 2, kingpin.ManPageTemplate)
	panicOnError(err)
	exitFunc(0)
	return err
}

// manEscape escapes text for inclusion in a troff/man page. Backslashes
// are escaped, and hyphens are turned into \- so that flag names such as
// --allow-cn render as ASCII minus signs (rather than typographic hyphens,
// which break copy/paste and searching) and are never split across lines
// by the formatter. Lines that would otherwise start with a control
// character are protected with the \& zero-width escape.
func manEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\e`)
	s = strings.ReplaceAll(s, "-", `\-`)
	if strings.HasPrefix(s, ".") || strings.HasPrefix(s, "'") {
		s = `\&` + s
	}
	return s
}

// manPlaceHolder returns the value placeholder for a flag, e.g. the PATH in
// --keystore=PATH. Flags without an explicit placeholder get one derived
// from the type of their value. (kingpin's own FormatPlaceHolder shows the
// default value instead, which is useful in --help where nothing else shows
// defaults, but redundant here where each entry lists its default.)
func manPlaceHolder(f *kingpin.FlagModel) string {
	if f.PlaceHolder != "" {
		return manEscape(f.PlaceHolder)
	}
	switch t := fmt.Sprintf("%T", f.Value); {
	case strings.Contains(t, "duration"):
		return "DURATION"
	case strings.Contains(t, "int"):
		return "N"
	default:
		return "VALUE"
	}
}

// manDefault returns the default value(s) of a flag for display, or an empty
// string when there is nothing worth showing (no default, an empty default,
// or a boolean flag, which is always off unless given).
func manDefault(f *kingpin.FlagModel) string {
	if f.IsBoolFlag() {
		return ""
	}
	var defaults []string
	for _, d := range f.Default {
		if d != "" {
			defaults = append(defaults, d)
		}
	}
	return manEscape(strings.Join(defaults, ", "))
}

// manDate returns the date for the man page header: the commit date embedded
// by the Go toolchain when building from a git checkout, or an empty string
// when that is unavailable (e.g. built with -buildvcs=false).
func manDate() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.time" && len(s.Value) >= len("2006-01-02") {
			return s.Value[:len("2006-01-02")]
		}
	}
	return ""
}

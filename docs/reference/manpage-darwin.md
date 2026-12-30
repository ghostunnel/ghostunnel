---
title: Man Page (macOS)
description: Complete command-line reference with all flags, modes, and examples.
weight: 20
aliases:
  - /docs/manpage-darwin/
---

> This man page was generated from the macOS binary. Some flags may differ on other platforms.

# NAME

ghostunnel - TLS proxy with mutual authentication for securing non-TLS
services

# SYNOPSIS

**`ghostunnel [<flags>] <command> [<args> ...]`**

# DESCRIPTION

A simple TLS proxy with mutual authentication for securing non-TLS
services.

Ghostunnel supports two modes, client mode and server mode. Ghostunnel
in server mode runs in front of a backend server and accepts TLS-secured
connections, which are then proxied to the (insecure) backend. A backend
can be a TCP host/port or a UNIX domain socket. Ghostunnel in client
mode accepts (insecure) connections through a TCP or UNIX domain socket
and proxies them to a TLS-secured service.

# CERTIFICATES & PRIVATE KEYS

Ghostunnel supports multiple methods for loading certificates and
private keys.

File-based formats:

> The **`--keystore`** flag can take a PKCS#12 keystore or a combined
> PEM file with the certificate chain and private key as input (format
> is auto-detected). The **`--cert`** and **`--key`** flags can be used
> to load a certificate chain and key from separate PEM files (instead
> of a combined one).

SPIFFE Workload API:

> Ghostunnel can retrieve certificates and root CAs from the SPIFFE
> Workload API using the **`--use-workload-api`** flag. This enables
> automatic certificate rotation and is useful in service mesh
> deployments. The Workload API socket location can be specified via the
> **`SPIFFE_ENDPOINT_SOCKET`** environment variable or the
> **`--use-workload-api-addr`** flag.

ACME (Automatic Certificate Management):

> In server mode, Ghostunnel can automatically obtain and renew public
> TLS certificates using the ACME protocol (e.g., Let's Encrypt). Use
> **`--auto-acme-cert`** with **`--auto-acme-email`** and
> **`--auto-acme-agree-to-tos`**. This requires Ghostunnel to be
> accessible on a public interface (tcp/443) with valid DNS records. The
> ACME CA URL can be specified with **`--auto-acme-ca`** (defaults to
> Let's Encrypt).

PKCS#11 (Hardware Security Modules):

> Private keys can be stored in PKCS#11-compatible hardware security
> modules (HSMs). Use **`--cert`** to specify the certificate chain
> file, and **`--pkcs11-module`**, **`--pkcs11-token-label`**, and
> **`--pkcs11-pin`** to configure the HSM. PKCS#11 options can also be
> set via environment variables (**`PKCS11_MODULE`**,
> **`PKCS11_TOKEN_LABEL`**, **`PKCS11_PIN`**).

Keychain (macOS/Windows):

> On macOS and Windows, Ghostunnel can load certificates from the system
> keychain using **`--keychain-identity`** (by subject CN/serial) or
> **`--keychain-issuer`** (by issuer CN). On macOS,
> **`--keychain-require-token`** can be used to require certificates
> from physical tokens (e.g., Touch ID MacBooks).

# EXAMPLE: SERVER MODE

Start a ghostunnel in server mode to proxy connections from
localhost:8443 to localhost:8080, while only allowing connections from
client certificates with CN=client:

    ghostunnel server \
        --listen localhost:8443 \
        --target localhost:8080 \
        --keystore server-keystore.p12 \
        --cacert cacert.pem \
        --allow-cn client

To set allowed clients, you must specify at least one of
**`--allow-all`**, **`--allow-cn`**, **`--allow-ou`**,
**`--allow-dns`**, **`--allow-uri`**, or **`--allow-policy`**. All
checks are made against the certificate of the client. Multiple flags
are treated as a logical disjunction (OR), meaning clients can connect
as long as any of the flags match. To disable requiring client
certificates, use **`--disable-authentication`**.

Alternatively, **`--allow-spki-pin`** authenticates clients by
out-of-band SPKI key pinning (RFC 7858 section 4.2): only clients
presenting a certificate whose public key matches the given SPKI pin are
allowed. A pin is of the form *\<algo\>:\<base64-digest\>*, e.g.
**`sha256:...`**; supported algorithms are sha256, sha384, and sha512.
The flag may be repeated to accept multiple keys (e.g. for key
rotation). Because the client is authenticated by the pin alone, the
certificate chain, validity period, and hostname are not verified.
**`--allow-spki-pin`** is mutually exclusive with the other access
control flags.

# EXAMPLE: CLIENT MODE

Start a ghostunnel in client mode to proxy connections from
localhost:8080 to localhost:8443, doing only hostname verification to
validate the server certificate:

    ghostunnel client \
        --listen localhost:8080 \
        --target localhost:8443 \
        --cert client-cert.pem \
        --key client-key.pem \
        --cacert cacert.pem

Use **`--override-server-name`** to override the server name used for
hostname verification. Various access control flags exist to perform
additional verification (on top of the regular hostname verification) of
server certificates, such as **`--verify-cn`**, **`--verify-ou`**,
**`--verify-dns`**, **`--verify-uri`**, or **`--verify-policy`**.
Multiple flags are treated as a logical disjunction (OR), meaning
clients will connect to the server as long as any of the flags match,
assuming that hostname verification was also successful. To disable
sending client certificates, use **`--disable-authentication`**.

Alternatively, **`--verify-spki-pin`** authenticates the server by
out-of-band SPKI key pinning (RFC 7858 section 4.2): the connection
succeeds only if the server presents a certificate whose public key
matches the given SPKI pin. A pin is of the form
*\<algo\>:\<base64-digest\>*, e.g. **`sha256:...`**; supported
algorithms are sha256, sha384, and sha512. The flag may be repeated to
accept multiple keys (e.g. for key rotation). Unlike the other
verification flags, the server is authenticated by the pin alone, so
regular hostname verification, chain validation, and validity-period
checks are not performed. **`--verify-spki-pin`** is mutually exclusive
with the other verification flags, but may be combined with
**`--disable-authentication`**: the client then presents no certificate
of its own and authenticates the server by pin alone, as in a
DNS-over-TLS (DoT) style deployment.

# EXAMPLE: UNIX SOCKETS

Ghostunnel supports UNIX domain sockets for both listening and
forwarding:

    # Server mode with UNIX socket
    ghostunnel server \
        --listen unix:/var/run/ghostunnel.sock \
        --target unix:/var/run/backend.sock \
        --keystore server-keystore.p12 \
        --cacert cacert.pem \
        --allow-cn client

    # Client mode with UNIX socket listener
    ghostunnel client \
        --listen unix:/var/run/client.sock \
        --target localhost:8443 \
        --keystore client-keystore.p12 \
        --cacert cacert.pem

UNIX sockets provide secure local communication without network
exposure.

# EXAMPLE: STATUS AND METRICS

Enable status and metrics endpoints for monitoring and health checks:

    ghostunnel server \
        --listen localhost:8443 \
        --target localhost:8080 \
        --keystore server-keystore.p12 \
        --cacert cacert.pem \
        --allow-cn client \
        --status localhost:6060

Access status and metrics:

    # Status information (JSON)
    curl --cacert cacert.pem https://localhost:6060/_status

    # Metrics (Prometheus format)
    curl --cacert cacert.pem https://localhost:6060/_metrics/prometheus

    # Metrics (JSON format)
    curl --cacert cacert.pem https://localhost:6060/_metrics/json

The status port can also use HTTP by prefixing with "http://" (e.g.,
**`--status http://localhost:6060`**). Profiling endpoints can be
enabled with **`--enable-pprof`**.

# EXAMPLE: MULTIPLE ACCESS CONTROL FLAGS

Multiple access control flags can be combined using OR logic:

    ghostunnel server \
        --listen localhost:8443 \
        --target localhost:8080 \
        --keystore server-keystore.p12 \
        --cacert cacert.pem \
        --allow-cn client1 \
        --allow-cn client2 \
        --allow-ou developers \
        --allow-uri spiffe://example.com/*

Clients matching any of the specified criteria (CN=client1 or CN=client2
or OU=developers or URI matching spiffe://example.com/\*) will be
allowed to connect. The same OR logic applies to client mode
verification flags (**`--verify-cn`**, **`--verify-ou`**,
**`--verify-dns`**, **`--verify-uri`**).

# OPTIONS

<a id="--help"></a>**`--help`**  
Show context-sensitive help (also try --help-long and --help-man).

<a id="--keystore"></a>**`--keystore`**=*PATH*  
Path to keystore (combined PEM with cert/key, PKCS#12 keystore, or JCEKS
keystore).\
Environment variable: **`KEYSTORE_PATH`**

<a id="--cert"></a>**`--cert`**=*PATH*  
Path to certificate (PEM with certificate chain).\
Environment variable: **`CERT_PATH`**

<a id="--key"></a>**`--key`**=*PATH*  
Path to certificate private key (PEM with private key).\
Environment variable: **`KEY_PATH`**

<a id="--storepass"></a>**`--storepass`**=*PASS*  
Password for keystore (PKCS#12 or JCEKS; optional for PKCS#12).\
Environment variable: **`KEYSTORE_PASS`**

<a id="--cacert"></a>**`--cacert`**=*PATH*  
Path to CA bundle file (PEM/X509). Uses system trust store by default.\
Environment variable: **`CACERT_PATH`**

<a id="--use-workload-api"></a>**`--use-workload-api`**  
If true, certificate and root CAs are retrieved via the SPIFFE Workload
API

<a id="--use-workload-api-addr"></a>**`--use-workload-api-addr`**=*ADDR*  
If set, certificates and root CAs are retrieved via the SPIFFE Workload
API at the specified address (implies --use-workload-api)\
Environment variable: **`SPIFFE_ENDPOINT_SOCKET`**

<a id="--use-workload-api-timeout"></a>**`--use-workload-api-timeout`**=*DURATION*  
Timeout for the initial certificate fetch from the SPIFFE Workload API
at startup (set to 0 to wait indefinitely)\
Default: **`10m`**

<a id="--alpn"></a>**`--alpn`**=*PROTOS*  
Set of protocols to negotiate via ALPN, comma-separated, in order of
preference (e.g. h2,http/1.1).

<a id="--min-tls-version"></a>**`--min-tls-version`**=*VERSION*  
Minimum TLS version to negotiate (TLS1.2, TLS1.3). Defaults to TLS1.2.

<a id="--timed-reload"></a>**`--timed-reload`**=*DURATION*  
Reload keystores every given interval (e.g. 300s), refresh
listener/client on changes.

<a id="--shutdown-timeout"></a>**`--shutdown-timeout`**=*DURATION*  
Process shutdown timeout. Terminates after timeout even if connections
still open.\
Default: **`5m`**

<a id="--connect-timeout"></a>**`--connect-timeout`**=*DURATION*  
Timeout for establishing connections, handshakes.\
Default: **`10s`**

<a id="--close-timeout"></a>**`--close-timeout`**=*DURATION*  
Close a half-closed connection after this long with no data transferred.
Zero closes it immediately.\
Default: **`60s`**

<a id="--idle-timeout"></a>**`--idle-timeout`**=*DURATION*  
Close a connection when no data is transferred in either direction for
this long. Any byte transferred in either direction resets the clock.
Zero means no idle timeout.\
Default: **`0s`**

<a id="--max-conn-lifetime"></a>**`--max-conn-lifetime`**=*DURATION*  
Maximum lifetime for connections post handshake, no matter what. Zero
means infinite.\
Default: **`0s`**

<a id="--max-concurrent-conns"></a>**`--max-concurrent-conns`**=*N*  
Maximum number of concurrent connections to handle in the proxy. Zero
means infinite.\
Default: **`0`**

<a id="--metrics-graphite"></a>**`--metrics-graphite`**=*ADDR*  
Collect metrics and report them to the given graphite instance (raw
TCP).

<a id="--metrics-url"></a>**`--metrics-url`**=*URL*  
Collect metrics and POST them periodically to the given URL (via
HTTP/JSON).

<a id="--metrics-prefix"></a>**`--metrics-prefix`**=*PREFIX*  
Set prefix string for all reported metrics (default: ghostunnel).\
Default: **`ghostunnel`**

<a id="--metrics-interval"></a>**`--metrics-interval`**=*DURATION*  
Collect (and post/send) metrics every specified interval.\
Default: **`30s`**

<a id="--status"></a>**`--status`**=*ADDR*  
Enable serving /\_status and /\_metrics on given
\[http(s)://\]HOST:PORT, unix:PATH, systemd:NAME or launchd:NAME.

<a id="--enable-pprof"></a>**`--enable-pprof`**  
Enable serving /debug/pprof endpoints alongside /\_status (for
profiling).

<a id="--enable-shutdown"></a>**`--enable-shutdown`**  
Enable serving a /\_shutdown endpoint alongside /\_status to allow
terminating via HTTP POST request.

<a id="--quiet"></a>**`--quiet`**=*CATEGORY*  
Silence log messages (can be all, conns, conn-errs, handshake-errs;
repeat flag for more than one)

<a id="--skip-resolve"></a>**`--skip-resolve`**  
Skip resolving target host on startup (useful to start Ghostunnel before
network is up).

<a id="--syslog"></a>**`--syslog`**  
Send logs to syslog instead of stdout (Unix/macOS only).

<a id="--keychain-identity"></a>**`--keychain-identity`**=*CN*  
Use local keychain identity with given serial/common name (instead of
keystore file).

<a id="--keychain-issuer"></a>**`--keychain-issuer`**=*CN*  
Use local keychain identity with given issuer name (instead of keystore
file).

<a id="--keychain-require-token"></a>**`--keychain-require-token`**  
Require keychain identity to be from a physical token (sets 'access
group' to 'token', macOS only).

<a id="--pkcs11-module"></a>**`--pkcs11-module`**=*PATH*  
Path to PKCS11 module (SO) file (optional).\
Environment variable: **`PKCS11_MODULE`**

<a id="--pkcs11-token-label"></a>**`--pkcs11-token-label`**=*LABEL*  
Token label for slot/key in PKCS11 module (optional).\
Environment variable: **`PKCS11_TOKEN_LABEL`**

<a id="--pkcs11-pin"></a>**`--pkcs11-pin`**=*PIN*  
PIN code for slot/key in PKCS11 module (optional).\
Environment variable: **`PKCS11_PIN`**

<a id="--version"></a>**`--version`**  
Show application version.

# COMMANDS

## help \[\<command\>...\]

Show help.

## server --listen=ADDR --target=ADDR \[\<flags\>\]

Server mode (TLS listener -\> plain TCP/UNIX target).

<a id="server--listen"></a>**`--listen`**=*ADDR*  
Address and port to listen on (can be HOST:PORT, unix:PATH, systemd:NAME
or launchd:NAME).

<a id="server--target"></a>**`--target`**=*ADDR*  
Address to forward connections to (can be HOST:PORT or unix:PATH).

<a id="server--target-status"></a>**`--target-status`**=*ADDR*  
Address to target for status checking downstream healthchecks. Defaults
to a TCP healthcheck if this flag is not passed.

<a id="server--proxy-protocol"></a>**`--proxy-protocol`**  
Enable PROXY protocol v2 (connection info only, equivalent to
--proxy-protocol-mode=conn).

<a id="server--proxy-protocol-mode"></a>**`--proxy-protocol-mode`**=*MODE*  
PROXY protocol v2 mode: conn (connection info only), tls (add TLS
version/ALPN/SNI metadata), tls-full (add TLS metadata and client
certificate). Mutually exclusive with --proxy-protocol.

<a id="server--unsafe-target"></a>**`--unsafe-target`**  
If set, does not limit target to localhost, 127.0.0.1, \[::1\], or UNIX
sockets.

<a id="server--allow-all"></a>**`--allow-all`**  
Allow all clients, do not check client cert subject.

<a id="server--allow-cn"></a>**`--allow-cn`**=*CN*  
Allow clients with given common name (can be repeated).

<a id="server--allow-ou"></a>**`--allow-ou`**=*OU*  
Allow clients with given organizational unit name (can be repeated).

<a id="server--allow-dns"></a>**`--allow-dns`**=*DNS*  
Allow clients with given DNS subject alternative name (can be repeated).

<a id="server--allow-uri"></a>**`--allow-uri`**=*URI*  
Allow clients with given URI subject alternative name (can be repeated).

<a id="server--allow-spki-pin"></a>**`--allow-spki-pin`**=*PIN*  
Allow clients matching the given SPKI pin of the form
\<algo\>:\<base64-digest\> (repeatable, e.g. sha256:...). This is
out-of-band key pinning: the client is authenticated by the pin alone.
Its certificate chain, validity period, and hostname are not verified.
Mutually exclusive with other access control flags.

<a id="server--allow-policy"></a>**`--allow-policy`**=*BUNDLE*  
Allow passing the location of an OPA bundle.

<a id="server--allow-query"></a>**`--allow-query`**=*QUERY*  
Allow defining a query to validate against the client certificate and
the Rego policy.

<a id="server--disable-authentication"></a>**`--disable-authentication`**  
Disable client authentication, no client certificate will be required.

<a id="server--auto-acme-cert"></a>**`--auto-acme-cert`**=*FQDN*  
Automatically obtain a certificate via ACME for the specified FQDN

<a id="server--auto-acme-email"></a>**`--auto-acme-email`**=*EMAIL*  
Email address associated with all ACME requests

<a id="server--auto-acme-agree-to-tos"></a>**`--auto-acme-agree-to-tos`**  
Agree to the Terms of Service of the ACME CA

<a id="server--auto-acme-ca"></a>**`--auto-acme-ca`**=*URL*  
Specify the URL to the ACME CA. Defaults to Let's Encrypt if not
specified.

<a id="server--auto-acme-testca"></a>**`--auto-acme-testca`**=*URL*  
Specify the URL to the ACME CA's Test/Staging environment. If set, all
requests will go to this CA and --auto-acme-ca will be ignored.

## client --listen=ADDR --target=ADDR \[\<flags\>\]

Client mode (plain TCP/UNIX listener -\> TLS target).

<a id="client--listen"></a>**`--listen`**=*ADDR*  
Address and port to listen on (can be HOST:PORT, unix:PATH, systemd:NAME
or launchd:NAME).

<a id="client--target"></a>**`--target`**=*ADDR*  
Address to forward connections to (can be HOST:PORT or unix:PATH).

<a id="client--unsafe-listen"></a>**`--unsafe-listen`**  
If set, does not limit listen to localhost, 127.0.0.1, \[::1\], or UNIX
sockets.

<a id="client--override-server-name"></a>**`--override-server-name`**=*NAME*  
If set, overrides the server name used for hostname verification.

<a id="client--proxy"></a>**`--proxy`**=*URL*  
If set, connect to target over given proxy (HTTP CONNECT, HTTPS CONNECT
or SOCKS5). Must be a proxy URL.

<a id="client--verify-cn"></a>**`--verify-cn`**=*CN*  
Allow servers with given common name (can be repeated).

<a id="client--verify-ou"></a>**`--verify-ou`**=*OU*  
Allow servers with given organizational unit name (can be repeated).

<a id="client--verify-dns"></a>**`--verify-dns`**=*DNS*  
Allow servers with given DNS subject alternative name (can be repeated).

<a id="client--verify-uri"></a>**`--verify-uri`**=*URI*  
Allow servers with given URI subject alternative name (can be repeated).

<a id="client--verify-spki-pin"></a>**`--verify-spki-pin`**=*PIN*  
Verify the server matches the given SPKI pin of the form
\<algo\>:\<base64-digest\> (repeatable, e.g. sha256:...). This is
out-of-band key pinning: the server is authenticated by the pin alone.
Its certificate chain, validity period, and hostname are not verified.
Mutually exclusive with other verification flags.

<a id="client--verify-policy"></a>**`--verify-policy`**=*BUNDLE*  
Allow passing the location of an OPA bundle.

<a id="client--verify-query"></a>**`--verify-query`**=*QUERY*  
Rego query to evaluate against the server certificate and the policy.

<a id="client--disable-authentication"></a>**`--disable-authentication`**  
Disable client authentication, no certificate will be provided to the
server.

<a id="client--proxy-keystore"></a>**`--proxy-keystore`**=*PATH*  
Path to keystore with client certificate for authenticating to an HTTPS
proxy (combined PEM with cert/key, PKCS#12 keystore, or JCEKS
keystore).\
Environment variable: **`PROXY_KEYSTORE_PATH`**

<a id="client--proxy-cert"></a>**`--proxy-cert`**=*PATH*  
Path to client certificate for authenticating to an HTTPS proxy (PEM
with certificate chain).\
Environment variable: **`PROXY_CERT_PATH`**

<a id="client--proxy-key"></a>**`--proxy-key`**=*PATH*  
Path to private key for the proxy client certificate (PEM with private
key).\
Environment variable: **`PROXY_KEY_PATH`**

<a id="client--proxy-storepass"></a>**`--proxy-storepass`**=*PASS*  
Password for proxy keystore (PKCS#12 or JCEKS; optional for PKCS#12).\
Environment variable: **`PROXY_KEYSTORE_PASS`**

<a id="client--proxy-cacert"></a>**`--proxy-cacert`**=*PATH*  
Path to CA bundle file (PEM/X509) for verifying an HTTPS proxy. Uses
--cacert by default.\
Environment variable: **`PROXY_CACERT_PATH`**

# SIGNALS

**`SIGHUP`**, **`SIGUSR1`**  
Reload certificates, CA bundle, and OPA policies from disk. New
connections will use the reloaded configuration. Existing connections
are not affected. These signals are not available on Windows; use
**`--timed-reload`** instead.

**`SIGTERM`**, **`SIGINT`**  
Initiate graceful shutdown. The listener is closed immediately, then
Ghostunnel waits up to **`--shutdown-timeout`** (default: 5m) for
in-flight connections to drain before forcing exit.

# EXIT STATUS

**0**  
Clean shutdown (all connections drained before timeout).

**1**  
Error during startup, or graceful shutdown timed out before all
connections could drain.

# SEE ALSO

Website: *https://ghostunnel.dev*

Project on GitHub: *https://github.com/ghostunnel/ghostunnel*

---
title: General Security
description: Landlock sandboxing, TLS protocol settings, cipher suites, address restrictions.
weight: 10
---

Ghostunnel's TLS settings, address restrictions, and Landlock sandboxing.

## TLS Settings

Ghostunnel enforces a minimum TLS version of TLS 1.2, and TLS 1.3 is supported
and will be negotiated when both sides support it. Earlier versions of TLS are
not supported.

{{% since "v1.13.0" %}}
### Minimum TLS Version

The `--min-tls-version` flag sets the lowest TLS version Ghostunnel accepts.
Set it to `TLS1.3` to refuse TLS 1.2 peers. Post-quantum key exchange and
post-quantum certificates both need TLS 1.3, so this is a good first step for
a deployment that plans to use either. The `GODEBUG=tlskex=pq` and
`GODEBUG=tlsauth=pq` policies disable TLS 1.2 on their own.

The minimum applies to every TLS connection Ghostunnel makes or accepts: the
tunnel, the status port (`--status`), an HTTPS `--proxy` and the
`--metrics-url` receiver.

```bash
ghostunnel server --min-tls-version=TLS1.3 ...
```
{{% /since %}}

### Cipher Suites

In TLS 1.3, cipher suite selection is handled by Go's [`crypto/tls`][crypto-tls]
and cannot be configured by the application. For TLS 1.2, the configured cipher
suites all use authenticated encryption (AEAD). Older CBC-mode ciphers are not
enabled.

{{% since "v1.13.0" %}}
### Elliptic Curves

Key exchange groups and certificate key algorithms come from Go's
[`crypto/tls`][crypto-tls]. Ghostunnel offers the ML-KEM hybrids first (see
[Post-Quantum Cryptography]({{< ref "post-quantum.md" >}})), then the
classical groups in the order P-384, P-521, X25519, P-256. In client mode it
sends key shares for X25519MLKEM768 and P-384 in the first ClientHello, so a
server without ML-KEM lands on P-384 without an extra round trip. In server
mode the same order decides which group Ghostunnel picks among those the
client supports. Ghostunnel accepts RSA, ECDSA, Ed25519 and ML-DSA
certificates.

P-384 and P-521 rank ahead of X25519 and P-256 since Go 1.27.5
([Go issue 83641][go-83641]). In December 2026 the NSA [advised][nsa-advisory]
an immediate transition to post-quantum cryptography and, where classical
algorithms remain, P-384, P-521 or RSA 3072 rather than 256-bit elliptic
curves. [Chrome][chrome-p256] stops trusting certificate chains with P-256 CA
keys on March 15, 2027, and [Mozilla][mozilla-pq] and
[Let's Encrypt][le-algorithms] recommend P-384 or X25519MLKEM768. Go moved
the 256-bit curves down as a precaution and added policy settings that
exclude them entirely ([Go issue 83640][go-83640]):

| Setting | Effect |
|---------|--------|
| `GODEBUG=tlsdemote256ecc=0` | Restores the previous order (X25519, P-256, P-384, P-521) and X25519 as the second key share. |
| `GODEBUG=tlskex=no256ecc` | Disables P-256 and X25519 key exchange, except inside the ML-KEM hybrids. |
| `GODEBUG=tlsauth=no256ecc` | Disables P-256 and Ed25519 certificate keys. Applies to Ghostunnel's own certificate, so a handshake with such a certificate fails, and to the peer's certificate, which is rejected. RSA is not affected. |

`tlskex` and `tlsauth` are policies: Go applies them to every TLS connection
in the process, regardless of what the application configured. Both also
accept the value `pq`, which allows post-quantum algorithms only; see
[Post-Quantum Cryptography]({{< ref "post-quantum.md" >}}). Go's
[`GODEBUG` documentation][godebug-128] has the details.
{{% /since %}}

### Post-Quantum Cryptography

Ghostunnel negotiates hybrid post-quantum key exchange by default and supports
post-quantum (ML-DSA) certificates. See
[Post-Quantum Cryptography]({{< ref "post-quantum.md" >}}).

### ALPN

*Available since v1.11.3.*

The `--alpn` flag sets the protocols to negotiate via [ALPN][rfc7301],
comma-separated (e.g. `h2,http/1.1`). The list is given in order of
preference, and that preference is authoritative: whichever end of the
connection is acting as the TLS server picks the first entry from its own list
that the peer also offers.

In server mode, setting `--alpn` also affects which connections are accepted.
A client that offers ALPN with no protocol in common is rejected with a
`no_application_protocol` alert, while a client that doesn't use ALPN at all
still connects as normal. Because of this last point (and an exception
inherited from Go's TLS stack: when the list contains `h2`, a client offering
only `http/1.1` is treated as if it hadn't used ALPN and still connects, see
[golang/go#46310](https://go.dev/issue/46310)), this should not be relied on
as an access control mechanism.

The status port (`--status`) always serves HTTPS and deliberately ignores
`--alpn` (and, when ACME is in use, doesn't advertise `acme-tls/1` either), so
tunneling a non-HTTP protocol doesn't lock out monitoring clients.

When ACME is enabled, `acme-tls/1` is added automatically for the TLS-ALPN-01
challenge. The name is reserved for that purpose and can't be listed in
`--alpn`.

### Client Authentication

In server mode, Ghostunnel requires and verifies client certificates by
default. This can be disabled with `--disable-authentication`, in which case no
client certificate is requested.

The status port (`--status`) is optional and does not require client
certificates. It is typically consumed by monitoring systems that may not
have client certs. Like other addresses, it defaults to localhost and is not
exposed to the network unless explicitly configured otherwise.

## Address Restrictions

Listen and target addresses are restricted to localhost and UNIX sockets by
default, to prevent accidental exposure of plaintext traffic.

### Server mode

The `--target` address must be one of:
- `localhost:PORT`
- `127.0.0.1:PORT`
- `[::1]:PORT`
- `unix:PATH`

To forward to a remote host, pass `--unsafe-target`. The connection between
Ghostunnel and the backend is unencrypted, so exposing it beyond localhost
risks leaking plaintext traffic.

### Client mode

The `--listen` address must be one of:
- `localhost:PORT`
- `127.0.0.1:PORT`
- `[::1]:PORT`
- `unix:PATH`
- `systemd:NAME`
- `launchd:NAME`

To accept connections from remote hosts, pass `--unsafe-listen`. The listen
side of client mode accepts plaintext connections, so exposing it beyond
localhost risks unauthorized access to the proxied service.

### Restricting to specific local users

Binding to `localhost` (or `127.0.0.1` / `[::1]`) blocks the network, but on a
shared host any local user can still connect to the port. If you need to
restrict access to a specific UID (for example, only `root` may reach the
plaintext side of a tunnel), bind to a UNIX domain socket and use
filesystem permissions:

```bash
ghostunnel client \
    --listen=unix:/var/run/ghostunnel/client.sock \
    --target=backend.example.com:8443 \
    ...
```

Set the socket's owner and mode so only the intended user can `connect(2)` to
it. With socket activation, the service manager creates the socket and applies
the permissions for you; see [Systemd]({{< ref "systemd.md" >}}) and
[Launchd]({{< ref "launchd.md" >}}). Otherwise, ensure the socket's parent
directory is `chmod 0700` and `chown` it to the intended user, since the path
must be traversable to connect.

Firewall-based UID filtering exists but is fragile. On Linux, `iptables`
supports `-m owner --uid-owner` and `nftables` supports `skuid`. On macOS, `pf`
accepts `user =` rules, but Apple has formally stated that `pf` is not a stable
API; see [TN3165: Packet Filter is not API][tn3165]. Prefer UNIX socket
permissions, which are kernel-enforced via VFS and survive OS upgrades.

## Landlock sandboxing

*Available since v1.8.0. Enabled by default since v1.9.0.*

On Linux, Ghostunnel uses [Landlock][landlock] to restrict its own process
privileges after startup. Landlock is a kernel-level access control mechanism
that limits which files and network ports a process can access.

### How It Works

After parsing flags and loading certificates, Ghostunnel builds a minimal set
of Landlock rules based on the flags it was given:

- **File access**: Read-only access to files referenced by flags (certificates,
  CA bundles, OPA policy bundles) including their parent directories so file
  rotation works. Read-write access to a small set of system paths needed for
  syslog, temporary files, and Go runtime state.
- **Network access**: Bind access for listening ports and connect access for
  upstream targets, metrics endpoints, and other outbound destinations derived
  from the configured flags. DNS resolution is always allowed.

### Best-Effort Mode

Landlock is applied in best-effort mode. If the kernel does not support
Landlock (network rules require Linux 6.7+), Ghostunnel logs a warning and
continues without sandboxing.

### Disabling Landlock

*Available since v1.9.0.*

Landlock can be disabled with `--disable-landlock` if it causes issues with
your deployment. This is not recommended. Landlock is also automatically
disabled when PKCS#11 is in use, since PKCS#11 modules are opaque shared
libraries that may require access to arbitrary files and sockets.

[chrome-p256]: https://blog.google/security/keeping-https-connections-safe-in-chrome/
[crypto-tls]: https://pkg.go.dev/crypto/tls
[go-83640]: https://go.dev/issue/83640
[go-83641]: https://go.dev/issue/83641
[godebug-128]: https://go.dev/doc/godebug#go-128
[le-algorithms]: https://letsencrypt.org/2026/12/03/crypto-algorithms
[mozilla-pq]: https://blog.mozilla.org/en/mozilla/post-quantum-transition/
[nsa-advisory]: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
[rfc7301]: https://datatracker.ietf.org/doc/html/rfc7301
[landlock]: https://docs.kernel.org/userspace-api/landlock.html
[tn3165]: https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api

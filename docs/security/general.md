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
a deployment that plans to use either. `--require-pq-kex` sets it for you.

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

## Post-Quantum Cryptography

A large quantum computer could break today's public key cryptography. TLS uses
it in two places:

* **Key exchange** keeps the traffic confidential. An attacker can record
  traffic today and decrypt it later ("harvest now, decrypt later"), so this
  is the part to protect first.
* **Authentication** (certificates and signatures) proves who the peer is. It
  can follow once your PKI can issue post-quantum certificates.

Ghostunnel supports post-quantum algorithms for both:

| Flag | Effect |
|------|--------|
| (none) | Hybrid ML-KEM key exchange is used when the peer supports it. ML-DSA certificates are loaded and verified like any other. |
| `--require-pq-kex` | {{% since "v1.13.0" %}}Only post-quantum key exchange; classical peers fail the handshake.{{% /since %}} |
| `--key-exchanges` | {{% since "v1.13.0" %}}Replace the default key exchange groups with your own list.{{% /since %}} |
| `--require-pq-auth` | {{% since "v1.13.0" %}}The peer's certificate chain must use ML-DSA throughout.{{% /since %}} |

### Post-Quantum Key Exchange

Ghostunnel uses the key exchange groups of Go's [`crypto/tls`][crypto-tls].
The hybrid ML-KEM (FIPS 203) groups `X25519MLKEM768`, `SecP256r1MLKEM768` and
`SecP384r1MLKEM1024` are enabled by default, so two peers that both support
ML-KEM use it without configuration. A hybrid combines ML-KEM with a classical
curve; an attacker has to break both, so Ghostunnel counts hybrids as
post-quantum. Go's [`CurvePreferences`][curve-prefs] documentation has the
current list of groups and the `GODEBUG` settings that turn them off.

{{% since "v1.13.0" %}}
`--require-pq-kex` removes the classical fallback. Ghostunnel then only offers
and accepts the three hybrids and pure `MLKEM1024`, and the minimum TLS
version becomes 1.3, as TLS 1.2 has no ML-KEM.

`--key-exchanges` replaces the default groups with a comma-separated list
(names are not case-sensitive):

| Group | Kind |
|-------|------|
| `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` | Hybrid |
| `MLKEM1024` | Pure ML-KEM-1024 (only enabled when listed, or with `--require-pq-kex`) |
| `X25519`, `CurveP256`, `CurveP384`, `CurveP521` | Classical |

The order does not matter; Go prefers the hybrids. A list with only
post-quantum groups disables TLS 1.2. Together with `--require-pq-kex`, a
classical group in the list is an error. For example, to allow only
ML-KEM-1024, alone or combined with P-384 (the CNSA 2.0 profile):

```bash
ghostunnel server --key-exchanges=SecP384r1MLKEM1024,MLKEM1024 ...
```

Both flags apply to every TLS connection Ghostunnel accepts or makes: the
tunnel, the HTTPS `--proxy` connection, the `--metrics-url` receiver and the
status port. Monitoring clients then need ML-KEM support too (for example
OpenSSL 3.5 or Go 1.24, or later), and so do the ACME CA's validators with
`--auto-acme-cert`. Connections that libraries make on their own (the ACME
client, the SPIFFE Workload API, `http.send` in an OPA policy) are not
covered.
{{% /since %}}

### Post-Quantum Certificates

Go 1.27 [added support][go127-mldsa] for the post-quantum signature scheme
ML-DSA (FIPS 204) to `crypto/x509` and `crypto/tls`. Ghostunnel can load
ML-DSA certificates and keys from PEM files and use them in TLS 1.3
handshakes, and can verify peers with ML-DSA certificates. No extra
configuration is needed.

{{% since "v1.12.0" %}}
ML-DSA keys also work in PKCS#12 keystores (`--keystore`), including keys in
the seed-and-expanded-key encoding that OpenSSL writes by default. X509-SVIDs
and trust bundles from the SPIFFE Workload API can use ML-DSA too.
{{% /since %}}

{{% since "v1.13.0" %}}
ML-DSA keys also work in JCEKS keystores, and OpenSSL's default key encoding
is accepted in PEM files as well. See
[Certificate Formats]({{< ref "formats.md#ml-dsa-keys" >}}).

Accepting ML-DSA certificates does not make authentication post-quantum on
its own: during a migration the trust bundle usually holds a classical root
too, and a classical certificate under it is still accepted.
`--require-pq-auth` prevents this. Every certificate in the peer's verified
chain must then have an ML-DSA public key, and every signature in the chain
must be an ML-DSA signature (the root's signature on itself is not checked).
Any other chain is rejected with an `unauthorized` error, even if it passes
the `--allow-*` or `--verify-*` checks. With SPKI pinning, the pinned leaf
must have an ML-DSA key. The flag works in both modes and also applies to the
HTTPS `--proxy`.

```bash
ghostunnel server --cacert roots.pem --allow-ou client --require-pq-auth ...
```

The trust store needs an ML-DSA root, or every peer is rejected. The flag
only checks the peer; Ghostunnel's own certificate may still be classical.

To migrate one peer at a time, serve an ML-DSA certificate to peers that
support it and a classical one to the rest by listing both. See
[Multiple Certificates]({{< ref "formats.md#multiple-certificates" >}}).

### Observing What Was Negotiated

Each `opening pipe` log line ends with the TLS version, the key exchange
group, and the key algorithm of the peer's certificate (`none` if it sent no
certificate):

```
opening pipe: tcp:10.0.0.5:51234 [CN=client] <-> tcp:127.0.0.1:8080 [no tls] [TLS 1.3, key exchange X25519MLKEM768, peer key ML-DSA-65]
```

The `conn.key_exchange` and `conn.peer_key_algorithm`
[metrics]({{< ref "metrics.md#metric-names" >}}) count connections by the
same values. Use them to see how much traffic is already post-quantum before
you turn on either `--require-*` flag. In server mode, the
[PROXY protocol]({{< ref "proxy-protocol.md#ssl-sub-tlvs" >}}) header carries
the key exchange group and the algorithms of Ghostunnel's certificate.

### Support Matrix and Known Limitations

| Certificate source | ML-DSA support |
|--------------------|----------------|
| PEM `--cert`/`--key`, combined PEM `--keystore` | Yes |
| PKCS#12 and JCEKS `--keystore` | Yes |
| SPIFFE Workload API (`--use-workload-api`) | Yes, if the SPIFFE server issues ML-DSA SVIDs |
| HTTPS proxy client certificate (`--proxy-cert`/`--proxy-keystore`) | Yes |
| PKCS#11 (`--pkcs11-module`) | No. The signer only supports RSA and ECDSA keys. |
| Keychain (`--keychain-identity`) | No. ML-DSA identities are refused at startup. |
| ACME (`--auto-acme-cert`) | No. The ACME library only creates classical keys. |

Go's TLS stack does not support SLH-DSA or composite certificates. TLS 1.3
cipher suites and the signature algorithms offered in the handshake cannot be
configured, so a peer that has a classical certificate may still send it with
`--require-pq-auth` set, and is then rejected.
{{% /since %}}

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

[crypto-tls]: https://pkg.go.dev/crypto/tls
[rfc7301]: https://datatracker.ietf.org/doc/html/rfc7301
[curve-prefs]: https://pkg.go.dev/crypto/tls#Config.CurvePreferences
[go127-mldsa]: https://go.dev/doc/go1.27#crypto_mldsa
[landlock]: https://docs.kernel.org/userspace-api/landlock.html
[tn3165]: https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api

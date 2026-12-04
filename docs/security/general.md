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

The `--min-tls-version` flag raises the minimum version to `TLS1.3`, which
refuses TLS 1.2 peers outright. TLS 1.3 is a prerequisite for both post-quantum
key exchange and post-quantum certificates (see below), so this is a sensible
baseline for a deployment that is moving to either. `--require-pq-kex`
implies it. Like every TLS setting, the minimum applies to all TLS listeners
and connections: the tunnel, the status port (`--status`), an HTTPS `--proxy`
and the `--metrics-url` receiver.
{{% /since %}}

### Cipher Suites

In TLS 1.3, cipher suite selection is handled by Go's [`crypto/tls`][crypto-tls]
and cannot be configured by the application. For TLS 1.2, the configured cipher
suites all use authenticated encryption (AEAD). Older CBC-mode ciphers are not
enabled.

## Post-Quantum Cryptography

A TLS connection has two cryptographic components that a large quantum computer
would threaten separately:

* **Key exchange** protects the confidentiality of the traffic. An adversary
  that records traffic today and breaks the classical key exchange later can
  read it retroactively ("harvest now, decrypt later"), so this is the part to
  move first.
* **Authentication** (the certificates and signatures in the handshake)
  protects against impersonation. It only needs to hold for as long as the
  certificate is valid, so it can follow once post-quantum certificates are
  available from your PKI.

Ghostunnel supports both, with a flag for each to make the requirement
explicit.

### Post-Quantum Key Exchange

Since Go 1.24 and Ghostunnel v1.11.0, TLS handshakes negotiate the hybrid
post-quantum key exchange X25519MLKEM768 when both peers support it; since
Go 1.26 the hybrids SecP256r1MLKEM768 and SecP384r1MLKEM1024 are enabled as
well. Ghostunnel inherits this behavior from Go's [`crypto/tls`][crypto-tls]
defaults; no configuration is required to enable it. The environment variable
`GODEBUG=tlsmlkem=0` disables all hybrid PQ key exchange, and
`GODEBUG=tlssecpmlkem=0` only the two NIST-curve hybrids. The pure (non-hybrid)
`MLKEM1024` group is not enabled by default: Ghostunnel only offers and accepts
it with `--require-pq-kex` or when listed in `--key-exchanges` (see below), so a
peer that supports nothing but pure ML-KEM cannot connect otherwise. See Go's [`CurvePreferences`][curve-prefs]
documentation for the authoritative list of currently-supported key exchanges
and the `GODEBUG` knobs that control them.

{{% since "v1.13.0" %}}
By default a peer that does not support ML-KEM still connects with a classical
key exchange. The `--require-pq-kex` flag removes that fallback: only
the ML-KEM hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`) and pure `MLKEM1024` are offered or accepted, and the
handshake fails with a peer that supports none of them. Because ML-KEM key
exchange only exists in TLS 1.3, the flag also raises the minimum TLS version
to 1.3. The requirement holds for every TLS connection Ghostunnel accepts or
makes: the tunnel in both modes, the HTTPS `--proxy` connection in client mode,
the `--metrics-url` receiver, and the status port (`--status`), whose
monitoring clients therefore need ML-KEM support as well (OpenSSL 3.5+, Go
1.24+, current browsers and curl). With `--auto-acme-cert` it also governs the
TLS-ALPN-01 challenge, which is answered on the tunnel listener, so the ACME
CA's validators must support ML-KEM or certificate issuance fails; Ghostunnel
logs a warning at startup for that combination. Connections that libraries
make on Ghostunnel's behalf are outside its TLS settings: the ACME client's
requests to the CA, the SPIFFE Workload API channel (a local socket), and any
`http.send` call in an OPA policy.

Hybrid key exchanges count as post-quantum: the shared secret is derived from
both components, so an attacker would have to break ML-KEM *and* the classical
curve.
{{% /since %}}

{{% since "v1.13.0" %}}
#### Choosing Key Exchange Groups

The `--key-exchanges` flag replaces Go's default groups with an explicit,
comma-separated list (names are case-insensitive):

| Group | Kind |
|-------|------|
| `X25519MLKEM768` | Hybrid (X25519 + ML-KEM-768) |
| `SecP256r1MLKEM768` | Hybrid (P-256 + ML-KEM-768) |
| `SecP384r1MLKEM1024` | Hybrid (P-384 + ML-KEM-1024) |
| `MLKEM1024` | Pure ML-KEM-1024 |
| `X25519`, `CurveP256`, `CurveP384`, `CurveP521` | Classical |

Like `--require-pq-kex`, it applies to every TLS connection Ghostunnel accepts
or makes, the status port included. Go applies its own preference order
(hybrids first), so the order of the list does not matter. A list of
post-quantum groups only has the same effect as `--require-pq-kex` on the TLS
version: TLS 1.2 is disabled. With `--require-pq-kex`, the list narrows the
post-quantum groups and must not name a classical one. The `GODEBUG` settings
above still apply: `tlsmlkem=0` disables the hybrids even if they are listed.

For example, to follow the CNSA 2.0 key establishment profile (ML-KEM-1024,
here alone or combined with P-384):

```
ghostunnel server --key-exchanges=SecP384r1MLKEM1024,MLKEM1024 ...
```

The `opening pipe` log line and the `conn.key_exchange` metric show which group
each connection negotiated.
{{% /since %}}

### Post-Quantum Certificates

Go 1.27 [added support][go127-mldsa] for the post-quantum signature scheme
ML-DSA (FIPS 204) to `crypto/x509` and `crypto/tls`. Ghostunnel builds using
Go 1.27 or later inherit this: certificates and private keys using ML-DSA can
be loaded from PEM files and used in TLS 1.3 handshakes, and peers presenting
ML-DSA certificates can be verified, with no extra configuration.

{{% since "v1.13.0" %}}
ML-DSA keys are also accepted in PKCS#12 keystores (`--keystore`), and
ML-DSA-signed certificates can be forwarded to backends with
`--proxy-protocol-mode=tls-full` like any other. Go only reads ML-DSA private
keys in the *seed-only* PKCS#8 encoding. In PEM files Ghostunnel also accepts
OpenSSL's default encoding, which carries the seed and the expanded key, and
converts it; in PKCS#12 keystores the key must be seed-only. See
[Certificate Formats]({{< ref "formats.md#ml-dsa-keys" >}}) for how to
generate keys.

Verifying an ML-DSA peer does not by itself prove the peer is post-quantum
safe: a trust bundle usually contains both classical and ML-DSA roots during a
migration, and a classical certificate chaining to a classical root is still
accepted. The `--require-pq-auth` flag closes that gap. It requires
every certificate in the peer's verified chain to carry an ML-DSA public key,
and every signature in the chain (other than the root's self-signature) to be
an ML-DSA signature; a chain with any classical key or signature is rejected
with an `unauthorized` error even if it would otherwise pass the `--allow-*`
or `--verify-*` checks. It applies in both modes, in addition to the access
control flags, and also to the SPKI pin flags (where the pinned leaf itself
must be ML-DSA). See
[Access Control Flags]({{< ref "access-flags.md#post-quantum-authentication" >}}).

Two consequences are worth knowing before turning it on. First, the trust
store must contain an ML-DSA root, or every peer is rejected; Ghostunnel logs a
warning at startup when the `--cacert` bundle has no ML-DSA certificate, or
when no `--cacert` is given and the system trust store (which is not expected
to hold ML-DSA roots) is used. It also warns when none of Ghostunnel's own
certificates has an ML-DSA key, since peers that require post-quantum
authentication in turn would reject it (with `--require-pq-kex` or a
post-quantum-only `--key-exchanges` alone, the warning points out that
authentication remains classical). Second, Go does not let an application restrict
the signature algorithms it advertises in the handshake, so a peer may still
present a classical certificate, which Ghostunnel then refuses with an
`unauthorized` error once it has received it, rather than the two failing to
negotiate a certificate in the first place.

To migrate without a flag day, serve an ML-DSA certificate to peers that
understand it and a classical one to the rest by listing both identities
(`--cert`/`--key` or `--keystore`, repeated, in order of preference). See
[Certificate Formats]({{< ref "formats.md#multiple-certificates" >}}).

### Observing What Was Negotiated

Each `opening pipe` log line ends with the negotiated TLS version, key
exchange group, and the key algorithms of the peer's certificate and of the
certificate Ghostunnel presented, e.g.
`[TLS 1.3, key exchange X25519MLKEM768, peer key ML-DSA-65, local key ML-DSA-65]`.
ML-DSA keys are reported with their parameter set (`ML-DSA-44`, `ML-DSA-65`,
`ML-DSA-87`). The local key shows which of several identities a peer got; it
reads `resumed` on a resumed TLS session, for which crypto/tls does not record
the certificate, and `none` for a client without a certificate. The
`conn.key_exchange`, `conn.peer_key_algorithm` and `conn.local_key_algorithm`
metrics count connections by the same values (see [Metrics]({{< ref "metrics.md#metric-names" >}})),
and in server mode the PROXY protocol header carries the cipher suite and
group, and the signature and key algorithm of the certificate Ghostunnel
presented, which shows which of several identities a client got (see
[PROXY Protocol]({{< ref "proxy-protocol.md#ssl-sub-tlvs" >}})). Together these
show how much of the traffic is already post-quantum before either
`--require-*` flag is turned on. OPA policies see the same parameters as
`input.connection` and can make decisions on them (see
[Access Control Flags]({{< ref "access-flags.md#connection-input" >}})).
The status endpoint reports the post-quantum settings and the key algorithm of
each certificate Ghostunnel serves (see
[Metrics & Profiling]({{< ref "metrics.md#post-quantum-settings" >}})).
{{% /since %}}

{{% since "v1.13.0" %}}
### Support Matrix and Known Limitations

Post-quantum support depends on the certificate source and on the libraries
and platforms behind it. The status as of this release:

| Feature | Post-quantum support |
|---------|----------------------|
| Key exchange | Hybrid ML-KEM by default; pure `MLKEM1024` with `--require-pq-kex` or `--key-exchanges` |
| PEM `--cert`/`--key`, combined PEM `--keystore` | ML-DSA, seed-only or OpenSSL default encoding |
| PKCS#12 `--keystore` | ML-DSA, seed-only encoding only (keystores from `openssl pkcs12 -export` are rejected) |
| JCEKS `--keystore` | Not supported |
| PKCS#11 (`--pkcs11-module`) | Not supported |
| Keychain (`--keychain-identity`, macOS and Windows) | Not supported; ML-DSA identities are refused at startup |
| SPIFFE Workload API (`--use-workload-api`) | ML-DSA X.509-SVIDs, if the SPIFFE issuer provides them |
| ACME (`--auto-acme-cert`) | Not supported |
| HTTPS proxy client certificate (`--proxy-cert`/`--proxy-keystore`) | ML-DSA, single identity (no ordered list) |
| Peer verification, `--require-pq-auth` | ML-DSA chains, all sources |

Known gaps, mostly outside Ghostunnel:

* **PKCS#11.** The PKCS#11 signer Ghostunnel uses supports RSA and ECDSA keys
  only, and ML-DSA needs PKCS#11 3.2 mechanisms that the Go PKCS#11 bindings and
  common software tokens (such as SoftHSM) do not offer yet.
* **Keychain.** The macOS and Windows keychain signers sign RSA and ECDSA
  digests only. ML-DSA signs the whole message rather than a digest, which
  needs platform support that is not wired up yet.
* **ACME.** The ACME library only generates classical keys, and public ACME
  CAs do not issue ML-DSA certificates.
* **JCEKS.** ML-DSA keys in JCEKS keystores are not supported. Use PEM or
  PKCS#12 instead.
* **PKCS#12 encoding.** The PKCS#12 library decodes keys with Go's
  `crypto/x509`, which only reads seed-only ML-DSA keys, so keystores written by
  OpenSSL (whose default encoding also carries the expanded key) are rejected.
  PEM files do not have this limitation.
* **SPIFFE.** Ghostunnel accepts ML-DSA SVIDs, but the SPIFFE implementation
  issuing them (e.g. SPIRE) must support ML-DSA too.
* **Go's TLS stack.** Go does not support SLH-DSA, composite (hybrid
  classical + ML-DSA) certificates or HashML-DSA. TLS 1.3 cipher suites cannot
  be configured, so a profile that requires AES-256 only (such as CNSA 2.0)
  cannot be enforced. The signature algorithms advertised in the handshake
  cannot be restricted (see above). Binaries built against the FIPS 140-3 Go
  Cryptographic Module v1.0.0 (`GOFIPS140=v1.0.0`) have no ML-DSA at all;
  official Ghostunnel builds do not use that setting.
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

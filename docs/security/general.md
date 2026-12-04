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

A large quantum computer could break today's public key cryptography. A TLS
connection uses it in two places, and each needs its own protection:

* **Key exchange** keeps the traffic confidential. An attacker can record
  traffic today and decrypt it later, once they can break the classical key
  exchange ("harvest now, decrypt later"). This is the part to protect first.
* **Authentication** (certificates and signatures) proves who the peer is. An
  attacker would have to break it while the certificate is still valid. It can
  follow once your PKI can issue post-quantum certificates.

Ghostunnel supports post-quantum algorithms for both. Each has a flag that
makes them mandatory: `--require-pq-kex` and `--require-pq-auth`.

### Post-Quantum Key Exchange

Ghostunnel uses the key exchange groups of Go's [`crypto/tls`][crypto-tls].
These include post-quantum groups based on ML-KEM (FIPS 203):

* Since Go 1.24 (Ghostunnel v1.11.0), the hybrid `X25519MLKEM768` is enabled
  by default.
* Since Go 1.26, the hybrids `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` are
  enabled by default as well.
* The pure (non-hybrid) `MLKEM1024` group is supported but not enabled by
  default. Ghostunnel only uses it with `--require-pq-kex` or when it is listed
  in `--key-exchanges` (see below).

So no configuration is needed: two peers that both support ML-KEM use it. You
can turn the hybrids off with the `GODEBUG` environment variable.
`GODEBUG=tlsmlkem=0` disables all of them, and `GODEBUG=tlssecpmlkem=0` only
the two that use NIST curves. Go's [`CurvePreferences`][curve-prefs]
documentation has the current list of groups and `GODEBUG` settings.

A hybrid group combines ML-KEM with a classical curve. The shared secret
depends on both, so an attacker has to break ML-KEM *and* the classical curve.
Ghostunnel counts hybrids as post-quantum.

{{% since "v1.13.0" %}}
#### Requiring Post-Quantum Key Exchange

By default, a peer that does not support ML-KEM still connects with a
classical key exchange. The `--require-pq-kex` flag removes that fallback.
Ghostunnel then only offers and accepts `X25519MLKEM768`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024` and `MLKEM1024`. A peer that
supports none of them fails the handshake. ML-KEM only exists in TLS 1.3, so
the flag also sets the minimum TLS version to 1.3.

```bash
ghostunnel server --require-pq-kex ...
```

The requirement holds for every TLS connection Ghostunnel accepts or makes:

* the tunnel, in both modes;
* the HTTPS `--proxy` connection, in client mode;
* the `--metrics-url` receiver;
* the status port (`--status`). Monitoring clients then need ML-KEM support
  too, for example OpenSSL 3.5 or later, Go 1.24 or later, or a current curl
  or browser.

With `--auto-acme-cert`, the ACME TLS-ALPN-01 challenge is answered on the
tunnel listener, so it is covered too. The validators of the ACME CA must then
support ML-KEM, or the certificate is never issued. Ghostunnel logs a warning
at startup for this combination.

The flag does not apply to connections that libraries make on their own:

* the ACME client's requests to the CA;
* the SPIFFE Workload API (a local socket);
* `http.send` calls in an OPA policy.
{{% /since %}}

{{% since "v1.13.0" %}}
#### Choosing Key Exchange Groups

The `--key-exchanges` flag replaces Go's default groups with your own list.
The list is comma-separated and the names are not case-sensitive.

| Group | Kind |
|-------|------|
| `X25519MLKEM768` | Hybrid (X25519 and ML-KEM-768) |
| `SecP256r1MLKEM768` | Hybrid (P-256 and ML-KEM-768) |
| `SecP384r1MLKEM1024` | Hybrid (P-384 and ML-KEM-1024) |
| `MLKEM1024` | Pure ML-KEM-1024 |
| `X25519`, `CurveP256`, `CurveP384`, `CurveP521` | Classical |

Rules:

* The list applies to every TLS connection, like `--require-pq-kex`. This
  includes the status port.
* The order does not matter. Go always prefers the hybrids.
* If the list only has post-quantum groups, TLS 1.2 is disabled, as with
  `--require-pq-kex`.
* With `--require-pq-kex`, the list must only have post-quantum groups. It
  then picks a subset of them. A classical group is an error.
* `GODEBUG` still applies. With `tlsmlkem=0`, the hybrids are off even if
  they are listed.

For example, the CNSA 2.0 profile for key establishment calls for
ML-KEM-1024. To allow only ML-KEM-1024, alone or combined with P-384:

```bash
ghostunnel server --key-exchanges=SecP384r1MLKEM1024,MLKEM1024 ...
```

To keep a classical fallback but drop the NIST-curve hybrids:

```bash
ghostunnel server --key-exchanges=X25519MLKEM768,X25519 ...
```

The `opening pipe` log line and the `conn.key_exchange` metric show which group
each connection used.
{{% /since %}}

### Post-Quantum Certificates

Go 1.27 [added support][go127-mldsa] for the post-quantum signature scheme
ML-DSA (FIPS 204) to `crypto/x509` and `crypto/tls`. Ghostunnel builds with
Go 1.27 or later can load ML-DSA certificates and keys from PEM files and use
them in TLS 1.3 handshakes. They can also verify peers with ML-DSA
certificates. No extra configuration is needed.

{{% since "v1.13.0" %}}
ML-DSA keys also work in PKCS#12 keystores (`--keystore`). ML-DSA client
certificates can be passed to backends with `--proxy-protocol-mode=tls-full`,
like any other certificate.

ML-DSA private keys have several encodings, and Go only reads the
*seed-only* one. In PEM files, Ghostunnel also accepts OpenSSL's default
encoding and converts it. In PKCS#12 keystores, the key must be seed-only. See
[Certificate Formats]({{< ref "formats.md#ml-dsa-keys" >}}) for how to create
keys.

#### Requiring Post-Quantum Authentication

Accepting ML-DSA certificates does not make a connection post-quantum safe on
its own. During a migration, the trust bundle usually holds both a classical
and an ML-DSA root. A classical certificate under the classical root is still
accepted.

The `--require-pq-auth` flag prevents this. The peer's verified chain must then
use ML-DSA throughout:

* every certificate in the chain must have an ML-DSA public key;
* every signature in the chain must be an ML-DSA signature. The root's
  signature on itself is not checked.

A chain with any classical key or signature is rejected with an `unauthorized`
error. This happens even if the certificate passes the `--allow-*` or
`--verify-*` checks. The flag works in both modes, on top of the access
control flags. With SPKI pinning, the pinned leaf certificate itself must be
ML-DSA. See
[Access Control Flags]({{< ref "access-flags.md#post-quantum-authentication" >}}).

```bash
ghostunnel server --cacert roots.pem --allow-ou client --require-pq-auth ...
```

Before you turn it on, check two things:

* **The trust store needs an ML-DSA root.** Without one, every peer is
  rejected. Ghostunnel warns at startup if the `--cacert` bundle has no ML-DSA
  certificate. It also warns if no `--cacert` is given, since the system trust
  store is unlikely to hold ML-DSA roots.
* **Peers may still send a classical certificate.** Go does not let an
  application limit the signature algorithms it offers in the handshake. A
  peer that has a classical certificate may send it, and Ghostunnel then
  rejects it with an `unauthorized` error.

Ghostunnel also warns at startup if none of its own certificates has an ML-DSA
key. With `--require-pq-auth`, this means peers that require post-quantum
authentication will reject Ghostunnel. With `--require-pq-kex` or a
post-quantum-only `--key-exchanges`, the warning points out that
authentication is still classical.

To migrate one peer at a time, serve an ML-DSA certificate to peers that
support it and a classical one to the rest. List both identities with
`--cert`/`--key` or `--keystore`, in order of preference. See
[Certificate Formats]({{< ref "formats.md#multiple-certificates" >}}).

### Observing What Was Negotiated

Each `opening pipe` log line ends with the negotiated TLS parameters:

```
opening pipe: tcp:10.0.0.5:51234 [CN=client] <-> tcp:127.0.0.1:8080 [no tls] [TLS 1.3, key exchange X25519MLKEM768, peer key ML-DSA-65, local key ML-DSA-65]
```

The four values are:

* the TLS version;
* the key exchange group;
* `peer key`: the key algorithm of the peer's certificate, or `none` if the
  peer sent no certificate;
* `local key`: the key algorithm of the certificate Ghostunnel sent. With
  several certificates, this shows which one the peer got. It is `none` if
  Ghostunnel sent no certificate (a client without one), and `resumed` on a
  resumed TLS session, because Go does not record the certificate in that case.

Key algorithms are `RSA`, `ECDSA`, `Ed25519`, or the ML-DSA parameter set:
`ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`.

The same information is available in other places:

* the `conn.key_exchange`, `conn.peer_key_algorithm` and
  `conn.local_key_algorithm` metrics count connections by these values (see
  [Metrics]({{< ref "metrics.md#metric-names" >}}));
* in server mode, the PROXY protocol header carries the cipher suite, the key
  exchange group and the algorithms of Ghostunnel's certificate (see
  [PROXY Protocol]({{< ref "proxy-protocol.md#ssl-sub-tlvs" >}}));
* OPA policies see the parameters as `input.connection` and can decide on them
  (see [Access Control Flags]({{< ref "access-flags.md#connection-input" >}}));
* the status endpoint reports the post-quantum settings and the key algorithm
  of each certificate Ghostunnel serves (see
  [Metrics & Profiling]({{< ref "metrics.md#post-quantum-settings" >}})).

Use them to see how much traffic is already post-quantum before you turn on
either `--require-*` flag.

### Migration Example

A possible order of steps for moving a server to post-quantum cryptography:

1. **Observe.** Watch the `conn.key_exchange` metric. Connections that use a
   classical group come from peers that do not support ML-KEM yet.
2. **Require post-quantum key exchange.** Once all peers use an ML-KEM group,
   add `--require-pq-kex`.
3. **Add an ML-DSA certificate.** Add the ML-DSA root to `--cacert` and to the
   clients' trust stores. Serve an ML-DSA certificate first, with the
   classical one as a fallback:

   ```bash
   ghostunnel server \
       --listen localhost:8443 \
       --target localhost:8080 \
       --cacert roots.pem \
       --cert server-mldsa.pem --key server-mldsa-key.pem \
       --cert server-ecdsa.pem --key server-ecdsa-key.pem \
       --allow-ou client \
       --require-pq-kex
   ```

4. **Move the clients.** Give clients ML-DSA certificates. Watch
   `conn.peer_key_algorithm` until no classical client keys are left.
5. **Require post-quantum authentication.** Add `--require-pq-auth`. Remove the
   classical server certificate once no peer needs it.
{{% /since %}}

{{% since "v1.13.0" %}}
### Support Matrix and Known Limitations

Post-quantum support depends on the certificate source, and on the libraries
and platforms behind it. The status as of this release:

| Feature | Post-quantum support |
|---------|----------------------|
| Key exchange | Hybrid ML-KEM by default. Pure `MLKEM1024` with `--require-pq-kex` or `--key-exchanges`. |
| PEM `--cert`/`--key`, combined PEM `--keystore` | ML-DSA, seed-only or OpenSSL default encoding |
| PKCS#12 `--keystore` | ML-DSA, seed-only encoding only. Keystores from `openssl pkcs12 -export` are rejected. |
| JCEKS `--keystore` | Not supported |
| PKCS#11 (`--pkcs11-module`) | Not supported |
| Keychain (`--keychain-identity`, macOS and Windows) | Not supported. ML-DSA identities are refused at startup. |
| SPIFFE Workload API (`--use-workload-api`) | ML-DSA X.509-SVIDs, if the SPIFFE server issues them |
| ACME (`--auto-acme-cert`) | Not supported |
| HTTPS proxy client certificate (`--proxy-cert`/`--proxy-keystore`) | ML-DSA, one certificate only (no list) |
| Peer verification, `--require-pq-auth` | ML-DSA chains, all sources |

Known gaps, mostly outside Ghostunnel:

* **PKCS#11.** The PKCS#11 signer that Ghostunnel uses only supports RSA and
  ECDSA keys. ML-DSA also needs PKCS#11 3.2 mechanisms. The Go PKCS#11
  bindings and common software tokens, such as SoftHSM, do not offer them yet.
* **Keychain.** The macOS and Windows keychain signers only sign RSA and ECDSA
  digests. ML-DSA signs the whole message instead of a digest. This needs
  platform support that Ghostunnel does not use yet.
* **ACME.** The ACME library only creates classical keys. Public ACME CAs do
  not issue ML-DSA certificates.
* **JCEKS.** ML-DSA keys in JCEKS keystores are not supported. Use PEM or
  PKCS#12 instead.
* **PKCS#12 encoding.** The PKCS#12 library decodes keys with Go's
  `crypto/x509`, which only reads seed-only ML-DSA keys. OpenSSL writes
  keystores with its default encoding, which also contains the expanded key,
  so they are rejected. PEM files do not have this limitation.
* **SPIFFE.** Ghostunnel accepts ML-DSA SVIDs. The SPIFFE server that issues
  them, such as SPIRE, must support ML-DSA too.
* **Go's TLS stack.** Go does not support SLH-DSA, composite (hybrid
  classical and ML-DSA) certificates or HashML-DSA. TLS 1.3 cipher suites
  cannot be configured, so a profile that requires AES-256 only, such as
  CNSA 2.0, cannot be enforced. The signature algorithms offered in the
  handshake cannot be limited (see above). Builds that use the FIPS 140-3 Go
  Cryptographic Module v1.0.0 (`GOFIPS140=v1.0.0`) have no ML-DSA at all.
  Official Ghostunnel builds do not use that setting.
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

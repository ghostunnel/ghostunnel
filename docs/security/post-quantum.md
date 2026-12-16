---
title: Post-Quantum Cryptography
description: Post-quantum key exchange (ML-KEM) and certificates (ML-DSA), and the settings that require them.
weight: 15
---

Ghostunnel supports post-quantum algorithms for both key exchange and
certificates. They are enabled by default, alongside the classical ones, so
two peers that both support them use them without any configuration.
[`GODEBUG` settings][godebug] of Go's TLS stack, set in the environment,
change this: they turn post-quantum key exchange off again, for a peer or a
middlebox that cannot handle ML-KEM, or allow only post-quantum algorithms
and reject peers that do not support them.

Without any of them, hybrid ML-KEM key exchange is used when the peer
supports it, with a classical fallback otherwise, and ML-DSA certificates are
loaded and verified like any other, alongside classical ones.

To turn post-quantum key exchange off:

| Setting | Effect |
|---------|--------|
| `GODEBUG=tlsmlkem=0` | Turns off every ML-KEM hybrid, leaving only classical key exchange ([Go 1.24][godebug-124]). |
| `GODEBUG=tlssecpmlkem=0` | Turns off the `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` hybrids, leaving `X25519MLKEM768` ([Go 1.26][godebug-126]). |

Several `GODEBUG` settings are separated by commas. There is no setting that
turns ML-DSA certificates off. A peer with an ML-DSA certificate is accepted
whenever it passes the other checks.

{{% since "v1.12.0" %}}
To require post-quantum algorithms:

| Setting | Effect |
|---------|--------|
| `GODEBUG=tlskex=pq` | Only post-quantum key exchanges and TLS 1.3; peers that offer only classical groups fail the handshake ([details][godebug-128]). |
| `GODEBUG=tlsauth=pq` | Only ML-DSA certificates, for Ghostunnel's own certificate as well as the peer's, and TLS 1.3 ([details][godebug-128]). |

These two are policies: Go enforces them on every TLS connection in the
process, regardless of configuration. They were added in Go 1.27.5, which
release builds of Ghostunnel use since v1.12.0. Go ignores settings it does
not know, so a binary built from source with an older Go silently ignores
them; `ghostunnel --version` names the Go version a binary was built with. A value other than `all`, `no256ecc` or `pq` makes Ghostunnel
panic at startup. For the `no256ecc` value, see
[Elliptic Curves]({{< ref "general.md#elliptic-curves" >}}).
{{% /since %}}

## Post-Quantum Key Exchange

Ghostunnel uses the key exchange groups of Go's [`crypto/tls`][crypto-tls].
The hybrid [ML-KEM][crypto-mlkem] ([FIPS 203][fips203]) groups `X25519MLKEM768`, `SecP256r1MLKEM768` and
`SecP384r1MLKEM1024` are enabled by default, so two peers that both support
ML-KEM use it without configuration. A hybrid combines ML-KEM with a classical
curve. An attacker has to break both, so Ghostunnel counts hybrids as
post-quantum. Go's [`CurvePreferences`][curve-prefs] documentation has the
current list of groups and the `GODEBUG` settings that turn them off.

{{% since "v1.12.0" %}}
`GODEBUG=tlskex=pq` removes the classical fallback. Ghostunnel then only
offers and accepts the three hybrids, and a peer that supports none of them
fails the handshake. The policy only removes groups: pure `MLKEM1024`, which
Go does not enable by default, stays off. TLS 1.2 is disabled, as it has no
ML-KEM.

```bash
GODEBUG=tlskex=pq ghostunnel server ...
```

The setting applies to every TLS connection in the process: the tunnel, the
HTTPS `--proxy` connection, the `--metrics-url` receiver, the status port,
and the connections that libraries make on their own (the ACME client,
`http.send` in an OPA policy). Monitoring clients then need ML-KEM support
too (for example OpenSSL 3.5 or Go 1.24, or later), and so do the ACME CA's
servers with `--auto-acme-cert`.

`tlsmlkem` and `tlssecpmlkem` change what is offered by default, while
`tlskex=pq` is a policy that Go enforces on top of them. Setting `tlskex=pq`
together with `tlsmlkem=0` leaves no key exchange at all, and every
handshake fails.
{{% /since %}}

## Post-Quantum Certificates

Go 1.27 [added support][go127-mldsa] for the post-quantum signature scheme
[ML-DSA][crypto-mldsa] ([FIPS 204][fips204]) to `crypto/x509` and `crypto/tls`. Ghostunnel can load
ML-DSA certificates and keys from PEM files and use them in TLS 1.3
handshakes, and can verify peers with ML-DSA certificates. No extra
configuration is needed.

{{% since "v1.12.0" %}}
ML-DSA keys also work in PKCS#12 keystores (`--keystore`), including keys in
the seed-and-expanded-key encoding that OpenSSL writes by default; PEM files{{% since "v1.12.1" %}}, in releases before v1.12.1,{{% /since %}} need the seed-only encoding. See
[Certificate Formats]({{< ref "formats.md#ml-dsa-keys" >}}). X509-SVIDs
and trust bundles from the SPIFFE Workload API can use ML-DSA too.
{{% /since %}}

{{% since "v1.12.1" %}}
Since v1.12.1, the seed-and-expanded-key encoding is accepted in PEM files and
JCEKS keystores as well.
{{% /since %}}

{{% since "v1.12.0" %}}
Accepting ML-DSA certificates does not make authentication post-quantum on
its own: during a migration the trust bundle usually holds a classical root
too, and a classical certificate under it is still accepted.
`GODEBUG=tlsauth=pq` (Go 1.27.5, [issue 83640][go-83640]) prevents this. Go then
offers only ML-DSA signature algorithms and accepts a peer's certificate only
if it has an ML-DSA key. When Go verifies the chain against `--cacert`, every
certificate in the chain must have an ML-DSA key too, the trust anchor
included. Any other peer fails the handshake, even if its certificate would
pass the `--allow-*` or `--verify-*` checks. TLS 1.2 is disabled.

The chain check has exceptions, because it is part of Go's built-in chain
verification:

* With the SPIFFE Workload API (`--use-workload-api`), the chain is verified
  by the SPIFFE library instead. Only the peer's own certificate must have an
  ML-DSA key; the intermediates and the trust bundle can be classical.
* With SPKI pins (`--allow-spki-pin` or `--verify-spki-pin`), no chain is
  verified. The pinned certificate must have an ML-DSA key.
* The setting does not turn client authentication on. With
  `--disable-authentication`, clients without a certificate still connect.

```bash
GODEBUG=tlsauth=pq ghostunnel server --cert pqserver.pem --key pqserver.key --cacert roots.pem --allow-ou client ...
```

The setting applies to Ghostunnel's own certificate as well: a classical
certificate can no longer be served, so the identity must be ML-DSA, and
`--cacert` needs an ML-DSA root, or every peer is rejected. It also
covers the connections libraries make on their own, so it cannot be used
with `--auto-acme-cert`, whose CA presents a classical certificate, and an
OPA policy's `http.send` can only reach ML-DSA servers. Rejections appear in
the log as handshake errors that name the setting, not as `unauthorized` access control errors.

{{% since "v1.12.1" %}}
## Inventory of Peers

Before requiring post-quantum algorithms, or excluding the 256-bit curves
with `GODEBUG=tlskex=no256ecc` or `tlsauth=no256ecc` (see
[Elliptic Curves]({{< ref "general.md#elliptic-curves" >}})), find out which
peers would be cut off. Ghostunnel records, for every tunnel connection, the
negotiated TLS version, the key exchange group, and the type of the peer's
certificate key, including its curve, size or parameter set (`ECDSA-P256`,
`RSA-2048`, `Ed25519`, `ML-DSA-65`, or `none` if the peer sent no
certificate).

The connection log lines end with them:

```text
opening pipe: tcp:10.0.0.7:51234 [CN=client] <-> tcp:127.0.0.1:8080 [no tls] [tls=1.3 group=X25519 peer-key=ECDSA-P256]
```

The `conn.tls` counter on the [status port]({{< ref "metrics.md" >}}) has the
same fields as labels, so the totals can be broken down by version, group or
key type. In client mode, the fields describe the target.

On a TLS 1.3 connection, a server with ML-KEM enabled picks an ML-KEM hybrid
whenever the client offers one, so in server mode a classical group there
means the client offered none. A TLS 1.2 connection says nothing about ML-KEM
support, and neither does any connection to a server with ML-KEM turned off
(`GODEBUG=tlsmlkem=0`). In client mode, the target's preferences decide.

When a handshake fails, for example because `GODEBUG=tlskex=pq` refused a
classical client, there is no negotiated state to record. In server mode, the
handshake error then ends with the TLS versions and groups the client
offered:

```text
error on TLS handshake from 10.0.0.7:51234: tls: no key exchanges supported by both client and server [offered versions=1.3 groups=X25519,CurveP256]
```

For certificates from files, keystores, PKCS#11 and the keychain,
Ghostunnel's own certificate key type is logged when the certificate is
loaded, at startup and on every successful reload. Certificates from the
SPIFFE Workload API and ACME are not logged this way:

```text
loaded certificate: CN=server (ECDSA-P256 key)
```

These cover the tunnel only. The status port, the HTTPS `--proxy` and the
`--metrics-url` receiver are not recorded.
{{% /since %}}

## Support Matrix and Known Limitations

| Certificate source | ML-DSA support |
|--------------------|----------------|
| PEM `--cert`/`--key`, combined PEM `--keystore` | Yes{{% since "v1.12.1" %}}. Before v1.12.1{{% /since %}}, with the private key in the [seed-only encoding]({{< ref "formats.md#ml-dsa-keys" >}}) |
| PKCS#12 `--keystore` | Yes |
| JCEKS `--keystore` | Yes{{% since "v1.12.1" %}}. Before v1.12.1{{% /since %}}, with the private key in the [seed-only encoding]({{< ref "formats.md#ml-dsa-keys" >}}) |
| SPIFFE Workload API (`--use-workload-api`) | Yes, if the SPIFFE server issues ML-DSA SVIDs |
| HTTPS proxy client certificate (`--proxy-cert`/`--proxy-keystore`) | Yes, same as above |
| PKCS#11 (`--pkcs11-module`) | No. The signer only supports RSA and ECDSA keys. |
| Keychain (`--keychain-identity`) | {{% since "v1.12.1" %}}On Windows, yes since v1.12.1, with Windows 11 24H2 or Windows Server 2025 and the November 2025 update, or later; see [Keychain Support]({{< ref "keychain.md#post-quantum-ml-dsa-identities" >}}). Otherwise: {{% /since %}}No. The macOS and Windows signers only support RSA and ECDSA keys{{% since "v1.12.1" %}} on macOS and in earlier releases{{% /since %}}. |
| ACME (`--auto-acme-cert`) | No. The ACME library only creates classical keys; Ghostunnel requests ECDSA P-384. |

Go's TLS stack does not support SLH-DSA or composite certificates. The
`GODEBUG` policies apply to the whole process: there is no way to require
post-quantum algorithms from the tunnel's peers while an HTTPS `--proxy`, the
`--metrics-url` receiver or an ACME CA still uses classical ones, and no way
to require them from the peer while serving a classical certificate of
Ghostunnel's own.

Without `GODEBUG=tlsauth=pq`, peers that use OpenSSL do not send an ML-DSA
certificate to Ghostunnel. Go
1.27 (since 1.27.4) leaves ML-DSA out of the `signature_algorithms_cert`
extension to work around middleboxes that reject it
([Go issue 82536][go-82536]), and OpenSSL will not send a certificate whose
signature algorithm is missing from that extension. The handshake fails, or an
OpenSSL client connects without a certificate. The other direction works:
OpenSSL peers verify Ghostunnel's ML-DSA certificate. Go peers, including
other Ghostunnel instances, are not affected.

Go 1.28 fixes this by [no longer sending][go-81199] the extension at all
([CL 864567][cl-864567]). The `signature_algorithms` extension, which still
lists ML-DSA, then applies to certificates too, and OpenSSL peers send their
ML-DSA certificates again. Ghostunnel built with Go 1.28 or later is not
affected, unless the extension is restored with `GODEBUG=tlssigalgscert=1`
([Go 1.28][godebug-128]).

With `GODEBUG=tlsauth=pq`, the limitation does not apply on Go 1.27.5
either. The policy removes the classical algorithms from
`signature_algorithms_cert`, which leaves it empty, and Go does not send an
empty extension. OpenSSL peers then send their ML-DSA certificates. This
only helps deployments that can require ML-DSA from every peer.
{{% /since %}}

[crypto-mldsa]: https://pkg.go.dev/crypto/mldsa
[crypto-mlkem]: https://pkg.go.dev/crypto/mlkem
[crypto-tls]: https://pkg.go.dev/crypto/tls
[curve-prefs]: https://pkg.go.dev/crypto/tls#Config.CurvePreferences
[cl-864567]: https://go.dev/cl/864567
[fips203]: https://csrc.nist.gov/pubs/fips/203/final
[fips204]: https://csrc.nist.gov/pubs/fips/204/final
[go-81199]: https://go.dev/issue/81199
[go-83640]: https://go.dev/issue/83640
[go-82536]: https://go.dev/issue/82536
[godebug]: https://go.dev/doc/godebug
[godebug-124]: https://go.dev/doc/godebug#go-124
[godebug-126]: https://go.dev/doc/godebug#go-126
[godebug-128]: https://go.dev/doc/godebug#go-128
[go127-mldsa]: https://go.dev/doc/go1.27#crypto_mldsa

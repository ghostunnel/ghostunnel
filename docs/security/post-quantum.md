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

{{% since "v1.13.0" %}}
To require post-quantum algorithms:

| Setting | Effect |
|---------|--------|
| `GODEBUG=tlskex=pq` | Only post-quantum key exchanges and TLS 1.3; peers that offer only classical groups fail the handshake ([details][godebug-128]). |
| `GODEBUG=tlsauth=pq` | Only ML-DSA certificates, for Ghostunnel's own certificate as well as the peer's, and TLS 1.3 ([details][godebug-128]). |

These two are policies: Go enforces them on every TLS connection in the
process, regardless of configuration. They exist in builds with Go 1.27.5 or
later. Go ignores settings it does not know, so on an older build they have
no effect at all; `ghostunnel --version` names the Go version a binary was
built with.
{{% /since %}}

## Post-Quantum Key Exchange

Ghostunnel uses the key exchange groups of Go's [`crypto/tls`][crypto-tls].
The hybrid [ML-KEM][crypto-mlkem] (FIPS 203) groups `X25519MLKEM768`, `SecP256r1MLKEM768` and
`SecP384r1MLKEM1024` are enabled by default, so two peers that both support
ML-KEM use it without configuration. A hybrid combines ML-KEM with a classical
curve. An attacker has to break both, so Ghostunnel counts hybrids as
post-quantum. Go's [`CurvePreferences`][curve-prefs] documentation has the
current list of groups and the `GODEBUG` settings that turn them off.

{{% since "v1.13.0" %}}
`GODEBUG=tlskex=pq` removes the classical fallback. Ghostunnel then only
offers and accepts the three hybrids and pure `MLKEM1024` (which is not
enabled otherwise), and a peer that supports none of them fails the
handshake. TLS 1.2 is disabled, as it has no ML-KEM.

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
[ML-DSA][crypto-mldsa] (FIPS 204) to `crypto/x509` and `crypto/tls`. Ghostunnel can load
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
`GODEBUG=tlsauth=pq` ([Go issue 83640][go-83640]) prevents this. Go then
offers only ML-DSA signature algorithms in the handshake, and accepts a peer
only if its certificate has an ML-DSA key and, when the chain is verified,
every certificate in the chain has one too, the trust anchor included. Any
other peer fails the handshake, even if its certificate would pass the
`--allow-*` or `--verify-*` checks. With SPKI pinning, the pinned leaf must
have an ML-DSA key. TLS 1.2 is disabled.

```bash
GODEBUG=tlsauth=pq ghostunnel server --cert pqserver.pem --key pqserver.key --cacert roots.pem --allow-ou client ...
```

The setting applies to Ghostunnel's own certificate as well: a classical
certificate can no longer be served, so every identity must be ML-DSA, and
the trust store needs an ML-DSA root, or every peer is rejected. It also
covers the connections libraries make on their own, so it cannot be used
with `--auto-acme-cert`, whose CA presents a classical certificate, and an
OPA policy's `http.send` can only reach ML-DSA servers. Rejections appear in
the log as handshake errors that name the setting, not as `unauthorized`
access control errors.

To migrate one peer at a time, serve an ML-DSA certificate to peers that
support it and a classical one to the rest by listing both. See
[Multiple Certificates]({{< ref "formats.md#multiple-certificates" >}}).
Setting `tlsauth=pq` is the last step of such a migration, as the classical
certificate cannot be served once it is in place.

## Observing What Was Negotiated

Each `opening pipe` log line ends with the TLS version, the key exchange
group, and the key algorithm of the peer's certificate (`none` if it sent no
certificate):

```
opening pipe: tcp:10.0.0.5:51234 [CN=client] <-> tcp:127.0.0.1:8080 [no tls] [TLS 1.3, kex X25519MLKEM768, peer ML-DSA-65]
```

The `conn.key_exchange` and `conn.peer_key_algorithm`
[metrics]({{< ref "metrics.md#metric-names" >}}) count connections by the
same values. Use them to see how much traffic is already post-quantum before
you set either policy. In server mode, the
[PROXY protocol]({{< ref "proxy-protocol.md#ssl-sub-tlvs" >}}) header carries
the key exchange group and the algorithms of Ghostunnel's certificate.

## Support Matrix and Known Limitations

| Certificate source | ML-DSA support |
|--------------------|----------------|
| PEM `--cert`/`--key`, combined PEM `--keystore` | Yes |
| PKCS#12 and JCEKS `--keystore` | Yes |
| SPIFFE Workload API (`--use-workload-api`) | Yes, if the SPIFFE server issues ML-DSA SVIDs |
| HTTPS proxy client certificate (`--proxy-cert`/`--proxy-keystore`) | Yes |
| PKCS#11 (`--pkcs11-module`) | No. The signer only supports RSA and ECDSA keys. |
| Keychain (`--keychain-identity`) | Not yet. Depends on ML-DSA support in the macOS and Windows keychain APIs. ML-DSA identities are refused at startup. |
| ACME (`--auto-acme-cert`) | No. The ACME library only creates classical keys. |

Go's TLS stack does not support SLH-DSA or composite certificates. The
`GODEBUG` policies apply to the whole process: there is no way to require
post-quantum algorithms from the tunnel's peers while an HTTPS `--proxy`, the
`--metrics-url` receiver or an ACME CA still uses classical ones, and no way
to require them from the peer while serving a classical certificate of
Ghostunnel's own.

Peers that use OpenSSL do not send an ML-DSA certificate to Ghostunnel. Go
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
{{% /since %}}

[crypto-mldsa]: https://pkg.go.dev/crypto/mldsa
[crypto-mlkem]: https://pkg.go.dev/crypto/mlkem
[crypto-tls]: https://pkg.go.dev/crypto/tls
[curve-prefs]: https://pkg.go.dev/crypto/tls#Config.CurvePreferences
[cl-864567]: https://go.dev/cl/864567
[go-81199]: https://go.dev/issue/81199
[go-83640]: https://go.dev/issue/83640
[go-82536]: https://go.dev/issue/82536
[godebug]: https://go.dev/doc/godebug
[godebug-124]: https://go.dev/doc/godebug#go-124
[godebug-126]: https://go.dev/doc/godebug#go-126
[godebug-128]: https://go.dev/doc/godebug#go-128
[go127-mldsa]: https://go.dev/doc/go1.27#crypto_mldsa

---
title: Post-Quantum Cryptography
description: Post-quantum key exchange (ML-KEM) and certificates (ML-DSA), and the flags that require them.
weight: 15
---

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
| `--require-pq-auth` | {{% since "v1.13.0" %}}The peer's certificate chain must use ML-DSA throughout.{{% /since %}} |

## Post-Quantum Key Exchange

Ghostunnel uses the key exchange groups of Go's [`crypto/tls`][crypto-tls].
The hybrid ML-KEM (FIPS 203) groups `X25519MLKEM768`, `SecP256r1MLKEM768` and
`SecP384r1MLKEM1024` are enabled by default, so two peers that both support
ML-KEM use it without configuration. A hybrid combines ML-KEM with a classical
curve; an attacker has to break both, so Ghostunnel counts hybrids as
post-quantum. Go's [`CurvePreferences`][curve-prefs] documentation has the
current list of groups and the `GODEBUG` settings that turn them off.

{{% since "v1.13.0" %}}
`--require-pq-kex` removes the classical fallback. Ghostunnel then only offers
and accepts the three hybrids and pure `MLKEM1024` (which is not enabled
otherwise), and a peer that supports none of them fails the handshake. The
minimum TLS version becomes 1.3, as TLS 1.2 has no ML-KEM.

```bash
ghostunnel server --require-pq-kex ...
```

The flag applies to every TLS connection Ghostunnel accepts or makes: the
tunnel, the HTTPS `--proxy` connection, the `--metrics-url` receiver and the
status port. Monitoring clients then need ML-KEM support too (for example
OpenSSL 3.5 or Go 1.24, or later), and so do the ACME CA's validators with
`--auto-acme-cert`. Connections that libraries make on their own (the ACME
client, the SPIFFE Workload API, `http.send` in an OPA policy) are not
covered.
{{% /since %}}

## Post-Quantum Certificates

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

## Observing What Was Negotiated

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

## Support Matrix and Known Limitations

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

Peers that use OpenSSL do not send an ML-DSA certificate to Ghostunnel. Since
Go 1.27.4, Go leaves ML-DSA out of the `signature_algorithms_cert` extension
to avoid broken middleboxes ([Go issue 82536][go-82536]), and OpenSSL will not
send a certificate whose signature algorithm is missing from that extension.
The handshake fails, or an OpenSSL client connects without a certificate. The
other direction works: OpenSSL peers verify Ghostunnel's ML-DSA certificate.
Go peers, including other Ghostunnel instances, are not affected.
{{% /since %}}

[crypto-tls]: https://pkg.go.dev/crypto/tls
[curve-prefs]: https://pkg.go.dev/crypto/tls#Config.CurvePreferences
[go-82536]: https://go.dev/issue/82536
[go127-mldsa]: https://go.dev/doc/go1.27#crypto_mldsa

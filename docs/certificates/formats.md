---
title: Certificate Formats
description: Supported certificate and key formats, how to prepare them, and how Ghostunnel selects the right loader.
weight: 10
---

Ghostunnel supports several certificate and private key formats. The format
is auto-detected from the file extension or by inspecting the first few
bytes, so you don't need to specify it explicitly.

## Formats at a Glance

| Format | Extensions | Flag | Notes |
|--------|-----------|------|-------|
| PEM (separate files) | `.pem` or `.crt` | `--cert` + `--key` | Most common; leaf cert must be first in chain |
| PEM (combined) | `.pem` | `--keystore` | Single file with cert chain and private key |
| PKCS#12 | `.p12`, `.pfx` | `--keystore` | Binary bundle; optional `--storepass` for password |
| JCEKS | `.jceks` | `--keystore` | Java keystore; requires `--storepass`. Convert JKS keystores to PKCS#12 first |

These options are mutually exclusive with each other and with `--use-workload-api`,
`--keychain-identity`/`--keychain-issuer`, and `--auto-acme-cert`. The PKCS#11
flags take the certificate chain from `--cert` and the private key from the
module, so they cannot be combined with `--key` or `--keystore`.

## PEM Files (Separate Cert and Key)

Pass the certificate chain and private key as two separate PEM files:

```bash
ghostunnel server \
    --cert server-chain.pem \
    --key server-key.pem \
    --listen localhost:8443 \
    --target localhost:8080 \
    --cacert cacert.pem \
    --allow-cn client
```

**Order matters.** List your server's certificate first (the *leaf*), then
each intermediate CA in chain order, working up toward the root. Ghostunnel
sends the chain to clients in this exact order during the TLS handshake, so
the client can verify a path back to a root it already trusts. The root
itself is not included — the client must already have it.

```pem {file="server-chain.pem"}
# 1. Your server's certificate (the leaf / end-entity cert).
-----BEGIN CERTIFICATE-----
... your server's certificate ...
-----END CERTIFICATE-----

# 2. Intermediate CA that signed the leaf.
-----BEGIN CERTIFICATE-----
... intermediate CA certificate ...
-----END CERTIFICATE-----

# 3. (Optional) any further intermediates, each signed by the next one up.
```

The key file must contain a single PEM-encoded private key (RSA, ECDSA,
Ed25519{{% since "v1.12.0" %}} or ML-DSA{{% /since %}}).

{{% since "v1.12.0" %}}
### ML-DSA Keys

In builds with Go 1.27 or later, [ML-DSA (FIPS 204)](https://csrc.nist.gov/pubs/fips/204/final) keys and
certificates work in every file format: `--cert`/`--key`, combined PEM,
PKCS#12 and JCEKS. ML-DSA requires TLS 1.3.

An ML-DSA private key has three PKCS#8 encodings
([RFC 9881, Section 6](https://www.rfc-editor.org/rfc/rfc9881.html#section-6)):

| Encoding | Written by | PEM, JCEKS | PKCS#12 |
|----------|------------|------------|---------|
| seed-only | Go, OpenSSL with `ml-dsa.output_formats=seed-only` | Yes | Yes |
| seed and expanded key (`seed-priv`) | OpenSSL 3.5 (default) | {{% since "v1.12.1" %}}Yes since v1.12.1; before,{{% /since %}} No | Yes; the seed is used |
| expanded key only (`priv-only`) | OpenSSL without a retained seed | No | No |

A key from `openssl genpkey -algorithm ML-DSA-65` therefore works in a PKCS#12
keystore as is. To use it as a PEM file,{{% since "v1.12.1" %}}&#32;in releases before v1.12.1,{{% /since %}} write it in the seed-only encoding:

```bash
openssl pkey -provparam ml-dsa.output_formats=seed-only \
    -in server-key.pem -out server-key-seed.pem
```

See [Post-Quantum Cryptography]({{< ref "post-quantum.md" >}}) for the
settings that require post-quantum algorithms.
{{% /since %}}

{{% since "v1.12.1" %}}
Since v1.12.1, the seed-and-expanded-key encoding is accepted in PEM files and
JCEKS keystores as well, so a key from `openssl genpkey` works as is in every
format. Java's `keytool` (JDK 27) writes the seed-only encoding by default and
`seed-priv` with `-J-Djdk.mldsa.pkcs8.encoding=both`; both work. A key that
holds only the expanded key, as `keytool` writes in JDK 24 to 26 or with
`jdk.mldsa.pkcs8.encoding=expandedkey`, is rejected; create the key again.
Ready-made ML-DSA test files in all formats are in the repository under
[`tests/testdata/mldsa/`](https://github.com/ghostunnel/ghostunnel/tree/master/tests/testdata/mldsa).
{{% /since %}}

## PEM Keystore (Combined File)

A single PEM file containing both the certificate chain and private key can
be passed with `--keystore`. The private key can appear anywhere in the file,
but the leaf certificate must still come before any intermediates:

```bash
ghostunnel server \
    --keystore server-combined.pem \
    --listen localhost:8443 \
    --target localhost:8080 \
    --cacert cacert.pem \
    --allow-cn client
```

To create a combined PEM file:

```bash
cat server-cert.pem intermediate.pem server-key.pem > server-combined.pem
```

## PKCS#12

[PKCS#12](https://www.rfc-editor.org/rfc/rfc7292.html) (`.p12` / `.pfx`) bundles the certificate chain and private key into a
single password-protected binary file. This is also the format used when
importing into the macOS Keychain or Windows Certificate Store (see
[Keychain Support]({{< ref "keychain.md" >}})).

```bash
ghostunnel server \
    --keystore server.p12 \
    --storepass <password> \
    --listen localhost:8443 \
    --target localhost:8080 \
    --cacert cacert.pem \
    --allow-cn client
```

To create a PKCS#12 file from PEM files:

```bash
openssl pkcs12 -export \
    -in server-cert.pem \
    -inkey server-key.pem \
    -certfile intermediate.pem \
    -out server.p12 \
    -passout pass:<password>
```

See the [openssl-pkcs12][openssl-pkcs12] man page for all options.

{{% since "v1.12.0" %}}
PKCS#12 keystores may hold ML-DSA keys, in the seed-only encoding or in
OpenSSL's default `seed-priv` encoding (see [ML-DSA Keys](#ml-dsa-keys)). The
`openssl pkcs12 -export` command above works for ML-DSA keys with OpenSSL 3.5
or later.
{{% /since %}}

[openssl-pkcs12]: https://docs.openssl.org/master/man1/openssl-pkcs12/

## JCEKS

Ghostunnel can read Java keystores in JCEKS format:

```bash
ghostunnel server \
    --keystore server.jceks \
    --storepass <password> \
    --listen localhost:8443 \
    --target localhost:8080 \
    --cacert cacert.pem \
    --allow-cn client
```

JKS keystores have only limited support; convert them to PKCS#12 instead:

```bash
keytool -importkeystore \
    -srckeystore server.jks -srcstoretype JKS \
    -destkeystore server.p12 -deststoretype PKCS12
```

## CA Bundle

The `--cacert` flag accepts a PEM file containing one or more trusted CA
certificates. If omitted, Ghostunnel uses the system trust store.

To build a CA bundle from individual certificates:

```bash
cat root-ca.pem intermediate-ca.pem > cacert.pem
```

## Format Auto-Detection

Ghostunnel detects the format of `--keystore` first from the file extension
(`.pem`, `.crt`, `.p12`, `.pfx`, `.jceks`, `.jks`, and similar), and falls back
to inspecting the first few bytes when the extension is unrecognized.
Auto-detection covers PEM, JCEKS and PKCS#12. Files passed to `--cert`/`--key` skip
auto-detection and are always parsed as PEM.

## Common Operations

### Inspect a PEM Certificate

```bash
openssl x509 -in server-cert.pem -noout -text
```

### Inspect a PKCS#12 File

```bash
openssl pkcs12 -in server.p12 -info -nokeys
```

### Convert PKCS#12 to PEM

```bash
# Extract the leaf certificate
openssl pkcs12 -in server.p12 -clcerts -nokeys -out server-cert.pem

# Extract CA/intermediate certificates
openssl pkcs12 -in server.p12 -cacerts -nokeys -out ca-chain.pem

# Extract private key
openssl pkcs12 -in server.p12 -nocerts -nodes -out server-key.pem
```

### Verify a Certificate Chain

```bash
openssl verify -CAfile cacert.pem server-cert.pem
```

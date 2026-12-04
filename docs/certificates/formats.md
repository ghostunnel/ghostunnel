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
| PEM (separate files) | `.pem`, `.crt` + `.pem` | `--cert` + `--key` | Most common; leaf cert must be first in chain |
| PEM (combined) | `.pem` | `--keystore` | Single file with cert chain and private key |
| PKCS#12 | `.p12`, `.pfx` | `--keystore` | Binary bundle; optional `--storepass` for password |
| JCEKS | `.jceks` | `--keystore` | Java keystore (JCEKS; convert JKS to PKCS#12); requires `--storepass` |

These options are mutually exclusive with each other and with `--use-workload-api`,
`--keychain-identity`, and PKCS#11 flags.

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
Ed25519{{% since "v1.13.0" %}} or ML-DSA{{% /since %}}).

{{% since "v1.13.0" %}}
### ML-DSA Keys

Ghostunnel accepts ML-DSA (FIPS 204) keys and certificates in the PEM and
PKCS#12 formats: `--cert`/`--key`, combined PEM and PKCS#12 keystores. They need
TLS 1.3, which the Go TLS stack negotiates automatically with any peer that
supports ML-DSA signatures.

An ML-DSA private key has three PKCS#8 encodings: **seed-only** (the 32-byte
seed, from which the key is expanded), `seed-priv` (the seed and the expanded
key together, OpenSSL 3.5's default) and `priv` (the expanded key alone). Go's
`crypto/x509` reads only seed-only keys. In PEM files (`--key` and combined PEM
`--keystore`), Ghostunnel also accepts `seed-priv` and converts it to the seed,
after checking that the expanded key belongs to the same key pair, so a key
straight from OpenSSL works:

```bash
openssl genpkey -algorithm ML-DSA-65 -out server-key.pem
```

The `priv` encoding cannot be converted (the seed cannot be recovered from the
expanded key) and is rejected. Inside a PKCS#12 keystore the key must be
seed-only, see [PKCS#12](#pkcs12). To write a seed-only key with OpenSSL, ask
for it explicitly:

```bash
openssl genpkey -algorithm ML-DSA-65 \
    -provparam ml-dsa.output_formats=seed-only \
    -out server-key.pem
```

To convert an existing key, re-export it with the same provider parameter:

```bash
openssl pkey -in server-key.pem \
    -provparam ml-dsa.output_formats=seed-only \
    -out server-key-seed.pem
```

Certificates and CSRs for the key are created with the usual `openssl req` and
`openssl x509` commands; OpenSSL picks the ML-DSA signature algorithm from the
key. Ghostunnel's own test keys (`go tool mage test:keys`) include an ML-DSA-65
hierarchy under `test-keys/*-mldsa-*` for experimentation.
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

PKCS#12 (`.p12` / `.pfx`) bundles the certificate chain and private key into a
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

{{% since "v1.13.0" %}}
PKCS#12 keystores may hold ML-DSA keys, but only in the seed-only encoding
(see [ML-DSA Keys](#ml-dsa-keys)): the PKCS#12 library Ghostunnel uses decodes
keys with Go's `crypto/x509` before Ghostunnel sees them, so the conversion it
applies to PEM files is not possible here. `openssl pkcs12 -export` writes
ML-DSA keys in OpenSSL's default `seed-priv` encoding, so its output is
rejected. Use the PEM formats for ML-DSA keys from OpenSSL, or build the
keystore with a tool that writes seed-only keys (Go's `crypto/x509` and
`software.sslmate.com/src/go-pkcs12` do, which is how
`go tool mage test:keys` creates its ML-DSA keystores).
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

{{% since "v1.13.0" %}}
JCEKS keystores with post-quantum (ML-DSA) keys are not supported. Use PEM
files or a PKCS#12 keystore for ML-DSA identities.
{{% /since %}}

If you have a JKS keystore, support is limited. You can convert it to PKCS#12  like this:

```bash
keytool -importkeystore \
    -srckeystore server.jks -srcstoretype JKS \
    -destkeystore server.p12 -deststoretype PKCS12
```

{{% since "v1.13.0" %}}
## Multiple Certificates

The identity flags may be repeated to serve several certificates, in order of
preference: `--keystore` more than once, or `--cert`/`--key` more than once
(the n-th `--key` belongs to the n-th `--cert`, and the n-th `--storepass` to
the n-th `--keystore`, so trailing keystores without a password need no
`--storepass` at all). Ghostunnel offers each peer the first certificate the
peer can use, deciding per handshake from what the peer advertises, exactly as
Go's `crypto/tls` picks from a list of certificates:

* the peer's signature algorithms and TLS versions (an ML-DSA certificate
  needs a TLS 1.3 peer that lists an ML-DSA signature scheme);
* for a server certificate, also the client's cipher suites and curves, and
  the server name the client asked for (SNI): the certificate must be valid
  for that name, so an ML-DSA certificate whose SANs do not cover it is
  skipped even if the client supports ML-DSA;
* for a client certificate, also the CAs the server lists in its certificate
  request (`certificate_authorities`): one of them must have issued the
  certificate, so during a migration the server's trust bundle must contain
  the ML-DSA root for the ML-DSA client certificate to be chosen.

The intended use is a post-quantum migration: an ML-DSA certificate first, a
classical (ECDSA or RSA) one after it, so that peers that understand ML-DSA get
the post-quantum identity while older peers keep working. The same mechanism
also serves an ECDSA certificate ahead of an RSA one for very old TLS 1.2
clients.

```bash
ghostunnel server \
    --cert server-mldsa.pem --key server-mldsa-key.pem \
    --cert server-ecdsa.pem --key server-ecdsa-key.pem \
    --listen localhost:8443 \
    --target localhost:8080 \
    --cacert cacert.pem \
    --allow-cn client
```

All certificates share the one trust store from `--cacert`, are reloaded
together (see [Reloading]({{< ref "reloading.md" >}})) and are covered by the
Landlock sandbox. The selection works in client mode too, picking the client
certificate from the server's certificate request. Only file-based identities
can be listed: a PKCS#11 token or keychain identity is always a single
certificate, and `--use-workload-api` and `--auto-acme-cert` manage their own.

If a peer can use none of the certificates, the first is sent and the
handshake fails with the TLS stack's own diagnostic.
{{% /since %}}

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
to inspecting the first few bytes when the extension is unrecognized. This
supports PEM, JCEKS and PKCS#12 formats. Files passed to `--cert`/`--key` skip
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

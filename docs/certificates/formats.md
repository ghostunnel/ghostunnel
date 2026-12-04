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

Ghostunnel accepts ML-DSA (FIPS 204) keys and certificates in these formats:
`--cert`/`--key`, combined PEM, PKCS#12 and JCEKS keystores. ML-DSA needs
TLS 1.3. Go negotiates it automatically with any peer that supports ML-DSA
signatures.

An ML-DSA private key can be stored in three PKCS#8 encodings:

| Encoding | Content | Accepted |
|----------|---------|----------|
| seed-only | The 32-byte seed. The full key is computed from it. This is the default in Java's keytool. | Everywhere |
| `seed-priv` | The seed and the expanded key. This is the default in OpenSSL 3.5. | PEM files and JCEKS |
| `priv` | The expanded key alone. | No |

Go's `crypto/x509` only reads seed-only keys. In PEM files (`--key` and a
combined PEM `--keystore`) and in JCEKS keystores, Ghostunnel also accepts
`seed-priv`. It checks that
the expanded key matches the public key of the seed, then keeps only the seed. So a key created
by OpenSSL works as is:

```bash
openssl genpkey -algorithm ML-DSA-65 -out server-key.pem
```

The `priv` encoding is rejected, because the seed cannot be recovered from the
expanded key. Inside a PKCS#12 keystore, the key must be seed-only (see
[PKCS#12](#pkcs12)). To create a seed-only key with OpenSSL, ask for it:

```bash
openssl genpkey -algorithm ML-DSA-65 \
    -provparam ml-dsa.output_formats=seed-only \
    -out server-key.pem
```

To convert an existing key, export it again with the same option:

```bash
openssl pkey -in server-key.pem \
    -provparam ml-dsa.output_formats=seed-only \
    -out server-key-seed.pem
```

Create certificates and CSRs for the key with the usual `openssl req` and
`openssl x509` commands. OpenSSL picks the ML-DSA signature algorithm from the
key. For example, a self-signed certificate:

```bash
openssl req -new -x509 -key server-key.pem -subj "/CN=server" \
    -days 365 -out server-cert.pem
```

For testing, `go tool mage test:keys` creates an ML-DSA-65 root, server and
client in `test-keys/` (files named `*-mldsa-*`).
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
(see [ML-DSA Keys](#ml-dsa-keys)). The PKCS#12 library that Ghostunnel uses
decodes the key with Go's `crypto/x509` before Ghostunnel sees it. So the
conversion that works for PEM files is not possible here.

`openssl pkcs12 -export` writes ML-DSA keys in OpenSSL's default `seed-priv`
encoding, so its output is rejected. Use PEM files for ML-DSA keys from
OpenSSL. Or build the keystore with a tool that writes seed-only keys, such as
Go's `crypto/x509` with `software.sslmate.com/src/go-pkcs12`. This is how
`go tool mage test:keys` creates its ML-DSA keystores.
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
JCEKS keystores may hold ML-DSA keys. Java's keytool from JDK 27 creates them
directly:

```bash
keytool -genkeypair -alias server -keyalg ML-DSA-65 -dname CN=server \
    -validity 365 -storetype JCEKS -keystore server.jceks \
    -storepass <password> -keypass <password>
```

The key and store password must be the same, because `--storepass` is used
for both.

keytool writes the seed-only encoding by default. The Java system property
`jdk.mldsa.pkcs8.encoding` changes this. Ghostunnel accepts the values `seed`
and `both`. It rejects `expandedkey`, because that key has no seed. Ghostunnel
reports this at startup and asks you to create the key again with the seed.

keytool from JDK 24 to 26 can also create ML-DSA keys, but it stores only the
expanded key. Ghostunnel rejects those keys for the same reason. Create the
key again with a newer keytool, or use PEM files.
{{% /since %}}

If you have a JKS keystore, support is limited. You can convert it to PKCS#12  like this:

```bash
keytool -importkeystore \
    -srckeystore server.jks -srcstoretype JKS \
    -destkeystore server.p12 -deststoretype PKCS12
```

{{% since "v1.13.0" %}}
## Multiple Certificates

You can serve several certificates, in order of preference. Repeat
`--keystore`, or repeat `--cert` and `--key`. The flags are matched by
position:

* the first `--key` belongs to the first `--cert`, the second to the second,
  and so on;
* the first `--storepass` belongs to the first `--keystore`, and so on.
  Keystores at the end of the list that have no password need no
  `--storepass`.

For each handshake, Ghostunnel offers the first certificate the peer can use.
It decides from what the peer announces in the handshake, the same way Go's
`crypto/tls` picks from a list of certificates:

* **For all certificates:** the peer's signature algorithms and TLS versions.
  An ML-DSA certificate needs a TLS 1.3 peer that lists an ML-DSA signature
  scheme.
* **For a server certificate:** also the client's cipher suites and curves,
  and the server name the client asked for (SNI). The certificate must be valid
  for that name. An ML-DSA certificate whose SANs do not cover the name is
  skipped, even if the client supports ML-DSA.
* **For a client certificate:** also the CAs the server lists in its
  certificate request. One of them must have issued the certificate. So the
  server's trust bundle must contain the ML-DSA root, or the ML-DSA client
  certificate is not chosen.

The main use is a post-quantum migration. List an ML-DSA certificate first and
a classical one (ECDSA or RSA) after it. Peers that support ML-DSA get the
post-quantum certificate, and older peers keep working. The same works for an
ECDSA certificate with an RSA fallback for old TLS 1.2 clients.

```bash
ghostunnel server \
    --cert server-mldsa.pem --key server-mldsa-key.pem \
    --cert server-ecdsa.pem --key server-ecdsa-key.pem \
    --listen localhost:8443 \
    --target localhost:8080 \
    --cacert cacert.pem \
    --allow-cn client
```

With keystores, the second keystore here has no password:

```bash
ghostunnel server \
    --keystore server-mldsa.p12 --storepass secret \
    --keystore server-ecdsa.pem \
    ...
```

Other behavior:

* All certificates share the trust store from `--cacert`.
* They are reloaded together (see [Reloading]({{< ref "reloading.md" >}})) and
  are covered by the Landlock sandbox.
* Client mode works the same way. The client certificate is picked from the
  server's certificate request.
* Only file-based identities can be listed. A PKCS#11 token or a keychain
  identity is always a single certificate. `--use-workload-api` and
  `--auto-acme-cert` manage their own certificates.
* If the peer can use none of the certificates, Ghostunnel sends the first one.
  The handshake then fails with the TLS stack's own error message.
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

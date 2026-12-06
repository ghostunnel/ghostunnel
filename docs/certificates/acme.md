---
title: ACME Support
description: Automatically obtain and renew public TLS certificates via Let's Encrypt or other ACME certificate authorities.
weight: 20
aliases:
  - /docs/acme/
---

In server mode, Ghostunnel can automatically obtain and renew a public TLS
certificate via the [ACME][acme-rfc] protocol. This is powered by
[certmagic][certmagic], which handles certificate storage, renewal, and OCSP
stapling.

## Basic Usage

To enable ACME, use the `--auto-acme-cert` flag with the FQDN to obtain a
certificate for. You must also specify an email address with
`--auto-acme-email` (used by the CA for expiration and renewal notices)
and agree to the CA's Terms of Service with `--auto-acme-agree-to-tos`:

```bash
ghostunnel server \
    --auto-acme-cert=myservice.example.com \
    --auto-acme-email=admin@example.com \
    --auto-acme-agree-to-tos \
    --listen 0.0.0.0:443 \
    --target localhost:8080 \
    --allow-cn client
```

Ghostunnel defaults to using [Let's Encrypt][letsencrypt] as the ACME CA. You
can specify a different ACME CA URL using `--auto-acme-ca`. To test against a
non-production CA (e.g. Let's Encrypt's staging environment), use
`--auto-acme-testca=URL` with the staging CA's directory URL (e.g.
`--auto-acme-testca=https://acme-staging-v02.api.letsencrypt.org/directory`).
When set, the `--auto-acme-ca` flag is ignored.

## Requirements

ACME is only supported in server mode. Ghostunnel must either be listening on
a public interface on tcp/443, or have tcp/443 forwarded to it (e.g. via a
systemd socket or iptables). Public DNS records must exist for the FQDN that
resolve to the public listening interface IP.

Ghostunnel uses the [TLS-ALPN-01][tls-alpn-01] challenge type (HTTP-01 is
disabled), so port 443 must be reachable.

## Post-Quantum Certificates

As of December 2026, post-quantum (ML-DSA) certificates are not available
through ACME. Ghostunnel's ACME certificates use classical (ECDSA P-384) keys:
certmagic only generates classical keys, and Let's Encrypt and other public
CAs do not issue ML-DSA certificates yet. The key exchange is still post-quantum when the client
supports it. See
[Post-Quantum Cryptography]({{< ref "post-quantum.md" >}}).

This is expected to change. In June 2026 Let's Encrypt
[announced][le-pq-certs] that it plans to offer post-quantum authentication
through [Merkle Tree Certificates][mtc-draft] (MTCs), because a conventional
chain of ML-DSA signatures would push a TLS handshake past 10 kilobytes.
With MTCs, the CA signs a batch of
certificates with a single ML-DSA signature and browsers track the batch
signatures out of band, so a handshake carries one ML-DSA key, one signature
and a short inclusion proof. In December 2026, after the NSA's advisory,
Let's Encrypt [said][le-algorithms] it is aiming
to make MTCs generally available in early February 2027. It asked ACME
clients to add support for certificate profiles, ML-DSA and landmark-relative
certificates.
Ghostunnel will be able to obtain such certificates once Go's TLS stack and
certmagic support them; as of December 2026, neither does.

For classical keys, Let's Encrypt's December 2026 guidance recommends that
ACME clients request P-384 rather than P-256 for ECDSA certificates, and
RSA 3072 rather than RSA 2048. Ghostunnel requests P-384 keys since v1.12.0;
see [Certificate Storage and Renewal](#certificate-storage-and-renewal).

## Certificate Storage and Renewal

Certmagic stores certificates and account keys on disk. The default location
depends on your OS:

| OS | Default path |
|----|-------------|
| Linux / macOS | `~/.local/share/certmagic` (or `$XDG_DATA_HOME/certmagic`) |
| Windows | `%USERPROFILE%\.local\share\certmagic` |

Certmagic automatically renews certificates before they expire, so no manual
intervention or `--timed-reload` is needed for ACME certificates.

If a valid certificate already exists locally, Ghostunnel loads it from cache
on startup without contacting the CA.

{{% since "v1.12.0" %}}
Certificate keys are ECDSA P-384, as Let's Encrypt
[recommends](https://letsencrypt.org/2026/12/03/crypto-algorithms) for ACME
clients. Earlier versions used P-256. A
new key is generated at each renewal, so an existing P-256 certificate is
replaced by a P-384 one the next time it renews. The key of the ACME account
itself stays P-256; it only signs requests to the CA and is not used in TLS
handshakes.
{{% /since %}}

## Renewal Under mTLS

Renewal works even when client certificate authentication is enabled with
flags like `--allow-cn`, `--allow-ou`, or `--allow-dns`. To check that
you control the domain, the ACME CA opens a TLS connection to port 443 that
advertises the `acme-tls/1` ALPN protocol and presents no client cert.
Ghostunnel lets that one handshake complete without requiring a client cert.
Every other connection still needs a valid client cert as configured.

Several rules keep this exemption from turning into a way around mTLS:

- The ClientHello must offer exactly `["acme-tls/1"]` as its ALPN list. A
  client that offers `acme-tls/1` alongside another protocol such as `h2`
  is treated as a normal client and must present a valid client cert.
- The ClientHello must include a (non-empty) SNI server name, since the
  TLS-ALPN-01 challenge certificate is selected by SNI. A client offering
  `acme-tls/1` without SNI is treated as a normal client.
- The relaxed handshake pins ALPN to `acme-tls/1` and cannot fall back to a
  different protocol. TLS session resumption is also disabled for the relaxed
  handshake, so a ticket issued during a renewal probe cannot be reused later
  by a real client to skip mTLS.
- After the handshake finishes, Ghostunnel checks which ALPN was
  negotiated. Any connection on `acme-tls/1` is closed without dialing the
  backend. The validator only reads the challenge certificate from the
  handshake and never sends application data.

There are no flags to configure this. It is always on when ACME is enabled.

## Revoking or Force-Renewing

Certmagic handles renewal automatically, but if you need to force a renewal
(e.g. after a key compromise), delete the certificate and key files from the
certmagic storage directory and restart Ghostunnel. It will obtain a fresh
certificate on startup.

To revoke a certificate with Let's Encrypt directly, use the
[certbot revoke][certbot-revoke] command or the ACME revocation endpoint
described in [RFC 8555 Section 7.6][acme-revoke].

[certbot-revoke]: https://eff-certbot.readthedocs.io/en/latest/using.html#revoking-certificates
[acme-revoke]: https://datatracker.ietf.org/doc/html/rfc8555#section-7.6

## Startup Retry Behavior

On startup, Ghostunnel attempts to obtain the initial certificate up to 5
times with exponential backoff (starting at 5 seconds, capped at 2 minutes).
If all attempts fail, Ghostunnel exits with an error.

[acme-rfc]: https://datatracker.ietf.org/doc/html/rfc8555
[le-algorithms]: https://letsencrypt.org/2026/12/03/crypto-algorithms
[le-pq-certs]: https://letsencrypt.org/2026/06/03/pq-certs
[letsencrypt]: https://letsencrypt.org/
[mtc-draft]: https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/
[tls-alpn-01]: https://datatracker.ietf.org/doc/html/rfc8737
[certmagic]: https://pkg.go.dev/github.com/caddyserver/certmagic

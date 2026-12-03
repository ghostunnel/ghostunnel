---
title: Post-Quantum Migration
description: Step-by-step walkthrough from observing current traffic to a deployment that requires post-quantum key exchange and ML-DSA authentication at both ends.
weight: 15
since: v1.13.0
---

This page walks through moving a Ghostunnel deployment to post-quantum
cryptography, in the order that keeps everything working at each step. It
assumes you have read the
[Post-Quantum Cryptography]({{< ref "general.md#post-quantum-cryptography" >}})
section, which explains the two halves of the problem (key exchange and
authentication) and the flags that control them.

A Ghostunnel deployment is post-quantum ready when, on every connection:

1. the key exchange is ML-KEM (hybrid or pure), so recorded traffic cannot be
   decrypted later;
2. both peers authenticate with ML-DSA certificates, so neither can be
   impersonated by an attacker with a quantum computer; and
3. both ends *require* 1 and 2, so a misconfigured or downgraded peer is
   refused rather than silently connecting with classical cryptography.

## Prerequisites

* **A Ghostunnel built with Go 1.27 or later.** `ghostunnel --version` prints
  the Go version the binary was built with. Earlier builds negotiate hybrid
  ML-KEM but cannot load or verify ML-DSA certificates.
* **Peers that speak TLS 1.3 with ML-KEM.** For a Ghostunnel-to-Ghostunnel
  tunnel that is any release since v1.11.0. For other software: OpenSSL 3.5+,
  Go 1.24+, BoringSSL, and current browsers and curl. A TLS 1.2-only peer can
  do neither post-quantum key exchange nor ML-DSA.
* **A PKI that can issue ML-DSA certificates.** OpenSSL 3.5+ can act as a
  small CA; see [Issuing ML-DSA Certificates](#step-3-issue-ml-dsa-certificates)
  below. Public ACME CAs do not issue ML-DSA certificates yet.
* **File-based identities.** Only PEM and PKCS#12 identities (`--cert`/`--key`
  or `--keystore`) can be ML-DSA. The table below shows what each certificate
  source can and cannot do.

| Certificate source | Own identity can be ML-DSA | `--require-pq-auth` (checks the peer) | `--require-pq-kex` |
|--------------------|----------------------------|---------------------------------------|--------------------|
| PEM, PKCS#12 (`--cert`/`--key`, `--keystore`) | Yes | Yes | Yes |
| JCEKS (`--keystore`) | Untested; convert to PKCS#12 | Yes | Yes |
| [PKCS#11]({{< ref "hsm-pkcs11.md" >}}) | No (RSA and ECDSA only) | Yes | Yes |
| [Keychain]({{< ref "keychain.md" >}}) | No (RSA and ECDSA only) | Yes | Yes |
| [SPIFFE Workload API]({{< ref "spiffe-workload-api.md" >}}) | No (SVIDs are RSA, ECDSA or Ed25519) | Yes | Yes |
| [ACME]({{< ref "acme.md" >}}) | No (issued certificates are classical) | Yes | Yes, if the CA's validators support ML-KEM |

With a source that cannot be ML-DSA, steps 1 and 2 below still apply and
give you post-quantum key exchange plus post-quantum authentication *of the
peer*. Ghostunnel logs a `note:` at startup when `--require-pq-auth` is set
and its own identity is classical, as a reminder that a peer with the same
flag will refuse it.

## Step 1: Observe What Is Negotiated Today

Nothing to configure. Since v1.11.0 Ghostunnel negotiates X25519MLKEM768 with
any peer that supports it, and since v1.13.0 every `opening pipe` log line
ends with what was negotiated:

```
opening pipe: tcp:10.0.0.5:52144 [CN=frontend,OU=frontend] <-> tcp:127.0.0.1:8080 [no tls] [TLS 1.3, key exchange X25519MLKEM768, peer key ECDSA]
```

The same information is counted in the `conn.key_exchange` and
`conn.peer_key_algorithm` metrics (see [Metrics]({{< ref "metrics.md#metric-names" >}})).
With Prometheus on the status port:

```promql
# share of connections that negotiated a post-quantum key exchange
sum(rate(ghostunnel_conn_key_exchange{group=~".*MLKEM.*"}[1h]))
  / sum(rate(ghostunnel_conn_key_exchange[1h]))

# peers still presenting classical certificates
sum by (algorithm) (rate(ghostunnel_conn_peer_key_algorithm{algorithm!="ML-DSA"}[1h]))
```

In server mode with `--proxy-protocol-mode=tls` or `tls-full`, the backend
also sees the cipher suite and key exchange group in the PROXY protocol header
(see [PROXY Protocol]({{< ref "proxy-protocol.md#ssl-sub-tlvs" >}})).

Any connection that shows a classical group (`X25519`, `CurveP256`, or `none`
for TLS 1.2 RSA key exchange) comes from a peer that step 2 will lock out.
Find and upgrade those peers first.

## Step 2: Require Post-Quantum Key Exchange

Once the metrics show only ML-KEM groups, add `--require-pq-kex` on both the
server and the client:

```bash
ghostunnel server \
    --listen 0.0.0.0:8443 \
    --target localhost:8080 \
    --keystore server.p12 \
    --cacert cacert.pem \
    --allow-ou frontend \
    --require-pq-kex

ghostunnel client \
    --listen localhost:8080 \
    --target server.example.com:8443 \
    --keystore client.p12 \
    --cacert cacert.pem \
    --require-pq-kex
```

This removes the classical fallback: only the ML-KEM hybrids and pure
`MLKEM1024` are offered or accepted, and the minimum TLS version becomes 1.3.
A peer that offers no ML-KEM group is refused with
`error on TLS handshake: ... no key exchanges supported by both client and server`
in the log.

The requirement applies to every TLS connection the process makes or accepts,
not only the tunnel. Check these before turning it on:

* **The status port (`--status`)** now needs monitoring clients with ML-KEM
  support: Prometheus built with Go 1.24+, curl with OpenSSL 3.5+. Older
  scrapers will fail.
* **An HTTPS `--proxy`** and a **`--metrics-url` receiver** must support
  ML-KEM.
* **ACME** validators must support ML-KEM, since the TLS-ALPN-01 challenge is
  answered on the same listener. Ghostunnel warns at startup about this
  combination.

Rollback is removing the flag; no certificates or peers change in this step.

## Step 3: Issue ML-DSA Certificates

Authentication moves next. Each party needs an ML-DSA certificate, and the
trust bundles need the ML-DSA root. OpenSSL 3.5 or later can do all of this.
The private keys must be in the *seed-only* PKCS#8 encoding, which is not
OpenSSL's default; see
[ML-DSA Keys]({{< ref "formats.md#ml-dsa-keys" >}}) for the details.

A minimal ML-DSA-65 root CA:

```bash
openssl genpkey -algorithm ML-DSA-65 \
    -provparam ml-dsa.output_formats=seed-only \
    -out root-mldsa-key.pem
openssl req -x509 -new -key root-mldsa-key.pem \
    -subj "/CN=Example Post-Quantum Root" -days 3650 \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out root-mldsa.pem
```

A server certificate (repeat with `clientAuth` and the client's name for the
client):

```bash
openssl genpkey -algorithm ML-DSA-65 \
    -provparam ml-dsa.output_formats=seed-only \
    -out server-mldsa-key.pem
openssl req -new -key server-mldsa-key.pem \
    -subj "/CN=server.example.com/OU=backend" \
    -out server-mldsa.csr
cat > server-ext.cnf <<'EOF'
subjectAltName = DNS:server.example.com
extendedKeyUsage = serverAuth
keyUsage = critical,digitalSignature
EOF
openssl x509 -req -in server-mldsa.csr \
    -CA root-mldsa.pem -CAkey root-mldsa-key.pem -CAcreateserial \
    -days 365 -extfile server-ext.cnf \
    -out server-mldsa.pem
```

OpenSSL picks the ML-DSA signature algorithm from the key, so the whole chain
is ML-DSA. Check with:

```bash
openssl x509 -in server-mldsa.pem -noout -text | grep -E "Public Key Algorithm|Signature Algorithm"
```

Both lines must say `ML-DSA-65` (or another ML-DSA parameter set).

### Serve Both Certificates

Add the ML-DSA root to the trust bundle alongside the classical root, and
list the ML-DSA identity *first* with the classical one as fallback. Peers
that support ML-DSA get the post-quantum certificate; the rest keep working.
See [Multiple Certificates]({{< ref "formats.md#multiple-certificates" >}})
for how the choice is made.

```bash
cat root-mldsa.pem root-classical.pem > cacert.pem

ghostunnel server \
    --listen 0.0.0.0:8443 \
    --target localhost:8080 \
    --cert server-mldsa.pem --key server-mldsa-key.pem \
    --cert server-ecdsa.pem --key server-ecdsa-key.pem \
    --cacert cacert.pem \
    --allow-ou frontend \
    --require-pq-kex

ghostunnel client \
    --listen localhost:8080 \
    --target server.example.com:8443 \
    --cert client-mldsa.pem --key client-mldsa-key.pem \
    --cert client-ecdsa.pem --key client-ecdsa-key.pem \
    --cacert cacert.pem \
    --require-pq-kex
```

Two details matter for the client certificate. The server picks which CAs it
advertises in its certificate request from its `--cacert` bundle, and the
client only offers an ML-DSA certificate if one of those CAs issued it, so
the server's bundle must contain the ML-DSA root *before* clients start
presenting ML-DSA certificates. And an ML-DSA certificate needs a TLS 1.3 peer
that lists an ML-DSA signature scheme, which step 2 already guarantees.

Watch `conn.peer_key_algorithm`: as peers are redeployed, `ECDSA` and `RSA`
should drain to zero and `ML-DSA` should take over. A peer that keeps showing
a classical key either has not been redeployed or is not offering the ML-DSA
certificate; its own `opening pipe` line shows which certificate it received
from the other side.

## Step 4: Require Post-Quantum Authentication

When every peer presents ML-DSA, add `--require-pq-auth` on both sides. A
peer whose chain contains any classical key or signature is now rejected with
`unauthorized: ... a post-quantum (ML-DSA) key is required`, even if its
certificate is valid and matches an `--allow-*` or `--verify-*` rule.

```bash
ghostunnel server \
    --listen 0.0.0.0:8443 \
    --target localhost:8080 \
    --cert server-mldsa.pem --key server-mldsa-key.pem \
    --cert server-ecdsa.pem --key server-ecdsa-key.pem \
    --cacert cacert.pem \
    --allow-ou frontend \
    --require-pq-kex \
    --require-pq-auth
```

The classical root can stay in `--cacert` for as long as other software
needs the bundle; the flag makes sure no certificate under it is accepted. The
flag does not check Ghostunnel's own certificate, so a classical fallback
identity can stay listed too while any peers are still being upgraded. If
`--require-pq-auth` is set and *none* of the configured identities is
ML-DSA, Ghostunnel logs a `note:` at startup: a peer with the same flag will
refuse this instance.

## Step 5: Remove the Classical Fallback

Once both ends require post-quantum authentication, the classical identities
and the classical root are dead weight. Drop them so that a configuration
error cannot bring them back:

```bash
ghostunnel server \
    --listen 0.0.0.0:8443 \
    --target localhost:8080 \
    --cert server-mldsa.pem --key server-mldsa-key.pem \
    --cacert root-mldsa.pem \
    --allow-ou frontend \
    --require-pq-kex \
    --require-pq-auth \
    --status localhost:9443

ghostunnel client \
    --listen localhost:8080 \
    --target server.example.com:8443 \
    --cert client-mldsa.pem --key client-mldsa-key.pem \
    --cacert root-mldsa.pem \
    --require-pq-kex \
    --require-pq-auth \
    --status localhost:9444
```

This is the post-quantum ready configuration. Every `opening pipe` line on
both sides now reads
`[TLS 1.3, key exchange X25519MLKEM768, peer key ML-DSA]` (or another ML-KEM
group), and `conn.peer_key_algorithm` has a single label value. Certificates
and bundles reload as before (see [Reloading]({{< ref "reloading.md" >}})),
so rotating an ML-DSA certificate needs no restart.

## Checklist

* [ ] `ghostunnel --version` shows Go 1.27 or later on every host.
* [ ] `conn.key_exchange` shows only ML-KEM groups, then `--require-pq-kex` on both ends.
* [ ] Status port scrapers, HTTPS proxy and metrics receiver support ML-KEM.
* [ ] ML-DSA root in every `--cacert` bundle before any ML-DSA leaf is deployed.
* [ ] ML-DSA keys in seed-only PKCS#8 encoding.
* [ ] ML-DSA identity listed first, classical second, on both ends.
* [ ] `conn.peer_key_algorithm` shows only `ML-DSA`, then `--require-pq-auth` on both ends.
* [ ] No `note: --require-pq-auth is set, but none of the configured certificates ...` at startup.
* [ ] Classical identities and root removed.

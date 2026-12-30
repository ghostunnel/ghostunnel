---
title: Docker Images
description: Available Docker image variants and tags for running Ghostunnel in containers.
weight: 10
aliases:
  - /docs/docker/
---

Ghostunnel images are published to [Docker Hub][hub] with each release. Use
the Distroless image unless you need a shell or PKCS#11:

```bash
# Latest release
docker pull ghostunnel/ghostunnel:latest-distroless

# Pinned to a release
docker pull ghostunnel/ghostunnel:v1.x.x-distroless
```

The Distroless image is built on `gcr.io/distroless/base-nossl:nonroot`. It
holds the Ghostunnel binary and the libraries it needs, nothing else: there
is no shell and no package manager, and the process runs as a non-root user.
This keeps the image small and its attack surface minimal. It does not
support PKCS#11, which needs a shared library loaded at runtime.

Alpine and Debian images are published as well, with the `-alpine` and
`-debian` suffixes in place of `-distroless`. They include a shell, which is
useful for debugging inside the container, and they support PKCS#11. The
tags without a suffix, `ghostunnel/ghostunnel:latest` and
`ghostunnel/ghostunnel:v1.x.x`, point to the Alpine image.

{{% since "v1.11.4" %}}
Each published image carries an SBOM attestation. The
[Software Bill of Materials](../../security/sbom/) page explains how to
retrieve it.
{{% /since %}}

## Running in Docker

Mount the certificate files into the container and pass flags as usual:

```bash
docker run --rm \
    -v /path/to/certs:/certs:ro \
    -p 8443:8443 \
    ghostunnel/ghostunnel:latest-distroless \
    server \
    --listen 0.0.0.0:8443 \
    --target host.docker.internal:8080 \
    --unsafe-target \
    --cert /certs/server-cert.pem \
    --key /certs/server-key.pem \
    --cacert /certs/cacert.pem \
    --allow-cn client
```

Listening on `0.0.0.0` binds all interfaces inside the container, so the
published port reaches the tunnel. `host.docker.internal` resolves to the
Docker host, which is how the tunnel reaches a backend running there. It is
not a localhost address, so `--unsafe-target` is required.

## Building Images from Source

```bash
go tool mage docker:build
```

[hub]: https://hub.docker.com/r/ghostunnel/ghostunnel

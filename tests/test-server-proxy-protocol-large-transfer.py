#!/usr/bin/env python3

"""
Verifies byte-perfect integrity of a large transfer through ghostunnel with
--proxy-protocol-mode=tls-full: the backend must receive exactly one PROXY
protocol v2 header (the largest variant, carrying the client certificate)
followed by the application stream, with no header bytes leaking into or
displacing payload bytes.

The client streams a large payload to a backend that strips the header and
echoes the rest, reads back the echo, and half-closes after the last byte;
every echoed byte must arrive, followed by EOF.
"""

import hashlib
import os
import struct
import time

from common import BULK_RECV_CHUNK, BULK_TIMEOUT, LISTEN_PORT, STATUS_PORT, \
    BackendServer, TcpClient, TlsClient, create_default_certs, duplex_pump, \
    print_ok, recv_exact, start_ghostunnel_server, terminate, wait_for_metric

PAYLOAD_SIZE = 32 * 1024 * 1024
PP2_SIGNATURE = b'\r\n\r\n\x00\r\nQUIT\n'


def proxy_echo_handler(conn):
    """Strip the PROXY protocol v2 header, then echo until EOF."""
    header = recv_exact(conn, 16)
    if header[:12] != PP2_SIGNATURE:
        raise Exception("invalid PROXY protocol v2 signature: {0}".format(
            header[:12].hex()))
    recv_exact(conn, struct.unpack('!H', header[14:16])[0])
    BackendServer.echo_handler(conn)


ghostunnel = None
backend = None
root = None
try:
    root = create_default_certs()
    backend = BackendServer(
        handler=proxy_echo_handler, conn_timeout=BULK_TIMEOUT).start()
    # --close-timeout is an idle timeout after a half-close; give it headroom
    # so a stall under parallel CI load doesn't cut the stream off.
    ghostunnel = start_ghostunnel_server(extra_args=[
        '--proxy-protocol-mode=tls-full', '--close-timeout=10s'])
    TcpClient(STATUS_PORT).connect(20)

    payload = os.urandom(PAYLOAD_SIZE)
    client = TlsClient('client', 'root', LISTEN_PORT)
    client.connect(20)
    sock = client.get_socket()
    start = time.monotonic()
    count, received_hash = duplex_pump(
        sock, payload, recv_limit=PAYLOAD_SIZE, half_close_after_send=True)
    elapsed = time.monotonic() - start
    if count != PAYLOAD_SIZE:
        raise Exception("expected {0} bytes, received {1}".format(
            PAYLOAD_SIZE, count))
    if received_hash != hashlib.sha256(payload).hexdigest():
        raise Exception("sha256 mismatch (payload corrupted)")
    print_ok("{0} MiB intact after PROXY header in {1:.1f}s".format(
        PAYLOAD_SIZE >> 20, elapsed))
    if sock.recv(BULK_RECV_CHUNK) != b'':
        raise Exception("expected EOF after half-closed echo stream")
    print_ok("EOF forwarded")
    client.cleanup()

    wait_for_metric('ghostunnel.conn.open', lambda v: v == 0)
    if backend.handler_errors:
        raise Exception("backend handler errors: {0}".format(
            backend.handler_errors))
    if backend.accepted != 1:
        raise Exception("expected 1 accepted connection, got {0}".format(
            backend.accepted))

    print_ok("OK")
finally:
    terminate(ghostunnel)
    if backend:
        backend.stop()
    if root:
        root.cleanup()

#!/usr/bin/env python3

"""
Verifies that many simultaneous bulk transfers through one ghostunnel server
stay byte-perfect and isolated from each other, exercising the copy loops
and the shared buffer pool in proxy/proxy.go under contention.

Each connection streams its own random payload to an echo backend in
randomly sized writes (varying TLS record and read boundaries), reads back
the echo, and half-closes after the last byte. Every connection must get
back exactly its own payload: a buffer reused or shared across connections
would show up as a hash mismatch.
"""

import hashlib
import os
import random
from concurrent.futures import ThreadPoolExecutor

from common import BULK_SEND_CHUNK, BULK_TIMEOUT, LISTEN_PORT, STATUS_PORT, \
    BackendServer, TcpClient, TlsClient, create_default_certs, duplex_pump, \
    print_ok, start_ghostunnel_server, terminate, wait_for_metric

NUM_CONNS = 16
PAYLOAD_SIZE = 8 * 1024 * 1024


def transfer(n, payload):
    rng = random.Random(n)
    chunk_sizes = iter(lambda: rng.randint(1, BULK_SEND_CHUNK), None)
    client = TlsClient('client', 'root', LISTEN_PORT)
    client.connect(20)
    try:
        sock = client.get_socket()
        count, received_hash = duplex_pump(
            sock, payload, chunk_sizes=chunk_sizes, recv_limit=PAYLOAD_SIZE,
            half_close_after_send=True)
        if count != PAYLOAD_SIZE:
            raise Exception("conn {0}: expected {1} bytes, received {2}".format(
                n, PAYLOAD_SIZE, count))
        if received_hash != hashlib.sha256(payload).hexdigest():
            raise Exception("conn {0}: sha256 mismatch (payload corrupted)".format(n))
        if sock.recv(1) != b'':
            raise Exception("conn {0}: expected EOF after echo stream".format(n))
    finally:
        client.cleanup()


ghostunnel = None
backend = None
root = None
try:
    root = create_default_certs()
    backend = BackendServer(conn_timeout=BULK_TIMEOUT).start()
    # --close-timeout is an idle timeout after a half-close; give it headroom
    # so a stall under parallel CI load doesn't cut a stream off.
    ghostunnel = start_ghostunnel_server(extra_args=['--close-timeout=10s'])
    TcpClient(STATUS_PORT).connect(20)

    payloads = [os.urandom(PAYLOAD_SIZE) for _ in range(NUM_CONNS)]
    with ThreadPoolExecutor(max_workers=NUM_CONNS) as pool:
        list(pool.map(transfer, range(NUM_CONNS), payloads))
    print_ok("{0} parallel transfers of {1} MiB each intact".format(
        NUM_CONNS, PAYLOAD_SIZE >> 20))

    wait_for_metric('ghostunnel.conn.open', lambda v: v == 0)
    print_ok("conn.open back to 0")

    if backend.handler_errors:
        raise Exception("backend handler errors: {0}".format(
            backend.handler_errors))
    if backend.accepted != NUM_CONNS:
        raise Exception("expected {0} accepted connections, got {1}".format(
            NUM_CONNS, backend.accepted))

    print_ok("OK")
finally:
    terminate(ghostunnel)
    if backend:
        backend.stop()
    if root:
        root.cleanup()

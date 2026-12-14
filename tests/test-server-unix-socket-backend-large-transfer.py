#!/usr/bin/env python3

"""
Verifies byte-perfect integrity of large transfers through ghostunnel to a
unix socket backend, which uses a different connection type in the proxy
than TCP backends.

Direction 1: the client streams a large payload to an echo backend while
reading back the echo, and half-closes its write side right after the last
byte; every echoed byte must still arrive, followed by EOF. Direction 2: the
backend pushes a large payload and half-closes; the client must receive all
of it, followed by EOF.
"""

import hashlib
import itertools
import os
import socket
import time

from common import BULK_RECV_CHUNK, BULK_SEND_CHUNK, BULK_TIMEOUT, \
    LISTEN_PORT, LOCALHOST, STATUS_PORT, BackendServer, TcpClient, TlsClient, \
    create_default_certs, duplex_pump, print_ok, require_platform, \
    run_ghostunnel, temp_socket_path, terminate, wait_for_metric

require_platform('Darwin', 'Linux', 'BSD')

PAYLOAD_SIZE = 32 * 1024 * 1024


def check_transfer(name, count, received_hash, expected_hash, elapsed):
    if count != PAYLOAD_SIZE:
        raise Exception("{0}: expected {1} bytes, received {2}".format(
            name, PAYLOAD_SIZE, count))
    if received_hash != expected_hash:
        raise Exception("{0}: sha256 mismatch (payload corrupted)".format(name))
    print_ok("{0}: {1} MiB intact in {2:.1f}s".format(
        name, PAYLOAD_SIZE >> 20, elapsed))


ghostunnel = None
backend = None
root = None
try:
    root = create_default_certs()

    payload = os.urandom(PAYLOAD_SIZE)
    expected_hash = hashlib.sha256(payload).hexdigest()

    # First backend connection echoes; the second pushes the payload,
    # half-closes, then drains until the client closes.
    def push_handler(conn):
        view = memoryview(payload)
        for i in range(0, PAYLOAD_SIZE, BULK_SEND_CHUNK):
            conn.sendall(view[i:i + BULK_SEND_CHUNK])
        conn.shutdown(socket.SHUT_WR)
        try:
            while conn.recv(BULK_RECV_CHUNK):
                pass
        except OSError:
            pass  # client may reset instead of closing cleanly; drain is best-effort

    conn_counter = itertools.count()

    def dispatch_handler(conn):
        if next(conn_counter) == 0:
            BackendServer.echo_handler(conn)
        else:
            push_handler(conn)

    socket_path = temp_socket_path()
    backend = BackendServer(handler=dispatch_handler, conn_timeout=BULK_TIMEOUT,
                            unix_path=socket_path).start()
    # --close-timeout is an idle timeout after a half-close; give it headroom
    # so a stall under parallel CI load doesn't cut the stream off.
    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target=unix:{0}'.format(socket_path),
                                 '--keystore=server.p12',
                                 '--cacert=root.crt',
                                 '--allow-ou=client',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT),
                                 '--close-timeout=10s'])
    TcpClient(STATUS_PORT).connect(20)

    ############ Direction 1: client -> echo backend -> client ############

    client = TlsClient('client', 'root', LISTEN_PORT)
    client.connect(20)
    sock = client.get_socket()
    start = time.monotonic()
    count, received_hash = duplex_pump(
        sock, payload, recv_limit=PAYLOAD_SIZE, half_close_after_send=True)
    check_transfer("client->echo->client (half-closed mid-flight)", count,
                   received_hash, expected_hash, time.monotonic() - start)
    if sock.recv(BULK_RECV_CHUNK) != b'':
        raise Exception("expected EOF after half-closed echo stream")
    print_ok("in-flight echo drained after half-close, EOF forwarded")
    client.cleanup()

    ############ Direction 2: backend push -> client ############

    client = TlsClient('client', 'root', LISTEN_PORT)
    client.connect(20)
    start = time.monotonic()
    count, received_hash = duplex_pump(client.get_socket())
    check_transfer("backend push->client", count, received_hash,
                   expected_hash, time.monotonic() - start)
    client.cleanup()

    ############ Final checks ############

    wait_for_metric('ghostunnel.conn.open', lambda v: v == 0)
    print_ok("conn.open back to 0")

    if backend.handler_errors:
        raise Exception("backend handler errors: {0}".format(
            backend.handler_errors))
    if backend.accepted != 2:
        raise Exception("expected 2 accepted connections, got {0}".format(
            backend.accepted))

    print_ok("OK")
finally:
    terminate(ghostunnel)
    if backend:
        backend.stop()
    if root:
        root.cleanup()

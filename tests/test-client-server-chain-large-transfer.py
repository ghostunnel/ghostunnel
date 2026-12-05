#!/usr/bin/env python3

"""
Verifies byte-perfect integrity of large transfers through a ghostunnel
client chained to a ghostunnel server, the way the two modes are deployed
together, so bulk data crosses the client-mode and server-mode proxy paths
and a TLS hop between them:

  plain TCP client -> ghostunnel client -> TLS -> ghostunnel server -> backend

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

from common import BULK_RECV_CHUNK, BULK_SEND_CHUNK, BULK_TIMEOUT, LISTEN_PORT, \
    LOCALHOST, STATUS_PORT, TIMEOUT, BackendServer, TcpClient, \
    create_default_certs, duplex_pump, get_free_port, print_ok, \
    start_ghostunnel_server, run_ghostunnel, terminate, wait_for_metric

PAYLOAD_SIZE = 64 * 1024 * 1024

# The ghostunnel server uses the standard LISTEN_PORT/TARGET_PORT/STATUS_PORT;
# the ghostunnel client in front of it needs its own listen and status ports.
CLIENT_LISTEN_PORT = get_free_port()
CLIENT_STATUS_PORT = get_free_port()


def check_transfer(name, count, received_hash, expected_hash, elapsed):
    if count != PAYLOAD_SIZE:
        raise Exception("{0}: expected {1} bytes, received {2}".format(
            name, PAYLOAD_SIZE, count))
    if received_hash != expected_hash:
        raise Exception("{0}: sha256 mismatch (payload corrupted)".format(name))
    print_ok("{0}: {1} MiB intact in {2:.1f}s ({3:.1f} MiB/s)".format(
        name, PAYLOAD_SIZE >> 20, elapsed, (PAYLOAD_SIZE >> 20) / elapsed))


def connect_client():
    sock = socket.create_connection((LOCALHOST, CLIENT_LISTEN_PORT), timeout=TIMEOUT)
    sock.settimeout(BULK_TIMEOUT)
    return sock


gt_server = None
gt_client = None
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

    backend = BackendServer(
        handler=dispatch_handler, conn_timeout=BULK_TIMEOUT).start()

    # After a half-close, --close-timeout is an idle timeout on the surviving
    # direction; give it headroom so a stall under parallel CI load doesn't
    # cut the stream off.
    gt_server = start_ghostunnel_server(extra_args=['--close-timeout=10s'])
    gt_client = run_ghostunnel(['client',
                                '--listen={0}:{1}'.format(LOCALHOST, CLIENT_LISTEN_PORT),
                                '--target={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                '--keystore=client.p12',
                                '--cacert=root.crt',
                                '--status={0}:{1}'.format(LOCALHOST, CLIENT_STATUS_PORT),
                                '--close-timeout=10s'])
    TcpClient(STATUS_PORT).connect(20)
    TcpClient(CLIENT_STATUS_PORT).connect(20)

    ############ Direction 1: client -> echo backend -> client ############

    sock = connect_client()
    start = time.monotonic()
    count, received_hash = duplex_pump(
        sock, payload, recv_limit=PAYLOAD_SIZE, half_close_after_send=True)
    check_transfer("client->echo->client (half-closed mid-flight)", count,
                   received_hash, expected_hash, time.monotonic() - start)

    if sock.recv(BULK_RECV_CHUNK) != b'':
        raise Exception("expected EOF after half-closed echo stream")
    print_ok("in-flight echo drained after half-close, EOF forwarded")
    sock.close()

    ############ Direction 2: backend push -> client ############

    sock = connect_client()
    start = time.monotonic()
    count, received_hash = duplex_pump(sock)
    check_transfer("backend push->client", count, received_hash,
                   expected_hash, time.monotonic() - start)
    sock.close()

    ############ Final checks ############

    wait_for_metric('ghostunnel.conn.open', lambda v: v == 0)
    wait_for_metric('ghostunnel.conn.open', lambda v: v == 0,
                    status_port=CLIENT_STATUS_PORT)
    print_ok("conn.open back to 0 on both instances")

    if backend.handler_errors:
        raise Exception("backend handler errors: {0}".format(
            backend.handler_errors))
    if backend.accepted != 2:
        raise Exception("expected 2 accepted connections, got {0}".format(
            backend.accepted))

    print_ok("OK")
finally:
    terminate(gt_client)
    terminate(gt_server)
    if backend:
        backend.stop()
    if root:
        root.cleanup()

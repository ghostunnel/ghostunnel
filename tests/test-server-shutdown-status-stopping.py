#!/usr/bin/env python3

"""While draining, the status port stays up and /_status answers 503 "stopping"."""

import json
import time
import urllib.error
import urllib.request

from common import (LOCALHOST, LISTEN_PORT, STATUS_PORT, BackendServer,
                    TlsClient, create_default_certs, get_metrics, print_ok,
                    recv_exact, start_ghostunnel_server, terminate, urlopen)

STATUS_URL = "https://{0}:{1}/_status".format(LOCALHOST, STATUS_PORT)
SHUTDOWN_URL = "https://{0}:{1}/_shutdown".format(LOCALHOST, STATUS_PORT)


def post_shutdown():
    resp = urlopen(urllib.request.Request(SHUTDOWN_URL, method='POST'))
    if resp.status != 200:
        raise Exception("expected 200 from /_shutdown, got {0}".format(resp.status))


def assert_stopping():
    try:
        resp = urlopen(STATUS_URL)
        raise Exception("expected 503 from /_status while draining, got {0}".format(resp.status))
    except urllib.error.HTTPError as e:
        if e.code != 503:
            raise Exception("expected 503 from /_status while draining, got {0}".format(e.code))
        info = json.loads(e.read().decode())
    if info['ok'] or info['message'] != 'stopping':
        raise Exception("unexpected status while draining: {0}".format(info))
    if info['backend_ok'] or info['backend_status'] != 'unknown':
        raise Exception("backend should not be checked while draining: {0}".format(info))


def assert_echo(client, payload):
    sock = client.get_socket()
    sock.sendall(payload)
    data = recv_exact(sock, len(payload))
    if data != payload:
        raise Exception("echo mismatch: sent {0!r}, got {1!r}".format(payload, data))


ghostunnel = None
root = None
backend = None
client = None
try:
    root = create_default_certs()
    ghostunnel = start_ghostunnel_server(
        extra_args=['--enable-shutdown', '--shutdown-timeout=60s'])

    TlsClient(None, 'root', STATUS_PORT).connect(20, 'server')

    # The backend stays up throughout, so /_status returns 200 until the
    # shutdown and any 503 after it is down to the shutdown alone.
    backend = BackendServer().start()

    # in-flight connection keeps ghostunnel draining after the shutdown request
    client = TlsClient('client', 'root', LISTEN_PORT)
    client.connect(20)
    assert_echo(client, b'toto')

    if urlopen(STATUS_URL).status != 200:
        raise Exception("expected 200 from /_status before shutdown")

    print_ok('triggering graceful shutdown via /_shutdown (connection still open)')
    post_shutdown()

    # Shutdown is picked up asynchronously; from then on /_status must stay
    # at 503 for as long as the connection is open.
    deadline = time.time() + 10
    while True:
        try:
            urlopen(STATUS_URL)
        except urllib.error.HTTPError:
            break
        if time.time() > deadline:
            raise Exception('/_status still returns 200 after shutdown request')
        time.sleep(0.05)

    for _ in range(5):
        assert_stopping()
        time.sleep(0.5)
    print_ok('/_status returns 503 "stopping" while draining')

    if ghostunnel.poll() is not None:
        raise Exception('ghostunnel exited while a connection was still open')

    assert_echo(client, b'still open')
    print_ok('tunnel connection still works while draining')

    metrics = get_metrics()
    if not metrics or metrics.get('ghostunnel.conn.open') != 1:
        raise Exception('expected /_metrics to report one open connection while draining: {0}'.format(metrics))
    print_ok('/_metrics is served while draining')

    # a repeated shutdown request is accepted and changes nothing
    post_shutdown()
    assert_stopping()

    client.cleanup()

    try:
        ghostunnel.wait(timeout=30)
    except Exception:
        raise Exception('ghostunnel did not terminate within 30s of the connection closing')
    if ghostunnel.returncode != 0:
        raise Exception('non-zero exit: {0}'.format(ghostunnel.returncode))

    try:
        urlopen(STATUS_URL)
        raise Exception('status port still serving after exit')
    except urllib.error.HTTPError:
        raise Exception('status port still serving after exit')
    except OSError:
        print_ok('status port closed after exit')

    print_ok("OK (drained cleanly)")
finally:
    terminate(ghostunnel)
    if client:
        client.cleanup()
    if backend:
        backend.stop()
    if root:
        root.cleanup()

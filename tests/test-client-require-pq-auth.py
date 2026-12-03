#!/usr/bin/env python3

"""
Tests --require-pq-auth in client mode. The client trusts two
roots, an ML-DSA one and an ECDSA one; a backend with an all-ML-DSA chain is
reached, a backend with a classical chain is refused.
Requires an ML-DSA capable certificate issuer and OpenSSL 3.5+ in Python.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TlsServer, assert_connection_rejected, check_mldsa_support, print_ok, run_ghostunnel, terminate, wait_for_log, LISTEN_PORT, TARGET_PORT
from tempfile import mkstemp
import os

ghostunnel = None
log_fd, log_path = mkstemp(dir='.')
try:
    check_mldsa_support()

    pq_root = RootCert('pqroot', algorithm='mldsa65')
    pq_root.create_signed_cert('pqserver', p12_password=None)
    pq_root.create_signed_cert('client', p12_password=None)
    classical_root = RootCert('root')
    classical_root.create_signed_cert('server', p12_password=None)

    with open('roots.crt', 'wb') as out:
        for name in ['pqroot.crt', 'root.crt']:
            with open(name, 'rb') as f:
                out.write(f.read())

    ghostunnel = run_ghostunnel(['client',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--cert=client.crt',
                                 '--key=client.key',
                                 '--cacert=roots.crt',
                                 '--require-pq-auth',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                stdout=log_fd)

    # ML-DSA backend: reached
    pair = SocketPair(
        TcpClient(LISTEN_PORT), TlsServer('pqserver', 'pqroot', TARGET_PORT))
    pair.validate_can_send_from_client("hello", "client -> pq server")
    pair.validate_can_send_from_server("world", "pq server -> client")
    pair.validate_client_cert("client", "client cert -> ou=client")
    pair.validate_closing_client_closes_server("client close -> server close")

    # classical backend: valid chain under a trusted root, but not post-quantum
    assert_connection_rejected(
        TcpClient(LISTEN_PORT), TlsServer('server', 'pqroot', TARGET_PORT),
        "classical (ECDSA) server certificate", timeout_ok=False)
    # refused by the post-quantum check, not for a hostname or CA mismatch
    wait_for_log(log_path, "error on dial")
    wait_for_log(log_path, "post-quantum (ML-DSA) key is required")

    print_ok("OK")
finally:
    terminate(ghostunnel)
    os.close(log_fd)
    os.remove(log_path)
    try:
        os.remove('roots.crt')
    except OSError:
        pass

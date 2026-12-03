#!/usr/bin/env python3

"""
Tests --require-pq-auth in server mode. The server trusts two
roots, an ML-DSA one and an ECDSA one; a client with an all-ML-DSA chain is
let through, a client with a classical chain is refused even though its
certificate is otherwise valid and allowed by --allow-ou.
Requires an ML-DSA capable certificate issuer and OpenSSL 3.5+ in Python.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpServer, TlsClient, assert_connection_rejected, check_mldsa_support, print_ok, run_ghostunnel, terminate, wait_for_log, LISTEN_PORT, TARGET_PORT
from tempfile import mkstemp
import os

ghostunnel = None
log_fd, log_path = mkstemp(dir='.')
try:
    check_mldsa_support()

    pq_root = RootCert('pqroot', algorithm='mldsa65')
    pq_root.create_signed_cert('server', p12_password=None)
    pq_root.create_signed_cert('pqclient', p12_password=None)
    classical_root = RootCert('root')
    classical_root.create_signed_cert('client', p12_password=None)

    # trust bundle with both roots
    with open('roots.crt', 'wb') as out:
        for name in ['pqroot.crt', 'root.crt']:
            with open(name, 'rb') as f:
                out.write(f.read())

    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--cert=server.crt',
                                 '--key=server.key',
                                 '--cacert=roots.crt',
                                 '--allow-ou=pqclient',
                                 '--allow-ou=client',
                                 '--require-pq-auth',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                stdout=log_fd)

    # ML-DSA client: accepted
    pair = SocketPair(
        TlsClient('pqclient', 'pqroot', LISTEN_PORT), TcpServer(TARGET_PORT))
    pair.validate_can_send_from_client("hello", "pq client -> server")
    pair.validate_can_send_from_server("world", "server -> pq client")
    pair.validate_closing_client_closes_server("client close -> server close")

    # classical client: valid chain, allowed OU, but not post-quantum
    assert_connection_rejected(
        TlsClient('client', 'pqroot', LISTEN_PORT), TcpServer(TARGET_PORT),
        "classical (ECDSA) client certificate")
    # refused by the post-quantum check, not for any other reason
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

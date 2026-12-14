#!/usr/bin/env python3

"""
Tests GODEBUG=tlsauth=pq in client mode. The client trusts two roots, an
ML-DSA one and an ECDSA one; a backend with an all-ML-DSA chain is reached,
a backend with a classical chain is refused.
Requires OpenSSL 3.5+ in Python and a ghostunnel built with Go 1.27.5+, which
added the setting.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TcpServer, TlsServer, assert_connection_rejected, check_mldsa_support, check_tls_policy_support, copy_mldsa_fixtures, get_free_port, print_ok, run_ghostunnel, run_mldsa_peer, terminate, LISTEN_PORT, TARGET_PORT
import os

BACKEND_PORT = get_free_port()

ghostunnel = None
peer = None
try:
    check_tls_policy_support()
    check_mldsa_support()

    copy_mldsa_fixtures()
    classical_root = RootCert('root')
    classical_root.create_signed_cert('server', p12_password=None)

    with open('roots.crt', 'wb') as out:
        for name in ['pqroot.crt', 'root.crt']:
            with open(name, 'rb') as f:
                out.write(f.read())

    ghostunnel = run_ghostunnel(['client',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--cert=pqclient.crt',
                                 '--key=pqclient.key',
                                 '--cacert=roots.crt',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                extra_env={'GODEBUG': 'tlsauth=pq'})

    # ML-DSA backend (a second ghostunnel, which allows ou=pqclient): reached
    peer = run_mldsa_peer('server', TARGET_PORT, BACKEND_PORT)
    pair = SocketPair(TcpClient(LISTEN_PORT), TcpServer(BACKEND_PORT))
    pair.validate_can_send_from_client("hello", "client -> pq server")
    pair.validate_can_send_from_server("world", "pq server -> client")
    pair.validate_closing_client_closes_server("client close -> server close")
    terminate(peer)
    peer = None

    # classical backend: valid chain under a trusted root, but not post-quantum
    assert_connection_rejected(
        TcpClient(LISTEN_PORT), TlsServer('server', 'pqroot', TARGET_PORT),
        "classical (ECDSA) server certificate", timeout_ok=False)

    print_ok("OK")
finally:
    terminate(peer)
    terminate(ghostunnel)
    try:
        os.remove('roots.crt')
    except OSError:
        pass

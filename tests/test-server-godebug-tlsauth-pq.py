#!/usr/bin/env python3

"""
Tests GODEBUG=tlsauth=pq in server mode. The server trusts two roots, an
ML-DSA one and an ECDSA one; a client with an all-ML-DSA chain is let
through, a client with a classical chain is refused even though its
certificate is otherwise valid and allowed by --allow-ou.
Requires OpenSSL 3.5+ in Python and a ghostunnel built with Go 1.27.5+, which
added the setting.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TcpServer, TlsClient, assert_connection_rejected, check_mldsa_support, check_tls_policy_support, copy_mldsa_fixtures, get_free_port, print_ok, run_ghostunnel, run_mldsa_peer, terminate, LISTEN_PORT, TARGET_PORT
import os

PEER_PORT = get_free_port()

ghostunnel = None
peer = None
try:
    check_tls_policy_support()
    check_mldsa_support()

    copy_mldsa_fixtures()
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
                                 '--cert=pqserver.crt',
                                 '--key=pqserver.key',
                                 '--cacert=roots.crt',
                                 '--allow-ou=pqclient',
                                 '--allow-ou=client',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                extra_env={'GODEBUG': 'tlsauth=pq'})

    # ML-DSA client (a second ghostunnel): accepted
    TcpClient(STATUS_PORT).connect(20)
    peer = run_mldsa_peer('client', PEER_PORT, LISTEN_PORT)
    pair = SocketPair(TcpClient(PEER_PORT), TcpServer(TARGET_PORT))
    pair.validate_can_send_from_client("hello", "pq client -> server")
    pair.validate_can_send_from_server("world", "server -> pq client")
    pair.validate_closing_client_closes_server("client close -> server close")

    # classical client: valid chain, allowed OU, but not post-quantum
    assert_connection_rejected(
        TlsClient('client', 'pqroot', LISTEN_PORT), TcpServer(TARGET_PORT),
        "classical (ECDSA) client certificate")

    print_ok("OK")
finally:
    terminate(peer)
    terminate(ghostunnel)
    try:
        os.remove('roots.crt')
    except OSError:
        pass

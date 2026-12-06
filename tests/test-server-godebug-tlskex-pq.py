#!/usr/bin/env python3

"""
Tests GODEBUG=tlskex=pq in server mode: a peer offering a hybrid ML-KEM group
connects, a peer that only offers classical groups is refused. The
classical-only peer is a ghostunnel client with ML-KEM disabled through
GODEBUG. Requires a ghostunnel built with Go 1.27.5+, which added the setting.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TcpServer, TlsClient, assert_connection_rejected, check_tls_policy_support, get_free_port, print_ok, run_ghostunnel, terminate, wait_for_metric, LISTEN_PORT, TARGET_PORT
import ssl

CLIENT_LISTEN_PORT = get_free_port()
CLIENT_STATUS_PORT = get_free_port()

ghostunnel = None
classical_client = None
try:
    check_tls_policy_support()

    root = RootCert('root')
    root.create_signed_cert('server')
    root.create_signed_cert('client')

    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--keystore=server.p12',
                                 '--cacert=root.crt',
                                 '--allow-ou=client',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                extra_env={'GODEBUG': 'tlskex=pq'})

    # a modern client (OpenSSL 3.5+ offers X25519MLKEM768 by default) connects
    if ssl.OPENSSL_VERSION_INFO[:2] >= (3, 5):
        pair = SocketPair(
            TlsClient('client', 'root', LISTEN_PORT), TcpServer(TARGET_PORT))
        pair.validate_can_send_from_client("hello", "client -> server")
        pair.validate_can_send_from_server("world", "server -> client")
        if pair.client.get_socket().version() != 'TLSv1.3':
            raise Exception("GODEBUG=tlskex=pq requires TLS 1.3, got {0}".format(
                pair.client.get_socket().version()))
        pair.validate_closing_client_closes_server("client close -> server close")
        wait_for_metric('ghostunnel.conn.key_exchange.X25519MLKEM768', lambda v: v >= 1)
        print_ok("ML-KEM hybrid key exchange negotiated and recorded")
    else:
        print_ok("skipping Python client check, ssl module is {0}".format(ssl.OPENSSL_VERSION))

    # a ghostunnel client that only offers a classical group
    classical_client = run_ghostunnel(['client',
                                       '--listen={0}:{1}'.format(LOCALHOST, CLIENT_LISTEN_PORT),
                                       '--target={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                       '--keystore=client.p12',
                                       '--cacert=root.crt',
                                       '--status={0}:{1}'.format(LOCALHOST, CLIENT_STATUS_PORT)],
                                      extra_env={'GODEBUG': 'tlsmlkem=0,tlssecpmlkem=0'})
    TcpClient(CLIENT_STATUS_PORT).connect(20)
    assert_connection_rejected(
        TcpClient(CLIENT_LISTEN_PORT), TcpServer(TARGET_PORT), "classical-only key exchange")

    print_ok("OK")
finally:
    terminate(classical_client)
    terminate(ghostunnel)

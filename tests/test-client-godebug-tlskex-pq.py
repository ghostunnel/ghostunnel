#!/usr/bin/env python3

"""
Tests GODEBUG=tlskex=pq in client mode: a backend offering a hybrid ML-KEM
group is reached, a backend that only supports classical groups is refused.
The classical-only backend is a ghostunnel server with ML-KEM disabled through
GODEBUG. Requires a ghostunnel built with Go 1.27.5+, which added the setting.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TcpServer, TlsServer, assert_connection_rejected, check_tls_policy_support, get_free_port, print_ok, run_ghostunnel, terminate, wait_for_metric, LISTEN_PORT, TARGET_PORT
import ssl

PQ_ONLY = {'GODEBUG': 'tlskex=pq'}

SERVER_LISTEN_PORT = get_free_port()
SERVER_STATUS_PORT = get_free_port()
BACKEND_PORT = get_free_port()

ghostunnel = None
classical_server = None
try:
    check_tls_policy_support()

    root = RootCert('root')
    root.create_signed_cert('server')
    root.create_signed_cert('client')

    # a classical-only ghostunnel server to use as a second backend
    classical_server = run_ghostunnel(['server',
                                       '--listen={0}:{1}'.format(LOCALHOST, SERVER_LISTEN_PORT),
                                       '--target={0}:{1}'.format(LOCALHOST, BACKEND_PORT),
                                       '--keystore=server.p12',
                                       '--cacert=root.crt',
                                       '--allow-ou=client',
                                       '--status={0}:{1}'.format(LOCALHOST, SERVER_STATUS_PORT)],
                                      extra_env={'GODEBUG': 'tlsmlkem=0,tlssecpmlkem=0'})

    if ssl.OPENSSL_VERSION_INFO[:2] >= (3, 5):
        # against a modern backend (Python/OpenSSL 3.5+) the hybrid group is negotiated
        ghostunnel = run_ghostunnel(['client',
                                     '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                     '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                     '--keystore=client.p12',
                                     '--cacert=root.crt',
                                     '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                    extra_env=PQ_ONLY)
        pair = SocketPair(TcpClient(LISTEN_PORT), TlsServer('server', 'root', TARGET_PORT))
        pair.validate_can_send_from_client("hello", "client -> server")
        pair.validate_can_send_from_server("world", "server -> client")
        if pair.server.get_socket().version() != 'TLSv1.3':
            raise Exception("GODEBUG=tlskex=pq requires TLS 1.3, got {0}".format(
                pair.server.get_socket().version()))
        pair.validate_closing_client_closes_server("client close -> server close")
        wait_for_metric('ghostunnel.conn.key_exchange.X25519MLKEM768', lambda v: v >= 1)
        print_ok("ML-KEM hybrid key exchange negotiated and recorded")
        terminate(ghostunnel)
        ghostunnel = None
    else:
        print_ok("skipping Python backend check, ssl module is {0}".format(ssl.OPENSSL_VERSION))

    # against the classical-only backend the handshake is refused
    ghostunnel = run_ghostunnel(['client',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, SERVER_LISTEN_PORT),
                                 '--keystore=client.p12',
                                 '--cacert=root.crt',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                extra_env=PQ_ONLY)
    TcpClient(SERVER_STATUS_PORT).connect(20)
    assert_connection_rejected(
        TcpClient(LISTEN_PORT), TcpServer(BACKEND_PORT), "classical-only backend")

    print_ok("OK")
finally:
    terminate(ghostunnel)
    terminate(classical_server)

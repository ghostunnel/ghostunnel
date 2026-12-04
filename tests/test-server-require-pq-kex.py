#!/usr/bin/env python3

"""
Tests --require-pq-kex in server mode: a peer offering a hybrid
ML-KEM group connects, a peer that only offers classical groups is refused.
The classical-only peer is a ghostunnel client with ML-KEM disabled through
GODEBUG, since Python's ssl module cannot restrict the groups it offers.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TcpServer, TlsClient, assert_connection_rejected, get_free_port, print_ok, run_ghostunnel, terminate, wait_for_log, wait_for_metric, LISTEN_PORT, TARGET_PORT
from tempfile import mkstemp
import os
import ssl

CLIENT_LISTEN_PORT = get_free_port()
CLIENT_STATUS_PORT = get_free_port()

ghostunnel = None
classical_client = None
log_fd, log_path = mkstemp(dir='.')
try:
    root = RootCert('root')
    root.create_signed_cert('server')
    root.create_signed_cert('client')

    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--keystore=server.p12',
                                 '--cacert=root.crt',
                                 '--allow-ou=client',
                                 '--require-pq-kex',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                stdout=log_fd)

    # a modern client (OpenSSL 3.5+ offers X25519MLKEM768 by default) connects
    if ssl.OPENSSL_VERSION_INFO[:2] >= (3, 5):
        pair = SocketPair(
            TlsClient('client', 'root', LISTEN_PORT), TcpServer(TARGET_PORT))
        pair.validate_can_send_from_client("hello", "client -> server")
        pair.validate_can_send_from_server("world", "server -> client")
        if pair.client.get_socket().version() != 'TLSv1.3':
            raise Exception("--require-pq-kex implies TLS 1.3, got {0}".format(
                pair.client.get_socket().version()))
        pair.validate_closing_client_closes_server("client close -> server close")
        wait_for_metric('ghostunnel.conn.key_exchange.X25519MLKEM768', lambda v: v >= 1)
        print_ok("ML-KEM hybrid key exchange negotiated and recorded")
    else:
        print_ok("skipping Python client check, ssl module is {0}".format(ssl.OPENSSL_VERSION))

    # the server's own certificate is classical, which it points out
    wait_for_log(log_path, "authentication remains classical")
    print_ok("warned about the classical server certificate")

    # a ghostunnel client with ML-KEM disabled only offers classical groups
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
    # and it was refused for that reason, not for some other one
    wait_for_log(log_path, "error on TLS handshake")
    wait_for_log(log_path, "no key exchanges supported by both client and server")

    print_ok("OK")
finally:
    terminate(classical_client)
    terminate(ghostunnel)
    os.close(log_fd)
    os.remove(log_path)

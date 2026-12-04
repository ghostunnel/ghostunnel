#!/usr/bin/env python3

"""
Tests --key-exchanges with the CNSA 2.0 set (SecP384r1MLKEM1024 and pure
MLKEM1024) on a ghostunnel server: a ghostunnel client restricted to pure
ML-KEM-1024, which is not in the Go defaults, negotiates it; a client that
only offers groups outside the server's list is refused.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TcpServer, assert_connection_rejected, get_free_port, print_ok, run_ghostunnel, terminate, wait_for_log, LISTEN_PORT, TARGET_PORT
from tempfile import mkstemp
import os

SERVER_LISTEN_PORT = get_free_port()
SERVER_STATUS_PORT = get_free_port()
OTHER_LISTEN_PORT = get_free_port()
OTHER_STATUS_PORT = get_free_port()

server = None
client = None
other_client = None
log_fd, log_path = mkstemp(dir='.')
try:
    root = RootCert('root')
    root.create_signed_cert('server')
    root.create_signed_cert('client')

    server = run_ghostunnel(['server',
                             '--listen={0}:{1}'.format(LOCALHOST, SERVER_LISTEN_PORT),
                             '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                             '--keystore=server.p12',
                             '--cacert=root.crt',
                             '--allow-ou=client',
                             '--key-exchanges=SecP384r1MLKEM1024,MLKEM1024',
                             '--status={0}:{1}'.format(LOCALHOST, SERVER_STATUS_PORT)],
                            stdout=log_fd)

    client = run_ghostunnel(['client',
                             '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                             '--target={0}:{1}'.format(LOCALHOST, SERVER_LISTEN_PORT),
                             '--keystore=client.p12',
                             '--cacert=root.crt',
                             '--key-exchanges=MLKEM1024',
                             '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)])
    TcpClient(SERVER_STATUS_PORT).connect(20)

    pair = SocketPair(TcpClient(LISTEN_PORT), TcpServer(TARGET_PORT))
    pair.validate_can_send_from_client("hello", "client -> server")
    pair.validate_can_send_from_server("world", "server -> client")
    pair.validate_closing_client_closes_server("client close -> server close")
    # the status ports apply the same lists, which Python's ssl cannot
    # satisfy, so check the server's connection log instead of the metrics
    wait_for_log(log_path, "key exchange MLKEM1024")
    print_ok("pure ML-KEM-1024 negotiated")

    # a client offering only groups outside the server's list is refused
    other_client = run_ghostunnel(['client',
                                   '--listen={0}:{1}'.format(LOCALHOST, OTHER_LISTEN_PORT),
                                   '--target={0}:{1}'.format(LOCALHOST, SERVER_LISTEN_PORT),
                                   '--keystore=client.p12',
                                   '--cacert=root.crt',
                                   '--key-exchanges=X25519MLKEM768,X25519',
                                   '--status={0}:{1}'.format(LOCALHOST, OTHER_STATUS_PORT)])
    TcpClient(OTHER_STATUS_PORT).connect(20)
    assert_connection_rejected(
        TcpClient(OTHER_LISTEN_PORT), TcpServer(TARGET_PORT), "key exchange outside the server's list")
    wait_for_log(log_path, "no key exchanges supported by both client and server")
    print_ok("client without a common key exchange refused")

    print_ok("OK")
finally:
    terminate(other_client)
    terminate(client)
    terminate(server)
    os.close(log_fd)
    os.remove(log_path)

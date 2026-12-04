#!/usr/bin/env python3

"""
Tests that ghostunnel client mode works with PEM ML-DSA-65 cert/key files
against a backend that presents an ML-DSA certificate.
Requires an ML-DSA capable certificate issuer and OpenSSL 3.5+ in Python.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TlsServer, check_mldsa_support, print_ok, run_ghostunnel, terminate, wait_for_metric, LISTEN_PORT, TARGET_PORT

ghostunnel = None
try:
    check_mldsa_support()

    root = RootCert('root', algorithm='mldsa65')
    root.create_signed_cert('server', p12_password=None)
    root.create_signed_cert('client', p12_password=None)

    # start ghostunnel in client mode with PEM ML-DSA cert/key
    ghostunnel = run_ghostunnel(['client',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--cert=client.crt',
                                 '--key=client.key',
                                 '--cacert=root.crt',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)])

    # validate connection through the tunnel
    pair = SocketPair(
        TcpClient(LISTEN_PORT),
        TlsServer('server', 'root', TARGET_PORT))
    pair.validate_can_send_from_client("hello", "client -> server")
    pair.validate_can_send_from_server("world", "server -> client")
    pair.validate_client_cert("client", "client cert -> ou=client")
    if pair.server.peer_key_algorithm() != 'ML-DSA':
        raise Exception("ghostunnel did not present an ML-DSA client certificate")
    print_ok("client certificate is ML-DSA")
    pair.validate_closing_client_closes_server("client close -> server close")

    wait_for_metric('ghostunnel.conn.peer_key_algorithm.ML-DSA-65', lambda v: v >= 1)
    print_ok("conn.peer_key_algorithm.ML-DSA-65 recorded")
    wait_for_metric('ghostunnel.conn.local_key_algorithm.ML-DSA-65', lambda v: v >= 1)
    print_ok("conn.local_key_algorithm.ML-DSA-65 recorded")

    print_ok("OK")
finally:
    terminate(ghostunnel)

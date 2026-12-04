#!/usr/bin/env python3

"""
Tests that ghostunnel server mode works with PEM ML-DSA-65 cert/key files:
the server identity, the client certificate and the whole chain are
post-quantum, and the handshake metrics record what was negotiated.
Requires an ML-DSA capable certificate issuer and OpenSSL 3.5+ in Python.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpServer, TlsClient, check_mldsa_support, print_ok, run_ghostunnel, terminate, wait_for_metric, LISTEN_PORT, TARGET_PORT

ghostunnel = None
try:
    check_mldsa_support()

    root = RootCert('root', algorithm='mldsa65')
    root.create_signed_cert('server', p12_password=None)
    root.create_signed_cert('client', p12_password=None)

    # start ghostunnel with PEM ML-DSA cert/key
    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--cert=server.crt',
                                 '--key=server.key',
                                 '--cacert=root.crt',
                                 '--allow-ou=client',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)])

    # validate connection
    pair = SocketPair(
        TlsClient('client', 'root', LISTEN_PORT), TcpServer(TARGET_PORT))
    pair.validate_can_send_from_client("hello", "client -> server")
    pair.validate_can_send_from_server("world", "server -> client")
    pair.validate_tunnel_ou("server", "ou=server")
    if pair.client.peer_key_algorithm() != 'ML-DSA':
        raise Exception("server did not present an ML-DSA certificate")
    print_ok("server certificate is ML-DSA")
    pair.validate_closing_client_closes_server("client close -> server close")

    # the handshake metrics record the peer's key algorithm and the key
    # exchange group (OpenSSL 3.5 negotiates the hybrid ML-KEM group by default)
    wait_for_metric('ghostunnel.conn.peer_key_algorithm.ML-DSA-65', lambda v: v >= 1)
    print_ok("conn.peer_key_algorithm.ML-DSA-65 recorded")
    wait_for_metric('ghostunnel.conn.local_key_algorithm.ML-DSA-65', lambda v: v >= 1)
    print_ok("conn.local_key_algorithm.ML-DSA-65 recorded")
    wait_for_metric('ghostunnel.conn.key_exchange.X25519MLKEM768', lambda v: v >= 1)
    print_ok("conn.key_exchange.X25519MLKEM768 recorded")

    print_ok("OK")
finally:
    terminate(ghostunnel)

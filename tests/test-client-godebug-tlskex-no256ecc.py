#!/usr/bin/env python3

"""
Tests GODEBUG=tlskex=no256ecc in client mode: the ClientHello offers neither
X25519 nor P-256 (outside the ML-KEM hybrids), a backend that accepts P-384 is
reached, and a backend that only accepts P-256 is refused. Requires a
ghostunnel built with Go 1.27.5+, which added the setting.
"""

from common import CLASSICAL_GROUPS, LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TlsServer, assert_connection_rejected, capture_client_hello, check_tls_policy_support, print_ok, run_ghostunnel, terminate, LISTEN_PORT, TARGET_PORT
import threading

ghostunnel = None
try:
    check_tls_policy_support()

    # P-384 certificates, so that tlskex is the only thing under test
    root = RootCert('root', algorithm='ecdsa-p384')
    root.create_signed_cert('server')
    root.create_signed_cert('client')

    ghostunnel = run_ghostunnel(['client',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--keystore=client.p12',
                                 '--cacert=root.crt',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                extra_env={'GODEBUG': 'tlskex=no256ecc'})

    # the groups offered in the ClientHello
    result = {}

    def capture():
        result['hello'] = capture_client_hello(TARGET_PORT)

    capturer = threading.Thread(target=capture)
    capturer.start()
    client = TcpClient(LISTEN_PORT)
    client.connect(20)
    capturer.join()
    client.cleanup()
    if 'hello' not in result:
        raise Exception("no ClientHello received")
    supported_groups, key_shares = result['hello']
    print_ok("supported groups: {0}, key shares: {1}".format(supported_groups, key_shares))
    classical = [g for g in supported_groups if g in CLASSICAL_GROUPS]
    if classical != ['P-384', 'P-521']:
        raise Exception("expected classical groups [P-384, P-521], got {0}".format(classical))
    if 'X25519MLKEM768' not in supported_groups:
        raise Exception("expected X25519MLKEM768 to still be offered, got {0}".format(supported_groups))
    if key_shares != ['X25519MLKEM768', 'P-384']:
        raise Exception("expected key shares [X25519MLKEM768, P-384], got {0}".format(key_shares))

    # a backend that only accepts P-384 is reached
    pair = SocketPair(TcpClient(LISTEN_PORT),
                      TlsServer('server', 'root', TARGET_PORT, ecdh_curve='secp384r1'))
    pair.validate_can_send_from_client("hello", "client -> server")
    pair.validate_can_send_from_server("world", "server -> client")
    pair.validate_closing_client_closes_server("client close -> server close")
    print_ok("P-384 backend reached")

    # a backend that only accepts P-256 is refused
    assert_connection_rejected(
        TcpClient(LISTEN_PORT),
        TlsServer('server', 'root', TARGET_PORT, ecdh_curve='prime256v1'),
        "P-256-only backend", timeout_ok=False)

    print_ok("OK")
finally:
    terminate(ghostunnel)

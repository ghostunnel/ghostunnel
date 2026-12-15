#!/usr/bin/env python3

"""
Tests GODEBUG=tlsauth=no256ecc in server mode: clients with a P-384 or RSA
certificate are accepted; clients with a P-256 certificate, or (over TLS 1.2)
a P-384 certificate issued by a P-256 root, are refused. A server whose own
certificate is P-256 cannot complete any handshake. Requires a ghostunnel
built with Go 1.27.5+, which added the setting.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TcpServer, TlsClient, assert_connection_rejected, check_tls_policy_support, print_ok, run_ghostunnel, terminate, LISTEN_PORT, TARGET_PORT
import os
import ssl

TLS_VERSIONS = [ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2]


def start_server(name):
    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--keystore={0}.p12'.format(name),
                                 '--cacert=roots.crt',
                                 '--allow-ou=client',
                                 '--allow-ou=client-rsa',
                                 '--allow-ou=client-p256',
                                 '--allow-ou=client-weak-root',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                extra_env={'GODEBUG': 'tlsauth=no256ecc'})
    TcpClient(STATUS_PORT).connect(20)
    return ghostunnel


ghostunnel = None
try:
    check_tls_policy_support()

    root = RootCert('root', algorithm='ecdsa-p384')
    root.create_signed_cert('server')
    root.create_signed_cert('server-p256', algorithm='ecdsa')
    root.create_signed_cert('client')
    root.create_signed_cert('client-rsa', algorithm='rsa')
    root.create_signed_cert('client-p256', algorithm='ecdsa')
    # A P-384 leaf under a P-256 root. Its signature is ECDSA P-256, which TLS
    # 1.3 peers do not use when the policy leaves P-256 out of
    # signature_algorithms_cert, so the chain check is reached over TLS 1.2.
    weak_root = RootCert('weak-root', algorithm='ecdsa')
    weak_root.create_signed_cert('client-weak-root', algorithm='ecdsa-p384')

    with open('roots.crt', 'wb') as out:
        for name in ['root.crt', 'weak-root.crt']:
            with open(name, 'rb') as f:
                out.write(f.read())

    ghostunnel = start_server('server')

    for version in TLS_VERSIONS:
        # P-384 and RSA client certificates: accepted
        for client in ['client', 'client-rsa']:
            pair = SocketPair(TlsClient(client, 'root', LISTEN_PORT, max_version=version),
                              TcpServer(TARGET_PORT))
            pair.validate_can_send_from_client("hello", "{0} -> server".format(client))
            pair.validate_can_send_from_server("world", "server -> {0}".format(client))
            pair.validate_closing_client_closes_server("client close -> server close")
            pair.cleanup()
            print_ok("{0}: {1} certificate accepted".format(version.name, client))

        # P-256 client certificate, or a chain through a P-256 root: refused
        clients = ['client-p256']
        if version == ssl.TLSVersion.TLSv1_2:
            clients.append('client-weak-root')
        for client in clients:
            assert_connection_rejected(
                TlsClient(client, 'root', LISTEN_PORT, max_version=version),
                TcpServer(TARGET_PORT),
                "{0}: {1} certificate".format(version.name, client))

    terminate(ghostunnel)
    ghostunnel = None

    # the server's own P-256 certificate is not allowed either
    ghostunnel = start_server('server-p256')
    for version in TLS_VERSIONS:
        assert_connection_rejected(
            TlsClient('client', 'root', LISTEN_PORT, max_version=version),
            TcpServer(TARGET_PORT),
            "{0}: server with a P-256 certificate".format(version.name))

    print_ok("OK")
finally:
    terminate(ghostunnel)
    try:
        os.remove('roots.crt')
    except OSError:
        pass

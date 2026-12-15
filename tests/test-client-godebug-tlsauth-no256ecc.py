#!/usr/bin/env python3

"""
Tests GODEBUG=tlsauth=no256ecc in client mode: backends with a P-384 or RSA
certificate are reached; backends with a P-256 or Ed25519 certificate, or
(over TLS 1.2) a P-384 certificate issued by a P-256 root, are refused.
Requires a ghostunnel built with Go 1.27.5+, which added the setting.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TlsServer, assert_connection_rejected, check_tls_policy_support, print_ok, run_ghostunnel, terminate, LISTEN_PORT, TARGET_PORT
import os
import subprocess

ghostunnel = None
try:
    check_tls_policy_support()

    root = RootCert('root', algorithm='ecdsa-p384')
    root.create_signed_cert('client')
    allowed = ['server', 'server-rsa']
    refused = ['server-p256']
    root.create_signed_cert('server', p12_password=None)
    root.create_signed_cert('server-rsa', p12_password=None, algorithm='rsa')
    root.create_signed_cert('server-p256', p12_password=None, algorithm='ecdsa')
    try:
        root.create_signed_cert('server-ed25519', p12_password=None, algorithm='ed25519')
        refused.append('server-ed25519')
    except subprocess.CalledProcessError:
        print_ok("skipping Ed25519 backend, OpenSSL does not support it")
    # A P-384 leaf under a P-256 root. Its signature is ECDSA P-256, which TLS
    # 1.3 peers do not use when the policy leaves P-256 out of
    # signature_algorithms_cert, so the chain check is reached over TLS 1.2.
    weak_root = RootCert('weak-root', algorithm='ecdsa')
    weak_root.create_signed_cert('server-weak-root', p12_password=None, algorithm='ecdsa-p384')

    with open('roots.crt', 'wb') as out:
        for name in ['root.crt', 'weak-root.crt']:
            with open(name, 'rb') as f:
                out.write(f.read())

    for version in ['TLS1.3', 'TLS1.2']:
        ghostunnel = run_ghostunnel(['client',
                                     '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                     '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                     '--keystore=client.p12',
                                     '--cacert=roots.crt',
                                     '--max-tls-version={0}'.format(version),
                                     '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                    extra_env={'GODEBUG': 'tlsauth=no256ecc'})
        TcpClient(STATUS_PORT).connect(20)

        for backend in allowed:
            pair = SocketPair(TcpClient(LISTEN_PORT), TlsServer(backend, 'root', TARGET_PORT))
            pair.validate_can_send_from_client("hello", "client -> {0}".format(backend))
            pair.validate_can_send_from_server("world", "{0} -> client".format(backend))
            pair.validate_closing_client_closes_server("client close -> server close")
            pair.cleanup()
            print_ok("{0}: {1} certificate accepted".format(version, backend))

        backends = refused + (['server-weak-root'] if version == 'TLS1.2' else [])
        for backend in backends:
            assert_connection_rejected(
                TcpClient(LISTEN_PORT), TlsServer(backend, 'root', TARGET_PORT),
                "{0}: {1} certificate".format(version, backend), timeout_ok=False)

        terminate(ghostunnel)
        ghostunnel = None

    print_ok("OK")
finally:
    terminate(ghostunnel)
    try:
        os.remove('roots.crt')
    except OSError:
        pass

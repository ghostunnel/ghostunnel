#!/usr/bin/env python3

"""
Tests that ghostunnel respects the min-tls-version flag by verifying that:
1. TLS 1.3 connections are accepted when min version is set to TLS1.3
2. TLS 1.2 connections are rejected when min version is set to TLS1.3
"""

from common import LOCALHOST, RootCert, STATUS_PORT, TlsClient, TcpServer, print_ok, run_ghostunnel, terminate, LISTEN_PORT, TARGET_PORT
import ssl

ghostunnel = None
try:
    # create certs
    root = RootCert('root')
    root.create_signed_cert('server')
    root.create_signed_cert('client')

    # start ghostunnel with min TLS version set to 1.3
    ghostunnel = run_ghostunnel(['server',
                               '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                               '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                               '--keystore=server.p12',
                               '--cacert=root.crt',
                               '--allow-ou=client',
                               '--min-tls-version=TLS1.3',
                               '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)])

    # Wait for startup
    TlsClient(None, 'root', STATUS_PORT).connect(20, 'server')

    # Create backend socket
    backend = TcpServer(TARGET_PORT)
    backend.listen()

    # Test TLS 1.3 client (should succeed)
    print_ok("testing TLS 1.3 connection (should succeed)...")
    client = TlsClient('client', 'root', LISTEN_PORT,
                     min_version=ssl.TLSVersion.TLSv1_3,
                     max_version=ssl.TLSVersion.TLSv1_3)
    client.connect()
    client.get_socket().send(b'hello')
    client.cleanup()
    print_ok("successfully connected using TLS 1.3")

    # Test TLS 1.2 client (should fail)
    print_ok("testing TLS 1.2 connection (should fail)...")
    client = TlsClient('client', 'root', LISTEN_PORT,
                     min_version=ssl.TLSVersion.TLSv1_2,
                     max_version=ssl.TLSVersion.TLSv1_2)

    failed = False
    try:
        client.connect()
    except Exception:
        failed = True
    if not failed:
        raise Exception("expected TLS 1.2 connection to fail, but it succeeded")
    print_ok("TLS 1.2 connection failed as expected")

    print_ok("OK")
finally:
    terminate(ghostunnel)
    if 'backend' in locals():
        backend.cleanup()

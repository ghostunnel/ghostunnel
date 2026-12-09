#!/usr/bin/env python3

"""
Tests that ghostunnel respects the --min-tls-version flag. With the minimum
set to TLS1.3:
1. TLS 1.3 connections are accepted
2. TLS 1.2 connections are rejected, on the tunnel and on the status port,
   which shares the protocol settings of the tunnel
"""

from common import LOCALHOST, RootCert, STATUS_PORT, TlsClient, TcpServer, print_ok, run_ghostunnel, terminate, LISTEN_PORT, TARGET_PORT
import ssl


def expect_handshake_failure(client, peer, what):
    try:
        client.connect(1, peer)
    except Exception:
        print_ok("{0} failed as expected".format(what))
        return
    raise Exception("expected {0} to fail, but it succeeded".format(what))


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

    # Test TLS 1.2 client (should fail), on the tunnel and on the status port
    print_ok("testing TLS 1.2 connections (should fail)...")
    expect_handshake_failure(
        TlsClient('client', 'root', LISTEN_PORT,
                  min_version=ssl.TLSVersion.TLSv1_2,
                  max_version=ssl.TLSVersion.TLSv1_2),
        None, "TLS 1.2 connection to the tunnel")
    expect_handshake_failure(
        TlsClient(None, 'root', STATUS_PORT,
                  min_version=ssl.TLSVersion.TLSv1_2,
                  max_version=ssl.TLSVersion.TLSv1_2),
        'server', "TLS 1.2 connection to the status port")

    print_ok("OK")
finally:
    terminate(ghostunnel)
    if 'backend' in locals():
        backend.cleanup()

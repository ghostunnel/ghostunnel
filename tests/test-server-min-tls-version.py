#!/usr/bin/env python3

"""
Tests that ghostunnel respects --min-tls-version by verifying that:
1. TLS 1.3 connections are accepted when the minimum is TLS1.3
2. TLS 1.2 connections are rejected when the minimum is TLS1.3
"""

from common import LOCALHOST, RootCert, STATUS_PORT, TlsClient, TcpServer, print_ok, run_ghostunnel, terminate, LISTEN_PORT, TARGET_PORT
import ssl

ghostunnel = None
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
                                 '--min-tls-version=TLS1.3',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)])

    TlsClient(None, 'root', STATUS_PORT).connect(20, 'server')

    backend = TcpServer(TARGET_PORT)
    backend.listen()

    print_ok("testing TLS 1.3 connection (should succeed)...")
    client = TlsClient('client', 'root', LISTEN_PORT,
                       min_version=ssl.TLSVersion.TLSv1_3,
                       max_version=ssl.TLSVersion.TLSv1_3)
    client.connect()
    client.get_socket().send(b'hello')
    client.cleanup()
    print_ok("successfully connected using TLS 1.3")

    print_ok("testing TLS 1.2 connection (should fail)...")
    client = TlsClient('client', 'root', LISTEN_PORT,
                       min_version=ssl.TLSVersion.TLSv1_2,
                       max_version=ssl.TLSVersion.TLSv1_2)
    try:
        client.connect()
        raise Exception("expected TLS 1.2 connection to fail, but it succeeded")
    except Exception as e:
        # TlsClient.connect wraps the ssl error as the cause; the server must
        # have refused the protocol version, not failed for some other reason
        cause = e.__cause__ if e.__cause__ is not None else e
        if not isinstance(cause, ssl.SSLError) or 'PROTOCOL_VERSION' not in str(cause):
            raise Exception("expected a protocol version alert, got: {0!r}".format(cause)) from e
    print_ok("TLS 1.2 connection refused with a protocol version alert")

    print_ok("OK")
finally:
    terminate(ghostunnel)
    if 'backend' in locals():
        backend.cleanup()

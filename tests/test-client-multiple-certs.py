#!/usr/bin/env python3

"""
Tests repeated --cert/--key in client mode: two client identities are listed,
an ML-DSA one first and an ECDSA one second. A TLS 1.3 backend receives the
first certificate; a backend limited to TLS 1.2 receives the second.
Requires an ML-DSA capable certificate issuer and OpenSSL 3.5+ in Python.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TlsServer, check_mldsa_support, print_ok, run_ghostunnel, terminate, LISTEN_PORT, TARGET_PORT
import os
import ssl

ghostunnel = None
try:
    check_mldsa_support()

    pq_root = RootCert('pqroot', algorithm='mldsa65')
    pq_root.create_signed_cert('pqclient', p12_password=None)
    classical_root = RootCert('root')
    classical_root.create_signed_cert('server', p12_password=None)
    classical_root.create_signed_cert('client', p12_password=None)

    # the backend trusts both roots for client authentication
    with open('roots.crt', 'wb') as out:
        for name in ['pqroot.crt', 'root.crt']:
            with open(name, 'rb') as f:
                out.write(f.read())

    ghostunnel = run_ghostunnel(['client',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--cert=pqclient.crt', '--key=pqclient.key',
                                 '--cert=client.crt', '--key=client.key',
                                 '--cacert=root.crt',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)])

    # TLS 1.3 backend: first (ML-DSA) client certificate
    pair = SocketPair(
        TcpClient(LISTEN_PORT),
        TlsServer('server', 'roots', TARGET_PORT, min_version=ssl.TLSVersion.TLSv1_3))
    pair.validate_can_send_from_client("hello", "client -> server")
    pair.validate_client_cert("pqclient", "TLS 1.3 backend sees ou=pqclient")
    if pair.server.peer_key_algorithm() != 'ML-DSA':
        raise Exception("TLS 1.3 backend should get the ML-DSA certificate listed first")
    print_ok("TLS 1.3 backend got the ML-DSA certificate listed first")
    pair.cleanup()

    # TLS 1.2 backend: second (ECDSA) client certificate
    pair = SocketPair(
        TcpClient(LISTEN_PORT),
        TlsServer('server', 'roots', TARGET_PORT, max_version=ssl.TLSVersion.TLSv1_2))
    pair.validate_can_send_from_client("hello", "client -> server")
    pair.validate_client_cert("client", "TLS 1.2 backend sees ou=client")
    if pair.server.peer_key_algorithm() != 'ECDSA':
        raise Exception("TLS 1.2 backend should get the ECDSA certificate listed second")
    print_ok("TLS 1.2 backend got the ECDSA certificate listed second")
    pair.cleanup()

    print_ok("OK")
finally:
    terminate(ghostunnel)
    try:
        os.remove('roots.crt')
    except OSError:
        pass

#!/usr/bin/env python3

"""
Tests --fallback-cert/--fallback-key in server mode: the primary identity is
ML-DSA, the fallback is ECDSA. A TLS 1.3 client that supports ML-DSA is shown
the primary certificate; a TLS 1.2 client, which cannot use ML-DSA, is shown
the fallback. Both certificates are reloadable.
Requires an ML-DSA capable certificate issuer and OpenSSL 3.5+ in Python.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpServer, TlsClient, check_mldsa_support, print_ok, run_ghostunnel, terminate, LISTEN_PORT, TARGET_PORT
import os
import ssl

ghostunnel = None
try:
    check_mldsa_support()

    pq_root = RootCert('pqroot', algorithm='mldsa65')
    pq_root.create_signed_cert('pqserver', p12_password=None)
    classical_root = RootCert('root')
    classical_root.create_signed_cert('server', p12_password=None)
    classical_root.create_signed_cert('client', p12_password=None)

    # clients trust both roots
    with open('roots.crt', 'wb') as out:
        for name in ['pqroot.crt', 'root.crt']:
            with open(name, 'rb') as f:
                out.write(f.read())

    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--cert=pqserver.crt',
                                 '--key=pqserver.key',
                                 '--fallback-cert=server.crt',
                                 '--fallback-key=server.key',
                                 '--cacert=root.crt',
                                 '--allow-ou=client',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)])

    # TLS 1.3 client: primary (ML-DSA) certificate
    pair = SocketPair(
        TlsClient('client', 'roots', LISTEN_PORT, min_version=ssl.TLSVersion.TLSv1_3),
        TcpServer(TARGET_PORT))
    pair.validate_can_send_from_client("hello", "client -> server")
    pair.validate_tunnel_ou("pqserver", "TLS 1.3 client sees ou=pqserver")
    if pair.client.peer_key_algorithm() != 'ML-DSA':
        raise Exception("TLS 1.3 client should get the ML-DSA primary certificate")
    print_ok("TLS 1.3 client got the ML-DSA primary certificate")
    pair.cleanup()

    # TLS 1.2 client: fallback (ECDSA) certificate
    pair = SocketPair(
        TlsClient('client', 'roots', LISTEN_PORT, max_version=ssl.TLSVersion.TLSv1_2),
        TcpServer(TARGET_PORT))
    pair.validate_can_send_from_client("hello", "client -> server")
    pair.validate_tunnel_ou("server", "TLS 1.2 client sees ou=server")
    if pair.client.peer_key_algorithm() != 'ECDSA':
        raise Exception("TLS 1.2 client should get the ECDSA fallback certificate")
    print_ok("TLS 1.2 client got the ECDSA fallback certificate")
    pair.cleanup()

    print_ok("OK")
finally:
    terminate(ghostunnel)
    try:
        os.remove('roots.crt')
    except OSError:
        pass

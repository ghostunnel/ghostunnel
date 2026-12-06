#!/usr/bin/env python3

"""
Full post-quantum tunnel: a ghostunnel client and a ghostunnel server where
every part of the handshake is post-quantum.

* Key exchange: ML-KEM only (GODEBUG=tlskex=pq on both sides).
* Authentication: ML-DSA-65 identities on both sides, issued by an ML-DSA-65
  root, with GODEBUG=tlsauth=pq on both sides.
* Key storage: the server's identity is in a JCEKS keystore and the client's
  in a PKCS#12 keystore.

The tunnel must work under these restrictions. The server trusts a classical
root too, as during a migration, and must still refuse a client with a
classical certificate, and a client with an ML-DSA certificate that only
offers classical key exchange.
Requires OpenSSL 3.5+ in Python and a ghostunnel built with Go 1.27.5+, which
added the GODEBUG settings.
"""

from common import LOCALHOST, RootCert, SocketPair, TcpClient, TcpServer, assert_connection_rejected, check_mldsa_support, check_tls_policy_support, copy_mldsa_fixtures, get_free_port, print_ok, run_ghostunnel, terminate, LISTEN_PORT, STATUS_PORT, TARGET_PORT
import os

PASSWORD = 'changeit'
PQ_ONLY = {'GODEBUG': 'tlskex=pq,tlsauth=pq'}

SERVER_LISTEN_PORT = get_free_port()
SERVER_STATUS_PORT = get_free_port()
OTHER_LISTEN_PORT = get_free_port()
OTHER_STATUS_PORT = get_free_port()

server = None
client = None
other = None
try:
    check_tls_policy_support()
    check_mldsa_support()

    copy_mldsa_fixtures()
    classical_root = RootCert('root')
    classical_root.create_signed_cert('legacy', p12_password=None)

    # the server trusts both roots, as during a migration
    with open('roots.crt', 'wb') as out:
        for name in ['pqroot.crt', 'root.crt']:
            with open(name, 'rb') as f:
                out.write(f.read())

    server = run_ghostunnel(['server',
                             '--listen={0}:{1}'.format(LOCALHOST, SERVER_LISTEN_PORT),
                             '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                             '--keystore=pqserver.jceks',
                             '--storepass=' + PASSWORD,
                             '--cacert=roots.crt',
                             '--allow-ou=pqclient',
                             '--allow-ou=legacy',
                             '--status={0}:{1}'.format(LOCALHOST, SERVER_STATUS_PORT)],
                            extra_env=PQ_ONLY)

    client = run_ghostunnel(['client',
                             '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                             '--target={0}:{1}'.format(LOCALHOST, SERVER_LISTEN_PORT),
                             '--keystore=pqclient.p12',
                             '--storepass=' + PASSWORD,
                             '--cacert=pqroot.crt',
                             '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                            extra_env=PQ_ONLY)
    TcpClient(SERVER_STATUS_PORT).connect(20)

    pair = SocketPair(TcpClient(LISTEN_PORT), TcpServer(TARGET_PORT))
    pair.validate_can_send_from_client("hello", "client -> server")
    pair.validate_can_send_from_server("world", "server -> client")
    pair.validate_closing_client_closes_server("client close -> server close")

    print_ok("tunnel established with ML-KEM and ML-DSA-65 only")

    # A client with a classical certificate from a trusted root is refused.
    other = run_ghostunnel(['client',
                            '--listen={0}:{1}'.format(LOCALHOST, OTHER_LISTEN_PORT),
                            '--target={0}:{1}'.format(LOCALHOST, SERVER_LISTEN_PORT),
                            '--cert=legacy.crt',
                            '--key=legacy.key',
                            '--cacert=pqroot.crt',
                            '--status={0}:{1}'.format(LOCALHOST, OTHER_STATUS_PORT)])
    TcpClient(OTHER_STATUS_PORT).connect(20)
    assert_connection_rejected(
        TcpClient(OTHER_LISTEN_PORT), TcpServer(TARGET_PORT), "classical client certificate")
    print_ok("client with a classical certificate refused")
    terminate(other)
    other = None

    # A client with an ML-DSA certificate but only classical key exchange
    # (ML-KEM disabled through GODEBUG) is refused too.
    other = run_ghostunnel(['client',
                            '--listen={0}:{1}'.format(LOCALHOST, OTHER_LISTEN_PORT),
                            '--target={0}:{1}'.format(LOCALHOST, SERVER_LISTEN_PORT),
                            '--cert=pqclient.crt',
                            '--key=pqclient.key',
                            '--cacert=pqroot.crt',
                            '--status={0}:{1}'.format(LOCALHOST, OTHER_STATUS_PORT)],
                           extra_env={'GODEBUG': 'tlsmlkem=0,tlssecpmlkem=0'})
    TcpClient(OTHER_STATUS_PORT).connect(20)
    assert_connection_rejected(
        TcpClient(OTHER_LISTEN_PORT), TcpServer(TARGET_PORT), "classical-only key exchange")
    print_ok("client offering only classical key exchange refused")

    print_ok("OK")
finally:
    terminate(other)
    terminate(client)
    terminate(server)
    try:
        os.remove('roots.crt')
    except OSError:
        pass

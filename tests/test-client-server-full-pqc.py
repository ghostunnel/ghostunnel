#!/usr/bin/env python3

"""
Full post-quantum tunnel: a ghostunnel client and a ghostunnel server where
every part of the handshake is post-quantum.

* Key exchange: pure ML-KEM-1024 only (--key-exchanges=MLKEM1024 and
  --require-pq-kex on both sides). No hybrid or classical group is offered.
* Authentication: ML-DSA-65 identities on both sides, issued by an ML-DSA-65
  root, with --require-pq-auth on both sides.
* Key storage: the server's identity is in a JCEKS keystore and the client's
  in a PKCS#12 keystore.

Both connection logs must show TLS 1.3, ML-KEM-1024 and ML-DSA-65 keys at both
ends. The server trusts a classical root too, as during a migration, and must
still refuse a client with a classical certificate, and a client with an
ML-DSA certificate that only offers a hybrid key exchange.
Requires an ML-DSA capable certificate issuer and OpenSSL 3.5+ in Python.
"""

from common import LOCALHOST, RootCert, SocketPair, TcpClient, TcpServer, assert_connection_rejected, check_mldsa_support, get_free_port, make_keystore, print_ok, run_ghostunnel, terminate, wait_for_log, LISTEN_PORT, STATUS_PORT, TARGET_PORT
from tempfile import mkstemp
import os

PASSWORD = 'changeit'
PQ_ONLY = ['--key-exchanges=MLKEM1024', '--require-pq-kex', '--require-pq-auth']

SERVER_LISTEN_PORT = get_free_port()
SERVER_STATUS_PORT = get_free_port()
OTHER_LISTEN_PORT = get_free_port()
OTHER_STATUS_PORT = get_free_port()

server = None
client = None
other = None
server_log_fd, server_log = mkstemp(dir='.')
client_log_fd, client_log = mkstemp(dir='.')
try:
    check_mldsa_support()

    pq_root = RootCert('pqroot', algorithm='mldsa65')
    pq_root.create_signed_cert('server', p12_password=None)
    pq_root.create_signed_cert('client', p12_password=None)
    make_keystore('server', 'jceks', PASSWORD, chain=['pqroot'])
    make_keystore('client', 'pkcs12', PASSWORD, chain=['pqroot'])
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
                             '--keystore=server.jceks',
                             '--storepass=' + PASSWORD,
                             '--cacert=roots.crt',
                             '--allow-ou=client',
                             '--allow-ou=legacy',
                             '--status={0}:{1}'.format(LOCALHOST, SERVER_STATUS_PORT)] + PQ_ONLY,
                            stdout=server_log_fd)

    client = run_ghostunnel(['client',
                             '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                             '--target={0}:{1}'.format(LOCALHOST, SERVER_LISTEN_PORT),
                             '--keystore=client.p12',
                             '--storepass=' + PASSWORD,
                             '--cacert=pqroot.crt',
                             '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)] + PQ_ONLY,
                            stdout=client_log_fd)
    TcpClient(SERVER_STATUS_PORT).connect(20)

    pair = SocketPair(TcpClient(LISTEN_PORT), TcpServer(TARGET_PORT))
    pair.validate_can_send_from_client("hello", "client -> server")
    pair.validate_can_send_from_server("world", "server -> client")
    pair.validate_closing_client_closes_server("client close -> server close")

    # The status ports enforce the same key exchange, which Python's ssl does
    # not offer by default, so check both connection logs instead.
    expected = "[TLS 1.3, key exchange MLKEM1024, peer key ML-DSA-65, local key ML-DSA-65]"
    wait_for_log(server_log, expected)
    print_ok("server: TLS 1.3, ML-KEM-1024, ML-DSA-65 at both ends")
    wait_for_log(client_log, expected)
    print_ok("client: TLS 1.3, ML-KEM-1024, ML-DSA-65 at both ends")

    # A client with a classical certificate from a trusted root is refused.
    other = run_ghostunnel(['client',
                            '--listen={0}:{1}'.format(LOCALHOST, OTHER_LISTEN_PORT),
                            '--target={0}:{1}'.format(LOCALHOST, SERVER_LISTEN_PORT),
                            '--cert=legacy.crt',
                            '--key=legacy.key',
                            '--cacert=pqroot.crt',
                            '--key-exchanges=MLKEM1024',
                            '--status={0}:{1}'.format(LOCALHOST, OTHER_STATUS_PORT)])
    TcpClient(OTHER_STATUS_PORT).connect(20)
    assert_connection_rejected(
        TcpClient(OTHER_LISTEN_PORT), TcpServer(TARGET_PORT), "classical client certificate")
    wait_for_log(server_log, "post-quantum (ML-DSA) key is required")
    print_ok("client with a classical certificate refused")
    terminate(other)
    other = None

    # A client with an ML-DSA certificate but only a hybrid key exchange is
    # refused too.
    other = run_ghostunnel(['client',
                            '--listen={0}:{1}'.format(LOCALHOST, OTHER_LISTEN_PORT),
                            '--target={0}:{1}'.format(LOCALHOST, SERVER_LISTEN_PORT),
                            '--cert=client.crt',
                            '--key=client.key',
                            '--cacert=pqroot.crt',
                            '--key-exchanges=X25519MLKEM768',
                            '--status={0}:{1}'.format(LOCALHOST, OTHER_STATUS_PORT)])
    TcpClient(OTHER_STATUS_PORT).connect(20)
    assert_connection_rejected(
        TcpClient(OTHER_LISTEN_PORT), TcpServer(TARGET_PORT), "hybrid-only key exchange")
    wait_for_log(server_log, "no key exchanges supported by both client and server")
    print_ok("client offering only a hybrid key exchange refused")

    print_ok("OK")
finally:
    terminate(other)
    terminate(client)
    terminate(server)
    os.close(server_log_fd)
    os.close(client_log_fd)
    os.remove(server_log)
    os.remove(client_log)
    try:
        os.remove('roots.crt')
    except OSError:
        pass

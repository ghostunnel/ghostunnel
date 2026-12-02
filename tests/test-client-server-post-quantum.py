#!/usr/bin/env python3

"""
End-to-end post-quantum tunnel: a ghostunnel client and a ghostunnel server,
both with ML-DSA-65 certificates and both requiring post-quantum key exchange
and post-quantum authentication of the peer. Checks the handshake metrics on
the client and the connection log on the server.
Requires an ML-DSA capable certificate issuer and OpenSSL 3.5+ in Python.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TcpServer, check_mldsa_support, get_free_port, print_ok, run_ghostunnel, terminate, wait_for_metric, LISTEN_PORT, TARGET_PORT
from tempfile import mkstemp
import os

SERVER_LISTEN_PORT = get_free_port()
SERVER_STATUS_PORT = get_free_port()

client = None
server = None
log_fd, log_path = mkstemp(dir='.')
try:
    check_mldsa_support()

    root = RootCert('root', algorithm='mldsa65')
    root.create_signed_cert('server', p12_password=None)
    root.create_signed_cert('client', p12_password=None)

    # server: requires PQ key exchange and a PQ client chain
    server = run_ghostunnel(['server',
                             '--listen={0}:{1}'.format(LOCALHOST, SERVER_LISTEN_PORT),
                             '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                             '--cert=server.crt',
                             '--key=server.key',
                             '--cacert=root.crt',
                             '--allow-ou=client',
                             '--require-pq-key-exchange',
                             '--require-pq-authentication',
                             '--status={0}:{1}'.format(LOCALHOST, SERVER_STATUS_PORT)],
                            stdout=log_fd)

    # client: requires PQ key exchange and a PQ server chain
    client = run_ghostunnel(['client',
                             '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                             '--target={0}:{1}'.format(LOCALHOST, SERVER_LISTEN_PORT),
                             '--cert=client.crt',
                             '--key=client.key',
                             '--cacert=root.crt',
                             '--require-pq-key-exchange',
                             '--require-pq-authentication',
                             '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)])

    TcpClient(SERVER_STATUS_PORT).connect(20)

    pair = SocketPair(TcpClient(LISTEN_PORT), TcpServer(TARGET_PORT))
    pair.validate_can_send_from_client("hello", "client -> server")
    pair.validate_can_send_from_server("world", "server -> client")
    pair.validate_closing_client_closes_server("client close -> server close")

    # client-side metrics (status port of the client instance)
    wait_for_metric('ghostunnel.conn.key_exchange.X25519MLKEM768', lambda v: v >= 1)
    print_ok("client recorded conn.key_exchange.X25519MLKEM768")
    wait_for_metric('ghostunnel.conn.peer_key_algorithm.ML-DSA', lambda v: v >= 1)
    print_ok("client recorded conn.peer_key_algorithm.ML-DSA")

    # server-side connection log carries the negotiated parameters
    terminate(server)
    server = None
    os.close(log_fd)
    log_fd = None
    with open(log_path, 'r', errors='replace') as f:
        log = f.read()
    for needle in ['opening pipe', 'TLS 1.3', 'key exchange X25519MLKEM768', 'peer key ML-DSA']:
        if needle not in log:
            raise Exception("server log is missing {0!r}:\n{1}".format(needle, log))
    print_ok("server logged TLS 1.3, X25519MLKEM768 and an ML-DSA peer on 'opening pipe'")

    print_ok("OK")
finally:
    terminate(client)
    terminate(server)
    if log_fd is not None:
        os.close(log_fd)
    os.remove(log_path)

#!/usr/bin/env python3

"""
Tests that an OPA policy sees the negotiated connection parameters as
input.connection: a policy that only admits post-quantum key exchange lets a
client offering ML-KEM through and refuses one that only offers classical
groups, although both present the same valid client certificate. The
classical-only peer is a ghostunnel client with ML-KEM disabled through
GODEBUG, since Python's ssl module cannot restrict the groups it offers.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TcpServer, TlsClient, assert_connection_rejected, get_free_port, print_ok, run_ghostunnel, terminate, wait_for_log, LISTEN_PORT, TARGET_PORT
from tempfile import mkstemp
import os
import ssl

CLIENT_LISTEN_PORT = get_free_port()
CLIENT_STATUS_PORT = get_free_port()

POLICY = '''
package policy

default allow = false

allow {
    input.connection.version == "TLS 1.3"
    input.connection.post_quantum_key_exchange == true
    startswith(input.connection.key_exchange, "X25519MLKEM")
    input.connection.peer_key_algorithm == "ECDSA"
    input.certificate.Subject.OrganizationalUnit[_] == "client"
}
'''

ghostunnel = None
classical_client = None
log_fd, log_path = mkstemp(dir='.')
try:
    root = RootCert('root')
    root.create_signed_cert('server')
    root.create_signed_cert('client')

    with open('connection-policy.rego', 'w') as f:
        f.write(POLICY)

    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--keystore=server.p12',
                                 '--cacert=root.crt',
                                 '--allow-policy=connection-policy.rego',
                                 '--allow-query=data.policy.allow',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                stdout=log_fd)

    # a modern client (OpenSSL 3.5+ offers X25519MLKEM768 by default) is let in
    if ssl.OPENSSL_VERSION_INFO[:2] >= (3, 5):
        pair = SocketPair(
            TlsClient('client', 'root', LISTEN_PORT), TcpServer(TARGET_PORT))
        pair.validate_can_send_from_client("hello", "client -> server")
        pair.validate_can_send_from_server("world", "server -> client")
        pair.validate_closing_client_closes_server("client close -> server close")
        print_ok("policy admitted the ML-KEM client")
    else:
        print_ok("skipping Python client check, ssl module is {0}".format(ssl.OPENSSL_VERSION))

    # same certificate, classical key exchange only: refused by the policy
    classical_client = run_ghostunnel(['client',
                                       '--listen={0}:{1}'.format(LOCALHOST, CLIENT_LISTEN_PORT),
                                       '--target={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                       '--keystore=client.p12',
                                       '--cacert=root.crt',
                                       '--status={0}:{1}'.format(LOCALHOST, CLIENT_STATUS_PORT)],
                                      extra_env={'GODEBUG': 'tlsmlkem=0,tlssecpmlkem=0'})
    TcpClient(CLIENT_STATUS_PORT).connect(20)
    assert_connection_rejected(
        TcpClient(CLIENT_LISTEN_PORT), TcpServer(TARGET_PORT), "classical key exchange")
    wait_for_log(log_path, "unauthorized: invalid principal, or principal not allowed")

    print_ok("OK")
finally:
    terminate(classical_client)
    terminate(ghostunnel)
    os.close(log_fd)
    os.remove(log_path)
    try:
        os.remove('connection-policy.rego')
    except OSError:
        pass

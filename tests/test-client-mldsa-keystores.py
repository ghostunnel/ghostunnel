#!/usr/bin/env python3

"""
Tests that ghostunnel client mode presents an ML-DSA-65 client certificate
from every format that supports ML-DSA: --cert/--key, a combined PEM
keystore, PKCS#12 and JCEKS, with the key in the seed-only encoding and in
OpenSSL's default "seed-priv" encoding (the same as keytool's "both"
encoding). The client trusts only the ML-DSA root, so each run also
exercises ML-DSA server authentication, and the peer key algorithm metric
confirms it. The server is a second ghostunnel, see run_mldsa_peer.
"""

from common import LOCALHOST, SocketPair, TcpClient, TcpServer, copy_mldsa_fixtures, get_free_port, print_ok, run_ghostunnel, run_mldsa_peer, terminate, wait_for_metric, LISTEN_PORT, STATUS_PORT, TARGET_PORT
import ssl

PEER_PORT = get_free_port()
PASSWORD = 'changeit'
STOREPASS = '--storepass=' + PASSWORD
FORMATS = {
    'pem': ['--cert=pqclient.crt', '--key=pqclient.key'],
    'pem-seed-priv': ['--cert=pqclient.crt', '--key=pqclient-seed-priv.key'],
    'combined-pem': ['--keystore=combined.pem'],
    'pkcs12': ['--keystore=pqclient.p12', STOREPASS],
    'pkcs12-seed-priv': ['--keystore=pqclient-seed-priv.p12', STOREPASS],
    'jceks': ['--keystore=pqclient.jceks', STOREPASS],
    'jceks-seed-priv': ['--keystore=pqclient-seed-priv.jceks', STOREPASS],
}


def check_format(fmt):
    ghostunnel = None
    try:
        ghostunnel = run_ghostunnel(['client',
                                     '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                     '--target={0}:{1}'.format(LOCALHOST, PEER_PORT),
                                     '--cacert=pqroot.crt',
                                     '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)]
                                    + FORMATS[fmt])

        pair = SocketPair(TcpClient(LISTEN_PORT), TcpServer(TARGET_PORT))
        pair.validate_can_send_from_client("hello", "{0}: client -> server".format(fmt))
        pair.validate_can_send_from_server("world", "{0}: server -> client".format(fmt))
        pair.validate_closing_client_closes_server("{0}: client close -> server close".format(fmt))
        if ssl.OPENSSL_VERSION_INFO[:2] >= (3, 5):
            # the status port serves the ML-DSA certificate, which Python
            # can only verify with OpenSSL 3.5+
            wait_for_metric('ghostunnel.conn.peer_key_algorithm.ML-DSA-65', lambda v: v >= 1)
        print_ok("{0}: ML-DSA-65 client identity, ML-DSA-65 server accepted".format(fmt))
    finally:
        terminate(ghostunnel)


copy_mldsa_fixtures()
with open('combined.pem', 'wb') as out:
    for name in ['pqclient.crt', 'pqclient.key']:
        with open(name, 'rb') as f:
            out.write(f.read())

peer = None
try:
    # verifies that the client presents an ML-DSA chain with ou=pqclient
    peer = run_mldsa_peer('server', PEER_PORT, TARGET_PORT)
    for fmt in FORMATS:
        check_format(fmt)
finally:
    terminate(peer)

print_ok("OK")

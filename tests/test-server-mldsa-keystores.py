#!/usr/bin/env python3

"""
Tests that ghostunnel server mode serves an ML-DSA-65 identity from every
format that supports ML-DSA: --cert/--key, a combined PEM keystore, PKCS#12
and JCEKS, with the key in the seed-only encoding and in OpenSSL's default
"seed-priv" encoding (the same as keytool's "both" encoding). The server
requires a post-quantum client chain, so each run also checks ML-DSA client
authentication. Requires OpenSSL 3.5+ in Python.
"""

from common import LOCALHOST, SocketPair, TcpServer, TlsClient, check_mldsa_support, copy_mldsa_fixtures, print_ok, run_ghostunnel, terminate, wait_for_log, LISTEN_PORT, STATUS_PORT, TARGET_PORT
from tempfile import mkstemp
import os

PASSWORD = 'changeit'
STOREPASS = '--storepass=' + PASSWORD
FORMATS = {
    'pem': ['--cert=pqserver.crt', '--key=pqserver.key'],
    'pem-seed-priv': ['--cert=pqserver.crt', '--key=pqserver-seed-priv.key'],
    'combined-pem': ['--keystore=combined.pem'],
    'pkcs12': ['--keystore=pqserver.p12', STOREPASS],
    'pkcs12-seed-priv': ['--keystore=pqserver-seed-priv.p12', STOREPASS],
    'jceks': ['--keystore=pqserver.jceks', STOREPASS],
    'jceks-seed-priv': ['--keystore=pqserver-seed-priv.jceks', STOREPASS],
}


def check_format(fmt):
    log_fd, log_path = mkstemp(dir='.')
    ghostunnel = None
    try:
        ghostunnel = run_ghostunnel(['server',
                                     '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                     '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                     '--cacert=pqroot.crt',
                                     '--allow-ou=pqclient',
                                     '--require-pq-auth',
                                     '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)]
                                    + FORMATS[fmt],
                                    stdout=log_fd)

        pair = SocketPair(TlsClient('pqclient', 'pqroot', LISTEN_PORT), TcpServer(TARGET_PORT))
        pair.validate_can_send_from_client("hello", "{0}: client -> server".format(fmt))
        pair.validate_can_send_from_server("world", "{0}: server -> client".format(fmt))
        pair.validate_tunnel_ou("pqserver", "{0}: ou=pqserver".format(fmt))
        if pair.client.peer_key_algorithm() != 'ML-DSA':
            raise Exception("{0}: server did not present an ML-DSA certificate".format(fmt))
        pair.validate_closing_client_closes_server("{0}: client close -> server close".format(fmt))
        wait_for_log(log_path, "peer key ML-DSA-65, local key ML-DSA-65")
        print_ok("{0}: ML-DSA-65 server identity, ML-DSA-65 client accepted".format(fmt))
    finally:
        terminate(ghostunnel)
        os.close(log_fd)
        os.remove(log_path)


check_mldsa_support()
copy_mldsa_fixtures()
with open('combined.pem', 'wb') as out:
    for name in ['pqserver.crt', 'pqserver.key']:
        with open(name, 'rb') as f:
            out.write(f.read())

for fmt in FORMATS:
    check_format(fmt)

print_ok("OK")

#!/usr/bin/env python3

"""
Tests that ghostunnel client mode presents an ML-DSA-65 client certificate
from every format that supports ML-DSA: --cert/--key, a combined PEM
keystore, PKCS#12 and JCEKS, with the key in the seed-only encoding and in
OpenSSL's default "seed-priv" encoding (the same as keytool's "both"
encoding). The client requires a post-quantum server chain, so each run also
checks ML-DSA server authentication. Requires OpenSSL 3.5+ in Python.
"""

from common import LOCALHOST, SocketPair, TcpClient, TlsServer, check_mldsa_support, copy_mldsa_fixtures, print_ok, run_ghostunnel, terminate, wait_for_log, LISTEN_PORT, STATUS_PORT, TARGET_PORT
from tempfile import mkstemp
import os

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
    log_fd, log_path = mkstemp(dir='.')
    ghostunnel = None
    try:
        ghostunnel = run_ghostunnel(['client',
                                     '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                     '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                     '--cacert=pqroot.crt',
                                     '--require-pq-auth',
                                     '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)]
                                    + FORMATS[fmt],
                                    stdout=log_fd)

        pair = SocketPair(TcpClient(LISTEN_PORT), TlsServer('pqserver', 'pqroot', TARGET_PORT))
        pair.validate_can_send_from_client("hello", "{0}: client -> server".format(fmt))
        pair.validate_can_send_from_server("world", "{0}: server -> client".format(fmt))
        pair.validate_client_cert("pqclient", "{0}: client cert -> ou=pqclient".format(fmt))
        if pair.server.peer_key_algorithm() != 'ML-DSA':
            raise Exception("{0}: ghostunnel did not present an ML-DSA client certificate".format(fmt))
        pair.validate_closing_client_closes_server("{0}: client close -> server close".format(fmt))
        wait_for_log(log_path, "peer key ML-DSA-65, local key ML-DSA-65")
        print_ok("{0}: ML-DSA-65 client identity, ML-DSA-65 server accepted".format(fmt))
    finally:
        terminate(ghostunnel)
        os.close(log_fd)
        os.remove(log_path)


check_mldsa_support()
copy_mldsa_fixtures()
with open('combined.pem', 'wb') as out:
    for name in ['pqclient.crt', 'pqclient.key']:
        with open(name, 'rb') as f:
            out.write(f.read())

for fmt in FORMATS:
    check_format(fmt)

print_ok("OK")

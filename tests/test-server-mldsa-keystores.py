#!/usr/bin/env python3

"""
Tests that ghostunnel server mode serves an ML-DSA-65 identity from every
format that supports ML-DSA: --cert/--key, a combined PEM keystore, PKCS#12
and JCEKS. It also checks a key in OpenSSL's default "seed-priv" encoding,
as --cert/--key, inside JCEKS (the same as keytool's "both" encoding) and,
with the openssl CLI 3.5+, inside a PKCS#12 keystore written by openssl. The
server requires a post-quantum client chain, so each run also checks ML-DSA
client authentication.
Requires an ML-DSA capable certificate issuer and OpenSSL 3.5+ in Python.
"""

from common import LOCALHOST, RootCert, SocketPair, TcpServer, TlsClient, check_mldsa_support, make_keystore, make_openssl_p12, make_seed_priv_key, print_ok, run_ghostunnel, terminate, wait_for_log, LISTEN_PORT, STATUS_PORT, TARGET_PORT
from tempfile import mkstemp
import os

PASSWORD = 'changeit'


def identity_flags(fmt):
    if fmt in ('pem', 'pem-seed-priv'):
        return ['--cert=server.crt', '--key=server.key']
    if fmt == 'combined-pem':
        return ['--keystore=server-combined.pem']
    if fmt in ('pkcs12', 'pkcs12-openssl'):
        return ['--keystore=server.p12', '--storepass=' + PASSWORD]
    if fmt in ('jceks', 'jceks-both'):
        return ['--keystore=server.jceks', '--storepass=' + PASSWORD]
    raise ValueError(fmt)


def prepare(fmt):
    if fmt == 'combined-pem':
        with open('server-combined.pem', 'wb') as out:
            for name in ['server.crt', 'server.key']:
                with open(name, 'rb') as f:
                    out.write(f.read())
    elif fmt == 'pkcs12':
        make_keystore('server', 'pkcs12', PASSWORD, chain=['root'])
    elif fmt in ('jceks', 'jceks-both'):
        make_keystore('server', 'jceks', PASSWORD, chain=['root'])


def check_format(fmt):
    log_fd, log_path = mkstemp(dir='.')
    ghostunnel = None
    try:
        prepare(fmt)
        ghostunnel = run_ghostunnel(['server',
                                     '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                     '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                     '--cacert=root.crt',
                                     '--allow-ou=client',
                                     '--require-pq-auth',
                                     '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)]
                                    + identity_flags(fmt),
                                    stdout=log_fd)

        pair = SocketPair(TlsClient('client', 'root', LISTEN_PORT), TcpServer(TARGET_PORT))
        pair.validate_can_send_from_client("hello", "{0}: client -> server".format(fmt))
        pair.validate_can_send_from_server("world", "{0}: server -> client".format(fmt))
        pair.validate_tunnel_ou("server", "{0}: ou=server".format(fmt))
        if pair.client.peer_key_algorithm() != 'ML-DSA':
            raise Exception("{0}: server did not present an ML-DSA certificate".format(fmt))
        pair.validate_closing_client_closes_server("{0}: client close -> server close".format(fmt))
        wait_for_log(log_path, "peer key ML-DSA-65, local key ML-DSA-65")
        print_ok("{0}: ML-DSA-65 server identity, ML-DSA-65 client accepted".format(fmt))
    finally:
        terminate(ghostunnel)
        os.close(log_fd)
        os.remove(log_path)


root = None
try:
    check_mldsa_support()

    root = RootCert('root', algorithm='mldsa65')
    root.create_signed_cert('server', p12_password=None)
    root.create_signed_cert('client', p12_password=None)

    for fmt in ['pem', 'combined-pem', 'pkcs12', 'jceks']:
        check_format(fmt)

    # OpenSSL's default encoding, as --cert/--key and inside JCEKS
    make_seed_priv_key('server', 'root')
    for fmt in ['pem-seed-priv', 'jceks-both']:
        check_format(fmt)

    # A PKCS#12 keystore written by openssl, which also uses that encoding
    if make_openssl_p12('server', PASSWORD, chain=['root']):
        check_format('pkcs12-openssl')
    else:
        print_ok("skipping pkcs12-openssl: needs the openssl CLI 3.5+")

    print_ok("OK")
finally:
    for name in ['server-combined.pem']:
        try:
            os.remove(name)
        except OSError:
            pass

#!/usr/bin/env python3

"""
Tests the server's classical key exchange group order, by default and with
GODEBUG=tlsdemote256ecc=0. The client (the openssl command-line tool) offers
X25519, P-256, P-384 and P-521 but sends its key share for ffdhe2048, which Go
does not support, so the server picks a group by its own preference: P-384 by
default, X25519 with tlsdemote256ecc=0. Requires a ghostunnel built with Go
1.27.5+, which added the setting.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, TcpClient, check_tls_policy_support, openssl_s_client, openssl_temp_key, print_ok, run_ghostunnel, terminate, LISTEN_PORT, TARGET_PORT

GROUPS = 'ffdhe2048:X25519:P-256:P-384:P-521'

ghostunnel = None
try:
    check_tls_policy_support()

    root = RootCert('root', algorithm='ecdsa-p384')
    root.create_signed_cert('server')
    root.create_signed_cert('client')

    for godebug, want in [(None, 'P-384'), ('tlsdemote256ecc=0', 'X25519')]:
        ghostunnel = run_ghostunnel(['server',
                                     '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                     '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                     '--keystore=server.p12',
                                     '--cacert=root.crt',
                                     '--allow-ou=client',
                                     '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                    extra_env={'GODEBUG': godebug} if godebug else None)
        TcpClient(STATUS_PORT).connect(20)
        ok, output = openssl_s_client(LISTEN_PORT, 'client', 'root', GROUPS, '1.3')
        if not ok:
            raise Exception("handshake failed:\n" + output)
        got = openssl_temp_key(output)
        if got != want:
            raise Exception("GODEBUG={0}: negotiated {1}, want {2}".format(godebug, got, want))
        print_ok("GODEBUG={0}: negotiated {1}".format(godebug, got))
        terminate(ghostunnel)
        ghostunnel = None

    print_ok("OK")
finally:
    terminate(ghostunnel)

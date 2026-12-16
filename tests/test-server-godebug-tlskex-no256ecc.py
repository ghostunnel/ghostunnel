#!/usr/bin/env python3

"""
Tests GODEBUG=tlskex=no256ecc in server mode: clients that only offer X25519
or P-256 are refused, clients offering P-384, P-521 or an ML-KEM hybrid
connect. Over TLS 1.2, a client that prefers P-256 but also offers P-384 gets
P-384. The clients are the openssl command-line tool, which can choose the
groups it offers. Requires a ghostunnel built with Go 1.27.5+, which added the
setting.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, TcpClient, check_tls_policy_support, openssl_s_client, openssl_temp_key, print_ok, run_ghostunnel, terminate, LISTEN_PORT, TARGET_PORT

ghostunnel = None
try:
    check_tls_policy_support()

    # P-384 certificates, so that tlskex is the only thing under test
    root = RootCert('root', algorithm='ecdsa-p384')
    root.create_signed_cert('server')
    root.create_signed_cert('client')

    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--keystore=server.p12',
                                 '--cacert=root.crt',
                                 '--allow-ou=client',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                extra_env={'GODEBUG': 'tlskex=no256ecc'})
    TcpClient(STATUS_PORT).connect(20)

    # a client offering only the X25519MLKEM768 hybrid connects (the hybrid
    # stays allowed although X25519 alone is not); needs openssl 3.5+
    ok, output = openssl_s_client(LISTEN_PORT, 'client', 'root', 'X25519MLKEM768', '1.3')
    if ok:
        print_ok("client offering only X25519MLKEM768 connected")
    elif 'CONNECTED' not in output:
        print_ok("skipping ML-KEM client check, the openssl tool does not support X25519MLKEM768")
    else:
        raise Exception("client offering only X25519MLKEM768 was refused:\n" + output)

    # 256-bit curves only: refused
    for groups in ['X25519', 'P-256', 'X25519:P-256']:
        for version in ['1.2', '1.3']:
            ok, output = openssl_s_client(LISTEN_PORT, 'client', 'root', groups, version)
            if ok:
                raise Exception("TLS {0} client offering only {1} was not refused:\n{2}".format(
                    version, groups, output))
            print_ok("TLS {0} client offering only {1} correctly refused".format(version, groups))

    # P-384 and P-521: allowed
    for groups, want in [('P-384', 'P-384'), ('P-521:P-384', 'P-521'),
                         ('X25519:P-256:P-384', 'P-384')]:
        for version in ['1.2', '1.3']:
            ok, output = openssl_s_client(LISTEN_PORT, 'client', 'root', groups, version)
            if not ok:
                raise Exception("TLS {0} client offering {1} was refused:\n{2}".format(
                    version, groups, output))
            got = openssl_temp_key(output)
            if got != want:
                raise Exception("TLS {0} client offering {1}: negotiated {2}, want {3}".format(
                    version, groups, got, want))
            print_ok("TLS {0} client offering {1} negotiated {2}".format(version, groups, got))

    print_ok("OK")
finally:
    terminate(ghostunnel)

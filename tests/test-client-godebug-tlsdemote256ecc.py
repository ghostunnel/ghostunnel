#!/usr/bin/env python3

"""
Tests the client's ClientHello, by default and with GODEBUG=tlsdemote256ecc=0:
by default the classical groups are offered as P-384, P-521, X25519, P-256
with key shares for X25519MLKEM768 and P-384; with tlsdemote256ecc=0 the order
is X25519, P-256, P-384, P-521 and the second key share is X25519. Requires a
ghostunnel built with Go 1.27.5+, which added the setting.
"""

from common import CLASSICAL_GROUPS, LOCALHOST, RootCert, STATUS_PORT, TcpClient, ClientHelloCapture, check_tls_policy_support, print_ok, run_ghostunnel, terminate, LISTEN_PORT, TARGET_PORT

CASES = [
    (None, ['P-384', 'P-521', 'X25519', 'P-256'], ['X25519MLKEM768', 'P-384']),
    ('tlsdemote256ecc=0', ['X25519', 'P-256', 'P-384', 'P-521'], ['X25519MLKEM768', 'X25519']),
]

ghostunnel = None
try:
    check_tls_policy_support()

    root = RootCert('root')
    root.create_signed_cert('client')

    for godebug, want_order, want_shares in CASES:
        ghostunnel = run_ghostunnel(['client',
                                     '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                     '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                     '--keystore=client.p12',
                                     '--cacert=root.crt',
                                     '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                    extra_env={'GODEBUG': godebug} if godebug else None)

        # ghostunnel only dials the backend once a client connects to it
        hello = ClientHelloCapture(TARGET_PORT)
        client = TcpClient(LISTEN_PORT)
        client.connect(20)
        supported_groups, key_shares = hello.capture()
        client.cleanup()
        print_ok("GODEBUG={0}: supported groups {1}, key shares {2}".format(
            godebug, supported_groups, key_shares))

        classical = [g for g in supported_groups if g in CLASSICAL_GROUPS]
        if classical != want_order:
            raise Exception("GODEBUG={0}: classical groups {1}, want {2}".format(
                godebug, classical, want_order))
        if key_shares != want_shares:
            raise Exception("GODEBUG={0}: key shares {1}, want {2}".format(
                godebug, key_shares, want_shares))

        terminate(ghostunnel)
        ghostunnel = None

    print_ok("OK")
finally:
    terminate(ghostunnel)

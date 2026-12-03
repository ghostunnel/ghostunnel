#!/usr/bin/env python3

"""
Tests repeated --keystore with positional --storepass in server mode: two
password-protected PKCS#12 keystores are listed, each with its own password
given in the same order. Both load (a wrong password would fail at startup),
and the first keystore is the one served to a peer that supports both.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpServer, TlsClient, print_ok, run_ghostunnel, terminate, LISTEN_PORT, TARGET_PORT

ghostunnel = None
try:
    root = RootCert('root')
    root.create_signed_cert('first', p12_password='hunter2')
    root.create_signed_cert('second', p12_password='hunter3')
    root.create_signed_cert('client')

    for order in [('first', 'second'), ('second', 'first')]:
        passwords = {'first': 'hunter2', 'second': 'hunter3'}
        ghostunnel = run_ghostunnel(['server',
                                     '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                     '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                     '--keystore={0}.p12'.format(order[0]),
                                     '--keystore={0}.p12'.format(order[1]),
                                     '--storepass={0}'.format(passwords[order[0]]),
                                     '--storepass={0}'.format(passwords[order[1]]),
                                     '--cacert=root.crt',
                                     '--allow-ou=client',
                                     '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)])

        pair = SocketPair(
            TlsClient('client', 'root', LISTEN_PORT), TcpServer(TARGET_PORT))
        pair.validate_can_send_from_client("hello", "client -> server")
        pair.validate_can_send_from_server("world", "server -> client")
        pair.validate_tunnel_ou(order[0], "the keystore listed first is served (ou={0})".format(order[0]))
        pair.cleanup()
        terminate(ghostunnel)
        ghostunnel = None

    print_ok("OK")
finally:
    terminate(ghostunnel)

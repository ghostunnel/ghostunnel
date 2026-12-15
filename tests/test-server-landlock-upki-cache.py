#!/usr/bin/env python3

"""
Linux-only regression test for the landlock rules covering the UPKI
revocation cache (the cache Go 1.28's crypto/tls reads to check server
certificates for revocation).

The cache is optional, so a cache path that cannot be opened must not get in
the way of the sandbox. go-landlock fails as a whole on a rule whose path
cannot be opened for a reason other than "does not exist", and ghostunnel
then runs without any sandbox. XDG_CACHE_HOME is pointed below a regular file
here, which fails with ENOTDIR for every user, root included; the same
happens with EACCES for a service that inherits a HOME it may not traverse.

On kernels without landlock support the rules are no-ops, so the test still
passes there.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, \
                   TcpServer, TlsClient, print_ok, run_ghostunnel, \
                   require_platform, terminate, LISTEN_PORT, TARGET_PORT
import os
import subprocess

require_platform('Linux')

ghostunnel = None
try:
    root = RootCert('root')
    root.create_signed_cert('server')
    root.create_signed_cert('client')

    with open('not-a-directory', 'w'):
        pass

    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--keystore=server.p12',
                                 '--cacert=root.crt',
                                 '--allow-ou=client',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT,
                                extra_env={'XDG_CACHE_HOME': os.path.abspath('not-a-directory')})

    # block until ghostunnel is up
    TcpClient(STATUS_PORT).connect(20)

    pair = SocketPair(
        TlsClient('client', 'root', LISTEN_PORT), TcpServer(TARGET_PORT))
    pair.validate_can_send_from_client('hello-upki', 'client -> server')
    pair.validate_can_send_from_server('hello-upki', 'server -> client')
    pair.cleanup()

    terminate(ghostunnel)
    out = ghostunnel.communicate()[0].decode()
    print(out)

    if 'unable to set up landlock' in out:
        raise Exception('an unreachable UPKI cache path disabled landlock')

    print_ok('OK')
finally:
    terminate(ghostunnel)

#!/usr/bin/env python3

"""
Tests that ghostunnel server mode serves an ML-DSA-65 identity from the
Windows certificate store, loaded via --keychain-identity. The checked-in
pqserver identity is imported into the current user's "MY" store via certutil
and removed after the test. The client is a second ghostunnel with the
pqclient identity (see run_mldsa_peer), which verifies that the server
presents an ML-DSA chain with ou=pqserver.

Needs a Windows build whose certificate store supports ML-DSA (Windows 11
24H2 or Windows Server 2025, with the November 2025 update or later). The
test is skipped when certutil cannot import the identity.
"""

import os
import subprocess
import sys
from common import (LOCALHOST, LISTEN_PORT, STATUS_PORT, SocketPair,
                    TARGET_PORT, TcpClient, TcpServer, copy_mldsa_fixtures,
                    get_free_port, print_ok, run_ghostunnel, run_mldsa_peer,
                    require_platform, terminate)

P12_PASSWORD = 'changeit'
IDENTITY_NAME = 'pqserver'
PEER_PORT = get_free_port()


def cleanup_certstore(cn):
    """Remove certificates matching the given CN from the current user's
    MY store."""
    try:
        subprocess.call(['certutil', '-user', '-delstore', 'MY', cn])
    except Exception as e:
        print("warning: certstore cleanup failed: {}".format(e))


require_platform('Windows')

copy_mldsa_fixtures()

# Import the server identity. Windows builds without ML-DSA support in the
# certificate functions refuse the key, in which case there is nothing to test.
imported = subprocess.run([
    'certutil', '-f', '-p', P12_PASSWORD,
    '-user', '-importpfx', 'MY', os.path.abspath('pqserver.p12'), 'NoRoot'
], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
print(imported.stdout)
if imported.returncode != 0:
    cleanup_certstore(IDENTITY_NAME)
    print("skipped: certutil cannot import an ML-DSA identity on this Windows build",
          file=sys.stderr)
    sys.exit(2)

ghostunnel = None
peer = None
try:
    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--keychain-identity={0}'.format(IDENTITY_NAME),
                                 '--cacert=pqroot.crt',
                                 '--allow-ou=pqclient',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)])
    TcpClient(STATUS_PORT).connect(20)

    peer = run_mldsa_peer('client', PEER_PORT, LISTEN_PORT)

    pair = SocketPair(TcpClient(PEER_PORT), TcpServer(TARGET_PORT))
    pair.validate_can_send_from_client("hello", "client -> server")
    pair.validate_can_send_from_server("world", "server -> client")
    pair.validate_closing_client_closes_server("client close -> server close")

    print_ok("OK")
finally:
    terminate(peer)
    terminate(ghostunnel)
    cleanup_certstore(IDENTITY_NAME)

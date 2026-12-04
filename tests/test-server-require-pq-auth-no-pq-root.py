#!/usr/bin/env python3

"""
Tests that --require-pq-auth warns at startup when the trust store holds no
ML-DSA root, since no client could then pass the requirement.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, TcpClient, print_ok, run_ghostunnel, terminate, wait_for_log, LISTEN_PORT, TARGET_PORT
from tempfile import mkstemp
import os

ghostunnel = None
log_fd, log_path = mkstemp(dir='.')
try:
    root = RootCert('root')
    root.create_signed_cert('server')

    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--keystore=server.p12',
                                 '--cacert=root.crt',
                                 '--allow-ou=client',
                                 '--require-pq-auth',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                stdout=log_fd)
    TcpClient(STATUS_PORT).connect(20)
    wait_for_log(log_path, "warning: --require-pq-auth is set, but the CA bundle")
    wait_for_log(log_path, "contains no ML-DSA certificate; every client will be rejected")

    print_ok("OK")
finally:
    terminate(ghostunnel)
    os.close(log_fd)
    os.remove(log_path)

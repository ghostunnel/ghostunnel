#!/usr/bin/env python3

"""
Ensures that multiple clients can communicate.
"""

from concurrent.futures import ThreadPoolExecutor
from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpServer, TlsClient, print_ok, run_ghostunnel, terminate, LISTEN_PORT, TARGET_PORT
import threading
import time
import random


# Backend listeners share a port via SO_REUSEPORT, so the kernel may hand a
# connection to any open listener. Set up one pair at a time so each
# connection reaches its own listener; traffic still runs concurrently.
connect_lock = threading.Lock()


def send_data(i):
    with connect_lock:
        p = SocketPair(TlsClient("client{0}".format(i), 'root', LISTEN_PORT), TcpServer(TARGET_PORT))
    counter = 0
    while counter < 100:
        r = random.random()
        if r < 0.4:
            time.sleep(r)
            continue
        counter += 1
        if r < 0.7:
            p.validate_can_send_from_client(
                "blah blah blah", "{0}:{1} client -> server".format(i, counter))
        else:
            p.validate_can_send_from_server(
                "blah blah blah", "{0}:{1} server -> client".format(i, counter))
    r = random.random()
    if r < 0.5:
        p.validate_closing_client_closes_server(
            "{0} client close -> server close".format(i))
    else:
        p.validate_closing_server_closes_client(
            "{0} server close -> client close".format(i))


ghostunnel = None
n_clients = 10
allow_ou = []
try:
    # create certs
    root = RootCert('root')
    root.create_signed_cert('server')
    for n in range(1, n_clients):
        root.create_signed_cert("client{0}".format(n))
        allow_ou.append("--allow-ou=client{0}".format(n))

    # start ghostunnel
    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--keystore=server.p12',
                                 '--status={0}:{1}'.format(LOCALHOST,
                                                           STATUS_PORT),
                                 '--cacert=root.crt'] + allow_ou)

    # clients should be able to communicate all at the same time.
    with ThreadPoolExecutor(max_workers=n_clients) as pool:
        list(pool.map(send_data, range(1, n_clients)))

    print_ok("OK")
finally:
    terminate(ghostunnel)

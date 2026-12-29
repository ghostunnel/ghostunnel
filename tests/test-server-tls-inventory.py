#!/usr/bin/env python3

"""
Tests the TLS inventory a server keeps for a post-quantum migration: each
connection's log line and the conn.tls metric record the negotiated TLS
version, key exchange group and client certificate key type; a failed
handshake is logged with the versions and groups the client offered; and the
server's own certificate key type is logged at startup.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, BackendServer, TcpClient, check_tls_policy_support, get_free_port, get_metrics, openssl_s_client, print_ok, run_ghostunnel, terminate, urlopen, wait_for_metric, LISTEN_PORT, TARGET_PORT
import re
import subprocess

PQ_LISTEN_PORT = get_free_port()
PQ_STATUS_PORT = get_free_port()

ghostunnel = None
pq_server = None
backend = None
try:
    check_tls_policy_support()

    root = RootCert('root')
    root.create_signed_cert('server')
    root.create_signed_cert('client')
    rogue = RootCert('rogue')
    rogue.create_signed_cert('rogue_client')

    backend = BackendServer()
    backend.start()

    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--keystore=server.p12',
                                 '--cacert=root.crt',
                                 '--allow-ou=client',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    TcpClient(STATUS_PORT).connect(20)

    # No conn.tls series exist before the first connection.
    if any('conn.tls' in name for name in get_metrics()):
        raise Exception('conn.tls must not be exported before any handshake')

    # Classical-only clients, as a legacy peer would connect.
    cases = [
        ('P-256', '1.3', 'ghostunnel.conn.tls.1_3.CurveP256.ECDSA-P256', 'tls=1.3 group=CurveP256 peer-key=ECDSA-P256'),
        # In TLS 1.2 the offered groups also bound the curves of ECDSA
        # certificates OpenSSL accepts, so P-256 is offered too; the server
        # prefers X25519.
        ('X25519:P-256', '1.2', 'ghostunnel.conn.tls.1_2.X25519.ECDSA-P256', 'tls=1.2 group=X25519 peer-key=ECDSA-P256'),
    ]
    for groups, version, metric, _ in cases:
        ok, output = openssl_s_client(LISTEN_PORT, 'client', 'root', groups, version)
        if not ok:
            raise Exception('handshake with {0} over TLS {1} failed:\n{2}'.format(groups, version, output))
        wait_for_metric(metric, lambda v: v >= 1)
        print_ok('counted {0}'.format(metric))

    prom = str(urlopen('https://{0}:{1}/_metrics/prometheus'.format(LOCALHOST, STATUS_PORT)).read(), 'utf-8')
    series = 'ghostunnel_conn_tls{group="CurveP256",peer_key="ECDSA-P256",version="1.3"}'
    if series not in prom:
        raise Exception('missing Prometheus series {0}'.format(series))

    # An untrusted client certificate fails the handshake on the server; the
    # log names what the client offered. In TLS 1.3 the client may finish its
    # side before the server's alert arrives, so its result is not checked.
    openssl_s_client(LISTEN_PORT, 'rogue_client', 'root', 'P-384', '1.3')

    terminate(ghostunnel)
    out, err = ghostunnel.communicate()
    logs = err.decode('utf-8', errors='replace') + out.decode('utf-8', errors='replace')
    print(logs)

    if not re.search(r'loaded certificate: \S*CN=server\S* \(ECDSA-P256 key\)', logs):
        raise Exception('server certificate key type not logged at startup')

    for _, _, _, params in cases:
        if not re.search(r'opening pipe: .*\[' + re.escape(params) + r'\]', logs):
            raise Exception('no "opening pipe" line with [{0}]'.format(params))
        if not re.search(r'closed pipe: .*\[forwarded .*\] \[' + re.escape(params) + r'\]', logs):
            raise Exception('no "closed pipe" line with [{0}]'.format(params))

    if not re.search(r'error on TLS handshake from .* \[offered versions=1\.3 groups=CurveP384\]', logs):
        raise Exception('handshake error does not name the offered versions and groups')

    # A classical client refused by GODEBUG=tlskex=pq is logged with its offer.
    pq_server = run_ghostunnel(['server',
                                '--listen={0}:{1}'.format(LOCALHOST, PQ_LISTEN_PORT),
                                '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                '--keystore=server.p12',
                                '--cacert=root.crt',
                                '--allow-ou=client',
                                '--status={0}:{1}'.format(LOCALHOST, PQ_STATUS_PORT)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               extra_env={'GODEBUG': 'tlskex=pq'})
    TcpClient(PQ_STATUS_PORT).connect(20)
    ok, output = openssl_s_client(PQ_LISTEN_PORT, 'client', 'root', 'P-256', '1.3')
    if ok:
        raise Exception('classical client must be refused under tlskex=pq:\n' + output)
    terminate(pq_server)
    out, err = pq_server.communicate()
    logs = err.decode('utf-8', errors='replace') + out.decode('utf-8', errors='replace')
    print(logs)
    if not re.search(r'error on TLS handshake from .* \[offered versions=1\.3 groups=CurveP256\]', logs):
        raise Exception('refused classical client not logged with its offer')
    print_ok('refused classical client logged with its offer')

    print_ok('OK')
finally:
    terminate(pq_server)
    terminate(ghostunnel)
    if backend:
        backend.stop()

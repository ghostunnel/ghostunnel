#!/usr/bin/env python3

"""
Tests that --require-pq-auth applies to an HTTPS CONNECT proxy like to any
other verified peer: a proxy with a classical (ECDSA) certificate is refused
before any CONNECT request reaches it, and a proxy with an ML-DSA certificate
is accepted. The tunnel target is ML-DSA as well, since the flag applies to it
too. Requires an ML-DSA capable certificate issuer and OpenSSL 3.5+ in Python.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TlsServer, check_mldsa_support, print_ok, run_ghostunnel, terminate, wait_for_status, LISTEN_PORT, TARGET_PORT
from connect_proxy import FAKE_TARGET, FakeConnectProxy

BASE_ARGS = ['client',
             '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
             '--target={0}:{1}'.format(FAKE_TARGET, TARGET_PORT),
             '--cert=client.crt',
             '--key=client.key',
             '--cacert=root.crt',
             '--require-pq-auth',
             '--connect-timeout=5s',
             '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)]

ghostunnel = None
proxies = []
try:
    check_mldsa_support()

    root = RootCert('root', algorithm='mldsa65')
    root.create_signed_cert('server', san='DNS:{}'.format(FAKE_TARGET), p12_password=None)
    root.create_signed_cert('client', p12_password=None)

    pq_proxy_root = RootCert('pq_proxy_root', algorithm='mldsa65')
    pq_proxy_root.create_signed_cert('pq_proxy', san='DNS:localhost,IP:127.0.0.1', p12_password=None)
    classical_proxy_root = RootCert('classical_proxy_root')
    classical_proxy_root.create_signed_cert('classical_proxy', san='DNS:localhost,IP:127.0.0.1', p12_password=None)

    # a classical proxy certificate is refused, even though its CA is trusted
    proxy = FakeConnectProxy(certfile='classical_proxy.crt', keyfile='classical_proxy.key')
    proxies.append(proxy)
    ghostunnel = run_ghostunnel(BASE_ARGS + ['--proxy=' + proxy.url(),
                                             '--proxy-cacert=classical_proxy_root.crt'])
    info = wait_for_status(lambda info: info.get('backend_error'))
    if info['backend_ok'] or 'post-quantum (ML-DSA) key is required' not in info['backend_error']:
        raise Exception('expected the classical proxy to be rejected, got: ' + str(info))
    print_ok("classical proxy rejected: " + info['backend_error'])
    try:
        SocketPair(TcpClient(LISTEN_PORT), TlsServer('server', 'root', TARGET_PORT), timeout=5)
        raise Exception('tunnel connection should not have reached the target')
    except TimeoutError:
        print_ok("tunnel connection did not reach the target")
    if proxy.seen_clients:
        raise Exception('proxy should not have received any CONNECT request, got: ' + str(proxy.seen_clients))
    terminate(ghostunnel)
    ghostunnel = None

    # an ML-DSA proxy certificate is accepted and the tunnel works end to end
    proxy = FakeConnectProxy(certfile='pq_proxy.crt', keyfile='pq_proxy.key')
    proxies.append(proxy)
    ghostunnel = run_ghostunnel(BASE_ARGS + ['--proxy=' + proxy.url(),
                                             '--proxy-cacert=pq_proxy_root.crt'])
    pair = SocketPair(TcpClient(LISTEN_PORT), TlsServer('server', 'root', TARGET_PORT))
    pair.validate_can_send_from_client('hello', 'client -> server')
    pair.validate_can_send_from_server('world', 'server -> client')
    pair.validate_closing_client_closes_server('client close -> server close')
    print_ok("ML-DSA proxy accepted, tunnel works")

    print_ok("OK")
finally:
    terminate(ghostunnel)
    for proxy in proxies:
        proxy.shutdown()

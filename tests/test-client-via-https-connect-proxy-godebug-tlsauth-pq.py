#!/usr/bin/env python3

"""
Tests that GODEBUG=tlsauth=pq applies to an HTTPS CONNECT proxy like to any
other verified peer: a proxy with a classical (ECDSA) certificate is refused
before any CONNECT request reaches it, and a proxy with an ML-DSA certificate
is accepted. The tunnel target is ML-DSA as well, since the setting applies to
it too. The ML-DSA proxy and target are ghostunnel servers (see
run_mldsa_peer), the proxy one in front of a plain fake proxy.
Requires OpenSSL 3.5+ in Python and a ghostunnel built with Go 1.27.5+, which
added the setting.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, SocketPair, TcpClient, TcpServer, check_mldsa_support, check_tls_policy_support, copy_mldsa_fixtures, get_free_port, print_ok, run_ghostunnel, run_mldsa_peer, terminate, wait_for_status, LISTEN_PORT, TARGET_PORT
from connect_proxy import FAKE_TARGET, FakeConnectProxy

PQ_ONLY = {'GODEBUG': 'tlsauth=pq'}
BASE_ARGS = ['client',
             '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
             '--target={0}:{1}'.format(FAKE_TARGET, TARGET_PORT),
             '--cert=pqclient.crt',
             '--key=pqclient.key',
             '--cacert=pqroot.crt',
             '--connect-timeout=5s',
             '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)]

BACKEND_PORT = get_free_port()
PROXY_TLS_PORT = get_free_port()
PROXY_STATUS_PORT = get_free_port()

ghostunnel = None
target = None
proxy_tls = None
proxies = []
try:
    check_tls_policy_support()
    # the status port serves the ML-DSA certificate to Python
    check_mldsa_support()

    # pqserver is valid for FAKE_TARGET and for localhost, so it serves as
    # the tunnel target and as the ML-DSA proxy.
    copy_mldsa_fixtures()
    classical_proxy_root = RootCert('classical_proxy_root')
    classical_proxy_root.create_signed_cert('classical_proxy', san='DNS:localhost,IP:127.0.0.1', p12_password=None)

    # A classical proxy certificate is refused, even though its CA is trusted.
    # Ghostunnel offers only ML-DSA signature algorithms, so the proxy may
    # abort the handshake itself (OpenSSL has no certificate to send) or Go
    # may reject the chain; either way the backend is reported as down.
    proxy = FakeConnectProxy(certfile='classical_proxy.crt', keyfile='classical_proxy.key')
    proxies.append(proxy)
    ghostunnel = run_ghostunnel(BASE_ARGS + ['--proxy=' + proxy.url(),
                                             '--proxy-cacert=classical_proxy_root.crt'],
                                extra_env=PQ_ONLY)
    info = wait_for_status(lambda info: info.get('backend_error'))
    if info['backend_ok'] or not info['backend_error']:
        raise Exception('expected the classical proxy to be rejected, got: ' + str(info))
    print_ok("classical proxy rejected: " + info['backend_error'])
    try:
        SocketPair(TcpClient(LISTEN_PORT), TcpServer(TARGET_PORT), timeout=5)
        raise Exception('tunnel connection should not have reached the target')
    except TimeoutError:
        print_ok("tunnel connection did not reach the target")
    if proxy.seen_clients:
        raise Exception('proxy should not have received any CONNECT request, got: ' + str(proxy.seen_clients))
    terminate(ghostunnel)
    ghostunnel = None

    # an ML-DSA proxy certificate is accepted and the tunnel works end to end
    proxy = FakeConnectProxy()
    proxies.append(proxy)
    proxy_tls = run_ghostunnel(['server',
                                '--listen={0}:{1}'.format(LOCALHOST, PROXY_TLS_PORT),
                                '--target={0}:{1}'.format(LOCALHOST, proxy.port),
                                '--cert=pqserver.crt',
                                '--key=pqserver.key',
                                '--disable-authentication',
                                '--status={0}:{1}'.format(LOCALHOST, PROXY_STATUS_PORT)])
    TcpClient(PROXY_STATUS_PORT).connect(20)
    target = run_mldsa_peer('server', TARGET_PORT, BACKEND_PORT)
    ghostunnel = run_ghostunnel(BASE_ARGS + ['--proxy=https://{0}:{1}'.format(LOCALHOST, PROXY_TLS_PORT),
                                             '--proxy-cacert=pqroot.crt'],
                                extra_env=PQ_ONLY)
    pair = SocketPair(TcpClient(LISTEN_PORT), TcpServer(BACKEND_PORT))
    pair.validate_can_send_from_client('hello', 'client -> server')
    pair.validate_can_send_from_server('world', 'server -> client')
    pair.validate_closing_client_closes_server('client close -> server close')
    print_ok("ML-DSA proxy accepted, tunnel works")

    print_ok("OK")
finally:
    terminate(ghostunnel)
    terminate(target)
    terminate(proxy_tls)
    for proxy in proxies:
        proxy.shutdown()

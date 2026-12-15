#!/usr/bin/env python3

"""
Tests that the PP2_TYPE_SSL TLV reports a non-zero verify field, no client
certificate flags and no client certificate sub-TLVs when the client did not
present a certificate (--disable-authentication with
--proxy-protocol-mode=tls-full).
"""

from common import LOCALHOST, RootCert, STATUS_PORT, TcpClient, \
                   TlsClient, print_ok, run_ghostunnel, terminate, \
                   LISTEN_PORT, TARGET_PORT, TIMEOUT, parse_tlvs
import socket
import struct

# PROXY protocol v2 signature (12 bytes)
PP2_SIGNATURE = b'\r\n\r\n\x00\r\nQUIT\n'

# TLV type constants
PP2_TYPE_SSL = 0x20
PP2_SUBTYPE_SSL_VERSION = 0x21
PP2_SUBTYPE_SSL_CN = 0x22
PP2_SUBTYPE_SSL_CLIENT_CERT = 0x28

# SSL client flags
PP2_CLIENT_SSL = 0x01
PP2_CLIENT_CERT_CONN = 0x02
PP2_CLIENT_CERT_SESS = 0x04


def recv_exact(sock, size):
    data = b''
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise Exception("connection closed before {0} bytes received".format(size))
        data += chunk
    return data


ghostunnel = None
try:
    # create certs
    root = RootCert('root')
    root.create_signed_cert('server')

    # start ghostunnel without client authentication
    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--keystore=server.p12',
                                 '--cacert=root.crt',
                                 '--disable-authentication',
                                 '--proxy-protocol-mode=tls-full',
                                 '--status={0}:{1}'.format(LOCALHOST,
                                                           STATUS_PORT)])

    # set up backend listener manually
    backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    backend.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    so_reuseport = getattr(socket, 'SO_REUSEPORT', None)
    if so_reuseport is not None:
        backend.setsockopt(socket.SOL_SOCKET, so_reuseport, 1)
    backend.settimeout(TIMEOUT)
    backend.bind((LOCALHOST, TARGET_PORT))
    backend.listen(1)

    # wait for ghostunnel to start
    TcpClient(STATUS_PORT).connect(20)

    # connect a TLS client that presents no certificate
    client = TlsClient(None, 'root', LISTEN_PORT)
    client.connect()

    # accept the backend connection
    conn, _ = backend.accept()
    conn.settimeout(TIMEOUT)

    # read the PROXY protocol v2 header
    header = recv_exact(conn, 16)
    if header[:12] != PP2_SIGNATURE:
        raise Exception("invalid PROXY protocol v2 signature")
    if header[12] != 0x21:
        raise Exception("expected v2 PROXY, got 0x{0:02x}".format(header[12]))
    print_ok("PROXY protocol v2 header verified")

    fam_proto = header[13]
    payload = recv_exact(conn, struct.unpack('!H', header[14:16])[0])

    # skip address data
    if fam_proto == 0x11:
        addr_size = 12
    elif fam_proto == 0x21:
        addr_size = 36
    else:
        raise Exception("unexpected address family: 0x{0:02x}".format(fam_proto))

    tlv_dict = {t: v for t, v in parse_tlvs(payload[addr_size:])}
    if PP2_TYPE_SSL not in tlv_dict:
        raise Exception("PP2_TYPE_SSL not found in TLVs")

    ssl_value = tlv_dict[PP2_TYPE_SSL]
    if len(ssl_value) < 5:
        raise Exception("PP2_TYPE_SSL value too short")

    # only PP2_CLIENT_SSL: no client cert on the connection or the session
    ssl_flags = ssl_value[0]
    if ssl_flags != PP2_CLIENT_SSL:
        raise Exception("expected flags=0x01 without a client cert, got 0x{0:02x}".format(ssl_flags))
    print_ok("PP2_TYPE_SSL flags correct: 0x{0:02x}".format(ssl_flags))

    # verify is zero only if a client cert was presented and verified
    ssl_verify = struct.unpack('!I', ssl_value[1:5])[0]
    if ssl_verify == 0:
        raise Exception("expected non-zero verify without a client cert, got 0")
    print_ok("PP2_TYPE_SSL verify={0} (non-zero)".format(ssl_verify))

    ssl_sub_dict = {t: v for t, v in parse_tlvs(ssl_value[5:])}
    if PP2_SUBTYPE_SSL_VERSION not in ssl_sub_dict:
        raise Exception("PP2_SUBTYPE_SSL_VERSION not found")
    if PP2_SUBTYPE_SSL_CN in ssl_sub_dict:
        raise Exception("PP2_SUBTYPE_SSL_CN should not be present without a client cert")
    if PP2_SUBTYPE_SSL_CLIENT_CERT in ssl_sub_dict:
        raise Exception("PP2_SUBTYPE_SSL_CLIENT_CERT should not be present without a client cert")
    print_ok("no client cert sub-TLVs present")

    # send application data and verify it passes through
    test_data = b'hello proxy protocol no client cert'
    client.get_socket().send(test_data)
    if recv_exact(conn, len(test_data)) != test_data:
        raise Exception("application data mismatch")
    print_ok("application data passed through correctly")

    conn.close()
    backend.close()
    client.cleanup()

    print_ok("OK")
finally:
    terminate(ghostunnel)

#!/usr/bin/env python3

"""TEMPORARY diagnostic for ML-DSA handshake failures in CI. Always fails so
that its output is printed. Remove before merging."""

from common import LOCALHOST, TcpClient, check_mldsa_support, copy_mldsa_fixtures, get_free_port, run_ghostunnel, terminate, LISTEN_PORT, STATUS_PORT, TARGET_PORT
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import traceback


def say(*args):
    print("DIAG:", *args, flush=True)


def py_to_py(server_sigalgs=None):
    """ML-DSA mutual TLS between two Python ssl endpoints."""
    port = get_free_port()
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain('pqserver.crt', 'pqserver.key')
    sctx.load_verify_locations(cafile='pqroot.crt')
    sctx.verify_mode = ssl.CERT_REQUIRED
    if server_sigalgs and hasattr(sctx, 'set_server_sigalgs'):
        sctx.set_server_sigalgs(server_sigalgs)
    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind((LOCALHOST, port))
    lsock.listen(1)
    result = {}

    def serve():
        try:
            conn, _ = lsock.accept()
            tls = sctx.wrap_socket(conn, server_side=True)
            result['server'] = "ok {0} {1}".format(tls.version(), tls.cipher())
            tls.close()
        except Exception as e:
            result['server'] = "error {0!r}".format(e)

    t = threading.Thread(target=serve)
    t.start()
    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cctx.load_cert_chain('pqclient.crt', 'pqclient.key')
    cctx.load_verify_locations(cafile='pqroot.crt')
    try:
        c = cctx.wrap_socket(socket.create_connection((LOCALHOST, port)), server_hostname='localhost')
        result['client'] = "ok {0} {1}".format(c.version(), c.cipher())
        c.close()
    except Exception as e:
        result['client'] = "error {0!r}".format(e)
    t.join(5)
    lsock.close()
    return result


def parse_client_hello(data):
    out = {}
    try:
        p = 5 + 4 + 2 + 32
        p += 1 + data[p]
        n = struct.unpack('>H', data[p:p + 2])[0]
        p += 2 + n
        p += 1 + data[p]
        end = p + 2 + struct.unpack('>H', data[p:p + 2])[0]
        p += 2
        while p + 4 <= min(end, len(data)):
            typ, ln = struct.unpack('>HH', data[p:p + 4])
            out[typ] = data[p + 4:p + 4 + ln]
            p += 4 + ln
    except Exception as e:
        say("client hello parse error", repr(e))
    return out


def u16list(body, skip):
    body = body[skip:]
    return ["0x%04x" % struct.unpack('>H', body[i:i + 2])[0] for i in range(0, len(body) - 1, 2)]


ghostunnel = None
try:
    check_mldsa_support()
    copy_mldsa_fixtures()

    say("python", sys.version)
    say("ssl", ssl.OPENSSL_VERSION, ssl.OPENSSL_VERSION_INFO)
    for cmd in (['openssl', 'version', '-a'], ['openssl', 'list', '-tls-signature-algorithms']):
        try:
            say(' '.join(cmd), '->', subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip()[:1500])
        except Exception as e:
            say(' '.join(cmd), 'failed', repr(e))

    say("python <-> python, default sigalgs:", py_to_py())
    say("python <-> python, server sigalgs mldsa65:", py_to_py('mldsa65'))

    # Capture the ClientHello that ghostunnel (Go) sends.
    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind((LOCALHOST, TARGET_PORT))
    lsock.listen(1)
    lsock.settimeout(15)
    ghostunnel = run_ghostunnel(['client',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target=localhost:{0}'.format(TARGET_PORT),
                                 '--keystore=pqclient.p12',
                                 '--storepass=changeit',
                                 '--cacert=pqroot.crt',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)])
    TcpClient(STATUS_PORT).connect(20)
    trigger = socket.create_connection((LOCALHOST, LISTEN_PORT))
    hello = b''
    try:
        conn, _ = lsock.accept()
        conn.settimeout(5)
        time.sleep(0.5)
        hello = conn.recv(16384)
        conn.close()
    except Exception as e:
        say("capture failed", repr(e))
    trigger.close()
    lsock.close()
    say("client hello bytes:", len(hello))
    ext = parse_client_hello(hello)
    say("extensions:", sorted(ext))
    if 13 in ext:
        say("signature_algorithms:", u16list(ext[13], 2))
    say("signature_algorithms_cert:", u16list(ext[50], 2) if 50 in ext else "absent")
    if 10 in ext:
        say("supported_groups:", u16list(ext[10], 2))
    if 43 in ext:
        say("supported_versions:", u16list(ext[43], 1))
except SystemExit:
    raise
except Exception:
    traceback.print_exc()
finally:
    terminate(ghostunnel)

say("done; failing on purpose so the output is shown")
sys.exit(1)

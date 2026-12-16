import subprocess
from subprocess import call, check_call, Popen, DEVNULL
from tempfile import mkdtemp
import atexit
import contextlib
import io
import itertools
import json
import hashlib
import select
import shutil
import sys
import threading
import time
import socket
import ssl
import os
import platform
import re
import signal
import struct
import tarfile
import urllib.error
import urllib.request

LOCALHOST = '127.0.0.1'
IS_WINDOWS = platform.system() == 'Windows'

# Certificate issuing and inspection live in crypto.py; re-exported here so
# tests keep importing everything from common.
from crypto import (  # noqa: E402,F401
    RootCert, check_ed25519_support, check_keytool, check_mldsa_support,
    convert_p12_to_jceks, copy_mldsa_fixtures, get_spki_pin, print_ok,
)
TIMEOUT = int(os.environ.get('GHOSTUNNEL_TEST_TIMEOUT', '10'))


def parse_tlvs(data):
    """Parse a PROXY protocol v2 TLV vector from raw bytes.

    Returns a list of (type, value) tuples."""
    tlvs = []
    i = 0
    while i < len(data):
        if i + 3 > len(data):
            raise Exception("truncated TLV at offset {0}".format(i))
        tlv_type = data[i]
        tlv_len = struct.unpack('!H', data[i+1:i+3])[0]
        i += 3
        if i + tlv_len > len(data):
            raise Exception("truncated TLV value at offset {0}".format(i))
        tlv_value = data[i:i+tlv_len]
        i += tlv_len
        tlvs.append((tlv_type, tlv_value))
    return tlvs


def _poll_sleep(iteration):
    """Exponential backoff: 0.05, 0.1, 0.2, 0.4, 0.8, 1.0, 1.0, ..."""
    time.sleep(min(0.05 * (2 ** iteration), 1.0))

# Store original directory paths before changing working directory
_TESTS_DIR = os.path.abspath(os.path.dirname(__file__) or '.')
_ROOT_DIR = os.path.abspath(os.path.join(_TESTS_DIR, '..'))
_GHOSTUNNEL_BINARY = os.path.join(_ROOT_DIR, 'ghostunnel.cover.exe' if IS_WINDOWS else 'ghostunnel.cover')
_COVERAGE_DIR = os.path.join(_ROOT_DIR, 'coverage')
os.makedirs(_COVERAGE_DIR, exist_ok=True)

# Monotonic counter used to give each ghostunnel invocation a unique
# GOCOVERDIR pod subdirectory (see coverage_pod_dir).
_coverage_pod = 0


def coverage_pod_dir():
    """Create a fresh GOCOVERDIR pod subdirectory for one ghostunnel invocation.

    Each invocation gets its own pod subdirectory. All tests run the same
    binary, so they all emit an identically-named covmeta.<hash> file via
    write-tmp-then-rename; sharing one directory across the ~NumCPU parallel
    test processes makes that rename race, and the runtime prints the failure
    to stderr (which trips test-server-quiet-all-logs). Per-invocation dirs
    give each process a private covmeta target; covdata merges the pods later.
    """
    global _coverage_pod
    _coverage_pod += 1
    pod_dir = os.path.join(
        _COVERAGE_DIR, 'integration', '{0}-{1}'.format(os.getpid(), _coverage_pod))
    os.makedirs(pod_dir, exist_ok=True)
    return pod_dir

_SO_REUSEPORT = getattr(socket, 'SO_REUSEPORT', None)

# Holds reservation sockets for ports allocated by get_free_port()
_extra_port_sockets = []
atexit.register(lambda: [s.close() for s in _extra_port_sockets])


def get_free_port(release=False):
    """Get an available port by binding to port 0.

    On platforms with SO_REUSEPORT, the reservation socket is kept open for
    the lifetime of the process to prevent other parallel test processes from
    being assigned the same port.  Pass release=True to close the socket
    immediately — use this when the caller will bind the port exclusively
    right away (e.g. port-conflict tests).

    On Windows (no SO_REUSEPORT), the socket is always closed immediately
    since co-binding is not possible."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if _SO_REUSEPORT is not None:
        s.setsockopt(socket.SOL_SOCKET, _SO_REUSEPORT, 1)
    s.bind((LOCALHOST, 0))
    port = s.getsockname()[1]
    if release or _SO_REUSEPORT is None:
        s.close()
    else:
        _extra_port_sockets.append(s)
    return port


# Allocate unique ports per test process at import time.
# Reservation sockets stay open for the lifetime of the process.
# Ghostunnel can co-bind because it also uses SO_REUSEPORT.
STATUS_PORT = get_free_port()
LISTEN_PORT = get_free_port()
TARGET_PORT = get_free_port()

def _test_tmpdir():
    """Override the default mkdtemp/mkstemp parent for fixtures.

    GHOSTUNNEL_TEST_TMPDIR lets the test environment redirect cert
    work dirs and unix-socket fixtures out of /tmp (which is in
    ghostunnel's landlock defaultReadWritePaths and therefore masks
    bugs in per-address rule installation). Unset: mkdtemp's default
    ($TMPDIR or /tmp), matching historical behavior.
    """
    return os.environ.get('GHOSTUNNEL_TEST_TMPDIR') or None


def temp_socket_path(name='ghostunnel-test-socket'):
    """Return a unix socket path in a fresh temp directory.

    The directory is removed at interpreter exit.
    """
    path = mkdtemp(dir=_test_tmpdir())
    atexit.register(shutil.rmtree, path, ignore_errors=True)
    return os.path.join(path, name)


# Create a per-test temporary working directory for cert file isolation
_WORK_DIR = mkdtemp(prefix='ghostunnel-test-', dir=_test_tmpdir())
os.chdir(_WORK_DIR)


def _cleanup_work_dir():
    """Clean up the temporary working directory on exit."""
    try:
        os.chdir(_TESTS_DIR)
        shutil.rmtree(_WORK_DIR, ignore_errors=True)
    except Exception:
        pass  # best-effort cleanup, may fail during interpreter shutdown


atexit.register(_cleanup_work_dir)


def run_ghostunnel(args, stdout=sys.stdout.buffer, stderr=sys.stderr.buffer, prefix=None, extra_env=None):
    """Helper to run ghostunnel in integration test mode. extra_env is a dict
    of additional environment variables (e.g. GODEBUG)."""

    # Set lower than default timeouts to speed up tests
    if not any('shutdown-timeout' in f for f in args):
        args.append('--shutdown-timeout=1s')
    if not any('close-timeout' in f for f in args):
        args.append('--close-timeout=1s')

    env = os.environ.copy()
    env["SYSTEMD_LOG_TARGET"] = "console"
    env["SYSTEMD_LOG_LEVEL"] = "debug"

    # Set GOCOVERDIR for binary-format coverage data (merged by go tool covdata).
    # The binary is built with go build -cover and writes coverage counters
    # to this directory on exit (including signal-triggered exits).
    env["GOCOVERDIR"] = coverage_pod_dir()
    if extra_env:
        env.update(extra_env)

    # Run ghostunnel directly with args (binary built with go build -cover)
    cmd = [_GHOSTUNNEL_BINARY] + args

    if prefix:
        cmd = prefix + cmd

    # Print cmd for debugging
    print_ok("running:\n {0}".format(' \\\n  '.join(cmd)))

    # On Windows, create a new process group so we can send CTRL_BREAK_EVENT
    # for graceful shutdown (TerminateProcess kills immediately without
    # allowing coverage data to be flushed).
    kwargs = {}
    if IS_WINDOWS:
        kwargs['creationflags'] = subprocess.CREATE_NEW_PROCESS_GROUP

    return Popen(cmd, stdout=stdout, stderr=stderr, env=env, **kwargs)

def assert_not_zero(ghostunnel):
    ret = ghostunnel.wait(timeout=5)
    if ret == 0:
        raise Exception(
            'ghostunnel terminated with zero, but expected otherwise')
    print_ok("OK (terminated)")

def ghostunnel_go_version():
    """Return the Go version the ghostunnel binary under test was built with,
    as a tuple such as (1, 27, 5), taken from its --version output."""
    env = os.environ.copy()
    env["GOCOVERDIR"] = coverage_pod_dir()
    out = subprocess.run([_GHOSTUNNEL_BINARY, '--version'], env=env, check=True,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.decode()
    m = re.search(r'built with (?:devel )?go(\d+)\.(\d+)(?:\.(\d+))?', out)
    if not m:
        raise Exception('unable to find the Go version in: ' + out)
    return tuple(int(g or 0) for g in m.groups())


def check_tls_policy_support():
    """Fail the test unless ghostunnel was built with Go 1.27.5 or later, which
    added the tlskex and tlsauth GODEBUG settings. Go ignores GODEBUG settings
    it does not know, so on an older build the policies would silently not
    apply. This is a failure, not a skip: the tests exist to enforce that the
    toolchain is new enough for the policies to work."""
    version = ghostunnel_go_version()
    if version < (1, 27, 5):
        print("FAIL: ghostunnel is built with Go {0}, the tlskex and tlsauth GODEBUG settings need Go 1.27.5+".format(
            '.'.join(str(v) for v in version)), file=sys.stderr)
        sys.exit(1)


def run_mldsa_peer(mode, listen_port, target_port):
    """Run a second ghostunnel with the ML-DSA fixture identity (see
    copy_mldsa_fixtures) as the TLS peer of the ghostunnel under test, and
    wait for it to start. In 'client' mode it listens for plain TCP on
    listen_port and connects to target_port as pqclient, expecting pqserver.
    In 'server' mode it listens for TLS on listen_port as pqserver, expects
    pqclient, and forwards to target_port. Either way it trusts only the
    ML-DSA root, so the other side has to present a chain under it.

    Python's ssl module cannot play this part: Go does not list ML-DSA in
    the signature_algorithms_cert extension (https://go.dev/issue/82536),
    and OpenSSL then refuses to send a certificate with an ML-DSA signature.
    It still verifies one, so Python peers work where only ghostunnel
    presents an ML-DSA certificate."""
    status_port = get_free_port()
    name, access = {'client': ('pqclient', '--verify-ou=pqserver'),
                    'server': ('pqserver', '--allow-ou=pqclient')}[mode]
    peer = run_ghostunnel([mode,
                           '--listen={0}:{1}'.format(LOCALHOST, listen_port),
                           '--target={0}:{1}'.format(LOCALHOST, target_port),
                           '--cert={0}.crt'.format(name),
                           '--key={0}.key'.format(name),
                           '--cacert=pqroot.crt',
                           access,
                           '--status={0}:{1}'.format(LOCALHOST, status_port)])
    try:
        TcpClient(status_port).connect(20)
    except Exception:
        terminate(peer)
        raise
    return peer


def terminate(ghostunnel):
    """Gracefully terminate ghostunnel (with timeout)"""
    print_ok("terminating ghostunnel instance")
    try:
        if ghostunnel:
            if IS_WINDOWS:
                # Send CTRL_BREAK_EVENT for graceful shutdown. Go catches
                # this as os.Interrupt, allowing signal handlers to run and
                # coverage data to be flushed. TerminateProcess (the default
                # for Popen.terminate on Windows) kills immediately.
                ghostunnel.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                ghostunnel.terminate()
            for i in range(10):
                try:
                    ghostunnel.wait(timeout=1)
                except Exception:
                    pass  # wait() may raise if process hasn't exited yet
                if ghostunnel.returncode is not None:
                    print_ok("ghostunnel stopped with exit code {0}".format(
                        ghostunnel.returncode))
                    return
                _poll_sleep(i)
            print_ok("timeout, killing ghostunnel")
            ghostunnel.kill()
    except Exception:
        pass  # best-effort termination, ignore errors during cleanup

def status_info():
    """Fetch info from status port"""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        return json.loads(urllib.request.urlopen(
            "https://{0}:{1}/_status".format(
                LOCALHOST, STATUS_PORT),
            context=ctx).read())
    except urllib.error.HTTPError as e:
        # Ignore 503 if it occurs
        # We just want the JSON in the response for testing
        return json.loads(e.read().decode())
    except Exception as e:
        print('unable to fetch status:', e)
        return None

def wait_for_status(predicate, timeout=30):
    """Poll status_info() until predicate(info) is truthy, with timeout."""
    deadline = time.time() + timeout
    iteration = 0
    while time.time() < deadline:
        info = status_info()
        if info and predicate(info):
            return info
        _poll_sleep(iteration)
        iteration += 1
    raise TimeoutError("status check timed out after {0}s".format(timeout))

def get_metrics(status_port=None):
    """Fetch metrics from the status port as a {name: value} dict.

    Metric names carry the configured prefix (default 'ghostunnel.'),
    e.g. 'ghostunnel.conn.open'. Returns None if the fetch fails."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        data = json.loads(urllib.request.urlopen(
            "https://{0}:{1}/_metrics?format=json".format(
                LOCALHOST, status_port or STATUS_PORT),
            context=ctx).read())
        return {item['metric']: item['value'] for item in data}
    except Exception as e:
        print('unable to fetch metrics:', e)
        return None


def wait_for_metric(name, predicate, timeout=30, status_port=None):
    """Poll get_metrics() until predicate(value) of the named metric is truthy.

    Returns the metric value that satisfied the predicate; raises
    TimeoutError (including the last observed value) otherwise."""
    deadline = time.time() + timeout
    iteration = 0
    last = None
    while time.time() < deadline:
        metrics = get_metrics(status_port)
        if metrics is not None and name in metrics:
            last = metrics[name]
            if predicate(last):
                return last
        _poll_sleep(iteration)
        iteration += 1
    raise TimeoutError(
        "metric {0} did not satisfy predicate after {1}s (last value: {2})".format(
            name, timeout, last))


def goroutine_count():
    """Return the current goroutine count via the pprof endpoint.

    Requires ghostunnel to be started with --enable-pprof. Raises on
    failure to fetch or parse."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    body = urllib.request.urlopen(
        "https://{0}:{1}/debug/pprof/goroutine?debug=1".format(
            LOCALHOST, STATUS_PORT),
        context=ctx).read().decode('utf-8')
    # First line looks like: "goroutine profile: total 12"
    first_line = body.splitlines()[0]
    return int(first_line.rsplit(' ', 1)[1])


def fd_count(pid):
    """Return the number of open file descriptors for pid.

    Only works on platforms with /proc (Linux); returns None elsewhere
    or if the pid has already exited."""
    try:
        return len(os.listdir('/proc/{0}/fd'.format(pid)))
    except OSError:
        return None


def recv_exact(sock, n):
    """Receive exactly n bytes from sock. Raises on premature EOF."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(1 << 16, n - len(buf)))
        if not chunk:
            raise Exception(
                "unexpected EOF after {0} of {1} bytes".format(len(buf), n))
        buf.extend(chunk)
    return bytes(buf)


# Defaults for bulk transfer tests. Individual operations should always make
# progress quickly, but give them more slack than TIMEOUT under parallel load.
BULK_TIMEOUT = max(TIMEOUT, 20)
BULK_SEND_CHUNK = 256 * 1024
BULK_RECV_CHUNK = 64 * 1024


def duplex_pump(sock, payload=b'', chunk_sizes=None, recv_limit=None,
                half_close_after_send=False, progress_timeout=BULK_TIMEOUT):
    """Full-duplex send+receive on one plain or TLS socket from a single thread.

    Concurrent SSL_read/SSL_write on the same SSL object from two threads is
    not safe, so this pumps both directions with a non-blocking select loop.
    Different sockets may be pumped from different threads.

    Sends payload in chunks sized by the chunk_sizes iterator (default
    BULK_SEND_CHUNK), optionally half-closing the write side once done, while
    receiving exactly recv_limit bytes (or until EOF if recv_limit is None).
    Returns (received_count, sha256_hexdigest). Raises TimeoutError if no
    forward progress happens for progress_timeout seconds."""
    would_block = (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError)
    sock.setblocking(False)
    if chunk_sizes is None:
        chunk_sizes = itertools.repeat(BULK_SEND_CHUNK)
    view = memoryview(payload)
    total = len(payload)
    sent = 0
    pending = None
    half_closed = False
    digest = hashlib.sha256()
    rcvd = 0
    eof = False
    last_progress = time.monotonic()

    def recv_done():
        return eof or (recv_limit is not None and rcvd >= recv_limit)

    try:
        while True:
            if sent >= total and half_close_after_send and not half_closed:
                # Half-close via the base class: SSLSocket.shutdown() would
                # drop the SSL object and downgrade later reads to raw reads.
                socket.socket.shutdown(sock, socket.SHUT_WR)
                half_closed = True
            if sent >= total and recv_done():
                break
            progressed = False
            try:
                while not recv_done():
                    want = BULK_RECV_CHUNK
                    if recv_limit is not None:
                        want = min(want, recv_limit - rcvd)
                    data = sock.recv(want)
                    if not data:
                        # EOF counts as progress: loop back to the exit
                        # check rather than reaching select() with nothing
                        # left to wait on, which Windows rejects.
                        eof = True
                        progressed = True
                        break
                    digest.update(data)
                    rcvd += len(data)
                    progressed = True
            except would_block:
                pass  # nothing to read right now; wait in select() below
            try:
                while sent < total:
                    if pending is None:
                        size = max(1, next(chunk_sizes))
                        pending = view[sent:sent + size]
                    n = sock.send(pending)
                    sent += n
                    pending = pending[n:] if n < len(pending) else None
                    progressed = True
            except would_block:
                pass  # send buffer full right now; wait in select() below
            if progressed:
                last_progress = time.monotonic()
                continue
            if time.monotonic() - last_progress > progress_timeout:
                raise TimeoutError(
                    "no progress for {0}s (sent {1}/{2} bytes, received {3})".format(
                        progress_timeout, sent, total, rcvd))
            rlist = [sock] if not recv_done() else []
            wlist = [sock] if sent < total else []
            select.select(rlist, wlist, [], 0.5)
    finally:
        sock.setblocking(True)
        sock.settimeout(TIMEOUT)
    return rcvd, digest.hexdigest()


class BackendServer:
    """Multi-connection TCP backend for load/stress tests.

    Unlike TcpServer (which accepts exactly one connection), this accepts
    any number of connections on the given port and handles each one on
    its own daemon thread via handler(conn). The default handler echoes
    all received data back until EOF.

    Tracks the number of accepted connections in self.accepted and
    collects handler exceptions in self.handler_errors (socket timeouts
    from idle/abandoned connections are recorded too; tests that expect
    ugly disconnects should filter accordingly).

    Pass unix_path to listen on a unix socket instead of a TCP port, and
    ssl_context to serve TLS (the handshake runs on the handler thread)."""

    def __init__(self, port=None, handler=None, conn_timeout=None,
                 unix_path=None, ssl_context=None):
        self.port = port if port is not None else TARGET_PORT
        self.unix_path = unix_path
        self.ssl_context = ssl_context
        self.handler = handler if handler is not None else self.echo_handler
        self.conn_timeout = conn_timeout if conn_timeout is not None else TIMEOUT
        self.accepted = 0
        self.handler_errors = []
        self.listener = None
        self._accept_thread = None
        self._stopped = False

    @staticmethod
    def echo_handler(conn):
        while True:
            data = conn.recv(1 << 16)
            if not data:
                break
            conn.sendall(data)

    def start(self):
        if self.unix_path is not None:
            self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.listener.bind(self.unix_path)
        else:
            self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if _SO_REUSEPORT is not None:
                self.listener.setsockopt(socket.SOL_SOCKET, _SO_REUSEPORT, 1)
            self.listener.bind((LOCALHOST, self.port))
        self.listener.listen(128)
        self._accept_thread = threading.Thread(
            target=self._accept_loop, daemon=True)
        self._accept_thread.start()
        return self

    def _accept_loop(self):
        while not self._stopped:
            # snapshot: stop() nulls self.listener concurrently
            listener = self.listener
            if listener is None:
                return
            try:
                conn, _ = listener.accept()
            except OSError:
                return  # listener closed by stop()
            self.accepted += 1
            threading.Thread(
                target=self._run_handler, args=(conn,), daemon=True).start()

    def _run_handler(self, conn):
        try:
            conn.settimeout(self.conn_timeout)
            if self.ssl_context is not None:
                conn = self.ssl_context.wrap_socket(conn, server_side=True)
            self.handler(conn)
        except Exception as e:
            self.handler_errors.append(e)
        finally:
            try:
                conn.close()
            except OSError:
                pass  # socket may already be closed by the handler or the peer

    def stop(self):
        self._stopped = True
        listener = self.listener
        self.listener = None
        if listener:
            try:
                # shutdown() wakes a thread blocked in accept() (close alone
                # does not: the blocked accept holds a kernel reference, and
                # with SO_REUSEPORT the zombie listener would keep stealing
                # connections from a replacement server on the same port).
                listener.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # already closed, or platform disallows shutdown here
            try:
                listener.close()
            except OSError:
                pass  # already closed during teardown
        thread = self._accept_thread
        self._accept_thread = None
        if thread is not None:
            thread.join(timeout=1)
            if thread.is_alive():
                # shutdown() didn't wake accept() on this platform; poke it
                # with a throwaway connection (harmlessly bumps .accepted).
                try:
                    if self.unix_path is not None:
                        poke = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        poke.settimeout(1)
                        poke.connect(self.unix_path)
                    else:
                        poke = socket.create_connection(
                            (LOCALHOST, self.port), timeout=1)
                    poke.close()
                except OSError:
                    pass  # nothing accepting anymore; the join below still bounds exit
                thread.join(timeout=5)
        if self.unix_path is not None:
            try:
                os.remove(self.unix_path)
            except OSError:
                pass  # already removed


def assert_connection_rejected(client, server, name, timeout_ok=True, timeout=2):
    """Assert that a SocketPair connection is rejected.

    By default accepts both ssl.SSLError and TimeoutError (appropriate for
    server-side rejection tests). Pass timeout_ok=False to only accept
    ssl.SSLError — use this for client-side tests where ghostunnel performs
    the TLS verification and should fail the handshake immediately.

    A connection reset or abort also counts as a rejection. When ghostunnel
    refuses the peer's certificate it closes the socket in the middle of the
    handshake, with the rest of the peer's flight still unread, and on
    Windows that can reach the peer as a reset before the TLS alert does.

    When timeout_ok is True, a short timeout (default 2s, capped at TIMEOUT)
    is used on the backend accept to avoid waiting the full TIMEOUT (10s) for
    connections that will never be forwarded."""
    rejected = (ssl.SSLError, ConnectionResetError, ConnectionAbortedError)
    try:
        SocketPair(client, server, timeout=min(timeout, TIMEOUT) if timeout_ok else None)
        raise Exception('failed to reject {0}'.format(name))
    except rejected:
        print_ok("{0} correctly rejected".format(name))
    except TimeoutError as exc:
        if timeout_ok:
            print_ok("{0} correctly rejected".format(name))
        else:
            raise Exception('expected ssl.SSLError rejecting {0}, got TimeoutError'.format(name)) from exc
    except Exception as exc:
        # TlsClient.connect wraps the handshake error, e.g. when ghostunnel
        # refuses the client certificate during a TLS 1.2 handshake
        if not isinstance(exc.__cause__, rejected):
            raise
        print_ok("{0} correctly rejected".format(name))


# TLS named groups (IANA "TLS Supported Groups" registry).
TLS_GROUPS = {
    0x0017: 'P-256',
    0x0018: 'P-384',
    0x0019: 'P-521',
    0x001d: 'X25519',
    0x0100: 'ffdhe2048',
    0x0202: 'MLKEM1024',
    0x11eb: 'SecP256r1MLKEM768',
    0x11ec: 'X25519MLKEM768',
    0x11ed: 'SecP384r1MLKEM1024',
}

CLASSICAL_GROUPS = ('P-256', 'P-384', 'P-521', 'X25519')


class ClientHelloCapture:
    """Listens on port right away, so the listener is ready before the peer
    is made to connect. capture() then accepts one plain TCP connection,
    reads the TLS ClientHello and closes the connection without answering."""

    def __init__(self, port, timeout=TIMEOUT):
        self.timeout = timeout
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.settimeout(timeout)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if _SO_REUSEPORT is not None:
            # co-bind with the reservation socket from get_free_port
            self.listener.setsockopt(socket.SOL_SOCKET, _SO_REUSEPORT, 1)
        self.listener.bind((LOCALHOST, port))
        self.listener.listen(1)

    def capture(self):
        """Returns (supported_groups, key_share_groups), each a list of group
        names (see TLS_GROUPS; unknown groups are given as hex) in the order
        the peer sent them."""
        try:
            conn, _ = self.listener.accept()
        finally:
            self.listener.close()
        return _read_client_hello(conn, self.timeout)


def _read_client_hello(conn, timeout):
    with conn:
        conn.settimeout(timeout)
        # the ClientHello may span several records
        handshake = b''
        while len(handshake) < 4 or len(handshake) < 4 + int.from_bytes(handshake[1:4], 'big'):
            content_type, _, length = struct.unpack('!BHH', recv_exact(conn, 5))
            if content_type != 22:
                raise Exception('expected a handshake record, got content type {0}'.format(content_type))
            handshake += recv_exact(conn, length)
    if handshake[0] != 1:
        raise Exception('expected a ClientHello, got handshake type {0}'.format(handshake[0]))

    body = handshake[4:4 + int.from_bytes(handshake[1:4], 'big')]
    pos = 2 + 32  # legacy_version, random
    pos += 1 + body[pos]  # legacy_session_id
    pos += 2 + int.from_bytes(body[pos:pos + 2], 'big')  # cipher_suites
    pos += 1 + body[pos]  # legacy_compression_methods
    end = pos + 2 + int.from_bytes(body[pos:pos + 2], 'big')
    pos += 2
    extensions = {}
    while pos < end:
        ext_type, ext_len = struct.unpack('!HH', body[pos:pos + 4])
        extensions[ext_type] = body[pos + 4:pos + 4 + ext_len]
        pos += 4 + ext_len

    def name(group):
        return TLS_GROUPS.get(group, '0x{0:04x}'.format(group))

    supported_groups = []
    data = extensions.get(0x000a, b'\x00\x00')
    for i in range(2, 2 + int.from_bytes(data[:2], 'big'), 2):
        supported_groups.append(name(int.from_bytes(data[i:i + 2], 'big')))

    key_shares = []
    data = extensions.get(0x0033, b'\x00\x00')
    i = 2
    while i < 2 + int.from_bytes(data[:2], 'big'):
        group, length = struct.unpack('!HH', data[i:i + 4])
        key_shares.append(name(group))
        i += 4 + length
    return supported_groups, key_shares


def openssl_s_client(port, cert, ca, groups, tls_version=None):
    """Run a TLS handshake against port with the openssl command-line client,
    which, unlike Python's ssl module, can choose the groups it offers.
    groups is an OpenSSL -groups list; the first group gets the key share.
    tls_version is '1.2' or '1.3' to pin the protocol version.
    Returns (succeeded, output). On success, output holds the
    "Server Temp Key" line, see openssl_temp_key. If the openssl tool does not
    support a group in the list, it fails without connecting, and output does
    not contain "CONNECTED"."""
    cmd = ['openssl', 's_client',
           '-connect', '{0}:{1}'.format(LOCALHOST, port),
           '-servername', 'localhost',
           '-cert', cert + '.crt', '-key', cert + '.key',
           '-CAfile', ca + '.crt',
           '-verify_return_error',
           '-groups', groups]
    if tls_version is not None:
        cmd.append('-tls' + tls_version.replace('.', '_'))
    print_ok("running: {0}".format(' '.join(cmd)))
    result = subprocess.run(cmd, stdin=DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=TIMEOUT)
    return result.returncode == 0, result.stdout.decode(errors='replace')


def openssl_temp_key(output):
    """Return the key exchange group of an openssl_s_client handshake, as
    named in its "Server Temp Key" line: 'X25519', 'P-256', 'P-384' or 'P-521'."""
    # "Server Temp Key" up to OpenSSL 3.4, "Peer Temp Key" from 3.5
    m = re.search(r'(?:Server|Peer) Temp Key: (?:ECDH, )?(\w+)', output)
    if not m:
        raise Exception('no "Server Temp Key" or "Peer Temp Key" in openssl s_client output:\n' + output)
    return {'prime256v1': 'P-256', 'secp384r1': 'P-384',
            'secp521r1': 'P-521'}.get(m.group(1), m.group(1))


def create_default_certs(algorithm='ecdsa'):
    """Create standard root, server, and client certificates.

    Returns the RootCert object. Callers should call root.cleanup()
    in their finally block to clean up temporary cert files."""
    root = RootCert('root', algorithm=algorithm)
    root.create_signed_cert('server')
    root.create_signed_cert('client')
    return root


def start_ghostunnel_server(extra_args=None, keystore='server.p12',
                            cacert='root.crt', allow_ou='client', **kwargs):
    """Start ghostunnel in server mode with standard listen/target/status args.

    Pass allow_ou=None to omit --allow-ou (e.g. for --disable-authentication tests)."""
    args = ['server',
            '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
            '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
            '--keystore={0}'.format(keystore),
            '--cacert={0}'.format(cacert),
            '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)]
    if allow_ou is not None:
        args.append('--allow-ou={0}'.format(allow_ou))
    if extra_args:
        args.extend(extra_args)
    return run_ghostunnel(args, **kwargs)


def start_ghostunnel_client(extra_args=None, keystore='client.p12',
                            cacert='root.crt', **kwargs):
    """Start ghostunnel in client mode with standard listen/target/status args."""
    args = ['client',
            '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
            '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
            '--keystore={0}'.format(keystore),
            '--cacert={0}'.format(cacert),
            '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT)]
    if extra_args:
        args.extend(extra_args)
    return run_ghostunnel(args, **kwargs)


EXPECTED_SERVER_METRICS = [
    "ghostunnel.accept.total",
    "ghostunnel.accept.success",
    "ghostunnel.accept.timeout",
    "ghostunnel.accept.error",
    "ghostunnel.conn.open",
    "ghostunnel.conn.lifetime.count",
    "ghostunnel.conn.lifetime.mean",
    "ghostunnel.conn.lifetime.50-percentile",
    "ghostunnel.conn.lifetime.75-percentile",
    "ghostunnel.conn.lifetime.95-percentile",
    "ghostunnel.conn.lifetime.99-percentile",
    "ghostunnel.conn.handshake.count",
    "ghostunnel.conn.handshake.mean",
    "ghostunnel.conn.handshake.50-percentile",
    "ghostunnel.conn.handshake.75-percentile",
    "ghostunnel.conn.handshake.95-percentile",
    "ghostunnel.conn.handshake.99-percentile",
]


def require_pebble():
    """Skip the test unless the Pebble ACME test server is available.

    Pebble (https://github.com/letsencrypt/pebble) is Let's Encrypt's
    mini-CA for local testing. We look for it on PATH; if absent, skip.
    """
    if not shutil.which('pebble'):
        print("pebble (Let's Encrypt test ACME server) not available on PATH",
              file=sys.stderr)
        sys.exit(2)


def start_pebble(work_dir, directory_port, mgmt_port, tls_alpn_port,
                 cert_validity_seconds=7776000):
    """Start a Pebble ACME server bound to the given ports.

    work_dir                : writable directory for Pebble's config + key
                              files
    directory_port          : port for the ACME directory HTTPS endpoint
    mgmt_port               : port for Pebble's management HTTP API
    tls_alpn_port           : port Pebble will dial to perform TLS-ALPN-01
                              validation (must be where ghostunnel listens)
    cert_validity_seconds   : validity period of issued certs, in seconds.
                              Default 90 days; tests that want a quick
                              renewal can pass a small value (e.g. 30) to
                              force certmagic to renew soon.

    Returns (Popen handle, directory_url, ca_cert_path).
    The caller is responsible for terminate_pebble() in finally.
    """
    # Pebble needs its own self-signed cert for the directory endpoint.
    # We use openssl to generate one. The CA cert path is returned so the
    # ACME client (ghostunnel) can be told to trust it via PEBBLE_CA env
    # var when launched (Go's crypto/x509 honors SSL_CERT_FILE).
    pebble_key = os.path.join(work_dir, 'pebble.key')
    pebble_crt = os.path.join(work_dir, 'pebble.crt')
    check_call(
        'openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 '
        '-nodes -days 1 -subj /CN=pebble '
        '-addext subjectAltName=DNS:localhost,IP:127.0.0.1 '
        '-keyout {0} -out {1}'.format(pebble_key, pebble_crt),
        shell=True, stdout=DEVNULL, stderr=DEVNULL)

    config_path = os.path.join(work_dir, 'pebble-config.json')
    config = {
        "pebble": {
            "listenAddress": "{0}:{1}".format(LOCALHOST, directory_port),
            "managementListenAddress": "{0}:{1}".format(LOCALHOST, mgmt_port),
            "certificate": pebble_crt,
            "privateKey": pebble_key,
            "httpPort": 80,  # unused (we run TLS-ALPN-01 only)
            "tlsPort": tls_alpn_port,
            "ocspResponderURL": "",
            "externalAccountBindingRequired": False,
            "profiles": {
                "default": {
                    "description": "ghostunnel integration test",
                    "validityPeriod": int(cert_validity_seconds),
                },
            },
        }
    }
    with open(config_path, 'w') as f:
        json.dump(config, f)

    env = os.environ.copy()
    # Make validations deterministic: no random sleep, never reject valid
    # challenges. We still want real TLS-ALPN-01 validation to happen.
    env['PEBBLE_VA_NOSLEEP'] = '1'
    env['PEBBLE_VA_ALWAYS_VALID'] = '0'
    # Skip CAA checks; we have no DNS in tests.
    env['PEBBLE_VA_NOCAACHECK'] = '1'
    # Force a fresh TLS-ALPN-01 challenge on every renewal. Pebble's
    # default reuses a still-valid authz 50% of the time, which would
    # let a renewal succeed without actually dialing the listener.
    env['PEBBLE_AUTHZREUSE'] = '0'

    handle = Popen(
        ['pebble', '-config', config_path, '-strict'],
        stdout=sys.stderr.buffer, stderr=sys.stderr.buffer, env=env)

    directory_url = 'https://{0}:{1}/dir'.format(LOCALHOST, directory_port)

    # Poll the directory endpoint until it responds.
    ctx = ssl.create_default_context(cafile=pebble_crt)
    deadline = time.time() + 15
    iteration = 0
    while time.time() < deadline:
        if handle.poll() is not None:
            raise RuntimeError(
                "pebble exited prematurely with code {0}".format(handle.returncode))
        try:
            urllib.request.urlopen(directory_url, context=ctx, timeout=2).read()
            return handle, directory_url, pebble_crt
        except Exception:
            _poll_sleep(iteration)
            iteration += 1
    handle.terminate()
    raise TimeoutError("pebble directory endpoint did not respond in time")


def terminate_pebble(handle):
    """Gracefully terminate Pebble. Best-effort: cleanup must not raise."""
    if handle is None:
        return
    try:
        handle.terminate()
        try:
            handle.wait(timeout=5)
        except subprocess.TimeoutExpired:
            handle.kill()
    except OSError:
        # Process already gone (race with natural exit). Nothing to clean up.
        pass


def require_platform(*platforms):
    """Skip the test unless running on one of the specified platforms.

    Platform names match platform.system() output: 'Darwin', 'Linux', 'Windows'.
    The special name 'BSD' matches any platform ending in 'BSD'
    (e.g. FreeBSD, OpenBSD, NetBSD).
    """
    current = platform.system()
    if current in platforms:
        return
    if 'BSD' in platforms and current.endswith('BSD'):
        return
    print("skipped: requires {0} (running on {1})".format(
        '/'.join(platforms), current), file=sys.stderr)
    sys.exit(2)

def require_admin():
    """Skip the test (exit 2) unless running with Administrator/root privileges.

    On POSIX, this means euid == 0 — needed e.g. to bind privileged ports.
    On Windows, this calls into shell32 to check the admin token.
    """
    if IS_WINDOWS:
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            print("requires Administrator privileges, skipping", file=sys.stderr)
            sys.exit(2)
        return
    if os.geteuid() != 0:
        print("requires root privileges, skipping", file=sys.stderr)
        sys.exit(2)


def reload_args():
    """Extra args to enable certificate reload on Windows via --timed-reload."""
    return ['--timed-reload=1s'] if IS_WINDOWS else []

def replace_file(src, dst):
    """Atomically replace dst with src, like os.replace.

    On Windows the replace fails with PermissionError while another process
    has dst open, which happens when ghostunnel is in the middle of a
    --timed-reload cycle and is reading the file. The reload holds the file
    only briefly, so retry for a few seconds."""
    deadline = time.time() + 5
    while True:
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if not IS_WINDOWS or time.time() >= deadline:
                raise
            time.sleep(0.05)


def trigger_reload(ghostunnel):
    """Trigger a certificate/config reload.

    On Unix, sends SIGUSR1 to the process.
    On Windows, waits until the timed-reload cycle is observed via the
    status endpoint (requires --timed-reload=1s)."""
    if IS_WINDOWS:
        pre = status_info()
        pre_reload = pre.get('last_reload') if pre else None
        wait_for_status(
            lambda info: info.get('last_reload') != pre_reload, timeout=10)
    else:
        import signal as _signal
        ghostunnel.send_signal(_signal.SIGUSR1)

@contextlib.contextmanager
def idle_backend(port=None):
    """Hold a listening socket on the backend port without accepting anything.

    The /_status backend check dials the target port. Between connections no
    test backend is listening there, and get_free_port keeps a reservation
    socket bound to it, so the SYN is dropped rather than refused and the check
    waits out a TCP connect timeout instead — around eight seconds per status
    request on macOS. Tests that poll the status endpoint while no backend is
    up, such as around a reload, can wrap that in this helper to keep the check
    prompt. Connections land in the accept backlog and are dropped when the
    socket closes."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if _SO_REUSEPORT is not None:
        listener.setsockopt(socket.SOL_SOCKET, _SO_REUSEPORT, 1)
    try:
        listener.bind((LOCALHOST, port if port is not None else TARGET_PORT))
        listener.listen(16)
        yield
    finally:
        listener.close()

def reload_and_wait(ghostunnel, timeout=30):
    """Trigger a reload and wait for it to finish.

    Waiting for last_reload to change is not enough on its own: it is stamped
    when the reload starts (see statusHandler.Reloading), before the keystore,
    trust store and OPA policy are re-read. A connection opened right after
    can still be evaluated against the pre-reload configuration, which made
    test-client-verify-opa flaky on slow CI runners. Wait for the status to
    return to 'listening' as well, which happens once the reloaded
    configuration is in effect and outstanding TLS sessions have been
    invalidated. Use this, not a bare trigger_reload plus a last_reload
    check, whenever a test depends on the reloaded configuration."""
    pre = status_info()
    pre_reload = pre.get('last_reload') if pre else None
    trigger_reload(ghostunnel)
    return wait_for_status(
        lambda info: info.get('last_reload') != pre_reload and
        info.get('message') == 'listening',
        timeout=timeout)

def write_opa_bundle(path, rego):
    """Write an OPA bundle (tar.gz) containing a single policy module."""
    def add(tar, name, content):
        info = tarfile.TarInfo(name)
        info.size = len(content)
        tar.addfile(info, io.BytesIO(content))

    with tarfile.open(path, 'w:gz') as tar:
        add(tar, '/.manifest', json.dumps(
            {"revision": "", "roots": [""], "rego_version": 1}).encode())
        add(tar, '/data.json', b'{}')
        add(tar, '/policy/policy.rego', rego.encode())

def wrap_socket(socket, keyfile=None, certfile=None, ca_certs=None, cert_reqs=ssl.CERT_REQUIRED, server_side=False, alpn=None,
                ecdh_curve=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if certfile is not None and keyfile is not None:
        ctx.load_cert_chain(certfile, keyfile)
    if ca_certs is not None:
        ctx.load_verify_locations(cafile=ca_certs)
    ctx.verify_mode = cert_reqs
    if alpn is not None:
        ctx.set_alpn_protocols(alpn)
    if ecdh_curve is not None:
        # the only key exchange group the server accepts, e.g. 'prime256v1'
        ctx.set_ecdh_curve(ecdh_curve)
    return ctx.wrap_socket(socket, server_side=server_side)

def urlopen(path):
    context = ssl.create_default_context(cafile='root.crt')
    return urllib.request.urlopen(path, context=context)


def _get_ou(peercert):
    """Extract organizationalUnitName from a peer certificate subject."""
    for rdn in peercert.get('subject', ()):
        for attr_type, attr_value in rdn:
            if attr_type == 'organizationalUnitName':
                return attr_value
    return None

######################### Abstract #########################


class MySocket:
    def __init__(self):
        self.socket = None

    def get_socket(self):
        return self.socket

    def selected_alpn_protocol(self):
        """Protocol negotiated via ALPN, or None if ALPN wasn't used."""
        return self.socket.selected_alpn_protocol()

    def cleanup(self):
        if self.socket:
            self.socket.close()
        self.socket = None

######################### TCP #########################


class TcpClient(MySocket):
    def __init__(self, port):
        super().__init__()
        self.port = port

    def connect(self, attempts=1, msg=''):
        for i in range(attempts):
            try:
                self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.socket.settimeout(TIMEOUT)
                self.socket.connect((LOCALHOST, self.port))
                print_ok(msg)
                return
            except Exception as e:
                print(e)
            print(
                "failed to connect to {0}. Trying again...".format(self.port))
            _poll_sleep(i)

        raise Exception("Failed to connect to {0}".format(self.port))


class TcpServer(MySocket):
    def __init__(self, port):
        super().__init__()
        self.port = port
        self.listener = None

    def listen(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.settimeout(TIMEOUT)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if _SO_REUSEPORT is not None:
            self.listener.setsockopt(socket.SOL_SOCKET, _SO_REUSEPORT, 1)
        self.listener.bind((LOCALHOST, self.port))
        self.listener.listen(1)

    def accept(self):
        self.socket, _ = self.listener.accept()
        self.socket.settimeout(TIMEOUT)
        self.listener.close()
        self.listener = None

    def cleanup(self):
        super().cleanup()
        if self.listener:
            self.listener.close()
        self.listener = None

######################### TLS #########################


class TlsClient(MySocket):
    def __init__(self, cert, ca, port, min_version=None, max_version=None,
                 alpn=None):
        super().__init__()
        self.cert = cert
        self.ca = ca
        self.port = port
        self.min_version = min_version
        self.max_version = max_version
        self.alpn = alpn

    def connect(self, attempts=1, peer=None):
        last_error = None
        for i in range(attempts):
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.verify_mode = ssl.CERT_REQUIRED
                if self.ca:
                    ctx.load_verify_locations(cafile=self.ca + '.crt')
                if self.cert:
                    ctx.load_cert_chain(self.cert + '.crt', self.cert + '.key')
                ctx.minimum_version = self.min_version if self.min_version is not None else ssl.TLSVersion.TLSv1_2
                if self.max_version is not None:
                    ctx.maximum_version = self.max_version
                if self.alpn is not None:
                    ctx.set_alpn_protocols(self.alpn)

                # First create TCP connection
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(TIMEOUT)
                self.socket = ctx.wrap_socket(sock, server_hostname=peer if peer else LOCALHOST)
                self.socket.connect((LOCALHOST, self.port))
                return
            except Exception as e:
                last_error = e
                print('connection attempt {0} failed, error: {1}'.format(i, e))
                _poll_sleep(i)

        raise Exception("connection failed after {0} attempts".format(
            attempts)) from last_error


def resumable_client_context(cert, ca, version=None):
    """Build an ssl.SSLContext for use with ResumableTlsClient.

    The context is deliberately created once and reused across connections:
    CPython only accepts a session on a socket created from the context that
    produced it. Pass an ssl.TLSVersion as `version` to pin the handshake to a
    single TLS version."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=ca + '.crt')
    ctx.load_cert_chain(cert + '.crt', cert + '.key')
    ctx.minimum_version = version if version is not None else ssl.TLSVersion.TLSv1_2
    if version is not None:
        ctx.maximum_version = version
    return ctx


class ResumableTlsClient(MySocket):
    """TLS client that can replay a saved TLS session on a later connection,
    so the server sees a resumed handshake instead of a full one.

    The caller supplies (and reuses) the ssl.SSLContext, see
    resumable_client_context. Read session_reused after connecting to find out
    whether the server accepted the session; call save_session to capture the
    session for the next connection."""

    def __init__(self, ctx, session=None, port=None):
        super().__init__()
        self.ctx = ctx
        self.port = port if port is not None else LISTEN_PORT
        self.session = session
        self.session_reused = None

    def connect(self, attempts=1, peer=None):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(TIMEOUT)
        self.socket = self.ctx.wrap_socket(
            sock, server_hostname=peer if peer else LOCALHOST,
            session=self.session)
        self.socket.connect((LOCALHOST, self.port))
        self.session_reused = self.socket.session_reused

    def save_session(self):
        """Capture the session so a later client can resume it.

        Under TLS 1.2 the ticket arrives during the handshake, but under TLS
        1.3 it is sent afterwards, so callers must exchange data (and read from
        the connection) before calling this."""
        self.session = self.socket.session
        return self.session


class TlsServer(MySocket):
    def __init__(
            self,
            cert,
            ca,
            port,
            cert_reqs=ssl.CERT_REQUIRED,
            alpn=None,
            ecdh_curve=None):
        super().__init__()
        self.cert = cert
        self.ca = ca
        self.port = port
        self.cert_reqs = cert_reqs
        self.alpn = alpn
        self.ecdh_curve = ecdh_curve
        self.tls_listener = None

    def listen(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.settimeout(TIMEOUT)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if _SO_REUSEPORT is not None:
            listener.setsockopt(socket.SOL_SOCKET, _SO_REUSEPORT, 1)
        listener.bind((LOCALHOST, self.port))
        listener.listen(1)
        self.tls_listener = wrap_socket(listener,
                                            server_side=True,
                                            keyfile='{0}.key'.format(
                                                self.cert),
                                            certfile='{0}.crt'.format(
                                                self.cert),
                                            ca_certs='{0}.crt'.format(self.ca),
                                            cert_reqs=self.cert_reqs,
                                            alpn=self.alpn,
                                            ecdh_curve=self.ecdh_curve)

    def accept(self):
        self.socket, _ = self.tls_listener.accept()
        self.socket.settimeout(TIMEOUT)
        self.tls_listener.close()
        self.tls_listener = None

    def validate_client_cert(self, ou):
        actual = _get_ou(self.socket.getpeercert())
        if actual == ou:
            return
        raise Exception("did not connect to expected peer: got {}, wanted: {}".format(
                        actual, ou))

    def cleanup(self):
        super().cleanup()
        if self.tls_listener:
            self.tls_listener.close()
        self.tls_listener = None

######################### UNIX SOCKET #########################


class UnixClient(MySocket):
    def __init__(self):
        super().__init__()
        self.socket_path = os.path.join(mkdtemp(dir=_test_tmpdir()), 'ghostunnel-test-socket')

    def get_socket_path(self):
        return self.socket_path

    def connect(self, attempts=1, msg=''):
        for i in range(attempts):
            try:
                self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.socket.settimeout(TIMEOUT)
                self.socket.connect(self.socket_path)
                print_ok(msg)
                return
            except Exception as e:
                print(e)
            print("failed to connect to {0}. Trying again...".format(
                self.socket_path))
            _poll_sleep(i)

        raise Exception("Failed to connect to {0}".format(self.socket_path))

    def cleanup(self):
        super().cleanup()
        os.remove(self.socket_path)
        os.rmdir(os.path.dirname(self.socket_path))


class UnixServer(MySocket):
    def __init__(self):
        super().__init__()
        self.socket_path = os.path.join(mkdtemp(dir=_test_tmpdir()), 'ghostunnel-test-socket')
        self.listening = False
        self.listener = None

    def get_socket_path(self):
        return self.socket_path

    def listen(self):
        if self.listening:
            return
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.settimeout(TIMEOUT)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(self.socket_path)
        self.listener.listen(1)
        self.listening = True

    def accept(self):
        self.socket, _ = self.listener.accept()
        self.socket.settimeout(TIMEOUT)

    def cleanup(self):
        super().cleanup()
        if self.listener:
            self.listener.close()
        self.listener = None
        os.remove(self.socket_path)


class TlsUnixServer(MySocket):
    """TLS server listening on a unix socket, like TlsServer but with a
    unix socket instead of a TCP port. Used as the backend for testing
    unix socket targets in client mode."""

    def __init__(
            self,
            cert,
            ca,
            cert_reqs=ssl.CERT_REQUIRED):
        super().__init__()
        self.cert = cert
        self.ca = ca
        self.cert_reqs = cert_reqs
        self.socket_path = os.path.join(mkdtemp(dir=_test_tmpdir()), 'ghostunnel-test-socket')
        self.tls_listener = None

    def get_socket_path(self):
        return self.socket_path

    def listen(self):
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.settimeout(TIMEOUT)
        listener.bind(self.socket_path)
        listener.listen(1)
        self.tls_listener = wrap_socket(listener,
                                            server_side=True,
                                            keyfile='{0}.key'.format(
                                                self.cert),
                                            certfile='{0}.crt'.format(
                                                self.cert),
                                            ca_certs='{0}.crt'.format(self.ca),
                                            cert_reqs=self.cert_reqs)

    def accept(self):
        self.socket, _ = self.tls_listener.accept()
        self.socket.settimeout(TIMEOUT)
        self.tls_listener.close()
        self.tls_listener = None

    def validate_client_cert(self, ou):
        actual = _get_ou(self.socket.getpeercert())
        if actual == ou:
            return
        raise Exception("did not connect to expected peer: got {}, wanted: {}".format(
                        actual, ou))

    def cleanup(self):
        super().cleanup()
        if self.tls_listener:
            self.tls_listener.close()
        self.tls_listener = None
        os.remove(self.socket_path)

######################### SocketPair #########################

# This is whacky but works. This class represents a pair of sockets which
# correspond to each end of the tunnel. The class lets you verify that sending
# data in one socket shows up on the other. It also allows testing that closing
# one socket closes the other.


class SocketPair:
    def __init__(self, client, server, timeout=None):
        self.client = client
        self.server = server
        self.timeout = timeout
        self.client_sock = None
        self.server_sock = None
        self.connect()

    def cleanup(self):
        self.client.cleanup()
        self.server.cleanup()

    def connect(self):
        # calling accept() on a socket blocks until a connection arrives. Ghostunnel
        # doesn't create the backend connection until a connection arrives. This
        # implies we either need to create threads or we create the server/client
        # sockets in a specific order.
        self.server.listen()

        # Override the listener timeout if a shorter one was requested (e.g.
        # for assert_connection_rejected where we expect the accept to fail).
        if self.timeout is not None:
            listener = getattr(self.server, 'tls_listener', None) or getattr(self.server, 'listener', None)
            if listener is not None:
                listener.settimeout(self.timeout)

        # note: there might be a bug in the way we handle unix sockets. Ideally,
        # the check below should be the first thing we do in SocketPair().
        TcpClient(STATUS_PORT).connect(20)

        self.client.connect()
        self.server.accept()

    def validate_can_send_from_client(self, string, msg):
        encoded = bytes(string, 'utf-8')
        self.client.get_socket().send(encoded)
        data = self.server.get_socket().recv(len(encoded))
        if data != encoded:
            raise Exception("did not received expected string")
        print_ok(msg)

    def validate_can_send_from_server(self, string, msg):
        encoded = bytes(string, 'utf-8')
        self.server.get_socket().send(encoded)
        data = self.client.get_socket().recv(len(encoded))
        if data != encoded:
            raise Exception("did not received expected string")
        print_ok(msg)

    def validate_closing_client_closes_server(self, msg):
        print_ok(msg)
        self.client.get_socket().shutdown(socket.SHUT_RDWR)
        self.client.get_socket().close()
        # if the tunnel doesn't close the connection, recv(1) will raise a
        # Timeout
        self.server.get_socket().recv(1)

    def validate_half_closing_client_closes_server(self, msg):
        print_ok(msg)
        # call shutdown for write (sends FIN), but don't close connection
        self.client.get_socket().shutdown(socket.SHUT_WR)
        # server should still be able to send data back, within the timeout
        self.server.get_socket().send(b'A')
        self.client.get_socket().recv(1)
        # if the tunnel doesn't close the connection (forwarding the FIN packet),
        # then recv(1) will raise a Timeout
        self.server.get_socket().recv(1)
        # cleanup
        self.client.get_socket().close()

    def validate_closing_server_closes_client(self, msg):
        print_ok(msg)
        self.server.get_socket().shutdown(socket.SHUT_RDWR)
        self.server.get_socket().close()
        # if the tunnel doesn't close the connection, recv(1) will raise a
        # Timeout
        self.client.get_socket().recv(1)

    def validate_half_closing_server_closes_client(self, msg):
        print_ok(msg)
        # call shutdown for write (sends FIN), but don't close connection
        self.server.get_socket().shutdown(socket.SHUT_WR)
        # client should still be able to send data back, within the timeout
        self.client.get_socket().send(b'A')
        self.server.get_socket().recv(1)
        # if the tunnel doesn't close the connection (forwarding the FIN packet),
        # then recv(1) will raise a Timeout
        self.client.get_socket().recv(1)
        # cleanup
        self.server.get_socket().close()

    def validate_client_cert(self, ou, msg):
        for i in range(1, 20):
            try:
                self.server.validate_client_cert(ou)
                print_ok(msg)
                return
            except Exception as e:
                print(e)
            print("validate client cert failed, trying again...")
            _poll_sleep(i)
            self.cleanup()
            self.connect()
        raise Exception("did not connect to expected peer.")

    def validate_tunnel_ou(self, ou, msg):
        peercert = self.client.get_socket().getpeercert()
        actual = _get_ou(peercert)
        if actual != ou:
            raise Exception("did not connect to expected peer: got {}, wanted: {}".format(
                            actual, ou))
        print_ok(msg)

#!/usr/bin/env python3

"""
Ensures --metrics-url follows redirects that preserve the POST: a report sent
through a 307 and then a 308 must reach the final endpoint as a POST with its
JSON body intact.
"""

from common import LOCALHOST, RootCert, STATUS_PORT, print_ok, run_ghostunnel, \
    terminate, LISTEN_PORT, TARGET_PORT, get_free_port, EXPECTED_SERVER_METRICS
import http.server
import json
import queue
import threading

REDIRECTS = {
    '/post': (307, '/moved'),
    '/moved': (308, '/final'),
}

# (method, path, body) of each request, in order of arrival
requests = queue.Queue()


class RedirectingMetricsHandler(http.server.BaseHTTPRequestHandler):
    def handle_request(self):
        length = int(self.headers.get('Content-Length', 0))
        requests.put((self.command, self.path, self.rfile.read(length)))
        status, location = REDIRECTS.get(self.path, (200, None))
        self.send_response(status)
        if location:
            self.send_header('Location', location)
        self.send_header('Content-Length', '0')
        self.end_headers()

    do_GET = handle_request
    do_POST = handle_request

    def log_message(self, *args):
        pass


ghostunnel = None
httpd = None
try:
    # create certs
    root = RootCert('root')
    root.create_signed_cert('server')

    receiver_port = get_free_port(release=True)
    httpd = http.server.HTTPServer(
        ('localhost', receiver_port), RedirectingMetricsHandler)
    server = threading.Thread(target=httpd.serve_forever, daemon=True)
    server.start()

    # start ghostunnel
    ghostunnel = run_ghostunnel(['server',
                                 '--listen={0}:{1}'.format(LOCALHOST, LISTEN_PORT),
                                 '--target={0}:{1}'.format(LOCALHOST, TARGET_PORT),
                                 '--keystore=server.p12',
                                 '--cacert=root.crt',
                                 '--allow-ou=client',
                                 '--status={0}:{1}'.format(LOCALHOST, STATUS_PORT),
                                 '--metrics-interval=1s',
                                 '--metrics-url=http://localhost:{0}/post'.format(receiver_port)])

    # the first report must visit every hop as a POST
    body = b''
    for expected_path in ('/post', '/moved', '/final'):
        try:
            method, path, body = requests.get(timeout=30)
        except queue.Empty:
            raise Exception('no request received for {0}'.format(expected_path)) from None
        if (method, path) != ('POST', expected_path):
            raise Exception('expected POST {0}, got {1} {2}'.format(
                expected_path, method, path))

    # body now holds what the final endpoint received
    metrics_found = [item['metric'] for item in json.loads(body.decode('utf-8'))]
    missing_metrics = [metric for metric in EXPECTED_SERVER_METRICS if metric not in metrics_found]
    if missing_metrics:
        raise Exception('missing metrics at final endpoint: {0}'.format(missing_metrics))

    print_ok("OK")
finally:
    terminate(ghostunnel)
    if httpd:
        httpd.shutdown()

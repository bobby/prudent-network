"""Synthetic, isolated TLS status source for the stock native daemon drill."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
import sys

from lab_network import eventually, namespace, network_node, run, start

SOURCE_HOST = "192.0.2.4"
SOURCE_PORT = 5444
BUCKET_PATH = "/status/0.cbor"


class StatusSource:
    def __init__(self, stack, directory):
        self.directory = directory
        self.node = network_node(stack, 4)
        self.offline = directory / "status-offline"
        self.request_log = directory / "https-status.log"
        self.ca = directory / "source-ca.crt"
        ca_key = directory / "source-ca.key"
        key = directory / "source.key"
        request = directory / "source.csr"
        cert = directory / "source.crt"
        extensions = directory / "source.ext"
        extensions.write_text(f"subjectAltName=IP:{SOURCE_HOST}\nextendedKeyUsage=serverAuth\n")
        run("openssl", "req", "-new", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1", "-noenc", "-days", "1",
            "-subj", "/CN=Prudent synthetic lab CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-out", self.ca, "-keyout", ca_key)
        run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-noenc", "-subj", "/CN=Prudent synthetic status", "-out", request, "-keyout", key)
        run("openssl", "x509", "-req", "-in", request, "-CA", self.ca, "-CAkey", ca_key,
            "-days", "1", "-extfile", extensions, "-out", cert)
        self.offline.touch()
        log = stack.enter_context(self.request_log.open("w"))
        process = start(stack, *namespace(self.node, sys.executable, "-B", Path(__file__).resolve(),
                                          directory, cert, key), stdout=log, stderr=log)
        eventually(lambda: process.poll() is None and f":{SOURCE_PORT} " in
                   run(*namespace(self.node, "ss", "-H", "-lnt")), "HTTPS status source did not start")

    def unavailable(self):
        self.offline.touch()

    def available(self):
        self.offline.unlink()

    def count_responses(self, status):
        return self.request_log.read_text().splitlines().count(str(status))


def serve(directory, cert, key):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            data = b""
            if self.path != BUCKET_PATH:
                status = 404
            elif (directory / "status-offline").exists():
                status = 503
            else:
                data = (directory / "status.cose").read_bytes()
                status = 200
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            print(status, flush=True)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    with ThreadingHTTPServer((SOURCE_HOST, SOURCE_PORT), Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.serve_forever()


if __name__ == "__main__":
    serve(*map(Path, sys.argv[1:]))

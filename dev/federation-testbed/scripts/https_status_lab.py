"""Synthetic local TLS authority for the stock daemon drills."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
import sys

from lab_network import eventually, namespace, network_node, run, start

SOURCE_HOST = "192.0.2.4"
SOURCE_PORT = 5444
BUCKET_PATH = "/status/0.cbor"
SIBLING_BUCKET_PATH = "/status/1.cbor"
CHECKPOINT_PREFIX = f"https://{SOURCE_HOST}:{SOURCE_PORT}/log/"
CHECKPOINT_PATH = "/log/checkpoint"
TILE_PATH = "/log/tile/0/000.p/4"


class StatusSource:
    def __init__(self, stack, directory):
        self.directory = directory
        self.node = network_node(stack, 4)
        self.offline = directory / "status-offline"
        self.request_log = directory / "https-status.log"
        self.ca, cert, key = create_tls(directory, SOURCE_HOST)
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

    def count_responses(self, status, path=BUCKET_PATH, *, node=None):
        prefix = f"{path} {status} "
        lines = self.request_log.read_text().splitlines()
        if node is not None:
            return lines.count(f"{prefix}192.0.2.{node}")
        return sum(line.startswith(prefix) for line in lines)

    def serve_grown_checkpoint(self, grown):
        marker = self.directory / "serve-grown-checkpoint"
        if grown:
            marker.touch()
        else:
            marker.unlink()

    def set_tile_available(self, available):
        marker = self.directory / "checkpoint-tile-offline"
        if available:
            marker.unlink()
        else:
            marker.touch()


def create_tls(directory, host):
    ca = directory / "source-ca.crt"
    ca_key = directory / "source-ca.key"
    key = directory / "source.key"
    request = directory / "source.csr"
    cert = directory / "source.crt"
    extensions = directory / "source.ext"
    extensions.write_text(f"subjectAltName=IP:{host}\nextendedKeyUsage=serverAuth\n")
    run("openssl", "req", "-new", "-x509", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-noenc", "-days", "1",
        "-subj", "/CN=Prudent synthetic lab CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-out", ca, "-keyout", ca_key)
    run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-noenc", "-subj", "/CN=Prudent synthetic status", "-out", request, "-keyout", key)
    run("openssl", "x509", "-req", "-in", request, "-CA", ca, "-CAkey", ca_key,
        "-days", "1", "-extfile", extensions, "-out", cert)
    return ca, cert, key


def serve(directory, cert, key, address=(SOURCE_HOST, SOURCE_PORT), port_file=None):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            data = b""
            status = 200
            if self.path in (BUCKET_PATH, SIBLING_BUCKET_PATH):
                name = "status.cose" if self.path == BUCKET_PATH else "sibling-status.cose"
                if (directory / "status-offline").exists():
                    status = 503
                else:
                    try:
                        data = (directory / name).read_bytes()
                    except FileNotFoundError:
                        status = 503
            elif self.path == CHECKPOINT_PATH:
                name = "checkpoint-grown.note" if (directory / "serve-grown-checkpoint").exists() else "checkpoint.note"
                if (directory / "checkpoint-offline").exists():
                    status = 503
                else:
                    data = (directory / name).read_bytes()
            elif self.path == TILE_PATH:
                if (directory / "checkpoint-tile-offline").exists():
                    status = 503
                else:
                    data = (directory / "checkpoint-tile.bin").read_bytes()
            else:
                status = 404
            self.send_response(status)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            if port_file is None:
                # Only the isolated bridge uses synthetic per-node addresses.
                print(self.path, status, self.client_address[0], flush=True)
            else:
                print(self.path, status, flush=True)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    with ThreadingHTTPServer(address, Handler) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        if port_file is not None:
            pending = port_file.with_suffix(".tmp")
            pending.write_text(str(server.server_port))
            pending.replace(port_file)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("cert", nargs="?", type=Path)
    parser.add_argument("key", nargs="?", type=Path)
    parser.add_argument("--loopback", action="store_true")
    args = parser.parse_args()
    if args.loopback:
        host = "127.0.0.1"
        _, cert, key = create_tls(args.directory, host)
        serve(args.directory, cert, key, (host, 0), args.directory / "port")
    else:
        if args.cert is None or args.key is None:
            parser.error("the isolated bridge listener requires its certificate and key")
        serve(args.directory, args.cert, args.key)

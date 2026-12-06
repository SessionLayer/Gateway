#!/usr/bin/env python3
"""The request log in front of local-kms, for the full-stack E2E's AWS KMS leg.

That leg judges what the Control Plane asked of KMS by counting successful calls per
operation. local-kms logs a successful Sign but nothing at all for a successful
GetPublicKey, so its own output cannot be that counter. This relays every request to
local-kms unchanged and appends one line per request to a file:

    <UTC timestamp> <X-Amz-Target> => <HTTP status>

The line is written and flushed BEFORE the response is relayed, so once a call has
returned to its caller its line is already in the file. A request local-kms cannot
be reached for is logged as `=> unreachable` and the client connection is closed
with no response, which is what the caller would see from KMS itself being down.

The log is a plain file the harness owns, so it survives the local-kms container
being stopped, removed or re-created.

Usage: request_log_proxy.py LISTEN_PORT UPSTREAM_PORT LOG_FILE   (both on 127.0.0.1)
"""

import datetime
import http.client
import http.server
import sys
import threading

# Hop-by-hop headers are not relayed, and the length is recomputed for the bytes
# actually sent. Date and Server are set by this server's own response, and an
# `Expect: 100-continue` has already been answered here.
SKIP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "date",
    "server",
    "expect",
}


class RequestLog:
    def __init__(self, path):
        self._file = open(path, "a", buffering=1, encoding="utf-8")
        self._lock = threading.Lock()

    def record(self, target, outcome):
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        with self._lock:
            self._file.write(f"{stamp} {target} => {outcome}\n")
            self._file.flush()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        self._relay()

    def do_GET(self):
        self._relay()

    def _read_body(self):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            chunks = []
            while True:
                size = int(self.rfile.readline().split(b";", 1)[0].strip(), 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    return b"".join(chunks)
                chunks.append(self.rfile.read(size))
                self.rfile.readline()
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else b""

    def _relay(self):
        body = self._read_body()
        target = self.headers.get("X-Amz-Target") or "-"
        headers = {k: v for k, v in self.headers.items() if k.lower() not in SKIP}
        upstream = http.client.HTTPConnection("127.0.0.1", self.server.upstream_port, timeout=30)
        try:
            upstream.request(self.command, self.path, body=body, headers=headers)
            response = upstream.getresponse()
            data = response.read()
        except OSError as e:
            self.server.request_log.record(target, f"unreachable ({type(e).__name__})")
            self.close_connection = True
            return
        finally:
            upstream.close()
        self.server.request_log.record(target, response.status)
        self.send_response(response.status)
        for k, v in response.getheaders():
            if k.lower() not in SKIP:
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


def main():
    listen_port, upstream_port, log_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    server = http.server.ThreadingHTTPServer(("127.0.0.1", listen_port), Handler)
    server.daemon_threads = True
    server.upstream_port = upstream_port
    server.request_log = RequestLog(log_path)
    server.serve_forever()


if __name__ == "__main__":
    main()

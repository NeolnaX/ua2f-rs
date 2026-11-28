#!/usr/bin/env python3
"""Simple multi-threaded HTTP/1.1 echo server for ns_server (10.10.2.2:8080).

Supports:
- Keep-Alive multiple requests on a single TCP connection
- `GET /100m.bin` streaming 20 MiB (or custom size via `?mb=N`) for TC-05 offload test
- Returns received `User-Agent` in response body as `UA=<value>\n`
"""
import http.server
import socketserver
import sys
import urllib.parse

CHUNK = b"A" * (64 * 1024)


class ReusableTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class EchoHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _handle_req(self):
        ua = self.headers.get("User-Agent", "")
        conn_hdr = self.headers.get("Connection", "").lower()
        close_after = "close" in conn_hdr or self.request_version == "HTTP/1.0"

        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/100m.bin":
            qs = urllib.parse.parse_qs(parsed.query)
            mb = int(qs.get("mb", ["20"])[0])
            total = mb * 1024 * 1024
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(total))
            self.send_header("X-Received-UA", ua)
            self.send_header("Connection", "close" if close_after else "keep-alive")
            self.end_headers()
            sent = 0
            while sent < total:
                n = min(len(CHUNK), total - sent)
                self.wfile.write(CHUNK[:n])
                sent += n
            self.wfile.flush()
            self.close_connection = close_after
            return

        # Drain any request body if present
        cl = int(self.headers.get("Content-Length", "0") or "0")
        if cl > 0:
            self.rfile.read(cl)

        body = f"UA={ua}\n".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close" if close_after else "keep-alive")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        self.close_connection = close_after

    def do_GET(self):
        self._handle_req()

    def do_POST(self):
        self._handle_req()


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    with ReusableTCPServer(("0.0.0.0", port), EchoHandler) as httpd:
        print(f"[echo_server] listening on 0.0.0.0:{port}", flush=True)
        httpd.serve_forever()


if __name__ == "__main__":
    main()

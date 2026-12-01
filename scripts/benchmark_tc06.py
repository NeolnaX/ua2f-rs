#!/usr/bin/env python3
"""TC-06 Benchmark: 128-concurrency HTTP benchmark (1 KiB and 64 KiB responses)
measuring requests/sec, throughput, uarf-core VmRSS, and CPU time.
"""
import concurrent.futures
import http.server
import os
import socket
import socketserver
import subprocess
import sys
import time
import urllib.parse


PAYLOAD_1K = b"X" * 1024
PAYLOAD_64K = b"Y" * 65536


def run_server(port):
    class BenchTCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True
        request_queue_size = 512

    class BenchHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            ua = self.headers.get("User-Agent", "")
            if ua != "F" * len(ua) or not ua:
                self.send_response(400)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = PAYLOAD_64K if "64k" in self.path else PAYLOAD_1K
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()

    with BenchTCPServer(("0.0.0.0", port), BenchHandler) as srv:
        srv.serve_forever()


def worker_bench(host, port, path, requests_per_worker):
    ua = "Mozilla/5.0 (X11; Linux x86_64) BenchClient/2.0"
    req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nConnection: keep-alive\r\n\r\n".encode()
    s = socket.create_connection((host, port), timeout=10)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    ok = 0
    total_bytes = 0
    buf = b""
    try:
        for _ in range(requests_per_worker):
            s.sendall(req)
            while b"\r\n\r\n" not in buf:
                chunk = s.recv(65536)
                if not chunk:
                    return ok, total_bytes
                buf += chunk
            hdr, rest = buf.split(b"\r\n\r\n", 1)
            if not hdr.startswith(b"HTTP/1.1 200"):
                raise RuntimeError(f"UA rewrite failure! Response: {hdr[:64]!r}")
            cl = 0
            for line in hdr.split(b"\r\n"):
                if line.lower().startswith(b"content-length:"):
                    cl = int(line.split(b":", 1)[1].strip())
            while len(rest) < cl:
                chunk = s.recv(65536)
                if not chunk:
                    return ok, total_bytes
                rest += chunk
            buf = rest[cl:]
            ok += 1
            total_bytes += cl
    finally:
        s.close()
    return ok, total_bytes


def run_client(host, port, path, concurrency, reqs_per_conn):
    t0 = time.perf_counter()
    total_ok = 0
    total_bytes = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
        futs = [ex.submit(worker_bench, host, port, path, reqs_per_conn) for _ in range(concurrency)]
        for f in concurrent.futures.as_completed(futs):
            ok, b = f.result()
            total_ok += ok
            total_bytes += b
    dt = time.perf_counter() - t0
    rps = total_ok / dt
    mbps = (total_bytes * 8) / (dt * 1e6)
    print(f"path={path} conc={concurrency} reqs={total_ok} elapsed={dt:.3f}s rps={rps:.1f} req/s bw={mbps:.1f} Mbps")


def read_proc_metrics(pid):
    rss_kb = 0
    with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                rss_kb = int(line.split()[1])
                break
    with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
        parts = f.read().split()
        utime = int(parts[13])
        stime = int(parts[14])
    clk = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    cpu_sec = (utime + stime) / clk
    return rss_kb, cpu_sec


def main():
    mode = sys.argv[1]
    if mode == "server":
        run_server(int(sys.argv[2]))
    elif mode == "client":
        run_client(sys.argv[2], int(sys.argv[3]), sys.argv[4], int(sys.argv[5]), int(sys.argv[6]))
    elif mode == "metrics":
        rss_kb, cpu_sec = read_proc_metrics(int(sys.argv[2]))
        print(f"VmRSS={rss_kb} kB ({rss_kb/1024:.2f} MiB) cpu_time={cpu_sec:.3f}s")


if __name__ == "__main__":
    main()

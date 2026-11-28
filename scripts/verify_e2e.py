#!/usr/bin/env python3
"""Automated 3-netns E2E verification suite for ua2f-rs (TC-01 through TC-05 + RSS check)."""
import os
import re
import socket
import subprocess
import sys
import time


def run_ns(ns, cmd, check=True, timeout=30):
    full = ["ip", "netns", "exec", ns] + cmd
    return subprocess.run(full, capture_output=True, text=True, check=check, timeout=timeout)


def get_conntrack():
    return run_ns("ns_router", ["conntrack", "-L"], check=False).stdout


def get_nft_ruleset():
    return run_ns("ns_router", ["nft", "list", "ruleset"], check=False).stdout


def tc01_single_http():
    print("=== TC-01: Standard single-packet HTTP + checksum check ===")
    ua = "Mozilla/5.0 TestAgent/1.0"
    pcap = "/tmp/ua2f_tc01.pcap"
    if os.path.exists(pcap):
        os.remove(pcap)

    tcpdump = subprocess.Popen(
        ["ip", "netns", "exec", "ns_server", "tcpdump", "-nn", "-i", "s-eth0", "-w", pcap, "tcp", "port", "8080"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.3)
    try:
        res = run_ns("ns_client", ["curl", "-sS", "-A", ua, "http://10.10.2.2:8080/"])
        out = res.stdout.strip()
    finally:
        time.sleep(0.2)
        tcpdump.terminate()
        tcpdump.wait(timeout=5)

    expected = "UA=" + ("F" * len(ua))
    assert out == expected, f"TC-01 failed: got {out!r}, expected {expected!r}"

    # Verify zero bad TCP checksums on ns_server
    chk = subprocess.run(
        ["tcpdump", "-nnvv", "-r", pcap],
        capture_output=True,
        text=True,
        check=False,
    )
    bad_cksum = [line for line in chk.stdout.splitlines() if "bad cksum" in line.lower() or "incorrect" in line.lower()]
    assert not bad_cksum, f"TC-01 failed: bad TCP checksums detected:\n" + "\n".join(bad_cksum[:5])
    print(f"  [PASS] Received {out!r}, 0 bad TCP checksums.")


def tc02_keepalive():
    print("=== TC-02: HTTP Keep-Alive 10 consecutive requests (mark=44, no [OFFLOAD]) ===")
    client_code = r"""
import socket, time
s = socket.create_connection(("10.10.2.2", 8080), timeout=10)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
for i in range(10):
    ua = f"KeepAliveAgent-{i:02d}-Secret"
    req = f"GET /ka/{i} HTTP/1.1\r\nHost: 10.10.2.2\r\nUser-Agent: {ua}\r\nConnection: keep-alive\r\n\r\n".encode()
    s.sendall(req)
    data = b""
    while b"\r\n\r\n" not in data:
        data += s.recv(4096)
    hdr, body = data.split(b"\r\n\r\n", 1)
    cl = 0
    for line in hdr.decode().splitlines():
        if line.lower().startswith("content-length:"):
            cl = int(line.split(":", 1)[1].strip())
    while len(body) < cl:
        body += s.recv(4096)
    got = body.decode().strip()
    exp = "UA=" + ("F" * len(ua))
    assert got == exp, f"req {i}: got {got!r}, expected {exp!r}"
# Hold socket briefly so conntrack inspection sees active connection
time.sleep(0.6)
s.close()
print("ALL_10_OK")
"""
    p = subprocess.Popen(
        ["ip", "netns", "exec", "ns_client", "python3", "-c", client_code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.35)
    ct = get_conntrack()
    stdout, stderr = p.communicate(timeout=15)
    assert p.returncode == 0 and "ALL_10_OK" in stdout, f"TC-02 client failed: {stdout} {stderr}"

    matching = [line for line in ct.splitlines() if "dport=8080" in line and "ESTABLISHED" in line]
    assert matching, f"TC-02 failed: no ESTABLISHED 8080 flow seen in conntrack:\n{ct}"
    line = matching[0]
    assert "mark=44" in line, f"TC-02 failed: expected mark=44 in {line!r}"
    assert "[OFFLOAD]" not in line, f"TC-02 failed: Keep-Alive flow was offloaded: {line!r}"
    print(f"  [PASS] 10/10 Keep-Alive UAs rewritten; conntrack: {line.strip()}")


def tc03_split_tcp_segments():
    print("=== TC-03: Split User-Agent across multiple TCP segments ===")
    client_code = r"""
import socket, time
s = socket.create_connection(("10.10.2.2", 8080), timeout=10)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
s.sendall(b"GET /split HTTP/1.1\r\nHost: 10.10.2.2\r\nUser-Ag")
time.sleep(0.05)
s.sendall(b"ent: Secret")
time.sleep(0.05)
s.sendall(b"UA/1.0\r\nConnection: close\r\n\r\n")
resp = b""
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    resp += chunk
s.close()
body = resp.split(b"\r\n\r\n", 1)[1].decode().strip()
exp = "UA=" + ("F" * len("SecretUA/1.0"))
assert body == exp, f"got {body!r}, expected {exp!r}"
print("SPLIT_OK:", body)
"""
    res = run_ns("ns_client", ["python3", "-c", client_code])
    assert "SPLIT_OK:" in res.stdout, f"TC-03 failed: {res.stdout} {res.stderr}"
    print(f"  [PASS] {res.stdout.strip()}")


def tc04_non_http_offload():
    print("=== TC-04: Non-HTTP traffic on non-standard port 8081 -> mark=43 + [OFFLOAD] ===")
    iperf_srv = subprocess.Popen(
        ["ip", "netns", "exec", "ns_server", "iperf3", "-s", "-p", "8081"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.4)
    try:
        iperf_cli = subprocess.Popen(
            ["ip", "netns", "exec", "ns_client", "iperf3", "-c", "10.10.2.2", "-p", "8081", "-t", "3"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        seen_offload = None
        for _ in range(15):
            time.sleep(0.2)
            ct = get_conntrack()
            for line in ct.splitlines():
                if "dport=8081" in line and "mark=43" in line and "[OFFLOAD]" in line:
                    seen_offload = line.strip()
                    break
            if seen_offload:
                break
        out, err = iperf_cli.communicate(timeout=15)
        assert iperf_cli.returncode == 0, f"TC-04 iperf3 failed: {out} {err}"
        assert seen_offload, f"TC-04 failed: never saw mark=43 + [OFFLOAD] on port 8081.\nconntrack:\n{get_conntrack()}"
        # Extract throughput summary line
        bw_lines = [l.strip() for l in out.splitlines() if "sender" in l or "receiver" in l]
        print(f"  [PASS] conntrack: {seen_offload}")
        for bl in bw_lines:
            print(f"         iperf3: {bl}")
    finally:
        iperf_srv.terminate()
        iperf_srv.wait(timeout=5)


def tc05_connection_close_offload():
    print("=== TC-05: Connection: close download -> UA rewritten + mark=45 + [OFFLOAD] ===")
    ua = "CurlDownloadAgent/9.9"
    # Download 60 MiB so the flow lives long enough to observe [OFFLOAD] in conntrack
    p = subprocess.Popen(
        [
            "ip", "netns", "exec", "ns_client",
            "curl", "-sS", "-D", "/tmp/ua2f_tc05_hdr.txt",
            "-H", "Connection: close",
            "-A", ua,
            "-o", "/dev/null",
            "--limit-rate", "25M",
            "http://10.10.2.2:8080/100m.bin?mb=40",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    seen_offload = None
    for _ in range(20):
        time.sleep(0.15)
        ct = get_conntrack()
        for line in ct.splitlines():
            if "dport=8080" in line and "mark=45" in line and "[OFFLOAD]" in line:
                seen_offload = line.strip()
                break
        if seen_offload:
            break
    out, err = p.communicate(timeout=30)
    assert p.returncode == 0, f"TC-05 curl failed: {out} {err}"

    with open("/tmp/ua2f_tc05_hdr.txt", "r", encoding="utf-8") as f:
        hdrs = f.read()
    exp_hdr = "X-Received-UA: " + ("F" * len(ua))
    assert exp_hdr.lower() in hdrs.lower(), f"TC-05 failed: UA not rewritten in headers:\n{hdrs}"
    assert seen_offload, f"TC-05 failed: never saw mark=45 + [OFFLOAD].\nconntrack:\n{get_conntrack()}"
    print(f"  [PASS] Header verified ({exp_hdr}); conntrack: {seen_offload}")


def check_rss(pid):
    with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                kb = int(line.split()[1])
                print(f"=== Memory Baseline: ua2f-core VmRSS = {kb} kB ({kb / 1024:.2f} MiB) ===")
                assert kb <= 3072, f"VmRSS {kb} kB exceeds 3 MiB budget!"
                return kb
    return 0


def main():
    ua2f_pid = int(sys.argv[1]) if len(sys.argv) > 1 else None
    tc01_single_http()
    tc02_keepalive()
    tc03_split_tcp_segments()
    tc04_non_http_offload()
    tc05_connection_close_offload()
    if ua2f_pid:
        check_rss(ua2f_pid)
    print("\nALL E2E TESTS (TC-01 .. TC-05) PASSED!")


if __name__ == "__main__":
    main()

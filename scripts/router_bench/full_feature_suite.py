#!/usr/bin/env python3
"""Full-feature physical router acceptance suite for ua2f-rs (Standard v2.0).

Runs all 10 functional domains against an OpenWrt/ImmortalWrt router using
strictly isolated network namespaces (`ua2f-s-lan`, `ua2f-s-wan`), zero-dependency
wire-level packet inspection (`wire_inspector`), and guaranteed UCI/firewall cleanup.
"""

import argparse
import json
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from verify_router import read_queue_config, wait_core_ready


class SuiteError(AssertionError):
    pass


class RouterSuite:
    def __init__(self, router: str, host: str, inspector_bin: Path, output_json: Path):
        self.router = router
        self.host = host
        self.inspector_bin = inspector_bin
        self.output_json = output_json
        self.job = ""
        self.results = []
        self.setup_done = False

    def ssh(self, cmd: str, check: bool = True, timeout: int = 30) -> subprocess.CompletedProcess:
        p = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", self.router, cmd],
            text=True,
            capture_output=True,
            timeout=timeout,
        )
        if check and p.returncode != 0:
            raise RuntimeError(
                f"SSH failed (rc={p.returncode}): {cmd}\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}"
            )
        return p

    def remote(self, cmd: str, check: bool = True, timeout: int = 30) -> str:
        return self.ssh(cmd, check=check, timeout=timeout).stdout.strip()

    def lan_exec(self, args: str, check: bool = True, timeout: int = 20) -> str:
        return self.remote(f"ip netns exec ua2f-s-lan {self.job}/wire_inspector {args}", check=check, timeout=timeout)

    def root_exec(self, args: str, check: bool = True, timeout: int = 20) -> str:
        return self.remote(f"{self.job}/wire_inspector {args}", check=check, timeout=timeout)

    def clear_wire_log(self):
        self.remote(f": > {self.job}/wire.jsonl")

    def read_wire_packets(self):
        raw = self.remote(f"cat {self.job}/wire.jsonl 2>/dev/null || true")
        pkts = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                pkts.append(json.loads(line))
            except json.JSONDecodeError:
                pass
        return pkts

    def install_suite_fw4_rules(self):
        """Insert temporary forward accept rules AFTER !ua2f-rs-ft offload rules and BEFORE handle_reject."""
        self.remote(
            """set -e
# Clean existing ua2f-suite rules first
for chain in forward input; do
    for h in $(nft -a list chain inet fw4 "$chain" 2>/dev/null | awk '/ua2f-suite/{print $NF}'); do
        nft delete rule inet fw4 "$chain" handle "$h" 2>/dev/null || true
    done
done
IN_REJECT_H=$(nft -a list chain inet fw4 input | awk '/jump handle_reject/{print $NF; exit}')
if [ -n "$IN_REJECT_H" ]; then
    nft insert rule inet fw4 input position "$IN_REJECT_H" iifname "veth-s-wanh" meta l4proto ipv6-icmp accept comment '"ua2f-suite"'
else
    nft add rule inet fw4 input iifname "veth-s-wanh" meta l4proto ipv6-icmp accept comment '"ua2f-suite"'
fi
REJECT_H=$(nft -a list chain inet fw4 forward | awk '/jump handle_reject/{print $NF; exit}')
if [ -n "$REJECT_H" ]; then
    nft insert rule inet fw4 forward position "$REJECT_H" iifname "br-lan" oifname '{ "veth-s-wanh", "tun-ua2f" }' accept comment '"ua2f-suite"'
    nft insert rule inet fw4 forward position "$REJECT_H" iifname '{ "veth-s-wanh", "tun-ua2f" }' oifname "br-lan" accept comment '"ua2f-suite"'
else
    nft add rule inet fw4 forward iifname "br-lan" oifname '{ "veth-s-wanh", "tun-ua2f" }' accept comment '"ua2f-suite"'
    nft add rule inet fw4 forward iifname '{ "veth-s-wanh", "tun-ua2f" }' oifname "br-lan" accept comment '"ua2f-suite"'
fi"""
        )

    def configure_uci(self, **opts):
        defaults = {
            "enabled": 1,
            "custom_ua": "",
            "queues": 4,
            "queue_start": 10010,
            "lan_iface": "br-lan",
            "ebpf_enabled": 1,
            "ebpf_dir": "ingress",
            "handle_fw": 1,
            "bypass_443": 1,
            "bypass_intranet": 1,
            "flow_offload": "auto",
            "flow_devices": "",
            "verbose": 0,
            "ttl": 0,
            "ipid_zero": 0,
            "tcp_ts_clear": 0,
            "tcp_win": 0,
            "block_quic": 0,
            "desync_reorder": 0,
            "desync_reorder_bytes": 1500,
            "desync_reorder_packets": 8,
            "desync_inject": 0,
            "desync_inject_ttl": 3,
            "desync_ports": "",
        }
        defaults.update(opts)
        old_pids = self.remote("pidof ua2f-core || true").split()
        cmds = ["set -e"]
        for k, v in defaults.items():
            sv = str(v).replace("'", "'\"'\"'")
            cmds.append(f"uci set ua2f_rs.main.{k}='{sv}'")
        cmds.append("uci commit ua2f_rs")
        cmds.append("/etc/init.d/ua2f-rs restart")
        self.remote("; ".join(cmds), timeout=35)
        self.install_suite_fw4_rules()
        if int(defaults["enabled"]) == 1:
            queues, q_start = read_queue_config(self.remote)
            wait_core_ready(self.remote, old_pids, int(defaults["ebpf_enabled"]), queues, q_start, attempts=40, delay=0.5)
        else:
            time.sleep(0.3)

    def record(self, tid: str, title: str, fn):
        t0 = time.monotonic()
        try:
            detail = fn() or "ok"
            entry = {
                "id": tid,
                "title": title,
                "passed": True,
                "seconds": round(time.monotonic() - t0, 3),
                "detail": detail,
            }
            self.results.append(entry)
            print(f"[PASS] {tid:6s} ({entry['seconds']:5.2f}s) {title} -- {detail}", flush=True)
        except Exception as e:
            diag = self.remote(
                "pidof ua2f-core || true; echo '---Q---'; cat /proc/net/netfilter/nfnetlink_queue 2>/dev/null || true; "
                "echo '---NFT---'; nft list table inet ua2f_rs 2>/dev/null || true; "
                "echo '---LOG---'; logread -e ua2f 2>/dev/null | tail -n 12",
                check=False,
            )
            entry = {
                "id": tid,
                "title": title,
                "passed": False,
                "seconds": round(time.monotonic() - t0, 3),
                "error": str(e),
                "diagnostics": diag,
            }
            self.results.append(entry)
            print(f"[FAIL] {tid:6s} ({entry['seconds']:5.2f}s) {title} -- {e}", flush=True)

    def setup(self):
        # 0. Strict preflight: refuse to overwrite pre-existing test resources
        self.remote(
            """set -e
for ns in ua2f-s-lan ua2f-s-wan; do
    if ip netns list | grep -q "^${ns}\\b"; then echo "pre-existing netns $ns" >&2; exit 1; fi
done
for dev in veth-s-lanh veth-s-wanh tun-ua2f; do
    if ip link show "$dev" >/dev/null 2>&1; then echo "pre-existing link $dev" >&2; exit 1; fi
done
if nft list table inet ua2f_suite >/dev/null 2>&1; then echo "pre-existing table ua2f_suite" >&2; exit 1; fi
if [ -n "$(uci changes ua2f_rs)" ]; then echo "uncommitted uci changes ua2f_rs" >&2; exit 1; fi"""
        )
        self.job = self.remote("mktemp -d /tmp/ua2f-suite.XXXXXX")
        assert self.job.startswith("/tmp/ua2f-suite."), self.job
        self.remote(f"cp -a /etc/config/ua2f_rs {self.job}/ua2f_rs.orig")
        subprocess.run(
            ["scp", "-q", "-o", "BatchMode=yes", str(self.inspector_bin), f"{self.router}:{self.job}/wire_inspector"],
            check=True,
        )
        self.setup_done = True

        self.remote(
            f"""set -e
chmod +x {self.job}/wire_inspector

# Create isolated namespaces
ip netns add ua2f-s-lan
ip netns add ua2f-s-wan

# LAN client veth bridged to br-lan (traverses real br-lan TCX ingress!)
ip link add veth-s-lanh type veth peer name veth-s-lanc
ip link set veth-s-lanh master br-lan up
ip link set veth-s-lanc netns ua2f-s-lan
ip -n ua2f-s-lan link set lo up
ip -n ua2f-s-lan addr add 192.168.23.250/24 dev veth-s-lanc
ip -n ua2f-s-lan addr add 2001:db8:23::2/64 dev veth-s-lanc nodad
ip -n ua2f-s-lan link set veth-s-lanc up
ip -n ua2f-s-lan route add default via 192.168.23.1 dev veth-s-lanc
ip -n ua2f-s-lan -6 route add default via 2001:db8:23::1 dev veth-s-lanc
ip netns exec ua2f-s-lan sysctl -qw net.ipv4.tcp_timestamps=1
ip netns exec ua2f-s-lan sysctl -qw net.ipv6.conf.all.accept_ra=0
ip netns exec ua2f-s-lan sysctl -qw net.ipv6.conf.veth-s-lanc.accept_ra=0
ip addr add 2001:db8:23::1/64 dev br-lan nodad

# WAN + Private Intranet veth
ip link add veth-s-wanh type veth peer name veth-s-wanc
ip link set veth-s-wanc netns ua2f-s-wan
ip addr add 198.51.102.1/24 dev veth-s-wanh
ip addr add 10.231.0.1/24 dev veth-s-wanh
ip addr add 2001:db8:102::1/64 dev veth-s-wanh nodad
ip addr add fd23:2a2f::1/64 dev veth-s-wanh nodad
ip link set veth-s-wanh up

# TUN-pattern veth for TUN exemption testing (matches "tun*" in ua2f-rs.init)
ip link add tun-ua2f type veth peer name veth-s-tunc
ip link set veth-s-tunc netns ua2f-s-wan
ip addr add 198.51.103.1/24 dev tun-ua2f
ip link set tun-ua2f up

# Configure ua2f-s-wan addresses, policy routing for tun-ua2f, and V6ONLY
ip -n ua2f-s-wan link set lo up
ip -n ua2f-s-wan addr add 198.51.102.2/24 dev veth-s-wanc
ip -n ua2f-s-wan addr add 10.231.0.2/24 dev veth-s-wanc
ip -n ua2f-s-wan addr add 2001:db8:102::2/64 dev veth-s-wanc nodad
ip -n ua2f-s-wan addr add fd23:2a2f::2/64 dev veth-s-wanc nodad
ip -n ua2f-s-wan link set veth-s-wanc up
ip -n ua2f-s-wan route add default via 198.51.102.1 dev veth-s-wanc
ip -n ua2f-s-wan -6 route add default via 2001:db8:102::1 dev veth-s-wanc

ip -n ua2f-s-wan addr add 198.51.103.2/24 dev veth-s-tunc
ip -n ua2f-s-wan link set veth-s-tunc up
ip -n ua2f-s-wan route add default via 198.51.103.1 dev veth-s-tunc table 103
ip -n ua2f-s-wan rule add from 198.51.103.2/32 lookup 103 priority 100

ip netns exec ua2f-s-wan sysctl -qw net.ipv6.bindv6only=1
ip netns exec ua2f-s-wan sysctl -qw net.ipv4.tcp_timestamps=1
ip netns exec ua2f-s-wan sysctl -qw net.ipv6.conf.all.accept_ra=0
ip netns exec ua2f-s-wan sysctl -qw net.ipv6.conf.veth-s-wanc.accept_ra=0

# Pin permanent IPv6 neighbors so NDP never stalls across isolated veths
MAC_BRLAN="$(cat /sys/class/net/br-lan/address)"
MAC_LANC="$(ip netns exec ua2f-s-lan cat /sys/class/net/veth-s-lanc/address)"
MAC_WANH="$(cat /sys/class/net/veth-s-wanh/address)"
MAC_WANC="$(ip netns exec ua2f-s-wan cat /sys/class/net/veth-s-wanc/address)"
ip -n ua2f-s-lan -6 neigh replace 2001:db8:23::1 lladdr "$MAC_BRLAN" dev veth-s-lanc nud permanent
ip -6 neigh replace 2001:db8:23::2 lladdr "$MAC_LANC" dev br-lan nud permanent
ip -n ua2f-s-wan -6 neigh replace 2001:db8:102::1 lladdr "$MAC_WANH" dev veth-s-wanc nud permanent
ip -n ua2f-s-wan -6 neigh replace fd23:2a2f::1 lladdr "$MAC_WANH" dev veth-s-wanc nud permanent
ip -6 neigh replace 2001:db8:102::2 lladdr "$MAC_WANC" dev veth-s-wanh nud permanent
ip -6 neigh replace fd23:2a2f::2 lladdr "$MAC_WANC" dev veth-s-wanh nud permanent

# Router forwarding & DNAT table for physical host (192.168.23.202) path test
nft -f - <<'EOF'
table inet ua2f_suite {{
  chain prerouting {{
    type nat hook prerouting priority -105; policy accept;
    iifname "br-lan" ip daddr {self.host} tcp dport 18081 dnat to 198.51.102.2:8080
  }}
  chain postrouting {{
    type nat hook postrouting priority 95; policy accept;
    ip saddr != 192.168.23.250 oifname "veth-s-wanh" masquerade
  }}
}}
EOF

# Start wire_inspector server inside ua2f-s-wan
ip netns exec ua2f-s-wan {self.job}/wire_inspector server \
  --iface veth-s-wanc --log {self.job}/wire.jsonl \
  --ports 80,443,8080,8081,22,9000 \
  --udp-ports 443,9001,67,547 \
  --mcast-v4 239.255.255.250 --mcast-v6 ff05::1:3 \
  --ready {self.job}/server.ready >{self.job}/server.log 2>&1 &
echo $! > {self.job}/server.pid

for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    [ -f {self.job}/server.ready ] && break
    sleep 0.1 2>/dev/null || sleep 1
done
[ -f {self.job}/server.ready ] || {{ echo "wire_inspector failed to start" >&2; cat {self.job}/server.log >&2; exit 1; }}
"""
        )
        self.install_suite_fw4_rules()

    def teardown(self):
        if not self.setup_done:
            return
        self.remote(
            f"""
if [ -f {self.job}/server.pid ]; then kill $(cat {self.job}/server.pid) 2>/dev/null || true; fi
nft delete table inet ua2f_suite 2>/dev/null || true
for chain in forward input; do
    for h in $(nft -a list chain inet fw4 "$chain" 2>/dev/null | awk '/ua2f-suite/{{print $NF}}'); do
        nft delete rule inet fw4 "$chain" handle "$h" 2>/dev/null || true
    done
done
ip -6 neigh del 2001:db8:23::2 dev br-lan 2>/dev/null || true
ip addr del 2001:db8:23::1/64 dev br-lan 2>/dev/null || true
ip link del veth-s-lanh 2>/dev/null || true
ip link del veth-s-wanh 2>/dev/null || true
ip link del tun-ua2f 2>/dev/null || true
ip netns del ua2f-s-lan 2>/dev/null || true
ip netns del ua2f-s-wan 2>/dev/null || true
if [ -f {self.job}/ua2f_rs.orig ]; then
    cp -a {self.job}/ua2f_rs.orig /etc/config/ua2f_rs
    uci commit ua2f_rs 2>/dev/null || true
fi
/etc/init.d/ua2f-rs restart >/dev/null 2>&1 || true
rm -rf {self.job}
""",
            check=False,
            timeout=45,
        )

    # ------------------------------------------------------------------
    # Domain 1: eBPF TCX & Kernel Verifier (Linux 6.18.60)
    # ------------------------------------------------------------------
    def run_domain_1(self):
        def t1_1():
            self.configure_uci(ebpf_enabled=1, ebpf_dir="ingress")
            pid = self.remote("pidof ua2f-core")
            assert pid.isdigit(), f"bad pid: {pid}"
            attached = self.remote(". /etc/init.d/ua2f-rs; ebpf_tc_attached br-lan && echo YES || echo NO")
            assert attached == "YES", f"TCX ingress not attached: {attached}"
            fdinfo = self.remote(f"grep -h -E 'link_type:|attach_type:' /proc/{pid}/fdinfo/* 2>/dev/null || true")
            assert "tcx" in fdinfo and "46" in fdinfo, f"missing TCX ingress fdinfo: {fdinfo}"
            q = self.remote("cat /proc/net/netfilter/nfnetlink_queue")
            rows = [r.split() for r in q.splitlines() if r.strip()]
            assert len(rows) == 4 and all(r[4] == "65531" for r in rows), f"unexpected queues: {q}"
            return f"pid={pid}, tcx ingress(46) attached, 4 queues copy_range=65531"

        def t1_2():
            self.configure_uci(ebpf_enabled=1, ebpf_dir="egress")
            pid = self.remote("pidof ua2f-core")
            fdinfo = self.remote(f"grep -h -E 'link_type:|attach_type:' /proc/{pid}/fdinfo/* 2>/dev/null || true")
            assert "tcx" in fdinfo and "47" in fdinfo, f"missing TCX egress fdinfo: {fdinfo}"
            return f"pid={pid}, tcx egress(47) attached"

        def t1_3():
            self.configure_uci(ebpf_enabled=0)
            pid = self.remote("pidof ua2f-core")
            cmd = self.remote(f"tr '\\0' ' ' < /proc/{pid}/cmdline")
            assert "--ebpf" not in cmd, f"unexpected --ebpf in cmdline: {cmd}"
            fdinfo = self.remote(f"grep -h 'link_type:' /proc/{pid}/fdinfo/* 2>/dev/null || true")
            assert "tcx" not in fdinfo, f"unexpected TCX link when ebpf=0: {fdinfo}"
            q = self.remote("cat /proc/net/netfilter/nfnetlink_queue")
            assert len(q.splitlines()) == 4, f"expected 4 queues: {q}"
            return f"pid={pid}, pure NFQUEUE (0 TCX links, 4 queues)"

        self.record("T1.1", "eBPF TCX ingress attach on br-lan (Linux 6.18.60)", t1_1)
        self.record("T1.2", "eBPF TCX egress attach on br-lan", t1_2)
        self.record("T1.3", "Pure NFQUEUE mode (ebpf_enabled=0)", t1_3)

    # ------------------------------------------------------------------
    # Domain 2: HTTP User-Agent Rewriting Matrix (ebpf=0 & ebpf=1)
    # ------------------------------------------------------------------
    def run_domain_2(self):
        for ebpf in (0, 1):
            tag = f"e{ebpf}"
            self.configure_uci(ebpf_enabled=ebpf, bypass_443=1, bypass_intranet=1)

            def make_http_case(mode, expected_lines, ua="SecretUA/1.0"):
                def _run():
                    self.clear_wire_log()
                    out = self.lan_exec(f"http --dst 198.51.102.2:8080 --ua '{ua}' --mode {mode}")
                    got = out.splitlines()
                    assert got == expected_lines, f"got={got} expected={expected_lines}"
                    pkts = self.read_wire_packets()
                    for p in pkts:
                        if p.get("proto") == "tcp" and p.get("dport") == 8080:
                            assert "Secret" not in p.get("payload", "") and "Legacy10" not in p.get("payload", ""), (
                                f"UA leaked on wire: {p}"
                            )
                    return f"{len(got)} resp ok, 0 wire leak"
                return _run

            self.record(f"T2.1.{tag}", f"[ebpf={ebpf}] HTTP/1.1 single request repeat-'F'",
                        make_http_case("single", ["UA=" + "F" * len("SecretUA/1.0")]))
            self.record(f"T2.2.{tag}", f"[ebpf={ebpf}] Cross-segment split User-Agent header",
                        make_http_case("split", ["UA=" + "F" * len("SplitSecretUA/99")], ua="SplitSecretUA/99"))
            self.record(f"T2.3.{tag}", f"[ebpf={ebpf}] HTTP/1.1 pipelined GET+POST",
                        make_http_case("pipeline", ["UA=" + "F" * len("FirstSecretUA/1"), "UA=" + "F" * len("SecondSecretUA/2")]))
            self.record(f"T2.4.{tag}", f"[ebpf={ebpf}] Keep-Alive partial next request",
                        make_http_case("partial", ["UA=" + "F" * len("FirstPartUA/1"), "UA=" + "F" * len("SecondPartUA/2")]))
            self.record(f"T2.5.{tag}", f"[ebpf={ebpf}] HTTP/1.0 Keep-Alive + follow-up POST",
                        make_http_case("http10", ["UA=" + "F" * len("Legacy10UA/1"), "UA=" + "F" * len("Follow10UA/2")]))
            self.record(f"T2.6.{tag}", f"[ebpf={ebpf}] Chunked extension + follow-up request",
                        make_http_case("chunked", ["UA=" + "F" * len("ChunkSecretUA/1"), "UA=" + "F" * len("AfterChunkUA/2")]))

            def t2_8_retransmit(ebpf_val=ebpf):
                self.clear_wire_log()
                self.remote(
                    "ip netns exec ua2f-s-wan nft -f - <<'EOF'\n"
                    "table inet ua2f_loss {\n"
                    "  chain input {\n"
                    "    type filter hook input priority 0; policy accept;\n"
                    "    tcp dport 8080 tcp flags & (psh | ack) == (psh | ack) limit rate 1/hour burst 1 packets counter drop\n"
                    "  }\n"
                    "}\n"
                    "EOF"
                )
                try:
                    ua = "RetransmitSecretUA/77"
                    out = self.lan_exec(f"http --dst 198.51.102.2:8080 --ua '{ua}' --mode single --timeout-ms 8000")
                    assert out == "UA=" + "F" * len(ua), f"got={out}"
                    pkts = [p for p in self.read_wire_packets() if p.get("proto") == "tcp" and p.get("dport") == 8080 and p.get("payload_len", 0) > 0]
                    assert len(pkts) >= 2, f"expected >=2 data packets (initial + retransmit), got {len(pkts)}"
                    for p in pkts:
                        assert "RetransmitSecret" not in p.get("payload", ""), f"UA leaked on retransmit: {p}"
                    return f"captured {len(pkts)} segments (initial+retransmit), 0 original UA leak"
                finally:
                    self.remote("ip netns exec ua2f-s-wan nft delete table inet ua2f_loss 2>/dev/null || true", check=False)

            self.record(f"T2.8.{tag}", f"[ebpf={ebpf}] Packet-loss TCP retransmission zero UA leak", t2_8_retransmit)

        # T2.7 Custom UA mode (shorter, equal, longer)
        def t2_7():
            self.configure_uci(ebpf_enabled=1, custom_ua="CustomUA/9.9")
            # Shorter than custom_ua (8 bytes -> truncated to "CustomUA")
            r_short = self.lan_exec("http --dst 198.51.102.2:8080 --ua 'ShortUA1' --mode single")
            assert r_short == "UA=CustomUA", f"short mismatch: {r_short!r}"
            # Equal length (12 bytes -> "CustomUA/9.9")
            r_eq = self.lan_exec("http --dst 198.51.102.2:8080 --ua 'ExactLen1234' --mode single")
            assert r_eq == "UA=CustomUA/9.9", f"eq mismatch: {r_eq!r}"
            # Longer (20 bytes -> padded with spaces or repeated? Check exact length == 20 and starts with CustomUA/9.9)
            r_long = self.lan_exec("http --dst 198.51.102.2:8080 --ua 'VeryLongSecretUA/123' --mode single")
            assert r_long.startswith("UA=CustomUA/9.9") and "Secret" not in r_long, f"long mismatch: {r_long!r}"
            return f"short={r_short}, eq={r_eq}, long={r_long}"

        self.record("T2.7", "Custom User-Agent mode (shorter / equal / longer)", t2_7)

        # T2.9 Physical host LAN NIC path (192.168.23.202 -> 192.168.23.1:18081 DNAT -> ua2f-s-wan)
        def t2_9():
            self.configure_uci(ebpf_enabled=1)
            ua = "PhysicalHostNIC/2026"
            with socket.create_connection((self.host, 18081), timeout=5) as s:
                req = f"GET /echo HTTP/1.1\r\nHost: host.test\r\nUser-Agent: {ua}\r\nConnection: close\r\n\r\n".encode()
                s.sendall(req)
                data = b""
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            body = data.split(b"\r\n\r\n", 1)[1].decode()
            assert body == "UA=" + "F" * len(ua), f"physical NIC body={body!r}"
            return f"enp98s0 -> lan1 -> br-lan -> ua2f-s-wan: {body}"

        self.record("T2.9", "Physical host NIC end-to-end HTTP rewrite (192.168.23.202 -> 192.168.23.1)", t2_9)

    # ------------------------------------------------------------------
    # Domain 3: Protocol & Exemption Boundaries
    # ------------------------------------------------------------------
    def run_domain_3(self):
        def t3_1():
            self.configure_uci(ebpf_enabled=1, bypass_443=1, ttl=0, ipid_zero=0, tcp_ts_clear=0, tcp_win=0)
            nft = self.remote("nft list table inet ua2f_rs")
            fw4 = self.remote("nft list chain inet fw4 forward")
            assert "tcp dport 443 return" in nft, "missing tcp dport 443 return"
            assert "offload HTTPS" in fw4, "missing fw4 offload HTTPS"
            ua = "HttpsBypassCheck/1"
            out = self.lan_exec(f"http --dst 198.51.102.2:443 --ua '{ua}' --mode single")
            assert out == f"UA={ua}", f"443 was unexpectedly rewritten: {out}"
            return "bypass_443=1 preserved port 443 and kept fw4 offload HTTPS"

        def t3_2():
            self.configure_uci(ebpf_enabled=1, bypass_443=0)
            nft = self.remote("nft list table inet ua2f_rs")
            assert "tcp dport 443 return" not in nft, "unexpected tcp dport 443 return"
            ua = "HttpsInspectCheck/1"
            out = self.lan_exec(f"http --dst 198.51.102.2:443 --ua '{ua}' --mode single")
            assert out == "UA=" + "F" * len(ua), f"443 not rewritten with bypass_443=0: {out}"
            return "bypass_443=0 inspected and rewrote TCP/443"

        def t3_3():
            self.configure_uci(ebpf_enabled=1)
            nft = self.remote("nft list table inet ua2f_rs")
            assert "tcp dport 22 return" in nft
            # Kill ua2f-core briefly (table stays installed fail-closed!) and verify port 22 STILL connects
            self.remote("kill -9 $(pidof ua2f-core) 2>/dev/null || true")
            out = self.lan_exec("tcp-echo --dst 198.51.102.2:22 --data SSH-EXEMPT --timeout-ms 2000")
            assert out == "OK", f"SSH/22 blocked during outage: {out}"
            # Wait for procd respawn
            wait_core_ready(self.remote, [], 1, 4, 10010, attempts=30, delay=0.5)
            return "SSH port 22 stayed reachable even with 0 NFQUEUE listeners"

        def t3_4():
            # bypass_intranet=1: RFC1918 & IPv6 ULA untouched
            self.configure_uci(ebpf_enabled=1, bypass_intranet=1, ttl=64)
            self.clear_wire_log()
            ua = "IntranetSecret/1"
            out_v4 = self.lan_exec(f"http --dst 10.231.0.2:8080 --ua '{ua}' --mode single --ttl 120")
            assert out_v4 == f"UA={ua}", f"intranet v4 rewritten when bypass=1: {out_v4}"
            out_v6 = self.lan_exec("http --dst [fd23:2a2f::2]:8080 --ua 'IntranetV6/1' --mode single --ttl 120")
            assert out_v6 == "UA=IntranetV6/1", f"intranet v6 rewritten when bypass=1: {out_v6}"
            pkts = self.read_wire_packets()
            v4_ttls = {p["ttl"] for p in pkts if p.get("dst") == "10.231.0.2" and p.get("dport") == 8080}
            v6_ttls = {p["ttl"] for p in pkts if p.get("dst") == "fd23:2a2f::2" and p.get("dport") == 8080}
            assert 119 in v4_ttls and 64 not in v4_ttls, f"intranet v4 TTL modified: {v4_ttls}"
            assert 119 in v6_ttls and 64 not in v6_ttls, f"intranet v6 HopLimit modified: {v6_ttls}"

            # bypass_intranet=0: RFC1918 & IPv6 ULA rewritten
            self.configure_uci(ebpf_enabled=1, bypass_intranet=0, ttl=64)
            self.clear_wire_log()
            out_v4_0 = self.lan_exec(f"http --dst 10.231.0.2:8080 --ua '{ua}' --mode single --ttl 120")
            assert out_v4_0 == "UA=" + "F" * len(ua), f"intranet v4 not rewritten when bypass=0: {out_v4_0}"
            out_v6_0 = self.lan_exec("http --dst [fd23:2a2f::2]:8080 --ua 'IntranetV6/1' --mode single --ttl 120")
            assert out_v6_0 == "UA=" + "F" * len("IntranetV6/1"), f"intranet v6 not rewritten when bypass=0: {out_v6_0}"
            pkts0 = self.read_wire_packets()
            v4_ttls0 = {p["ttl"] for p in pkts0 if p.get("dst") == "10.231.0.2" and p.get("dport") == 8080}
            v6_ttls0 = {p["ttl"] for p in pkts0 if p.get("dst") == "fd23:2a2f::2" and p.get("dport") == 8080}
            assert v4_ttls0 == {64}, f"intranet v4 TTL not normalized when bypass=0: {v4_ttls0}"
            assert v6_ttls0 == {64}, f"intranet v6 HopLimit not normalized when bypass=0: {v6_ttls0}"
            return "bypass_intranet=1 preserved v4/v6 (TTL 119); =0 rewrote UA & TTL=64"

        def t3_5():
            self.configure_uci(ebpf_enabled=1, flow_offload="auto")
            out = self.lan_exec("tcp-echo --dst 198.51.102.2:9000 --data NONHTTP-BINARY --rounds 5")
            assert out == "OK"
            ct = self.remote("grep 'dport=9000' /proc/net/nf_conntrack 2>/dev/null | grep '198.51.102.2' || true")
            assert "mark=43" in ct, f"expected ct mark=43 on non-HTTP flow, got: {ct}"
            return "non-HTTP TCP/9000 marked ct mark=43 (0x2b)"

        self.record("T3.1", "UA-only bypass_443=1 skips NFQUEUE & keeps fw4 HTTPS offload", t3_1)
        self.record("T3.2", "bypass_443=0 inspects and rewrites TCP/443", t3_2)
        self.record("T3.3", "SSH port 22 exempt even during core outage", t3_3)
        self.record("T3.4", "bypass_intranet=1 vs 0 on RFC1918 IPv4 & ULA IPv6", t3_4)
        self.record("T3.5", "Non-HTTP TCP classification sets conntrack mark=43", t3_5)

    # ------------------------------------------------------------------
    # Domain 4: L3 Per-Packet Normalization (IPv4 & IPv6, TCP & UDP)
    # ------------------------------------------------------------------
    def run_domain_4(self):
        for ebpf in (0, 1):
            tag = f"e{ebpf}"

            def t4_all(ebpf_val=ebpf):
                self.configure_uci(ebpf_enabled=ebpf_val, ttl=64, ipid_zero=1, bypass_443=1)
                nft = self.remote("nft list table inet ua2f_rs")
                fw4 = self.remote("nft list chain inet fw4 forward")
                assert "flow add" not in nft and "offload " not in fw4, "flow offload must be disabled under L3"
                assert "tcp dport 443 return" not in nft, "bypass_443 must be suppressed under L3 even with TCX"
                assert "ct mark 0x0000002b return" not in nft and "ct mark 43 return" not in nft, "ct mark 43 must stay queued"
                assert "meta l4proto udp ct direction original" in nft, "original UDP must be queued"

                self.clear_wire_log()
                # IPv4 HTTP/80, HTTPS/443, non-HTTP TCP/9000 (5 rounds), UDP/9001 with TTL=128
                assert self.lan_exec("http --dst 198.51.102.2:80 --ua 'L3V4Http/1' --ttl 128") == "UA=" + "F" * 10
                assert self.lan_exec("http --dst 198.51.102.2:443 --ua 'L3V4Https/1' --ttl 128") == "UA=" + "F" * 11
                assert self.lan_exec("tcp-echo --dst 198.51.102.2:9000 --data L3-NONHTTP --rounds 4 --ttl 128") == "OK"
                assert self.lan_exec("udp-echo --dst 198.51.102.2:9001 --len 200 --ttl 128").startswith("OK")

                # IPv6 HTTP/80, HTTPS/443, UDP/9001 with HopLimit=128
                assert self.lan_exec("http --dst [2001:db8:102::2]:80 --ua 'L3V6Http/1' --ttl 128") == "UA=" + "F" * 10
                assert self.lan_exec("http --dst [2001:db8:102::2]:443 --ua 'L3V6Https/1' --ttl 128") == "UA=" + "F" * 11
                assert self.lan_exec("udp-echo --dst [2001:db8:102::2]:9001 --len 200 --ttl 128").startswith("OK")

                # Low TTL protection (TTL=5 -> arrives as 4, NOT 64)
                assert self.lan_exec("udp-echo --dst 198.51.102.2:9001 --len 111 --ttl 5").startswith("OK")
                assert self.lan_exec("udp-echo --dst [2001:db8:102::2]:9001 --len 111 --ttl 5").startswith("OK")

                pkts = self.read_wire_packets()
                for port in (80, 443, 9000):
                    v4p = [p for p in pkts if p["ip_ver"] == 4 and p["dst"] == "198.51.102.2" and p["dport"] == port]
                    assert v4p, f"no v4 tcp packets for port {port}"
                    assert all(p["ttl"] == 64 for p in v4p), f"v4 port {port} ttl != 64: {[p['ttl'] for p in v4p]}"
                    assert all(p["ip_id"] == 0 for p in v4p), f"v4 port {port} ip_id != 0: {[p['ip_id'] for p in v4p]}"
                    assert all(p["ip_csum_ok"] for p in v4p), f"v4 port {port} bad ip csum"

                v4_u = [p for p in pkts if p["ip_ver"] == 4 and p["proto"] == "udp" and p["dport"] == 9001 and p["payload_len"] == 200]
                assert v4_u and all(p["ttl"] == 64 and p["ip_id"] == 0 and p["ip_csum_ok"] for p in v4_u), f"v4 udp bad: {v4_u}"

                for port in (80, 443):
                    v6p = [p for p in pkts if p["ip_ver"] == 6 and p["dst"] == "2001:db8:102::2" and p["dport"] == port]
                    assert v6p and all(p["ttl"] == 64 for p in v6p), f"v6 port {port} hoplimit != 64: {[p['ttl'] for p in v6p]}"

                v6_u = [p for p in pkts if p["ip_ver"] == 6 and p["proto"] == "udp" and p["dport"] == 9001 and p["payload_len"] == 200]
                assert v6_u and all(p["ttl"] == 64 for p in v6_u), f"v6 udp hoplimit != 64: {v6_u}"

                # Low TTL guard check (payload_len == 111)
                low_v4 = [p for p in pkts if p["ip_ver"] == 4 and p["proto"] == "udp" and p["payload_len"] == 111]
                low_v6 = [p for p in pkts if p["ip_ver"] == 6 and p["proto"] == "udp" and p["payload_len"] == 111]
                assert low_v4 and all(p["ttl"] == 4 for p in low_v4), f"low TTL v4 overwritten: {low_v4}"
                assert low_v6 and all(p["ttl"] == 4 for p in low_v6), f"low HopLimit v6 overwritten: {low_v6}"

                return "IPv4/IPv6 TCP(80,443,9000) & UDP(9001) TTL=64 IPID=0, low-TTL=4 preserved, offload & 443-bypass suppressed"

            self.record(f"T4.{tag}", f"[ebpf={ebpf}] Full L3 per-packet TTL=64 + IPID=0 + low-TTL guard (v4 & v6)", t4_all)

    # ------------------------------------------------------------------
    # Domain 5: L4 TCP Header Normalization (tcp_ts_clear & tcp_win)
    # ------------------------------------------------------------------
    def run_domain_5(self):
        # First verify baseline SYN has timestamp=True and window != 32120
        def t5_0_baseline():
            self.configure_uci(ebpf_enabled=0, tcp_ts_clear=0, tcp_win=0, bypass_443=0)
            self.clear_wire_log()
            self.lan_exec("tcp-echo --dst 198.51.102.2:80 --data BASELINE")
            self.lan_exec("tcp-echo --dst [2001:db8:102::2]:80 --data BASELINE")
            syns = [p for p in self.read_wire_packets() if p.get("proto") == "tcp" and (p.get("tcp_flags", 0) & 0x12) == 0x02]
            assert len(syns) >= 2, f"expected >=2 baseline SYNs, got {len(syns)}"
            assert all(p["has_tcp_ts"] for p in syns), f"baseline SYN lacks TS option: {syns}"
            assert all(p["tcp_win"] != 32120 for p in syns), f"baseline SYN window already 32120: {syns}"
            return f"baseline confirmed: has_tcp_ts=True, tcp_win={[p['tcp_win'] for p in syns]}"

        self.record("T5.0", "Baseline TCP SYN carries Timestamp option & default window != 32120", t5_0_baseline)

        for ebpf in (0, 1):
            tag = f"e{ebpf}"

            def t5_combo(ebpf_val=ebpf):
                self.configure_uci(ebpf_enabled=ebpf_val, tcp_ts_clear=1, tcp_win=32120, bypass_443=1)
                nft = self.remote("nft list table inet ua2f_rs")
                assert "tcp dport 443 return" not in nft, "L4 tcp_ts_clear/tcp_win must suppress bypass_443"
                self.clear_wire_log()
                for dst in ("198.51.102.2:80", "198.51.102.2:443", "[2001:db8:102::2]:80", "[2001:db8:102::2]:443"):
                    assert self.lan_exec(f"tcp-echo --dst {dst} --data L4-TEST") == "OK"
                syns = [p for p in self.read_wire_packets() if p.get("proto") == "tcp" and (p.get("tcp_flags", 0) & 0x12) == 0x02]
                assert len(syns) >= 4, f"expected >=4 SYNs, got {len(syns)}"
                for p in syns:
                    assert p["has_tcp_ts"] is False, f"TS not cleared on {p['dst']}:{p['dport']}: {p}"
                    assert p["tcp_win"] == 32120, f"SYN window != 32120 on {p['dst']}:{p['dport']}: {p}"
                return f"4/4 SYNs (v4/v6 x 80/443): has_tcp_ts=False, tcp_win=32120"

            self.record(f"T5.{tag}", f"[ebpf={ebpf}] TCP SYN Timestamp cleared + Window=32120 on v4/v6 80 & 443", t5_combo)

    # ------------------------------------------------------------------
    # Domain 6: QUIC Blocking & Unconditional Multicast/Broadcast Exemption
    # ------------------------------------------------------------------
    def run_domain_6(self):
        for ebpf in (0, 1):
            tag = f"e{ebpf}"

            def t6_1(ebpf_val=ebpf):
                self.configure_uci(ebpf_enabled=ebpf_val, block_quic=1)
                assert self.lan_exec("udp-echo --dst 198.51.102.2:443 --len 120 --expect drop --timeout-ms 1200") == "DROP"
                assert self.lan_exec("udp-echo --dst [2001:db8:102::2]:443 --len 120 --expect drop --timeout-ms 1200") == "DROP"
                assert self.lan_exec("udp-echo --dst 198.51.102.2:9001 --len 120 --expect ok").startswith("OK")
                assert self.lan_exec("udp-echo --dst [2001:db8:102::2]:9001 --len 120 --expect ok").startswith("OK")
                return "v4/v6 UDP/443 blocked, UDP/9001 allowed"

            self.record(f"T6.1.{tag}", f"[ebpf={ebpf}] block_quic=1 drops v4/v6 UDP/443 and allows UDP/9001", t6_1)

        def t6_2():
            self.configure_uci(ebpf_enabled=1, block_quic=0)
            assert self.lan_exec("udp-echo --dst 198.51.102.2:443 --len 120 --expect ok").startswith("OK")
            assert self.lan_exec("udp-echo --dst [2001:db8:102::2]:443 --len 120 --expect ok").startswith("OK")
            return "block_quic=0 allows v4/v6 UDP/443"

        def t6_3():
            # Unconditional multicast/broadcast exemption even with bypass_intranet=0, ttl=64, block_quic=1, ebpf=1
            self.configure_uci(ebpf_enabled=1, bypass_intranet=0, ttl=64, ipid_zero=1, block_quic=1)
            nft = self.remote("nft list table inet ua2f_rs")
            assert "224.0.0.0/4" in nft and "255.255.255.255" in nft and "ff00::/8" in nft
            for phase in ("running", "core_stopped"):
                if phase == "core_stopped":
                    # Stop ONLY ua2f-core process while keeping fail-closed nft rules active!
                    self.remote("ubus call service set '{\"name\":\"ua2f-rs\",\"instances\":{}}' >/dev/null 2>&1 || true; kill -9 $(pidof ua2f-core) 2>/dev/null || true")
                    for _ in range(20):
                        if not self.remote("pidof ua2f-core || true"):
                            break
                        time.sleep(0.1)
                    assert not self.remote("pidof ua2f-core || true"), "ua2f-core still running"
                    # Verify protected public UDP IS fail-closed while stopped
                    assert self.lan_exec("udp-echo --dst 198.51.102.2:9001 --len 80 --expect drop --timeout-ms 1200") == "DROP"

                self.clear_wire_log()
                self.root_exec("udp-send --dst 239.255.255.250:443 --data MCAST-V4-443 --ttl 33 --iface veth-s-wanh")
                self.root_exec("udp-send --dst 255.255.255.255:67 --data BCAST-DHCPV4 --ttl 33 --iface veth-s-wanh")
                self.root_exec("udp-send --dst [ff05::1:3]:443 --data MCAST-V6-443 --ttl 33 --iface veth-s-wanh")
                time.sleep(0.2)
                pkts = self.read_wire_packets()
                m4 = [p for p in pkts if p.get("dst") == "239.255.255.250" and p.get("dport") == 443]
                b4 = [p for p in pkts if p.get("dst") == "255.255.255.255" and p.get("dport") == 67]
                m6 = [p for p in pkts if p.get("dst") == "ff05::1:3" and p.get("dport") == 443]
                assert m4 and m4[0]["ttl"] == 33, f"[{phase}] v4 multicast failed or TTL changed: {m4}"
                assert b4 and b4[0]["ttl"] == 33, f"[{phase}] v4 broadcast failed or TTL changed: {b4}"
                assert m6 and m6[0]["ttl"] == 33, f"[{phase}] v6 multicast failed or HopLimit changed: {m6}"
            # Restart cleanly
            self.configure_uci(ebpf_enabled=1)
            return "v4 mcast/bcast & v6 mcast bypassed QUIC drop, TTL rewrite, and missing-listener outage (TTL=33)"

        self.record("T6.2", "block_quic=0 allows v4/v6 UDP/443", t6_2)
        self.record("T6.3", "Unconditional multicast/broadcast exemption (running & core-stopped, bypass_intranet=0)", t6_3)

    # ------------------------------------------------------------------
    # Domain 7: DPI Desync (Reorder, Inject, Ports, Reply SYN-ACK Bypass)
    # ------------------------------------------------------------------
    def run_domain_7(self):
        def t7_1():
            self.configure_uci(ebpf_enabled=1, desync_reorder=1, desync_ports="8080")
            self.clear_wire_log()
            ua = "ReorderSecretUA/2026"
            out = self.lan_exec(f"http --dst 198.51.102.2:8080 --ua '{ua}' --mode single")
            assert out == "UA=" + "F" * len(ua), f"reorder http failed: {out}"
            out_skip = self.lan_exec(f"http --dst 198.51.102.2:8081 --ua '{ua}' --mode single")
            assert out_skip == "UA=" + "F" * len(ua), f"non-desync port failed: {out_skip}"
            pkts = self.read_wire_packets()
            d8080 = [p for p in pkts if p.get("proto") == "tcp" and p.get("dport") == 8080 and p.get("payload_len", 0) > 0]
            assert len(d8080) >= 2, f"expected >=2 split segments on 8080, got {len(d8080)}"
            assert d8080[0]["tcp_seq"] > d8080[1]["tcp_seq"], (
                f"expected second half before first half: seq0={d8080[0]['tcp_seq']} seq1={d8080[1]['tcp_seq']}"
            )
            for p in d8080:
                assert "ReorderSecret" not in p.get("payload", ""), f"UA leaked in split segment: {p}"
            d8081 = [p for p in pkts if p.get("proto") == "tcp" and p.get("dport") == 8081 and p.get("payload_len", 0) > 0]
            assert len(d8081) == 1, f"expected single unsplit segment on non-target port 8081, got {len(d8081)}"
            return f"port 8080 reordered ({len(d8080)} segs, seq0={d8080[0]['tcp_seq']} > seq1={d8080[1]['tcp_seq']}), 8081 unsplit"

        def t7_2():
            self.configure_uci(ebpf_enabled=1, desync_reorder=1, desync_ports="443", bypass_443=1)
            nft = self.remote("nft list table inet ua2f_rs")
            assert "tcp dport 443 return" not in nft, "desync_ports=443 must override bypass_443"
            self.clear_wire_log()
            ua = "Reorder443Secret/1"
            out = self.lan_exec(f"http --dst 198.51.102.2:443 --ua '{ua}' --mode single")
            assert out == "UA=" + "F" * len(ua)
            d443 = [p for p in self.read_wire_packets() if p.get("proto") == "tcp" and p.get("dport") == 443 and p.get("payload_len", 0) > 0]
            assert len(d443) >= 2 and d443[0]["tcp_seq"] > d443[1]["tcp_seq"], f"443 not reordered: {d443}"
            return f"port 443 override verified ({len(d443)} reordered segments)"

        def t7_3():
            self.configure_uci(ebpf_enabled=1, desync_inject=1, desync_inject_ttl=3, desync_ports="8080")
            self.clear_wire_log()
            ua = "InjectCheckUA/1"
            assert self.lan_exec(f"http --dst 198.51.102.2:8080 --ua '{ua}' --mode single") == "UA=" + "F" * len(ua)
            assert self.lan_exec(f"http --dst [2001:db8:102::2]:8080 --ua '{ua}' --mode single") == "UA=" + "F" * len(ua)
            pkts = self.read_wire_packets()
            fake_v4 = [
                p for p in pkts
                if p["ip_ver"] == 4 and p["proto"] == "tcp" and p["dport"] == 8080
                and p["ttl"] == 3 and (p["tcp_flags"] & 0x18) == 0x18 and p["l4_csum_ok"] is False
            ]
            fake_v6 = [
                p for p in pkts
                if p["ip_ver"] == 6 and p["proto"] == "tcp" and p["dport"] == 8080
                and p["ttl"] == 3 and (p["tcp_flags"] & 0x18) == 0x18 and p["l4_csum_ok"] is False
            ]
            assert fake_v4, f"no IPv4 fake PSH+ACK (TTL=3, bad csum) captured! all v4 8080: {[p for p in pkts if p['ip_ver']==4 and p['dport']==8080]}"
            assert fake_v6, f"no IPv6 fake PSH+ACK (HopLimit=3, bad csum) captured! all v6 8080: {[p for p in pkts if p['ip_ver']==6 and p['dport']==8080]}"
            return f"captured IPv4({len(fake_v4)}) & IPv6({len(fake_v6)}) fake PSH+ACK with TTL=3 & invalid TCP checksum"

        def t7_4():
            self.configure_uci(ebpf_enabled=1, desync_inject=1, bypass_443=1, desync_ports="")
            nft = self.remote("nft list table inet ua2f_rs")
            assert "tcp sport != { 22, 443 }" in nft, f"expected 443 excluded from reply inject: {nft}"
            assert "bypass" in [line for line in nft.splitlines() if "ct direction reply" in line and "queue" in line][0]
            return "reply SYN-ACK skips port 443 and retains queue bypass"

        def t7_5():
            self.configure_uci(ebpf_enabled=1, desync_inject=1, bypass_intranet=1)
            # Stop core process ONLY while keeping managed fail-closed rules installed
            self.remote("ubus call service set '{\"name\":\"ua2f-rs\",\"instances\":{}}' >/dev/null 2>&1 || true; kill -9 $(pidof ua2f-core) 2>/dev/null || true")
            for _ in range(20):
                if not self.remote("pidof ua2f-core || true"):
                    break
                time.sleep(0.1)
            assert not self.remote("pidof ua2f-core || true")
            # Public TCP MUST fail closed (timeout)
            assert self.lan_exec("tcp-echo --dst 198.51.102.2:8080 --data PUB --expect drop --timeout-ms 1500") == "DROP"
            # Private RFC1918 & TUN-routed TCP MUST succeed despite desync_inject=1 & 0 listeners!
            assert self.lan_exec("tcp-echo --dst 10.231.0.2:8080 --data PRIV-OK --expect ok --timeout-ms 2000") == "OK"
            assert self.lan_exec("tcp-echo --dst 198.51.103.2:8080 --data TUN-OK --expect ok --timeout-ms 2000") == "OK"
            self.configure_uci(ebpf_enabled=1)
            return "0 listeners + desync_inject=1: public dropped, private (10.231.0.2) & TUN (tun-ua2f) succeeded"

        self.record("T7.1", "desync_reorder splits & reverses TCP segments on target port only (0 UA leak)", t7_1)
        self.record("T7.2", "desync_reorder with desync_ports=443 overrides bypass_443", t7_2)
        self.record("T7.3", "desync_inject emits IPv4 & IPv6 low-TTL fake PSH+ACK with invalid TCP checksum", t7_3)
        self.record("T7.4", "desync_inject + bypass_443 skips port 443 and retains reply queue bypass", t7_4)
        self.record("T7.5", "Reply SYN-ACK bypass + private/TUN exemptions survive core outage", t7_5)

    # ------------------------------------------------------------------
    # Domain 8: Large Reassembled UDP Integrity & NLA Ceiling (ebpf=0 & 1)
    # ------------------------------------------------------------------
    def run_domain_8(self):
        for ebpf in (0, 1):
            tag = f"e{ebpf}"

            def t8_udp(ebpf_val=ebpf):
                self.configure_uci(ebpf_enabled=ebpf_val, ttl=64, ipid_zero=1)
                self.clear_wire_log()
                # IPv4 ok sizes up to 65503B (IP packet = 65531B = MAX_PACKET_COPY)
                for sz in (15972, 16000, 32000, 65503):
                    out = self.lan_exec(f"udp-echo --dst 198.51.102.2:9001 --len {sz} --ttl 128 --expect ok --timeout-ms 3000")
                    assert out == f"OK len={sz}", f"v4 len={sz} failed: {out}"
                # IPv4 oversized 65507B (IP packet = 65535B > 65531B) -> fail-closed drop
                out_drop4 = self.lan_exec("udp-echo --dst 198.51.102.2:9001 --len 65507 --ttl 128 --expect drop --timeout-ms 1500")
                assert out_drop4 == "DROP", f"v4 65507B not dropped: {out_drop4}"

                # IPv6 ok sizes up to 65483B (IPv6 packet = 65531B = MAX_PACKET_COPY)
                for sz in (15952, 16000, 32000, 65483):
                    out = self.lan_exec(f"udp-echo --dst [2001:db8:102::2]:9001 --len {sz} --ttl 128 --expect ok --timeout-ms 3000")
                    assert out == f"OK len={sz}", f"v6 len={sz} failed: {out}"
                # IPv6 oversized 65527B (IPv6 packet = 65575B > 65531B) -> fail-closed drop
                out_drop6 = self.lan_exec("udp-echo --dst [2001:db8:102::2]:9001 --len 65527 --ttl 128 --expect drop --timeout-ms 1500")
                assert out_drop6 == "DROP", f"v6 65527B not dropped: {out_drop6}"

                # Verify wire TTL=64 on v4/v6 large fragmented UDP, and RFC 6864 IPID preservation (DF=0 keeps non-zero IPID)
                pkts = self.read_wire_packets()
                v4_u = [p for p in pkts if p["ip_ver"] == 4 and p["proto"] == "udp" and p["dport"] == 9001]
                v6_u = [p for p in pkts if p["ip_ver"] == 6 and p["proto"] == "udp" and p["dport"] == 9001]
                assert v4_u and all(p["ttl"] == 64 and p["ip_csum_ok"] for p in v4_u), f"v4 large UDP TTL/csum bad: {v4_u}"
                assert all(p["ip_id"] != 0 for p in v4_u), f"v4 fragmented UDP IPID unexpectedly zeroed (RFC 6864): {v4_u}"
                assert v6_u and all(p["ttl"] == 64 for p in v6_u), f"v6 large UDP HopLimit bad: {v6_u}"
                return "10/10 cases passed (v4 15972..65503 ok, 65507 drop; v6 15952..65483 ok, 65527 drop; TTL=64, DF=0 IPID preserved)"

            self.record(f"T8.{tag}", f"[ebpf={ebpf}] Large reassembled UDP integrity + 65531B fail-closed boundary (v4 & v6)", t8_udp)

    # ------------------------------------------------------------------
    # Domain 9: Fail-Closed Lifecycle, Restart Handover, Crash, Reload, Offload, Cleanup
    # ------------------------------------------------------------------
    def run_domain_9(self):
        def t9_1():
            pids_seen = []
            for ebpf in (0, 1):
                self.configure_uci(ebpf_enabled=ebpf)
                for i in range(5):
                    old_pids = self.remote("pidof ua2f-core || true").split()
                    self.remote("/etc/init.d/ua2f-rs restart", timeout=30)
                    new_pid = wait_core_ready(self.remote, old_pids, ebpf, 4, 10010, attempts=40, delay=0.5)
                    assert new_pid not in old_pids
                    pids_seen.append(new_pid)
                    ubus = json.loads(self.remote("ubus call service list '{\"name\":\"ua2f-rs\"}'"))
                    inst = ubus["ua2f-rs"]["instances"]["ua2f-rs"]
                    assert inst["running"] is True and inst["respawn_count"] == 0, f"unexpected respawn_count: {inst}"
            self.install_suite_fw4_rules()
            return f"10/10 consecutive restarts clean (5x ebpf=0, 5x ebpf=1), 0 respawn_count"

        def t9_2():
            self.configure_uci(ebpf_enabled=1, ttl=64, bypass_443=1)
            old_pid = self.remote("pidof ua2f-core")
            # SIGKILL core directly (procd default respawn timeout is 5s)
            self.remote(f"kill -9 {old_pid}")
            time.sleep(0.3)
            # During outage window: 443 return MUST NOT appear, HTTP & HTTPS MUST fail closed!
            nft_during = self.remote("nft list table inet ua2f_rs")
            assert "tcp dport 443 return" not in nft_during, "bypass_443 appeared during crash outage!"
            assert self.lan_exec("tcp-echo --dst 198.51.102.2:80 --data CRASH --expect drop --timeout-ms 1200") == "DROP"
            assert self.lan_exec("tcp-echo --dst 198.51.102.2:443 --data CRASH443 --expect drop --timeout-ms 1200") == "DROP"
            # Wait for procd auto-respawn
            new_pid = wait_core_ready(self.remote, [old_pid], 1, 4, 10010, attempts=40, delay=0.5)
            attached = self.remote(". /etc/init.d/ua2f-rs; ebpf_tc_attached br-lan && echo YES || echo NO")
            assert attached == "YES", "TCX did not reattach after procd respawn"
            self.clear_wire_log()
            assert self.lan_exec("http --dst 198.51.102.2:443 --ua 'PostCrash443/1' --ttl 128") == "UA=" + "F" * 14
            v4p = [p for p in self.read_wire_packets() if p["ip_ver"] == 4 and p["dport"] == 443]
            assert v4p and all(p["ttl"] == 64 for p in v4p), "TTL=64 not restored on 443 after respawn"
            return f"killed {old_pid} -> outage fail-closed (80 & 443 dropped) -> procd respawned {new_pid} + TCX + TTL=64"

        def t9_3():
            self.configure_uci(ebpf_enabled=1, ttl=0)
            old_pid = self.remote("pidof ua2f-core")
            # Set invalid TTL=999 and invoke restart; must fail non-zero AND leave old PID + protection intact
            p = self.ssh("uci set ua2f_rs.main.ttl='999'; uci commit ua2f_rs; /etc/init.d/ua2f-rs restart", check=False)
            assert p.returncode != 0, f"invalid UCI restart unexpectedly exited 0: {p.stdout} {p.stderr}"
            cur_pid = self.remote("pidof ua2f-core")
            assert cur_pid == old_pid, f"invalid UCI replaced old daemon {old_pid} -> {cur_pid}"
            assert self.lan_exec("http --dst 198.51.102.2:8080 --ua 'StillAlive/1' --mode single") == "UA=" + "F" * 12
            # Also verify `start` propagates failure through service_started
            p_start = self.ssh("/etc/init.d/ua2f-rs start", check=False)
            assert p_start.returncode != 0, "rc.common start swallowed invalid UCI via service_started"
            self.configure_uci(ebpf_enabled=1, ttl=0)
            return f"invalid ttl=999 rejected (restart rc={p.returncode}, start rc={p_start.returncode}), old pid {old_pid} intact"

        def t9_4():
            self.configure_uci(ebpf_enabled=1)
            reloader = subprocess.Popen(
                ["ssh", "-o", "BatchMode=yes", self.router,
                 "set -e; for i in 1 2 3 4 5 6 7 8 9 10; do /etc/init.d/ua2f-rs reload_fw; done"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                out = self.lan_exec("http --dst 198.51.102.2:8080 --ua 'ConcurrentReloadUA' --mode keepalive-n --count 100 --pause-ms 8", timeout=25)
                assert "COUNT_OK=100" in out, f"keepalive interrupted during reload_fw: {out}"
                assert "ConcurrentReload" not in out, f"UA leaked during reload_fw: {out}"
            finally:
                _, err = reloader.communicate(timeout=30)
                assert reloader.returncode == 0, f"reload_fw failed: {err}"
            self.install_suite_fw4_rules()
            residue = self.remote("ls /var/run/ua2f-rs.nft.* 2>/dev/null || true")
            assert residue == "", f"temp nft residue left behind: {residue}"
            tail_char = self.remote("tail -n 1 /var/run/ua2f-rs.nft")
            assert tail_char.strip() == "}", f"corrupted /var/run/ua2f-rs.nft tail: {tail_char!r}"
            return "100/100 keep-alive requests rewritten across 10 concurrent reload_fw calls, 0 temp residue"

        def t9_5():
            # auto (fw4 patch), software (own flowtable), none (no flowtable), plus hotplug script check
            self.configure_uci(ebpf_enabled=1, flow_offload="auto")
            fw4_auto = self.remote("nft list chain inet fw4 forward")
            assert "!ua2f-rs-ft: offload UDP" in fw4_auto and "!ua2f-rs-ft: offload inspected non-HTTP flows" in fw4_auto

            self.configure_uci(ebpf_enabled=1, flow_offload="software")
            nft_sw = self.remote("nft list table inet ua2f_rs")
            assert "flowtable ft" in nft_sw and "flags offload" not in nft_sw, f"software flowtable mismatch: {nft_sw}"

            self.configure_uci(ebpf_enabled=1, flow_offload="none")
            nft_none = self.remote("nft list table inet ua2f_rs")
            fw4_none = self.remote("nft list chain inet fw4 forward")
            assert "flowtable" not in nft_none and "!ua2f-rs-ft:" not in fw4_none

            # Trigger firewall hotplug in auto mode
            self.configure_uci(ebpf_enabled=1, flow_offload="auto")
            self.remote("ACTION=reload sh /etc/hotplug.d/firewall/95-ua2f-rs")
            self.install_suite_fw4_rules()
            fw4_hp = self.remote("nft list chain inet fw4 forward")
            assert "!ua2f-rs-ft: offload UDP" in fw4_hp
            return "auto(fw4) / software(own ft) / none / firewall hotplug all verified"

        def t9_6():
            # Explicit stop (allow up to 3s for ct-destroy 1s SO_RCVTIMEO clean exit)
            self.configure_uci(ebpf_enabled=1, flow_offload="auto")
            self.remote("/etc/init.d/ua2f-rs stop")
            for _ in range(30):
                if not self.remote("pidof ua2f-core || true"):
                    break
                time.sleep(0.1)
            assert self.ssh("nft list table inet ua2f_rs", check=False).returncode != 0, "table remained after stop"
            assert not self.remote("pidof ua2f-core || true"), "core remained after stop"

            # enabled=0 restart
            self.configure_uci(enabled=0)
            assert self.ssh("nft list table inet ua2f_rs", check=False).returncode != 0, "table remained with enabled=0"
            assert not self.remote("pidof ua2f-core || true")

            # handle_fw=0 restart (core runs, managed table absent)
            self.configure_uci(enabled=1, handle_fw=0)
            assert self.ssh("nft list table inet ua2f_rs", check=False).returncode != 0, "table remained with handle_fw=0"
            assert self.remote("pidof ua2f-core || true").isdigit(), "core did not start with handle_fw=0"

            self.configure_uci(enabled=1, handle_fw=1, ebpf_enabled=1)
            return "explicit stop, enabled=0, and handle_fw=0 all cleanly removed inet ua2f_rs"

        self.record("T9.1", "10 consecutive restarts (5x ebpf=0, 5x ebpf=1) with 0 respawn_count", t9_1)
        self.record("T9.2", "SIGKILL crash respawn stays fail-closed on 80/443 and auto-recovers TCX", t9_2)
        self.record("T9.3", "Invalid UCI (ttl=999) rejected via service_started without disrupting old core", t9_3)
        self.record("T9.4", "10 concurrent reload_fw calls during 100 keep-alive HTTP requests", t9_4)
        self.record("T9.5", "Flowtable offload modes (auto/software/none) & firewall hotplug", t9_5)
        self.record("T9.6", "Explicit stop, enabled=0, and handle_fw=0 teardown cleanliness", t9_6)

    # ------------------------------------------------------------------
    # Domain 10: LuCI Web UI, UBUS Status & Chinese i18n Integrity
    # ------------------------------------------------------------------
    def run_domain_10(self):
        def t10_1():
            ubus = json.loads(self.remote("ubus call service list '{\"name\":\"ua2f-rs\"}'"))
            instances = ubus.get("ua2f-rs", {}).get("instances", {})
            assert any(inst.get("running") is True for inst in instances.values()), f"ubus not running: {ubus}"
            return f"ubus service list running=true (pid={instances['ua2f-rs']['pid']})"

        def t10_2():
            checks = self.remote(
                """set -e
for f in /www/luci-static/resources/view/ua2f_rs.js \
         /usr/share/luci/menu.d/luci-app-ua2f-rs.json \
         /usr/share/rpcd/acl.d/luci-app-ua2f-rs.json \
         /usr/lib/lua/luci/i18n/ua2f-rs.zh-cn.lmo; do
    [ -s "$f" ] || { echo "missing $f" >&2; exit 1; }
done
grep -q "l3_desync" /www/luci-static/resources/view/ua2f_rs.js
grep -q "desync_reorder" /www/luci-static/resources/view/ua2f_rs.js
grep -q "block_quic" /www/luci-static/resources/view/ua2f_rs.js
echo OK"""
            )
            assert checks == "OK"
            lmo_size = int(self.remote("wc -c < /usr/lib/lua/luci/i18n/ua2f-rs.zh-cn.lmo"))
            assert lmo_size > 2000, f"zh-cn.lmo suspiciously small: {lmo_size}"
            return f"all 4 LuCI files present, zh-cn.lmo={lmo_size} bytes"

        def t10_3():
            url = f"http://{self.host}/luci-static/resources/view/ua2f_rs.js"
            with urllib.request.urlopen(url, timeout=5) as resp:
                assert resp.status == 200, f"HTTP {resp.status}"
                body = resp.read().decode("utf-8", errors="replace")
                assert "UA2F-RS" in body and "desync_inject" in body
            return f"HTTP 200 ({len(body)} bytes) from {url}"

        self.record("T10.1", "UBUS service list contract matches LuCI getServiceStatus()", t10_1)
        self.record("T10.2", "Installed LuCI JS/menu/ACL/zh-cn.lmo integrity", t10_2)
        self.record("T10.3", "LuCI HTTP endpoint serves ua2f_rs.js cleanly", t10_3)

    def run_all(self):
        t0 = time.monotonic()
        try:
            self.setup()
            self.run_domain_1()
            self.run_domain_2()
            self.run_domain_3()
            self.run_domain_4()
            self.run_domain_5()
            self.run_domain_6()
            self.run_domain_7()
            self.run_domain_8()
            self.run_domain_9()
            self.run_domain_10()
        finally:
            self.teardown()

        passed = sum(1 for r in self.results if r["passed"])
        failed = sum(1 for r in self.results if not r["passed"])
        summary = {
            "router": self.router,
            "host": self.host,
            "total": len(self.results),
            "passed": passed,
            "failed": failed,
            "elapsed_seconds": round(time.monotonic() - t0, 2),
            "results": self.results,
        }
        self.output_json.parent.mkdir(parents=True, exist_ok=True)
        self.output_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\n=== SUMMARY: {passed}/{len(self.results)} PASSED, {failed} FAILED ({summary['elapsed_seconds']}s) ===", flush=True)
        return 0 if failed == 0 else 1


def main():
    parser = argparse.ArgumentParser(description="UA2F-RS Full-Feature Router Acceptance Suite (v2.0)")
    parser.add_argument("--router", default="root@192.168.23.1")
    parser.add_argument("--host", default="192.168.23.1")
    parser.add_argument("--inspector", required=True, type=Path, help="Path to aarch64 wire_inspector binary")
    parser.add_argument("--output", default=Path("/tmp/ua2f-full-suite-results.json"), type=Path)
    args = parser.parse_args()

    suite = RouterSuite(args.router, args.host, args.inspector, args.output)
    sys.exit(suite.run_all())


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Targeted hardware regressions. Only creates named test resources; restores UCI."""
import argparse
import json
import socket
import subprocess
import time
from pathlib import Path

def core_has_ebpf(command):
    """Match options, not an option-looking value of -f/--ebpf-iface/etc."""
    value_options = {
        '-q', '--queue-start', '-n', '--queues', '-f', '--ua', '--maxlen',
        '--ebpf-iface', '--ebpf-dir', '--ttl', '--tcp-win',
        '--desync-reorder-bytes', '--desync-reorder-packets',
        '--desync-inject-ttl', '--desync-ports',
    }
    i = 1
    while i < len(command):
        if command[i] == '--ebpf':
            return i + 1 < len(command) and bool(command[i + 1])
        i += 2 if command[i] in value_options else 1
    return False

def read_queue_config(remote):
    """Absent options use defaults; explicitly empty/invalid options are errors."""
    values = []
    for option, default in [('queues', 4), ('queue_start', 10010)]:
        raw = remote(f'uci -q get ua2f_rs.main.{option} || echo {default}').strip()
        if len(raw) > 9 or not raw.isascii() or not raw.isdigit() or (len(raw) > 1 and raw[0] == '0'):
            raise AssertionError(f'invalid UCI {option}: {raw!r}')
        values.append(int(raw))
    queues, queue_start = values
    queues = max(1, queues)
    if queue_start > 65535 or queue_start + queues - 1 > 65535:
        raise AssertionError('invalid UCI NFQUEUE range')
    return queues, queue_start

def wait_core_ready(remote, old_pids, ebpf, queues, queue_start, attempts=60, delay=.5):
    """Old queues and a transiently absent PID are not proof of a new start."""
    expected = set(range(queue_start, queue_start + queues))
    for _ in range(attempts):
        pids = remote('pidof ua2f-core || true').split()
        if len(pids) == 1 and pids[0].isdigit() and pids[0] not in old_pids:
            pid = pids[0]
            command = remote(f'cat /proc/{pid}/cmdline 2>/dev/null || true').split('\0')
            queue_rows = remote('cat /proc/net/netfilter/nfnetlink_queue 2>/dev/null || true')
            bound = {int(row.split()[0]) for row in queue_rows.splitlines() if row.split()}
            if command[0] and core_has_ebpf(command) == bool(ebpf) and expected <= bound:
                return pid
        time.sleep(delay)
    raise AssertionError('new NFQUEUE generation not ready')

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--router', default='root@192.168.23.1')
    parser.add_argument('--host', default='192.168.23.1')
    parser.add_argument('--server', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--trace', action='store_true', help='capture packets only inside the isolated test namespace')
    parser.add_argument('--verbose', action='store_true', help='enable daemon diagnostics during the test')
    args = parser.parse_args()
    results = []
    attachments = []
    def remote(command, check=True):
        p = subprocess.run(['ssh', '-o', 'BatchMode=yes', args.router, command], text=True, capture_output=True)
        if check and p.returncode:
            raise RuntimeError(f'{command}\n{p.stdout}\n{p.stderr}')
        return p.stdout.strip()
    job = remote('mktemp -d /tmp/ua2f-hwcheck.XXXXXX')
    if not job.startswith('/tmp/ua2f-hwcheck.'):
        raise RuntimeError('invalid test directory')
    remote(f'cp /etc/config/ua2f_rs {job}/config')
    subprocess.run(['scp', args.server, f'{args.router}:{job}/server'], check=True)
    setup = False
    pending = b''
    def connect(port=18081):
        s = socket.create_connection((args.host, port), timeout=12)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return s
    def response(s):
        nonlocal pending
        while b'\r\n\r\n' not in pending:
            chunk = s.recv(65536)
            if not chunk: raise AssertionError('connection closed before headers')
            pending += chunk
        header, pending = pending.split(b'\r\n\r\n', 1)
        n = int(next(x.split(b':', 1)[1] for x in header.split(b'\r\n') if x.lower().startswith(b'content-length:')))
        while len(pending) < n:
            chunk = s.recv(65536)
            if not chunk: raise AssertionError('connection closed before body')
            pending += chunk
        body, pending = pending[:n], pending[n:]
        return body.decode()
    def request(ua, version='1.1', method='GET', connection='keep-alive'):
        return f'{method} /echo HTTP/{version}\r\nHost: regression.test\r\nUser-Agent: {ua}\r\nConnection: {connection}\r\n\r\n'.encode()
    def record(name, fn):
        nonlocal pending
        pending = b''
        start = time.monotonic()
        try:
            fn()
        except Exception as error:
            results.append({'test': name, 'passed': False, 'error': str(error),
                'diagnostics': remote('cat /proc/net/netfilter/nfnetlink_queue; nft list table inet ua2f_rs; '
                    f'ip netns exec ua2f-check nft list table inet ua2f_loss; tail -50 {job}/server.log; logread -e ua2f | tail -8', check=False)})
            raise
        result = {'test': name, 'passed': True, 'seconds': round(time.monotonic()-start, 3)}
        results.append(result)
        print(json.dumps(result), flush=True)
    def expect(s, ua, rewrite=True):
        expected = 'UA=' + ('F'*len(ua) if rewrite else ua)
        got = response(s)
        assert got == expected, (got, expected)
    def loss_rule():
        remote("ip netns exec ua2f-check nft delete table inet ua2f_loss 2>/dev/null || true; "
               "ip netns exec ua2f-check nft -f - <<'EOF'\n"
               "table inet ua2f_loss { chain input { type filter hook input priority 0; policy accept; "
               "tcp dport 8080 tcp flags & (psh | ack) == (psh | ack) limit rate 1/hour burst 1 packets counter drop;\n}\n}\nEOF")
    try:
        # Do not replace anything preexisting with these test names.
        remote('set -e; if ip netns list | grep -q "^ua2f-check"; then exit 1; fi; '
               'for link in veth-ua2f veth-peer; do if ip link show "$link" >/dev/null 2>&1; then exit 1; fi; done; '
               'for table in ua2f_check ua2f_order; do if nft list table inet "$table" >/dev/null 2>&1; then exit 1; fi; done; '
               'test -z "$(uci changes ua2f_rs)"')
        setup = True
        remote(f'''set -e
chmod +x {job}/server
ip netns add ua2f-check
ip link add veth-ua2f type veth peer name veth-peer
ip link set veth-peer netns ua2f-check
ip addr add 198.51.102.1/24 dev veth-ua2f
ip addr add 10.231.0.1/24 dev veth-ua2f
ip link set veth-ua2f up
ip -n ua2f-check link set lo up
ip -n ua2f-check addr add 198.51.102.2/24 dev veth-peer
ip -n ua2f-check addr add 10.231.0.2/24 dev veth-peer
ip -n ua2f-check link set veth-peer up
ip -n ua2f-check route add default via 198.51.102.1
ip netns exec ua2f-check {job}/server {'--trace' if args.trace else ''} >{job}/server.log 2>&1 &
echo $! >{job}/server.pid
nft -f - <<'EOF'
table inet ua2f_check {{
 chain prerouting {{ type nat hook prerouting priority -105; policy accept;
  ip daddr {args.host} tcp dport 18081 dnat to 198.51.102.2:8080
  ip daddr {args.host} tcp dport 18082 dnat to 10.231.0.2:8080
 }}
 chain postrouting {{ type nat hook postrouting priority 95; policy accept; oifname "veth-ua2f" masquerade; }}
}}
EOF''')
        for ebpf in (0,1):
            old_pids = remote('pidof ua2f-core || true').split()
            queues, queue_start = read_queue_config(remote)
            remote(f"set -e; uci set ua2f_rs.main.enabled=1; uci set ua2f_rs.main.verbose={int(args.verbose)}; uci set ua2f_rs.main.ebpf_enabled={ebpf}; uci set ua2f_rs.main.bypass_intranet=1; uci commit ua2f_rs; /etc/init.d/ua2f-rs restart")
            wait_core_ready(remote, old_pids, ebpf, max(queues, 1), queue_start)
            if ebpf:
                link = remote('. /etc/init.d/ua2f-rs; ebpf_tc_attached br-lan && echo attached')
                assert link == 'attached', link
                attachments.append({'mode': ebpf, 'tc_attached': True})
            remote("nft insert rule inet fw4 forward iifname br-lan oifname veth-ua2f accept comment '\"ua2f-hwcheck\"'")
            prefix = f'ebpf={ebpf}/'
            def single():
                with connect() as s:
                    s.sendall(request('SecretUA/1.0', connection='close')); expect(s,'SecretUA/1.0')
            record(prefix+'normal-close', single)
            def split():
                with connect() as s:
                    for part in (b'GET / HTTP/1.1\r\nHost: test\r\nUser-Ag',b'ent: Secret',b'UA/1.0\r\n\r\n'):
                        s.sendall(part); time.sleep(.05)
                    expect(s,'SecretUA/1.0')
            record(prefix+'split-name-value', split)
            def pipeline():
                with connect() as s:
                    s.sendall(request('FirstSecret')+request('SecondSecret',method='POST'))
                    expect(s,'FirstSecret'); expect(s,'SecondSecret')
            record(prefix+'pipeline-get-post', pipeline)
            def partial():
                with connect() as s:
                    s.sendall(request('FirstSecret')+b'GET / HTTP/1.1\r\nHost: test\r\nUser-Ag')
                    expect(s,'FirstSecret')
                    s.sendall(b'ent: SecondSecret\r\n\r\n'); expect(s,'SecondSecret')
            record(prefix+'partial-next-request', partial)
            def http10():
                with connect() as s:
                    s.sendall(request('LegacySecret',version='1.0')); expect(s,'LegacySecret')
                    s.sendall(request('PostSecret',method='POST')); expect(s,'PostSecret')
            record(prefix+'http10-keepalive', http10)
            def chunks():
                with connect() as s:
                    s.sendall(b'POST / HTTP/1.1\r\nHost: test\r\nUser-Agent: ChunkSecret\r\nTransfer-Encoding: chunked\r\n\r\n1;foo=bar\r\nx\r\n0\r\n\r\n'+request('AfterChunkSecret'))
                    expect(s,'ChunkSecret'); expect(s,'AfterChunkSecret')
            record(prefix+'chunk-extension-next-request', chunks)
            def private():
                with connect(18082) as s:
                    s.sendall(request('PrivateSecret',connection='close')); expect(s,'PrivateSecret',False)
            record(prefix+'private-bypass', private)
            def reload_during_requests():
                reload = subprocess.Popen(['ssh', '-o', 'BatchMode=yes', args.router,
                    'set -e; for i in 1 2 3 4 5 6 7 8; do /etc/init.d/ua2f-rs reload_fw; done'],
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                try:
                    with connect() as s:
                        for _ in range(250):
                            s.sendall(request('ReloadSecret')); expect(s, 'ReloadSecret')
                            time.sleep(.005)
                finally:
                    _, errors = reload.communicate(timeout=30)
                    assert reload.returncode == 0, errors.decode()
            record(prefix+'atomic-reload-during-keepalive', reload_during_requests)
            def close_loss():
                loss_rule()
                with connect() as s:
                    s.sendall(request('CloseRetrySecret',connection='close')); expect(s,'CloseRetrySecret')
                counter = remote('ip netns exec ua2f-check nft list table inet ua2f_loss')
                assert 'packets 1 ' in counter, counter
            record(prefix+'close-post-rewrite-loss-retry', close_loss)
            remote('ip netns exec ua2f-check nft delete table inet ua2f_loss')
            def tail_loss():
                with connect() as s:
                    s.sendall(b'GET / HTTP/1.1\r\nHost: test\r\nUser-Ag'); time.sleep(.1)
                    loss_rule()
                    s.sendall(b'ent: SecretUA/1.0\r\n\r\n'); expect(s,'SecretUA/1.0')
                counter = remote('ip netns exec ua2f-check nft list table inet ua2f_loss')
                assert 'packets 1 ' in counter, counter
            record(prefix+'split-tail-post-rewrite-loss-retry', tail_loss)
            remote('ip netns exec ua2f-check nft delete table inet ua2f_loss')
            def reorder():
                # Lose P2 before NFQUEUE; P3 arrives ahead of its expected sequence.
                remote("nft -f - <<'EOF'\n"
                       "table inet ua2f_order { chain forward { type filter hook forward priority -10; policy accept; "
                       "ip daddr 198.51.102.2 tcp dport 8080 tcp doff 8 @th,256,40 0x656e743a20 limit rate 1/hour burst 1 packets counter drop;\n}\n}\nEOF")
                with connect() as s:
                    s.sendall(b'GET / HTTP/1.1\r\nHost: test\r\nUser-Ag'); time.sleep(.1)
                    s.sendall(b'ent: '); time.sleep(.05)
                    s.sendall(b'SecretUA/1.0\r\n\r\n'); expect(s,'SecretUA/1.0')
                counter = remote('nft list table inet ua2f_order')
                assert 'packets 1 ' in counter, counter
                remote('nft delete table inet ua2f_order')
            record(prefix+'gap-drop-reordered-retry', reorder)
        remote('nft -a list chain inet fw4 forward; nft list table inet ua2f_rs')
    finally:
        Path(args.output).write_text(json.dumps({'results':results,'attachments':attachments,'router_backup':job}, indent=2))
        try:
            remote(f'cp {job}/config /etc/config/ua2f_rs && /etc/init.d/ua2f-rs restart')
        finally:
            if setup:
                remote(f'''nft delete table inet ua2f_order 2>/dev/null || true
nft delete table inet ua2f_check 2>/dev/null || true
if [ -f {job}/server.pid ]; then kill $(cat {job}/server.pid) 2>/dev/null || true; fi
ip netns del ua2f-check 2>/dev/null || true
ip link del veth-ua2f 2>/dev/null || true
for h in $(nft -a list chain inet fw4 forward | awk '/ua2f-hwcheck/ {{print $NF}}'); do nft delete rule inet fw4 forward handle "$h"; done''')

if __name__ == '__main__':
    main()

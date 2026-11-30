#!/usr/bin/env python3
"""Helper for ua2f-rs router benchmark suite: CPU delta math, log parsing, and report rendering."""

import argparse
import datetime
import json
import os
import re
import sys
from pathlib import Path


def parse_proc_stat_cpu(line: str):
    """Parse first 'cpu ...' line from /proc/stat -> tuple of 8 ints."""
    parts = line.strip().split()
    if not parts or parts[0] != "cpu":
        return None
    vals = [int(x) for x in parts[1:9]]
    while len(vals) < 8:
        vals.append(0)
    return vals  # user, nice, system, idle, iowait, irq, softirq, steal


def parse_pid_stat_ticks(line: str):
    """Parse /proc/<pid>/stat -> utime + stime ticks (handles spaces in comm)."""
    s = line.strip()
    if not s:
        return None
    rparen = s.rfind(")")
    if rparen < 0:
        return None
    fields = s[rparen + 2 :].split()
    # After ')': index 0 is state (field 3), so utime (field 14) is index 11, stime (field 15) is index 12.
    if len(fields) < 13:
        return None
    return int(fields[11]) + int(fields[12])


def cmd_calc_cpu(args):
    user_hz = float(args.user_hz)
    wall = max(float(args.wall_sec), 1e-6)

    c1 = parse_proc_stat_cpu(args.before_stat)
    c2 = parse_proc_stat_cpu(args.after_stat)
    sys_cpu_pct = None
    sys_softirq_pct = None
    sys_irq_pct = None
    sys_user_pct = None
    sys_kernel_pct = None

    if c1 and c2:
        d = [max(0, b - a) for a, b in zip(c1, c2)]
        total = sum(d)
        if total > 0:
            idle = d[3] + d[4]
            busy = total - idle
            sys_cpu_pct = round(busy * 100.0 / total, 2)
            sys_user_pct = round((d[0] + d[1]) * 100.0 / total, 2)
            sys_kernel_pct = round(d[2] * 100.0 / total, 2)
            sys_irq_pct = round(d[5] * 100.0 / total, 2)
            sys_softirq_pct = round(d[6] * 100.0 / total, 2)

    p1 = parse_pid_stat_ticks(args.before_proc)
    p2 = parse_pid_stat_ticks(args.after_proc)
    proc_ticks_delta = None
    proc_cpu_pct = None
    if p1 is not None and p2 is not None and p2 >= p1:
        proc_ticks_delta = p2 - p1
        proc_cpu_pct = round((proc_ticks_delta / user_hz) / wall * 100.0, 2)

    out = {
        "wall_sec": round(wall, 6),
        "proc_ticks_delta": proc_ticks_delta,
        "proc_cpu_pct": proc_cpu_pct,
        "sys_cpu_pct": sys_cpu_pct,
        "sys_user_pct": sys_user_pct,
        "sys_kernel_pct": sys_kernel_pct,
        "sys_irq_pct": sys_irq_pct,
        "sys_softirq_pct": sys_softirq_pct,
        "vm_rss_kb": int(args.rss_kb) if args.rss_kb not in ("", None) else None,
        "vm_hwm_kb": int(args.hwm_kb) if args.hwm_kb not in ("", None) else None,
    }
    print(json.dumps(out))


def parse_kv_int_pairs(text: str):
    res = {}
    for m in re.finditer(r"([A-Za-z0-9_()]+)=([0-9]+)", text):
        res[m.group(1)] = int(m.group(2))
    return res


def cmd_parse_logs(args):
    p = Path(args.log_file)
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines() if p.exists() else []
    ebpf_line = None
    shutdown_line = None
    attach_line = None

    for line in lines:
        if "[ua2f-core] eBPF TC stats" in line:
            ebpf_line = line
        elif "[ua2f-core] shutdown stats:" in line:
            shutdown_line = line
        elif "[ua2f-core] eBPF TC fast-path attached" in line or "verifier" in line.lower():
            attach_line = line

    result = {
        "ebpf_tc_stats": parse_kv_int_pairs(ebpf_line.split("eBPF TC stats", 1)[1]) if ebpf_line else None,
        "shutdown_stats": parse_kv_int_pairs(shutdown_line.split("shutdown stats:", 1)[1]) if shutdown_line else None,
        "ebpf_tc_stats_raw": ebpf_line,
        "shutdown_stats_raw": shutdown_line,
        "attach_note_raw": attach_line,
    }
    print(json.dumps(result))


WORKLOAD_META = [
    ("1k_keepalive", "1 KiB Keep-Alive"),
    ("64k_keepalive", "64 KiB Keep-Alive"),
    ("cps", "Short-Connection CPS"),
    ("split", "Split-Segment UA"),
    ("4m_close", "4 MiB Connection: close"),
]

MODE_LABELS = {
    "direct": "Mode A: `direct` (裸转发基线)",
    "ebpf_default": "Mode B: `ebpf_default` (默认 eBPF TCX)",
    "nfq_only": "Mode C: `nfq_only` (纯 NFQUEUE-w4)",
    "ebpf_l3_l4": "Mode D: `ebpf_l3_l4` (eBPF + L3/L4 + QUIC)",
    "full_desync": "Mode E: `full_desync` (Mode D + Desync)",
}


def fmt_num(val, digits=1, suffix=""):
    if val is None:
        return "—"
    return f"{val:,.{digits}f}{suffix}"


def fmt_ua(srv):
    if not srv or not srv.get("enabled"):
        return "—"
    tot = srv.get("total", 0)
    rew = srv.get("rewritten_f", 0)
    pct = srv.get("ua_rewrite_pct", 0.0)
    if tot == 0:
        return "0/0"
    return f"{pct:.2f}% ({rew}/{tot})"


def fmt_mem(cpu):
    if not cpu:
        return "—"
    rss = cpu.get("vm_rss_kb")
    hwm = cpu.get("vm_hwm_kb")
    if rss is None and hwm is None:
        return "—"
    return f"{rss or 0} / {hwm or 0} kB"


def cmd_render(args):
    raw_dir = Path(args.raw_dir)
    meta_path = raw_dir / "meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}

    mode_order = meta.get("modes", ["direct", "ebpf_default", "nfq_only", "ebpf_l3_l4", "full_desync"])
    modes_data = {}

    for m in mode_order:
        mp = raw_dir / f"mode_{m}.json"
        if mp.exists():
            modes_data[m] = json.loads(mp.read_text(encoding="utf-8"))

    full_doc = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "meta": meta,
        "modes": modes_data,
    }

    Path(args.json_out).write_text(json.dumps(full_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Render Markdown report
    md = []
    md.append("# UA2F-RS 真机全矩阵性能基准测试报告\n")
    md.append(f"- **生成时间 (UTC):** `{full_doc['generated_at']}`")
    md.append(f"- **路由器目标:** `{meta.get('router', 'unknown')}` (`{meta.get('router_uname', 'unknown')}`)")
    md.append(f"- **路由器 CPU / 内存:** `{meta.get('router_cpus', '?')}` 核 / `{meta.get('router_mem_kb', '?')} kB` (`USER_HZ=100`)")
    md.append(f"- **压测规模:** `{meta.get('scale', 'full')}`")
    md.append(f"- **拓扑说明:** `br-lan` (`{meta.get('router_ip', '192.168.23.1')}`) -> `prerouting` DNAT -> `198.51.101.2` (`ns_wan` 静态 Rust `bench_srv`)。")
    md.append(
        "  - **DNAT 与 `bypass_intranet` 关键说明：** `br-lan` ingress eBPF 看到的是 DNAT 前的目的地址 "
        f"`{meta.get('router_ip', '192.168.23.1')}`（私网段）。所有启用插件的模式显式设置 `bypass_intranet=0`，"
        "避免 TC 因 DNAT 前的私网地址跳过测试流量；这并非出厂配置的原样测试。"
        "HTTP UA 与 SYN Timestamp 统一由 NFQUEUE 处理，TC 保留 L3、初始窗口、QUIC 和空 ACK 处理。"
        "此 namespace/veth 拓扑不代表物理 WAN/PPE 硬件卸载；TC 挂载耗时包含服务启动/轮询，不是单独的 verifier 耗时。\n"
    )

    md.append("## 一、 模式启动、加载耗时、内存、iperf3 与内核/用户态统计汇总\n")
    md.append("| 模式 | eBPF TCX 挂载 | 启动至挂载观测耗时 | 峰值内存 (RSS/HWM) | `iperf3 -P 4` | `conntrack OFFLOAD` | eBPF `seen / ua_rewritten / fallback` | NFQ `ua_rewritten / desync_reord / inj` |")
    md.append("| :--- | :---: | ---: | :---: | ---: | :---: | :---: | :---: |")

    for m in mode_order:
        if m not in modes_data:
            continue
        d = modes_data[m]
        label = MODE_LABELS.get(m, m)
        ebpf_ok = d.get("ebpf_attached")
        ebpf_str = "N/A" if m in ("direct", "nfq_only") else ("✅ TCX(46)" if ebpf_ok else "❌ 未挂载")
        load_s = fmt_num(d.get("ebpf_attach_sec"), 2, " s") if m not in ("direct", "nfq_only") else "—"

        # Peak RSS/HWM across workloads
        max_rss = None
        max_hwm = None
        for wk_name, _ in WORKLOAD_META:
            wk = d.get("workloads", {}).get(wk_name, {})
            cpu = wk.get("cpu") or {}
            if cpu.get("vm_rss_kb") is not None:
                max_rss = max(max_rss or 0, cpu["vm_rss_kb"])
            if cpu.get("vm_hwm_kb") is not None:
                max_hwm = max(max_hwm or 0, cpu["vm_hwm_kb"])
        mem_str = f"{max_rss} / {max_hwm} kB" if max_rss is not None else "—"

        ipf = d.get("iperf3") or {}
        ipf_str = fmt_num(ipf.get("mbps"), 2, " Mbps")
        off_str = str(ipf.get("conntrack_offload_peak")) if ipf.get("conntrack_offload_peak") is not None else "—"

        logs = d.get("logs") or {}
        es = logs.get("ebpf_tc_stats")
        ss = logs.get("shutdown_stats")
        if es:
            es_str = f"`{es.get('seen', 0)}` / `{es.get('ua_rewritten', 0)}` / `{es.get('fallback_to_nfq', 0)}`"
        else:
            es_str = "—"
        if ss:
            ss_str = f"`{ss.get('ua_rewritten', 0)}` / `{ss.get('desync_reordered', 0)}` / `{ss.get('desync_injected', 0)}`"
        else:
            ss_str = "—"

        md.append(f"| {label} | {ebpf_str} | {load_s} | {mem_str} | {ipf_str} | {off_str} | {es_str} | {ss_str} |")

    md.append("\n## 二、 五大工作负载横向对比\n")
    md.append("> **CPU 口径说明：** `进程 CPU%` 为 `ua2f-core` 自身 ticks 折算（`100%` = 1 核，`400%` = 4 核）；`整机 CPU% (SoftIRQ%)` 为路由器 `/proc/stat` 4 核总利用率（`0–100%`），真实反映内核态 eBPF TCX 与协议栈软中断开销。\n")

    for wk_key, wk_title in WORKLOAD_META:
        concurrency = {
            d.get("workloads", {}).get(wk_key, {}).get("cli", {}).get("concurrency")
            for d in modes_data.values()
        } - {None}
        suffix = f" ({next(iter(concurrency))}c)" if len(concurrency) == 1 else ""
        md.append(f"### {wk_title}{suffix}\n")
        md.append("| 模式 | Req/s | Mbps | Avg / P50 / P95 / P99 (ms) | Err | 进程 CPU% | 整机 CPU% (SoftIRQ%) | RSS / HWM | UA 改写率 |")
        md.append("| :--- | ---: | ---: | :---: | ---: | ---: | :---: | :---: | :---: |")
        for m in mode_order:
            if m not in modes_data:
                continue
            wk = modes_data[m].get("workloads", {}).get(wk_key)
            if not wk:
                continue
            cli = wk.get("cli") or {}
            cpu = wk.get("cpu") or {}
            lat = cli.get("latency_ms") or {}
            lat_str = (
                f"{lat.get('avg', 0):.2f} / {lat.get('p50', 0):.2f} / {lat.get('p95', 0):.2f} / {lat.get('p99', 0):.2f}"
                if lat
                else "—"
            )
            p_cpu = fmt_num(cpu.get("proc_cpu_pct"), 2, "%")
            if cpu.get("sys_cpu_pct") is not None:
                s_cpu = f"{cpu['sys_cpu_pct']:.1f}% ({cpu.get('sys_softirq_pct', 0.0):.1f}%)"
            else:
                s_cpu = "—"
            md.append(
                f"| {MODE_LABELS.get(m, m)} | {fmt_num(cli.get('req_per_sec'), 1)} | {fmt_num(cli.get('mbps'), 2)} | "
                f"{lat_str} | {cli.get('errors', '—')} | {p_cpu} | {s_cpu} | {fmt_mem(cpu)} | {fmt_ua(cli.get('server_stats'))} |"
            )
        md.append("")

    md.append("## 三、 各模式完整 eBPF / NFQUEUE 内核统计明文\n")
    for m in mode_order:
        if m not in modes_data:
            continue
        logs = modes_data[m].get("logs") or {}
        if not logs.get("ebpf_tc_stats_raw") and not logs.get("shutdown_stats_raw"):
            continue
        md.append(f"### {MODE_LABELS.get(m, m)}\n")
        md.append("```text")
        if logs.get("ebpf_tc_stats_raw"):
            md.append(logs["ebpf_tc_stats_raw"])
        if logs.get("shutdown_stats_raw"):
            md.append(logs["shutdown_stats_raw"])
        md.append("```\n")

    Path(args.md_out).write_text("\n".join(md) + "\n", encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_cpu = sub.add_parser("calc-cpu")
    p_cpu.add_argument("--before-stat", default="")
    p_cpu.add_argument("--after-stat", default="")
    p_cpu.add_argument("--before-proc", default="")
    p_cpu.add_argument("--after-proc", default="")
    p_cpu.add_argument("--wall-sec", required=True)
    p_cpu.add_argument("--user-hz", default="100")
    p_cpu.add_argument("--rss-kb", default="")
    p_cpu.add_argument("--hwm-kb", default="")
    p_cpu.set_defaults(func=cmd_calc_cpu)

    p_log = sub.add_parser("parse-logs")
    p_log.add_argument("--log-file", required=True)
    p_log.set_defaults(func=cmd_parse_logs)

    p_ren = sub.add_parser("render")
    p_ren.add_argument("--raw-dir", required=True)
    p_ren.add_argument("--json-out", required=True)
    p_ren.add_argument("--md-out", required=True)
    p_ren.set_defaults(func=cmd_render)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

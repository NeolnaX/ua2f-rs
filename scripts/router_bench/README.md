# UA2F-RS 真机全矩阵性能基准测试套件 (`scripts/router_bench/`)

本目录包含一套完全独立、零外部 Rust crate 依赖、零仓库二进制污染的真机性能压测套件，用于在 OpenWrt / ImmortalWrt 路由器（如 Ruijie RG-X60，`Linux 6.18.60 aarch64`）上复现高精度五模式 × 五工作负载 + `iperf3` 全矩阵性能基准测试。

## 目录结构

- [`bench_srv/`](bench_srv/) — 纯标准库多线程高并发 HTTP/1.1 压测服务端（可静态编译为 `aarch64-unknown-linux-musl` 无 `INTERP` 二进制直接上传至路由器 `ns_wan`）
  - 支持可重复 `--listen <IP:PORT>`、lazy 复用线程池、`TCP_NODELAY` 与 `listen(..., 1024)` 高并发队列
  - 路由：`/1k/...`、`/64k/...`、`/4m/...`（64 KiB 静态块流式写回，零内存暴涨）、`/cps/...`（短连接）、`/echo...`、`/__stats`、`/__reset`
- [`bench_cli/`](bench_cli/) — 纯标准库高并发发包端客户端，支持 `keepalive` / `cps` / `split` / `close` 四种工作负载、微秒级延迟分位数（Min / Avg / P50 / P95 / P99 / Max）、warmup 后自动 `/__reset`、结束后自动 `/__stats` 校验与 `--json` 输出
- [`build.sh`](build.sh) — 通过 `CARGO_TARGET_DIR` 将构建产物输出到外部目录（默认 `/tmp/ua2f-router-bench-build`，可通过 `BENCH_BUILD_DIR` 或 `--build-dir` 指定），自动编译并校验 `bench_srv_aarch64` 为静态 `AArch64` ELF（`INTERP = 0`）
- [`run_router_bench.sh`](run_router_bench.sh) — 全自动真机压测编排器，覆盖 5 种配置模式、Verifier/TCX 挂载耗时、进程 + 整机/SoftIRQ CPU、内存、`iperf3` + `conntrack OFFLOAD`、`eBPF TC stats` 与 `shutdown stats`，带 `trap cleanup EXIT INT TERM` 强保护自动恢复路由器原配置
- [`render_report.py`](render_report.py) — CPU 差值计算、syslog 统计解析与 `results.json` / `report.md` 自动渲染器
- [`selftest.sh`](selftest.sh) — 本机 Loopback 全套编译、语法、API 与 4 模式客户端自测脚本（绝不触碰路由器）

## 五种基准测试模式与 DNAT / `bypass_intranet` 说明

| 模式 | 说明 | 关键 UCI 配置 |
| :--- | :--- | :--- |
| **Mode A (`direct`)** | 裸转发基线 | `enabled=0` |
| **Mode B (`ebpf_default`)** | 出厂默认 eBPF TCX 快速路径 | `ebpf_enabled=1`, `flow_offload=auto`, `bypass_443=1`, `bypass_intranet=1` |
| **Mode C (`nfq_only`)** | 纯用户态多核 NFQUEUE-w4 | `ebpf_enabled=0`, `flow_offload=auto`, `bypass_443=1`, `bypass_intranet=1` |
| **Mode D (`ebpf_l3_l4`)** | eBPF 全量 L3/L4 改写 + 阻断 QUIC | `ebpf_enabled=1`, `ttl=64`, `ipid_zero=1`, `tcp_ts_clear=1`, `tcp_win=65535`, `block_quic=1`, **`bypass_intranet=0`** |
| **Mode E (`full_desync`)** | Mode D + DPI 乱序分片 & 低 TTL 注入 | Mode D + `desync_reorder=1`, `desync_reorder_bytes=8`, `desync_reorder_packets=1`, `desync_inject=1`, `desync_inject_ttl=3`, `desync_ports='80,18080'` |

> **关键拓扑说明：** 在 `prerouting` DNAT 拓扑下，发包端访问 `192.168.23.1:18080` 再由路由器 DNAT 至 `ns_wan` 的公网测试地址 `198.51.101.2:18080`。由于 `br-lan` ingress eBPF 钩子运行在 `prerouting` DNAT **之前**，eBPF 看到的目的 IP 为 `192.168.23.1`（内网地址）。因此 Mode D/E 显式设置 `bypass_intranet=0`，确保 eBPF 在 `br-lan` ingress 真实执行 L3/L4 改写、`FLOW_DESYNC` LRU 插入与首包下放（TCP 22 端口与本机出接口仍保持安全豁免）。

## 快速使用

```bash
# 1. 编译与本机自测（零二进制污染仓库）
BUILD_DIR="/tmp/ua2f-router-bench-build"
scripts/router_bench/selftest.sh --build-dir "$BUILD_DIR"

# 2. 在真机路由器上执行全矩阵压测（默认 full 规模）
scripts/router_bench/run_router_bench.sh \
  --router root@192.168.23.1 \
  --build-dir "$BUILD_DIR" \
  --out-dir /tmp/ua2f-router-bench-results \
  --modes all
```

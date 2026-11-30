# UA2F-RS 真机全矩阵性能基准测试套件 (`scripts/router_bench/`)

本目录包含一套完全独立、零外部 Rust crate 依赖、零仓库二进制污染的真机性能压测套件，用于在 OpenWrt / ImmortalWrt 路由器（如 Ruijie RG-X60，`Linux 6.18.60 aarch64`）上复现高精度五模式 × 五工作负载 + `iperf3` 全矩阵性能基准测试。

## 目录结构

- [`bench_srv/`](bench_srv/) — 纯标准库多线程高并发 HTTP/1.1 压测服务端（可静态编译为 `aarch64-unknown-linux-musl` 无 `INTERP` 二进制直接上传至路由器 `ns_wan`）
  - 支持可重复 `--listen <IP:PORT>`、lazy 复用线程池、`TCP_NODELAY` 与 `listen(..., 1024)` 高并发队列
  - 路由：`/1k/...`、`/64k/...`、`/4m/...`（64 KiB 静态块流式写回，零内存暴涨）、`/cps/...`（短连接）、`/echo...`、`/__stats`、`/__reset`
- [`bench_cli/`](bench_cli/) — 纯标准库高并发发包端客户端，支持 `keepalive` / `cps` / `split` / `close` 四种工作负载、微秒级延迟分位数（Min / Avg / P50 / P95 / P99 / Max）、warmup 后自动 `/__reset`、结束后自动 `/__stats` 校验与 `--json` 输出
- [`build.sh`](build.sh) — 通过 `CARGO_TARGET_DIR` 将构建产物输出到外部目录（默认 `/tmp/ua2f-router-bench-build`，可通过 `BENCH_BUILD_DIR` 或 `--build-dir` 指定），自动编译并校验 `bench_srv_aarch64` 为静态 `AArch64` ELF（`INTERP = 0`）
- [`run_router_bench.sh`](run_router_bench.sh) — 全自动真机压测编排器，覆盖 5 种配置模式、Verifier/TCX 挂载耗时、进程 + 整机/SoftIRQ CPU、内存、`iperf3` + `conntrack OFFLOAD`、`eBPF TC stats` 与 `shutdown stats`。INT/TERM 明确退出，统一通过 EXIT 恢复配置；每轮使用独立备份，恢复失败保留备份并报错。
- [`render_report.py`](render_report.py) — CPU 差值计算、syslog 统计解析与 `results.json` / `report.md` 自动渲染器
- [`selftest.sh`](selftest.sh) — 本机 Loopback 全套编译、语法、API 与 4 模式客户端自测脚本（绝不触碰路由器）

## 五种基准测试模式与 DNAT / `bypass_intranet` 说明

| 模式 | 说明 | 关键 UCI 配置 |
| :--- | :--- | :--- |
| **Mode A (`direct`)** | 裸转发基线 | `enabled=0` |
| **Mode B (`ebpf_default`)** | eBPF TCX + 有序 NFQUEUE HTTP 处理 | `ebpf_enabled=1`, `flow_offload=auto`, `bypass_443=1`, `bypass_intranet=0` |
| **Mode C (`nfq_only`)** | 纯用户态多核 NFQUEUE-w4 | `ebpf_enabled=0`, `flow_offload=auto`, `bypass_443=1`, `bypass_intranet=0` |
| **Mode D (`ebpf_l3_l4`)** | eBPF 全量 L3/L4 改写 + 阻断 QUIC | `ebpf_enabled=1`, `ttl=64`, `ipid_zero=1`, `tcp_ts_clear=1`, `tcp_win=65535`, `block_quic=1`, **`bypass_intranet=0`** |
| **Mode E (`full_desync`)** | Mode D + DPI 乱序分片 & 低 TTL 注入 | Mode D + `desync_reorder=1`, `desync_reorder_bytes=8`, `desync_reorder_packets=1`, `desync_inject=1`, `desync_inject_ttl=3`, `desync_ports='80,18080'` |

> **关键拓扑说明：** 发包端访问 `192.168.23.1:18080`，路由器 DNAT 至 `ns_wan` 的 `198.51.101.2:18080`。TC 钩子位于 DNAT 之前，看到内网目的地址，因此所有启用插件的压测模式均设置 `bypass_intranet=0`，与原来的出厂配置不完全相同。测试结束恢复原配置。TC 挂载与程序真正处理报文是不同的验收项，应结合 TC 计数器判断；此 namespace 拓扑不是物理 WAN/PPE 吞吐测试。

当前安全版本将所有 HTTP UA 改写、跨段解析、重传回放及 SYN Timestamp 选项处理统一放在 NFQUEUE；eBPF 保留 L3、初始窗口、QUIC 与空 ACK 处理。HTTP close 也保留 mark 44，不再提前进入 mark 45 的流表卸载。开启 `tcp_ts_clear` 时 HTTPS 首包也需经过 NFQUEUE，不能仅凭 TC 挂载恢复 443 绕过。

`verify_router.py` 与 `router_verify_server.rs` 提供定向实机回归：两种 eBPF 开关模式各验证普通请求、跨段 UA、流水线、HTTP/1.0 keep-alive、chunk 扩展、内网绕过、并发规则重载、改写后丢包重传和解析前丢包乱序。脚本会备份并恢复 UCI，仅清理自身命名的测试资源；测试依赖 SSH root、netns/nftables 和已编译的静态服务端。

就绪探测会等待新 PID、配置指定的全部队列和匹配的 eBPF 参数，不把旧实例遗留的队列当成新实例就绪。探测单测可在本机运行 `python3 scripts/router_bench/test_verify_readiness.py`，不访问路由器。启用托管防火墙时，重启/崩溃恢复期间保护流量采用 fail-closed，允许短暂停顿或重连；显式停止服务仍恢复防火墙，详见 [服务生命周期说明](../../docs/service-lifecycle.md)。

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

# UA2F-RS 真机性能测试方法与三方对比报告

> **测试日期：** 2026-11-29  
> **参测对象：** `ua2f-rs`（Rust + Aya eBPF）、`Zxilly/UA2F v5.2.0`（C）、`SunBK201/UA3F v3.7.0`（Go）

---

## 一、 测试环境与硬件配置

| 组件 | 规格与版本 |
| :--- | :--- |
| **待测路由器 (DUT)** | Ruijie RG-X60 (`ruijie,rg-x60`)，MediaTek Filogic 四核 ARMv8 Cortex-A53 (`aarch64_cortex-a53`)，内存 `494,200 kB` (~482.6 MiB) |
| **硬件加速环境** | MediaTek PPE 硬件流表 (`ppe0` / `ppe1`) 开启 + `bridger` (`bridger_input` BPF) L2 加速开启 |
| **路由器固件与内核** | `ImmortalWRT SNAPSHOT r0-1763469`，内核 `Linux OWRT 6.18.60 #0 SMP aarch64`（`USER_HZ = 100`） |
| **发包端主机** | Linux `x86_64`，千兆有线网卡 `enp98s0` (`192.168.23.202/24`) 直连路由器 `lan1@eth0` (`br-lan 192.168.23.1/24`，协商速率 **`1000 Mbps Full`**) |
| **`ua2f-rs 0.1.0`** | <ul><li>`eBPF-TC + NFQUEUE-w4`：提交 `0598d4f` + `f88cc39`（`aarch64-unknown-linux-musl` 静态单文件 `633 KB` + `ua2f-ebpf` `7,200 B`）</li><li>`NFQUEUE-w4`：固件内置纯 NFQUEUE 4 线程模式（`660,272 B`）</li></ul> |
| **`Zxilly/UA2F v5.2.0`** | 官方 `ua2f_4.10.2-r1_aarch64_cortex-a53-24.10.0.ipk`（tag `v5.2.0`，`678,800 B`，动态链接 `libmnl` / `libnetfilter_queue` / `libnetfilter_conntrack` / `libuci`） |
| **`SunBK201/UA3F v3.7.0`** | 官方 `ua3f_3.7.0-r1_aarch64_cortex-a53.ipk`（`15,879,424 B` / `15.14 MiB` Go 二进制） |

---

## 二、 测试拓扑与标准方法

### 1. 网络拓扑（单网线千兆实线 + `ns_wan` 隔离命名空间）

为避免物理 WAN 未接外网或被测试机本地代理（如 Clash TUN）截胡流量，测试在路由器上创建一个独立的网络命名空间 `ns_wan` 作为模拟公网 Origin Server，通过临时 `prerouting` DNAT 将千兆网线送达的压测流量导入完整转发与改写流水线：

```mermaid
flowchart LR
    PC["Linux 发包端<br/>enp98s0: 192.168.23.202"] -->|"1000 Mbps 网线"| LAN["lan1@eth0 / br-lan<br/>(TC Ingress eBPF)"]
    LAN --> DNAT["prerouting DNAT<br/>-> 198.51.101.2"]
    DNAT --> FW4["inet fw4 forward<br/>(@ft 门控硬件流表)"]
    FW4 --> MANGLE["postrouting_mangle<br/>(NFQUEUE 10010-10013)"]
    MANGLE --> WAN["wan masquerade<br/>veth-wan: 198.51.101.1"]
    WAN --> NS["ns_wan (Origin Server)<br/>veth-srv: 198.51.101.2:18080"]
```

- **为何选用 `198.51.101.0/24`：** 避开 RFC1918 私网段及 `Zxilly/UA2F` `@localaddr_v4` 中的 `198.51.100.0/24`（TEST-NET-2），确保三款工具在默认开启“绕过内网流量”时均将其识别为真实公网流量。
- **透明代理模式 (`REDIRECT` / `TPROXY`) 路径：** 测试 `UA2F` 与 `UA3F` 的 `REDIRECT` / `TPROXY` 模式时，改用 `output` 钩子 DNAT 将代理进程发往 `192.168.23.1:18080` 的上游连接导入 `ns_wan`，保证数据包真实穿过代理进程。
- **公平性说明：** `ns_wan` 服务端同样运行在 RG-X60 的 4 核 Cortex-A53 上，因此整机绝对 QPS/带宽上限受服务端共享 CPU 与千兆线速（~`941 Mbps`）共同约束；各工具的 **进程 CPU% 与内存** 均严格单独采集自对应守护进程的 `/proc/<pid>/stat` 与 `/proc/<pid>/status`。

### 2. 指标与压测口径（对齐 `Zxilly/UA2F` `scripts/benchmark.py`）

- **请求格式：** `GET /bench{1k,64k}/<id> HTTP/1.1`，携带 `User-Agent: UA-BENCH/<id>`、`Accept: */*`、`Accept-Encoding: identity`、`Connection: keep-alive`。
- **并发度与规模：** `128` 条持久 TCP Keep-Alive 连接（开启 `TCP_NODELAY`）：
  - **`1 KiB` 小包高频压测：** 预热 `10,000` 次 + 正式计时 `50,000` 次请求
  - **`64 KiB` 千兆带宽压测：** 预热 `2,000` 次 + 正式计时 `20,000` 次请求
- **指标公式：**
  - `Mbps` = `(bytes_sent + bytes_recv) * 8 / duration_sec / 1,000,000`
  - `CPU %` = `((ticks_after - ticks_before) / 100.0) / duration_sec * 100%`（`100%` = 占满 1 核，`400%` = 占满 4 核）
  - `RSS / 峰值内存` = `/proc/<pid>/status` 中的 `VmRSS` / `VmHWM`
  - `UA 改写率` = 服务端 `/__ua_bench_stats` 实收校验（确认全部非空且为 `'F'` 填充）

### 3. 路由器端 `ns_wan` 复现与清理参考命令

```sh
# 1. 在路由器建立 ns_wan 并启动测试服务端
ip netns add ns_wan
ip link add veth-wan type veth peer name veth-srv
ip link set veth-srv netns ns_wan
ip -n ns_wan link set lo up
ip -n ns_wan addr add 198.51.101.2/24 dev veth-srv
ip -n ns_wan link set veth-srv up
ip -n ns_wan route add default via 198.51.101.1
ip link set veth-wan up

# 2. 核验硬件流表卸载与规则
conntrack -L | grep OFFLOAD
nft -a list chain inet fw4 forward

# 3. 压测结束后清理
ip netns del ns_wan
ip link del veth-wan 2>/dev/null || true
```

---

## 三、 实测结果一：三方高并发基准对比（128 并发 Keep-Alive）

### 1. `1 KiB` 响应（`50,000` 请求，预热 `10,000`）

| 项目 / 模式 | Req/s | Mbps | 平均延迟 | P95 延迟 | 进程 CPU | RSS / 峰值内存 | UA 改写率 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| **`DIRECT`（基线，关闭插件）** | `31,819.2` | `325.21` | `3.96 ms` | `4.26 ms` | — | — | — |
| **`ua2f-rs` (`eBPF-TC + NFQUEUE-w4` 最新提交)** | **`17,266.2`** | **`176.47`** | `7.33 ms` | `8.18 ms` | **`0.3%`** | **`0.74 MB`** / **`0.74 MB`** | **`100%`** (`50000/50000`) |
| **`ua2f-rs` (`NFQUEUE-w4` 固件内置版)** | **`18,240.7`** | **`186.43`** | `6.95 ms` | `7.35 ms` | `62.0%` | `1.40 MB` / `1.40 MB` | **`100%`** (`50000/50000`) |
| **`UA2F v5.2.0` (`NFQUEUE-w1` + 默认 `fw4` 流表)** | `31,727.9` | `324.27` | `3.96 ms` | `4.29 ms` | `0.6%` | `1.27 MB` / `1.27 MB` | ❌ **`0%`** (`0/50000` 漏改) |
| **`UA2F v5.2.0` (`NFQUEUE-w4`, 手动关流表)** | `15,699.9` | `160.46` | `7.30 ms` | `5.69 ms` | `66.9%` | `1.47 MB` / `1.47 MB` | **`100%`** (`50000/50000`) |
| **`UA2F v5.2.0` (`REDIRECT`)** | `10,794.9` | `110.33` | `1.26 ms` | `2.18 ms` | `85.1%` | `1.32 MB` / `1.64 MB` | **`100%`** (`50000/50000`) |
| **`UA2F v5.2.0` (`TPROXY`)** | `10,845.5` | `110.85` | `1.29 ms` | `2.09 ms` | `85.9%` | `1.31 MB` / `1.76 MB` | **`100%`** (`50000/50000`) |
| **`UA3F v3.7.0` (`NFQUEUE` + 默认 `fw4` 流表)** | `31,711.8` | `324.11` | `3.98 ms` | `4.26 ms` | `0.0%` | `23.19 MB` / `23.19 MB` | ❌ **`0%`** (`0/50000` 漏改) |
| **`UA3F v3.7.0` (`NFQUEUE`, 手动关流表)** | `7,641.9` | `78.10` | `15.49 ms` | `25.91 ms` | `182.3%` | `31.61 MB` / `33.93 MB` | **`100%`** (`50000/50000`) |
| **`UA3F v3.7.0` (`REDIRECT`)** | `8,845.3` | `90.40` | `3.38 ms` | `7.72 ms` | `224.3%` | `32.67 MB` / `36.68 MB` | **`100%`** (`50000/50000`) |
| **`UA3F v3.7.0` (`TPROXY`)** | `8,324.9` | `85.08` | `4.53 ms` | `10.64 ms` | `219.9%` | `34.50 MB` / `36.36 MB` | **`100%`** (`50000/50000`) |

### 2. `64 KiB` 响应（`20,000` 请求，预热 `2,000`）

| 项目 / 模式 | Req/s | Mbps | 平均延迟 | P95 延迟 | 进程 CPU | RSS / 峰值内存 | UA 改写率 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| **`DIRECT`（基线，关闭插件）** | `1,788.2` | `941.17` | `68.13 ms` | `83.08 ms` | — | — | — |
| **`ua2f-rs` (`eBPF-TC + NFQUEUE-w4` 最新提交)** | `1,778.4` | `936.04` | `69.78 ms` | `78.87 ms` | **`0.1%`** | **`0.74 MB`** / **`0.74 MB`** | **`100%`** (`20000/20000`) |
| **`ua2f-rs` (`NFQUEUE-w4` 固件内置版)** | `1,781.3` | `937.52` | `70.60 ms` | `80.74 ms` | `52.0%` | `1.41 MB` / `1.41 MB` | ⚠️ `96.7%` (`19340/20000`，旧版 `FAIL_OPEN` 漏放) |
| **`UA2F v5.2.0` (`NFQUEUE-w1` + 默认 `fw4` 流表)** | `1,788.3` | `941.23` | `66.76 ms` | `113.52 ms` | `0.1%` | `1.27 MB` / `1.27 MB` | ❌ **`0%`** (`0/20000` 漏改) |
| **`UA2F v5.2.0` (`NFQUEUE-w4`, 手动关流表)** | `1,785.2` | `939.62` | `63.59 ms` | `262.08 ms` | `51.1%` | `1.61 MB` / `1.61 MB` | **`100%`** (`20000/20000`) |
| **`UA2F v5.2.0` (`REDIRECT`)** | `1,786.8` | `940.47` | `40.11 ms` | `62.72 ms` | `31.1%` | `1.32 MB` / `2.24 MB` | **`100%`** (`20000/20000`) |
| **`UA2F v5.2.0` (`TPROXY`)** | `1,782.4` | `938.14` | `40.53 ms` | `61.94 ms` | `30.9%` | `1.31 MB` / `2.35 MB` | **`100%`** (`20000/20000`) |
| **`UA3F v3.7.0` (`NFQUEUE` + 默认 `fw4` 流表)** | `1,787.6` | `940.84` | `68.70 ms` | `76.82 ms` | `0.0%` | `23.25 MB` / `23.25 MB` | ❌ **`0%`** (`0/20000` 漏改) |
| **`UA3F v3.7.0` (`NFQUEUE`, 手动关流表)** | `1,754.3` | `923.34` | `70.99 ms` | `94.32 ms` | `64.7%` | `32.10 MB` / `33.93 MB` | **`100%`** (`20000/20000`) |
| **`UA3F v3.7.0` (`REDIRECT`)** | `1,778.8` | `936.24` | `39.84 ms` | `62.10 ms` | `86.8%` | `34.14 MB` / `37.70 MB` | **`100%`** (`20000/20000`) |
| **`UA3F v3.7.0` (`TPROXY`)** | `1,784.1` | `939.02` | `43.52 ms` | `61.84 ms` | `89.9%` | `36.27 MB` / `38.00 MB` | **`100%`** (`20000/20000`) |

### 3. `ua2f-ebpf` 内核态全量命中实录

最新提交（`0598d4f` + `f88cc39`）在 Linux `6.18.60` `aarch64` 真机上的运行统计日志：

```text
[ua2f-core] eBPF TC fast-path attached on br-lan (ingress)
[ua2f-core] starting on NFQUEUE 10010..=10013 (workers=4, ua_mode=repeat-'F')
[ua2f-core] eBPF TC stats (br-lan ingress): seen=590228, ua_rewritten=82004, fallback_to_nfq=0
[ua2f-core] shutdown stats: packets=512, l0_empty=512, l1_hits=0, not_http(43)=0, keepalive(44)=0, close_offload(45)=0, ua_rewritten=0, ct_destroyed=0, active_sessions=0
```

全部 `82,004` 次 HTTP 请求（`10k + 50k + 2k + 20k`）**100% 在内核 eBPF TC 层完成改写**，`fallback_to_nfq=0`，用户态 `ua2f-core` 零改写开销。

---

## 四、 实测结果二：`ua2f-rs` 多流量场景与硬件流表卸载专项测试

### 1. 多流量混合压测（`iperf3` + `scripts/benchmark_tc06.py` + `4 MiB Connection: close`）

| 测试模式 | `iperf3 -P 4` | HTTP `/1k` (64 并发) | HTTP `/64k` (64 并发) | HTTP `/4m-close` (16 并发) | `ua2f-core` 内存 / CPU |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Baseline (`enabled=0`)** | **941 Mbps** | **21,238.3 req/s** (`174.0 Mbps`) | 1,591.1 req/s (`834.2 Mbps`) | 937.7 Mbps | - |
| **纯 NFQUEUE (`ebpf=0, offload=none`)** | **941 Mbps** | 14,838.5 req/s (`121.6 Mbps`) | 1,767.8 req/s (`926.8 Mbps`) | **938.7 Mbps** | `1,424 kB` / `30 ticks` |
| **出厂默认全功能 (`ebpf=1, offload=auto`)** | **941 Mbps** | 16,078.3 req/s (`131.7 Mbps`) | **1,768.3 req/s** (`927.1 Mbps`) | 938.5 Mbps | **`1,404 kB`** / **`29 ticks`** |

> **CPU 消耗拆解（出厂默认模式 `29 ticks = 0.29s`）：** 扣除进程启动固定耗时 `5 ticks`（`0.05s`），整轮 4,864 次 UA 改写 + 千兆打流净消耗 **`0.24 秒`** CPU 时间（平均每次改写约 **`49 微秒`**，空闲时严格 `0%`）。

### 2. 端到端功能与硬件兼容性验证

| 用例 | 验证结果 | 说明 |
| :--- | :---: | :--- |
| **TC-01 基础 HTTP UA 改写** | ✅ PASS | 50 字节浏览器 UA 等长改写为 `F * 50` |
| **TC-02 跨 TCP 分段 UA 改写** | ✅ PASS | `User-A` / `gent: FragAgent/1.23` 分片发送仍准确改写 |
| **TC-03 HTTP/1.1 Keep-Alive** | ✅ PASS | 单连接连续 20 次请求全部改写 |
| **TC-04 `custom_ua` UCI 配置** | ✅ PASS | 自定义 UA 字符串即时生效 |
| **TC-05 规则旁路与硬件卸载** | ✅ PASS | `443` 端口及本地 `192.168.23.1:80` 正常旁路；`iperf3` 实测触发联发科 PPE **`[HW_OFFLOAD] mark=43`** |
| **TC-06 `fw4 reload` 注意事项** | ⚠️ 提示 | 手动执行裸 `fw4 reload` 会清空 `inet fw4 forward` 中注入的 `!ua2f-rs-ft` 规则，需补执行 `/etc/init.d/ua2f-rs reload_fw` 重新注入 |

---

## 五、 三款方案核心特性与资源对比总结

| 对比维度 | `ua2f-rs` (Rust + eBPF) | `Zxilly/UA2F v5.2.0` (C) | `SunBK201/UA3F v3.7.0` (Go) |
| :--- | :---: | :---: | :---: |
| **二进制体积** | **`~633 KB`**（静态单文件，零动态库） | `~663 KB`（需 `libmnl` 等 4 个动态库） | `15.14 MiB`（Go 运行时） |
| **运行内存（峰值）** | **`0.74 MB`** | `1.47 ~ 2.35 MB` | `33.9 ~ 38.0 MB`（高约 50 倍） |
| **`1 KiB` 小包 QPS** | **`17,266 ~ 18,241 req/s`** | `10,795 ~ 15,700 req/s` | `7,642 ~ 8,845 req/s` |
| **进程 CPU 占用** | **`0.1% ~ 0.3%`**（eBPF 内核态） | `30.9% ~ 85.9%` | `64.7% ~ 224.3%` |
| **`fw4` 硬件流表兼容** | ✅ **按 `ct mark` 门控放行**，不漏改且保留硬件加速 | ❌ 需手动关流卸载，否则 `0/50000` 漏改 | ❌ 需手动关流卸载，否则 `0/50000` 漏改 |
| **核心定位** | 高性能、极低开销 UA 改写 + 硬件流表共存 | 轻量纯 UA 改写（含 REDIRECT/TPROXY） | 多功能 HTTP 改写代理（规则分流/Body/MitM/L3/Desync） |

---

## 六、 2026-11-30 真机复测：PR #1 全功能版与 Linux `6.18.60` eBPF Verifier / TCX 回归

> **测试设备与环境：** 同款 Ruijie RG-X60（`ImmortalWRT SNAPSHOT r0-1763469`，`Linux OWRT 6.18.60 #0 SMP aarch64`），`ns_wan` 服务端升级为静态 Rust `aarch64` 压测服务端（`ua_bench_srv_aarch64`，零 Python 瓶颈，因此 `DIRECT 1 KiB` 天花板提升至 `43,851 req/s`）。

### 1. Linux `6.18.60` BPF Verifier 回归与修复前后对比（128 并发 Keep-Alive）

PR #1（`8b4442a`）合并 L3/L4 与 DPI Desync 逻辑后，原单函数全量内联的 `ua2f-ebpf`（`18,120 B`，`2,043` 指令）在 Linux `6.18.60` 上触及内核 verifier `1,000,000` 指令上限（`processed 1000001 insns`）被拒并回退纯 NFQUEUE；拆分 5 个 `#[inline(never)]` BPF-to-BPF 子程序、收敛循环游标与无早退 `port_matches_desync`、并修复奇数偏移 TCP Timestamp (`pad == 1`) 后，新 ELF（`18,344 B`，`sha256: e40738a9…0668`，最大调用链栈深 `336 B < 512 B`）通过 Linux `6.18.60` verifier 并以 **TCX BPF link**（`attach_type=46`）挂载生效：

| 模式 / 版本 | `1 KiB` Req/s (Mbps) | `1 KiB` 进程 CPU | `64 KiB` Req/s (Mbps) | `64 KiB` 进程 CPU | VmRSS / HWM | UA 改写率 | 说明 |
| :--- | :---: | ---: | :---: | ---: | :---: | :---: | :--- |
| **`DIRECT` 基线**（静态 Rust 服务端） | `43,851.2` (`455.35`) | — | `1,790.6` (`942.76`) | — | — | — | 千兆线速天花板 |
| **PR #1 修复前（Verifier 拒绝回退 NFQ-w4）** | `28,787.5` (`298.93`) | `57.57%` | `1,779.3` (`936.78`) | `53.29%` | `828 / 1,556 kB` | `100%` | `eBPF` 未加载，CPU 退化 `+53–57 pp` |
| **纯 `NFQUEUE-w4` (`ebpf_enabled=0`)** | `28,715.3` (`298.18`) | `58.58%` | `1,754.8` (`923.91`) | `54.93%` | `812 kB` | `100%` | `iperf3 -P 4`: `941.0 Mbps` (`OFFLOAD=5`) |
| **全功能反检测 + `desync_reorder`（NFQ-w4）** | `28,293.8` (`293.80`) | `57.15%` | `1,803.6` (`949.59`) | `50.23%` | `836 kB` | `100%` | `4 MiB close`: `739.3 Mbps`（`close_offload=0` 防重传漏 UA） |
| **最新修复版 (`eBPF-TCX + NFQUEUE-w4`)** | **`26,211.0`** (`272.17`) | **`0.00% (<0.52%)`** | **`1,771.7`** (`932.79`) | **`0.089%`** | **`784 / 784 kB`** | **`100%`** | 内核 `eBPF TC stats`: **`ua_rewritten=82,001`**，用户态 `ua_rewritten=0` |

### 2. PR #1 新特性与实机回归验证汇总（Linux `6.18.60`）

| 验证项 | 结果 | 真机实证 |
| :--- | :---: | :--- |
| **TCX BPF link 挂载与 `ua2f-rs.init` 热重启对账** | ✅ PASS | 热重启 T=0 保持 fail-closed（无 `tcp dport 443 return`），约 12s 新 PID 挂载 TCX（`link_type: tcx, ifindex: 11, attach_type: 46`）后自动恢复并退出无残留 |
| **L3/L4 改写 + `block_quic=1`** | ✅ PASS | eBPF 实测 `ttl=64`、`id=0`、`win=65535` + TS 清零；UDP/443 `10/10` 全部丢弃（`quic_blocked=10`） |
| **奇数/偶数偏移 TCP Timestamp (`pad=1` & `pad=0`)** | ✅ PASS | `ts_off=27` (`pad=1`) 与 `ts_off=26` (`pad=0`) 实抓 TS 10B 全 `0x01`，相邻选项无损且 RFC 793 TCP 校验和重算 `0x0000` |
| **DPI Desync (`desync_reorder` + `desync_inject`)** | ✅ PASS | Keep-Alive `10/10` 成功且 100% UA 改写，`FLOW_DESYNC` 首包下放 NFQUEUE，实抓 `TTL=3` 注入包；`desync_inject_ttl=9` 被 init 拒绝 |

---

## 七、 全新 5 模式 × 6 工作负载全矩阵压测（`scripts/router_bench/`）

> **测试套件：** [scripts/router_bench/](../scripts/router_bench/README.md)（独立静态 Rust `aarch64` 服务端 `bench_srv` + 编译型本机压测端 `bench_cli` + 全自动编排 `run_router_bench.sh`，新增整机 CPU% / SoftIRQ% 采样、短连接 CPS、跨分段 Split-UA 回退以及 P50/P95/P99 延迟分布）。  
> **实测结论：** 全矩阵 `Err = 0`，Mode B–E 的 `UA 改写率 = 100.00%`；总改写数严格守恒（`Mode B/D`: `88,138 eBPF + 4,500 NFQ = 92,638 == Mode C 92,638`；`Split-UA` `fallback_to_nfq = 4,500` 精准对应 `500 预热 + 4,000 计时`；`Mode D/E` `tcp_ts_cleared = tcp_win_rewritten = 6,431` 精准匹配全部 TCP SYN）。

### 1. 五模式综合矩阵（Ruijie RG-X60，Linux `6.18.60 aarch64`，4 核）

| 模式 | Verifier / TCX | 峰值 RSS | `1 KiB` KA (128c, 50k)<br>QPS · 进程 / 整机 CPU | `64 KiB` KA (128c, 20k)<br>Mbps · 进程 / 整机 CPU | Short-Conn CPS (64c, 5k)<br>QPS · P50 · 进程 CPU | Split-UA (32c, 4k)<br>QPS · P50 · 进程 CPU | `4 MiB` Close (16c)<br>Mbps · P50 | `iperf3 -P 4` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: |
| **A · `direct`** | — | — | `30,970` · — / `63.9%` | `937.9` · — / `58.1%` | `5,100` · `12.85 ms` · — | `22,308` · `1.28 ms` · — | `939.5` · `570.5 ms` | `940.9 Mbps` |
| **B · `ebpf_default`** | TCX(46) `12.5s` | `796 kB` | **`27,808`** · **`0.00%`** / **`57.3%`** | **`942.0`** · **`0.08%`** / **`55.9%`** | **`4,396`** · `14.79 ms` · **`0.73%`** | **`19,909`** · `1.56 ms` · `59.32%` | `938.8` · `571.8 ms` | `940.7 Mbps` |
| **C · `nfq_only`** | — | `736 kB` | `29,915` · `60.15%` / `76.2%` | `938.1` · `53.81%` / `75.3%` | `6,002` · `10.66 ms` · `34.76%` | `19,494` · `1.61 ms` · `61.98%` | `940.5` · `566.3 ms` | `940.8 Mbps` |
| **D · `ebpf_l3_l4`** | TCX(46) `13.2s` | `792 kB` | **`27,923`** · **`0.45%`** / **`58.7%`** | **`948.2`** · **`0.00%`** / **`55.7%`** | **`4,433`** · `14.69 ms` · **`1.47%`** | **`19,389`** · `1.59 ms` · `61.98%` | **`945.2`** · `567.3 ms` | `949.0 Mbps` |
| **E · `full_desync`** | TCX(46) `13.1s` | `856 kB` | `27,672` · `0.38%` / `51.6%` | **`951.0`** · `0.15%` / `47.6%` | `304.3`* · `208.0 ms`* · `3.71%` | `18,075` · `1.69 ms` · `16.80%` | `734.2`* · `751.0 ms`* | `948.8 Mbps` |

### 2. 关键性能结论与架构边界说明

- **eBPF TCX 整机省核约 19 个百分点**：`1 KiB` 与 `64 KiB` Keep-Alive 下，`ebpf_default` 不仅将用户态进程 CPU 由 `53.8%–60.2%` 降至 `0.00%–0.08%`，还将 4 核整机总 CPU 从 `75.3%–76.2%` 压降至 `55.9%–57.3%`（SoftIRQ 同步下降），所有大包场景均跑满千兆线速（`939–951 Mbps`）。
- **L3/L4 + QUIC 内核反检测近零开销**：`ebpf_l3_l4`（`ttl=64`、`ipid_zero=1`、`tcp_ts_clear=1`、`tcp_win=65535`、`block_quic=1`）在全部 5 项负载下与 `ebpf_default` 吞吐/CPU 基本持平。
- **\* `full_desync` 短连接 208 ms RTO 边界说明**：压测采用的 DNAT + Masquerade 拓扑中，`postrouting_mangle`（`-155`）位于 `prerouting` DNAT（`-105`）之后、`masquerade`（`+95`）之前，导致 `desync_reorder` 从 `OUTPUT` 注入的第二半报文在 `masquerade` 处与原连接发生源端口冲突而被改写源端口，触发客户端 1 次 Linux `TCP_RTO_MIN`（`200 ms`）重传（实测 `min = 204.4 ms`、`P50 = 208.0 ms`、`max = 416.6 ms = 2×RTO`，整机 CPU 仅 `6.5%`）。标准无 DNAT 的 LAN → WAN 出网 `masquerade` 路径不存在此端口冲突；叠加 DNAT/透明代理回环时需注意该交互特征。

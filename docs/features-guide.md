# UA2F-RS 插件详细功能说明书

`ua2f-rs` 是一款面向 OpenWrt / ImmortalWrt 路由器（支持 `aarch64`、`x86_64`、`arm`、`mipsel`、`riscv64` 等架构）的下一代高性能 **HTTP User-Agent 改写、L3/L4 指纹归一化与 DPI 抗检测**插件。

插件采用 **Rust 原生用户态核心（`ua2f-core`）+ 可选 Aya eBPF TC 内核快速路径（`ua2f-ebpf`）+ Connmark 门控 Netfilter Flowtable 硬件/软件卸载（`nftables`/`fw4`）+ LuCI Web 管理界面（`luci-app-ua2f-rs`）** 的协同架构，在保持极低内存占用（约 2–3 MiB RSS，无 C/Go 庞大运行时依赖）的同时，实现接近千兆线速的转发效率与严格的 **Fail-Closed（故障闭锁）防泄漏**保障。

---

## 目录

1. [软件组成与整体架构](#1-软件组成与整体架构)
2. [HTTP User-Agent 流式改写引擎](#2-http-user-agent-流式改写引擎)
3. [eBPF TC 内核快速路径与多核 NFQUEUE](#3-ebpf-tc-内核快速路径与多核-nfqueue)
4. [Connmark 门控 Flowtable 硬件/软件卸载](#4-connmark-门控-flowtable-硬件软件卸载)
5. [L3 / L4 网络层与传输层指纹归一化](#5-l3--l4-网络层与传输层指纹归一化)
6. [DPI 抗检测（Desync）引擎](#6-dpi-抗检测desync引擎)
7. [豁免策略与代理/控制面兼容](#7-豁免策略与代理控制面兼容)
8. [Fail-Closed 安全生命周期与自愈机制](#8-fail-closed-安全生命周期与自愈机制)
9. [LuCI 管理界面与中文国际化](#9-luci-管理界面与中文国际化)
10. [完整 UCI 与 CLI 参数参考](#10-完整-uci-与-cli-参数参考)
11. [典型场景推荐配置](#11-典型场景推荐配置)
12. [常用运维诊断与相关文档](#12-常用运维诊断与相关文档)

---

## 1. 软件组成与整体架构

### 1.1 软件包与安装路径

| 软件包 | 主要文件 | 职责 |
|---|---|---|
| **`ua2f-rs`** | `/usr/bin/ua2f-core` | 静态 musl 编译的 Rust 核心守护进程（NFQUEUE 工作线程池、流式 HTTP DFA、L3/L4 改写、DPI Desync、eBPF 加载器） |
| | `/usr/lib/ua2f-rs/ua2f-ebpf` | 预编译的 Aya eBPF TC ELF 字节码（小端 64/32 位目标架构安装，支持内核态快速处理） |
| | `/etc/init.d/ua2f-rs` | OpenWrt `procd` 服务脚本与托管 `nftables` / `fw4` 规则编排器 |
| | `/etc/config/ua2f_rs` | UCI 持久化配置文件（共 24 个可调选项） |
| | `/etc/hotplug.d/iface/95-ua2f-rs` | 接口热插拔脚本（PPPoE 重拨或接口 `ifup`/`ifupdate` 时无感刷新规则） |
| **`luci-app-ua2f-rs`** | `/www/luci-static/resources/view/ua2f_rs.js` | LuCI 前端配置视图（三标签页 + 实时状态轮询） |
| | `/usr/share/luci/menu.d/luci-app-ua2f-rs.json` | LuCI 菜单注册 |
| | `/usr/share/rpcd/acl.d/luci-app-ua2f-rs.json` | RPCD / UBUS 访问控制权限声明 |
| | `/usr/lib/lua/luci/i18n/ua2f-rs.zh-cn.lmo` | 完整简体中文翻译包 |

### 1.2 数据面协同流水线

```mermaid
flowchart TD
    LAN["LAN 客户端流量 (IPv4 / IPv6)"] --> TC["1. eBPF TC 快速路径 (可选, br-lan TCX Ingress)<br/>· 组播/广播与内网豁免<br/>· 可选 QUIC UDP/443 拦截<br/>· L3 TTL/IPID & SYN Window 改写"]
    TC --> FWD["2. inet fw4 forward (Connmark 门控流表卸载)<br/>· ct mark 43 (已确认非 HTTP TCP) -> flow add @ft<br/>· 纯 UA 模式 HTTPS/443 & UDP -> flow add @ft<br/>· HTTP 流量永不卸载, 始终走 CPU 路径"]
    FWD --> MANGLE["3. inet ua2f_rs postrouting_mangle<br/>· 放行伪包(0x200cf) / 同步 eBPF 标记<br/>· 回复 SYN-ACK (desync_inject, 带 bypass)<br/>· 放行本地/TUN/SSH 22/私网/组播/广播<br/>· 可选丢弃 QUIC UDP/443<br/>· 受保护原方向 TCP (及 L3 下的 UDP) -> 无 bypass NFQUEUE"]
    MANGLE --> CORE["4. ua2f-core 多核 NFQUEUE Worker (10010..10013)<br/>· 完整性校验 (65531B CAP_LEN/IP 长度, 超限 Fail-Closed)<br/>· L3/L4 改写 (TTL / IPID / TCP TS / SYN Window)<br/>· 流式 HTTP DFA 改写 User-Agent + 增量校验和<br/>· DPI Desync (乱序分片 / 低 TTL 伪包注入)<br/>· 写回 ct mark (43 非 HTTP / 44 HTTP)"]
    CORE --> WAN["WAN 出口转发"]
```

### 1.3 内核与用户态共享标记约定

| 标记类型 | 数值 | 常量名 | 含义与作用 |
|---|---|---|---|
| **`ct mark`** | `0` | `Unclassified` | 新建连接，尚未完成协议分类，禁止进入 Flowtable 卸载 |
| **`ct mark`** | `43` (`0x2b`) | `NotHttp` | 已确认为非 HTTP TCP 连接；纯 UA 模式下跳过后续 NFQUEUE 并允许硬件/软件流表卸载 |
| **`ct mark`** | `44` (`0x2c`) | `HttpKeepAlive` | 已识别为 HTTP 连接；始终保留在 CPU/NFQUEUE 路径，保障长连接后续请求与重传全部改写 |
| **`skb mark`** | `0x2002c` / `0x2002d` / `0x2002e` | `EBPF_SKB_MARK_*` | eBPF TC 同步给 `nftables` 的内部标记（用于同步 `ct mark` 并清零 `skb mark`） |
| **`skb mark`** | `0x200cf` | `DESYNC_INJECT_SO_MARK` | `desync_inject` 原始套接字发出的低 TTL 伪包标记，`postrouting_mangle` 首条规则识别后清零并直接放行，防止死循环入队 |

---

## 2. HTTP User-Agent 流式改写引擎

核心目标是在**不改变 TCP 载荷长度、不破坏 TCP 序列号/ACK 号、不依赖应用层代理**的前提下，将所有经过路由器的 HTTP 请求中的 `User-Agent` 头部值彻底擦除或替换为统一标识。

### 2.1 两种替换模式

1. **默认零指纹 `'F'` 填充模式**（`custom_ua` 留空，推荐）：
   - 将原 `User-Agent:` 值中的每一个字节原地替换为大写字母 `'F'`，保持字节长度 100% 相等。
   - 例如 `User-Agent: Mozilla/5.0` → `User-Agent: FFFFFFFFFFF`。
2. **自定义模板模式**（设置 `custom_ua` / `-f <STR>`，最长 256 字节）：
   - 当原 UA 长度 **等于** 模板长度：逐字节替换为模板内容。
   - 当原 UA 长度 **小于** 模板长度：截断模板前 N 字节，严格维持原报文长度。
   - 当原 UA 长度 **大于** 模板长度：写入模板后以空格补齐至原长度，避免移动后续字节或破坏 TCP 序列号。

### 2.2 序列号感知的流式 HTTP DFA

相比只扫单个数据包的简单正则/子串方案，`ua2f-core` 在用户态维护基于 `conntrack ID` 索引的**流式 HTTP 状态机（DFA）**，支持所有复杂边界场景：

- **跨 TCP 分段拆分 Header**：即使客户端把 `User-Ag`、`ent: Secret`、`UA/1.0\r\n` 拆在三个独立 TCP 段中发送，状态机仍能精确跨段定位并原地改写。
- **HTTP/1.1 Keep-Alive 与 Pipelining（流水线）**：单个 TCP 连接上的连续多请求、单包内打包发送的 `GET + POST` 流水线请求、以及跨包拼接的半包下一请求均可逐一识别并改写。
- **HTTP/1.0 与 `Connection: close`**：支持 HTTP/1.0 长/短连接，且**故意不对已发送 `Connection: close` 的连接做流表卸载**——因为已发出的请求尚未被对端确认前可能发生 TCP 重传，保留会话状态可确保重传包同样被改写。
- **Chunked 传输编码**：完整解析 `Transfer-Encoding: chunked`（包含 `;ext=val` 形式的 chunk extension 与 trailer），精准同步下一条 Keep-Alive 请求的边界。
- **丢包重传抗泄漏**：即使上游链路丢弃首个 `PSH+ACK` 导致客户端重传，重传报文仍由序列号感知的状态机精确改写，确保线级零原始 UA 泄漏。
- **Midstream（中途接管）安全策略**：若重启后遇到缺少 `SYN` 初始序列号状态、且载荷不以 HTTP 方法开头的半截连接，采取 **Fail-Closed** 策略拒绝放行，避免把跨段 UA 残片误判为非 HTTP 流量。
- **增量 TCP 校验和更新**：改写仅对被修改字节段执行 RFC 1624 增量校验和计算，无需重算整包校验和。
- **会话内存自回收**：独立线程订阅 `NFNLGRP_CONNTRACK_DESTROY` 多播事件，连接结束立即释放内存；若内核事件不可用则自动回退至 30 秒周期 / 300 秒空闲 TTL 扫描清理。

---

## 3. eBPF TC 内核快速路径与多核 NFQUEUE

### 3.1 Aya eBPF TC 快速路径（`ebpf_enabled=1`）

- **原生 Netlink 加载**：通过 Aya 直接在内核创建 `clsact` / **TCX** 挂载点（Linux 6.6+ 优先使用基于文件描述符生命周期的 TCX link，老内核自动回退传统 `cls_bpf`），**不依赖外部 `/sbin/tc` 工具**。
- **支持方向（`ebpf_dir`）**：
  - `ingress`（默认，推荐）：挂载在 LAN 桥接口（如 `br-lan`）入方向；执行 TTL 归一化时自动按 **`ttl + 1`** 写入，经路由器三层转发减 1 后在 WAN 出口恰好等于用户配置的 `ttl`。
  - `egress`：挂载在出方向（部分场景按需选用）。
- **优雅降级**：若内核缺少 BPF 支持、对象文件缺失或 verifier 拒绝加载，`ua2f-core` 自动打印告警并无缝回退至纯 NFQUEUE 模式，不影响基本功能。
- **实机验证**：已通过 Linux 6.18.60（MediaTek Filogic aarch64）与 Linux 6.6.110（OpenWrt 24.10.4 x86）内核 verifier 检验（精简分支结构，避免 1M 指令复杂度上限）。

### 3.2 多核并发 NFQUEUE 架构

- **多队列哈希分流**：默认启用 4 个并行工作线程（`queues=4`，`queue_start=10010`，对应队列 `10010–10013`），利用 `nftables` `queue num 10010-10013` 将同一连接稳定哈希至同一工作线程，既充分利用多核 CPU 又避免跨核乱序。
- **零每包堆分配**：每个 Worker 预分配固定复用接收缓冲（`69,632` 字节）与栈上 Netlink 裁决头缓冲，运行期无 per-packet 堆分配抖动。
- **大包重组 UDP 完整支持与 65531B 上限保护**：
  - NFQUEUE 拷贝长度设为 **`65,531` 字节**（16 位 Netlink 属性 `nla_len` 减去 4 字节属性头后的理论最大值），使经内核 `nf_defrag_ipv4`/`nf_defrag_ipv6` 重组后的超大 UDP 报文（IPv4 载荷至 `65,503B`、IPv6 载荷至 `65,483B`）可完整改写并无损回注，杜绝旧版 `16000B` 截断损坏问题。
  - 开启 `MSG_TRUNC` 接收检测，并在解析/改写前联合检查 `NFQA_CAP_LEN` 与 IPv4/IPv6 包头声明总长（含 IPv6 Jumbogram）；任何超限或不完整拷贝均直接 `NF_DROP`（Fail-Closed），绝不放行未改写原文或回注残包。

---

## 4. Connmark 门控 Flowtable 硬件/软件卸载

在千兆/多千兆宽带路由器（如 MediaTek Filogic PPE/HNAT 设备）上，传统全局开启硬件卸载会导致 HTTP 流量绕过 NFQUEUE、UA 改写失效；而全局关闭硬件卸载又会让非 HTTP 大流量（游戏、下载、视频、HTTPS）打满路由器 CPU。`ua2f-rs` 通过 **Connmark 门控选择性卸载**解决这一矛盾：

### 4.1 四种卸载模式（`flow_offload`）

| 模式 | 行为说明 |
|---|---|
| **`auto`（默认，推荐）** | 优先检测并原地门控改造系统 `inet fw4` 自带的 `flowtable ft`：在删除 `fw4` 默认无条件卸载规则**之前**，先插入 3 条门控卸载规则（非 HTTP `ct mark 43`、纯 UA 模式下的 HTTPS/443、UDP）；若系统无 `fw4` 流表，则自动创建私有 `ua2f_rs` 流表并按“硬件 PPE → 软件流表 → 纯 NFQUEUE”逐级回退。 |
| **`hardware`** | 显式请求硬件流表卸载（`flags offload`）；若网卡/内核不支持硬件卸载，自动降级为软件流表或纯 NFQUEUE。 |
| **`software`** | 禁用 `fw4` 原有卸载并创建纯软件 `flowtable ft`（不带 `flags offload`），适合无硬件 PPE 或存在硬件兼容问题的设备。 |
| **`none`** | 彻底关闭所有流表卸载，仅保留 NFQUEUE（+ 可选 eBPF）。当开启 `ttl > 0` 或 `ipid_zero = 1` 时会自动强制切为此模式，因为硬件/软件流表会绕过逐包 L3 改写。 |

### 4.2 自动设备发现与自定义设备（`flow_devices`）

- 留空时自动扫描 `lan_iface` 桥下的物理端口（自动过滤 `wlan*`/`phy*`/`tun*`/`veth*`/`docker*` 等虚拟或无线接口）以及默认路由对应的 WAN 物理网卡（自动穿透 `pppoe-*` 解析底层以太网口）。
- 也可通过 `flow_devices` 手动指定逗号或空格分隔的网卡列表（如 `lan1, lan2, eth1`），启动脚本会对接口名执行严格字符白名单校验，防止 nft 规则注入。

### 4.3 ImmortalWrt `table bridge fw4` 兼容保护

- 在 ImmortalWrt 等开启 `flow_offloading=1` 的系统上，`fw4` 会同时创建 `table bridge fw4`（`chain flow_offload`），从而在 `br-lan` 上激活 `nf_conntrack_bridge`。
- 实测在 Linux 6.18.60 内核下，`nf_conntrack_bridge` 会导致从 `br-lan` 转发进入 `inet` NFQUEUE 的所有 IPv6 数据包被 `__nf_queue()` 静默丢弃。
- `ua2f-rs.init` 的 `disable_bridge_fw4_offload()` 会在托管防火墙生效时自动移除 `bridge fw4 flow_offload` 中的 `flow add/offload` 规则以释放 `nf_conntrack_bridge`，同时**完整保留 L3 LAN↔WAN `inet fw4` 的 `@ft` 硬件卸载**；在显式停止服务时通过 `fw4 reload` 自动还原。

---

## 5. L3 / L4 网络层与传输层指纹归一化

针对校园网/运营商多设备共享检测系统常见的非 UA 维度检测手段，`ua2f-rs` 提供完整的 **IPv4 + IPv6** 协议栈指纹归一化能力（同时在用户态 NFQUEUE 与内核态 eBPF TC 实现，且两者共享一致的 `PacketConfig` ABI）：

### 5.1 固定 IP TTL / IPv6 Hop Limit（`ttl`）

- **配置范围**：`0`（关闭）或 `1–255`（常用 `64` 或 `128`）。
- **覆盖范围**：同时覆盖原方向所有受保护的 **IPv4 与 IPv6** 流量，包括 HTTP TCP、HTTPS/443、已分类非 HTTP TCP（`ct mark 43`）以及原方向 UDP（不再走流表卸载，确保每个数据包均被归一化）。
- **低 TTL 安全阈值（`MIN_REWRITE_TTL = 10`）**：当收到的数据包 TTL / Hop Limit 小于 `10` 时拒绝改写，防止破坏 `traceroute` 探测、低跳数控制报文或造成环路永不消亡。
- **增量校验和**：IPv4 改写 TTL 时仅对 IPv4 头部执行增量校验和更新。

### 5.2 IPv4 Identification 清零（`ipid_zero`）

- **作用**：消除不同终端操作系统（Windows / macOS / iOS / Android / Linux）各自的 IPv4 ID 递增特征，将其统一归零（`IP ID = 0`）。
- **RFC 6864 分片安全护栏**：**仅对 `DF=1`（Don't Fragment，非分片原子报文）清零 IP ID**；对 `DF=0` 的可分片/重组报文严格保留原始非零 IP ID，避免多组 IP 分片在接收端重组时发生 ID 冲突损坏。
- **覆盖范围**：与 `ttl` 同属逐包 L3 模式（`per_packet_l3=1`），自动禁用流表卸载并覆盖所有受保护 TCP/UDP 流量。

### 5.3 TCP SYN Timestamp 清除（`tcp_ts_clear`）

- **作用**：通过分析 TCP Timestamp（RFC 7323，Option Kind `8`）时钟偏移可高精度识别路由器后的多台物理终端（时钟偏斜检测）。开启后，在 TCP 握手 `SYN` 包中将 Timestamp 选项（10 字节）原地覆写为 `NOP`（`0x01`），阻止双方协商启用 TCP 时间戳，从而消除整个连接的时钟指纹。
- **实现位置与安全性**：由 NFQUEUE 侧解析并处理（支持任意长度对齐的 TCP 选项与奇数填充），增量修正 TCP 校验和；开启后自动取消 `bypass_443`，确保 **HTTPS（TCP/443）的 SYN 包同样清除时间戳**。与 Flowtable 卸载兼容（仅需拦截首包 SYN，不含逐包 L3 改写时仍可卸载非 HTTP 后续流）。

### 5.4 TCP SYN 初始窗口归一化（`tcp_win`）

- **配置范围**：`0`（关闭）或 `1–65535`（如 `65535`）。
- **作用**：将不同操作系统的 TCP `SYN` 初始接收窗口统一改写为固定值，消除被动 OS 指纹（如 p0f 特征），并增量更新 TCP 校验和；同样覆盖 IPv4/IPv6 与 TCP/443。

### 5.5 QUIC（UDP/443）拦截（`block_quic`）

- **作用**：现代浏览器（Chrome / Edge / Safari / 各类 App）常优先使用基于 UDP/443 的 HTTP/3（QUIC）。开启 `block_quic=1` 后，在 `nftables`（位于 UDP 入队之前、组播豁免之后）、`ua2f-core` 与 `ua2f-ebpf` 同步丢弃出方向 IPv4 & IPv6 的 UDP/443 报文，促使客户端平滑回退至 TCP/HTTPS，并避免在纯 UA 模式下把 UDP/443 误送进 Flowtable。

---

## 6. DPI 抗检测（Desync）引擎

针对深度包检测（DPI）设备对首包明文特征（HTTP Host/UA、TLS SNI 等）的旁路识别，`ua2f-rs` 内置两类经典无代理 DPI 绕过技术，均同时支持 **IPv4 与 IPv6**：

### 6.1 首包乱序分片（`desync_reorder`）

- **工作原理**：拦截目标端口的初始 TCP 数据载荷，将其拆分为前后两段：
  1. 通过 Raw Socket 将**后半段**（较高 TCP `seq`）率先发出；
  2. 将原始 NFQUEUE 报文原地截断为**前半段**（较低 TCP `seq`）并修正 IP 总长与校验和后放行。
  - 真实目标服务器的标准 TCP 协议栈会自动按序号缓存并无损重组两段数据；而无状态或弱重组能力的旁路 DPI 无法正确拼合首包，从而绕过特征识别。
- **防 UA 泄漏切分保护**：切分点严格计算在所有 `User-Agent` 改写区间之后（`min_split`），绝不在 `User-Agent` 字段中间切分；同时乱序后的连接强制保持 `HttpKeepAlive` 状态，保证任一分片丢包重传均仍受改写保护。
- **预算控制**：
  - `desync_reorder_bytes`（默认 `1500`，范围 `0–1048576`）：单连接乱序覆盖的最大前导字节数。
  - `desync_reorder_packets`（默认 `8`，范围 `0–255`）：单连接乱序覆盖的最大数据包数；对于非 HTTP 协议（如分片 TLS ClientHello），在预算耗尽前延迟写入 `ct mark 43`，确保完整覆盖握手阶段后再进入流表卸载。

### 6.2 低 TTL 伪包注入（`desync_inject`）

- **工作原理**：在 `postrouting_mangle` 监听返回 LAN 的回复方向 `SYN-ACK` 报文，通知 `ua2f-core` 通过 Raw Socket（携带 `SO_MARK = 0x200cf` 避免回环）向服务器方向注入一个**低 TTL 伪造 `PSH+ACK` 数据包**：
  - **受控 TTL / Hop Limit**（`desync_inject_ttl`，默认 `3`，范围 `0–8`）：确保伪包足够穿过路由器上游的旁路 DPI 设备，但在到达真实远端服务器前因 TTL 归零被中间路由器丢弃。
  - **故意错 TCP 校验和（`invalid_tcp_checksum`）**：IPv4 与 IPv6 统一构造必然不等于正确值且非零的错误 TCP 校验和，即使伪包意外到达目标主机也会被标准 TCP 协议栈直接静默丢弃，不会污染真实连接。
- **回复路径防误伤保护**：
  - 回复方向 `SYN-ACK` 分流规则仅用于可选注入而非 UA 防护，因此保留 **`queue ... bypass`**，守护进程短暂不可用时绝不会阻断连接握手。
  - 在回复规则前显式放行回环/LAN/TUN 接口（`ct direction reply iifname { "lo", lan_iface, "singtun*", "tun*", "utun*", "Meta" } return`）及（当 `bypass_intranet=1` 时）私网源地址，确保内网与代理连接不受影响。

### 6.3 目标端口限定（`desync_ports`）

- 支持配置最多 **8 个** 逗号/空格分隔的端口号（如 `80,443`）；留空表示对所有符合条件的 TCP 端口生效。
- 联动规则：
  - 当开启 `desync_reorder=1` 且 `desync_ports` 包含 `443`（或留空）时，自动覆盖 `bypass_443=0`，保证 443 端口流量进入乱序分片。
  - 当开启 `desync_inject=1` 且用户配置了 `bypass_443=1` 但未在 `desync_ports` 中显式指定 `443` 时，回复 `SYN-ACK` 规则自动排除 443（`tcp sport != { 22, 443 }`），减少不必要的队列开销。

---

## 7. 豁免策略与代理/控制面兼容

| 豁免类别 | 规则范围 | 生效条件与设计目的 |
|---|---|---|
| **本地与 TUN 代理接口** | `lo`、`${lan_iface}`、`singtun*`、`tun*`、`utun*`、`Meta` | **始终生效**；与 Clash / Mihomo / sing-box / WireGuard 等 TUN 代理和平共存，不重复拦截虚拟网卡流量 |
| **SSH 管理端口** | `tcp dport 22 return` | **始终生效**；即便核心进程宕机、队列满载或配置异常，SSH 管理通道依然畅通，防止变砖锁死 |
| **组播与受限广播控制面** | IPv4 `224.0.0.0/4`、`255.255.255.255`；IPv6 `ff00::/8` | **无条件生效**（即使 `bypass_intranet=0`、`block_quic=1`、`per_packet_l3=1`）；在 nftables 与 eBPF TC 两端均先于 QUIC 拦截和改写执行，确保 WAN DHCPv4/DHCPv6 广播/组播续约等控制流量不依赖 `ua2f-core` 存活 |
| **私网/内网地址（`bypass_intranet`）** | IPv4：`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.168.0.0/16`<br/>IPv6：`::1/128`、`fc00::/7`、`fe80::/10` | 默认开启（`1`），保护局域网 NAS/管理页/运营商内网不被改写；需要改写内网目标时可设为 `0` |
| **HTTPS 443 端口（`bypass_443`）** | `tcp dport 443 return` | 纯 UA 模式下默认旁路并允许流表卸载以获最高性能；**一旦启用任意 L3/L4 改写（`ttl`/`ipid_zero`/`tcp_ts_clear`/`tcp_win`）或对 443 启用 `desync_reorder`，立即自动抑制 `bypass_443`**，避免崩溃拉起时因 TCX 链接消失而泄漏 HTTPS 指纹 |

---

## 8. Fail-Closed 安全生命周期与自愈机制

详见 [docs/service-lifecycle.md](service-lifecycle.md)，核心保障如下：

1. **受保护原方向队列零 `bypass`**：所有受保护的原方向 TCP（以及 `per_packet_l3=1` 下的原方向 UDP）NFQUEUE 规则均不加 `bypass`，且不设置 `NFQA_CFG_F_FAIL_OPEN`；当监听进程缺失或队列溢出时，内核直接丢包而非放行未改写的原始 UA。
2. **原子规则生成与加载**：
   - `setup_firewall()` 在子 shell 中使用每调用独立的 `mktemp` 临时文件生成规则，通过同事务 `add table` + `delete table` + `table { ... }` 重载规则表，零切换空窗；仅在 `nft -f` 成功后才 `mv -f` 原子发布至 `/var/run/ua2f-rs.nft`，彻底杜绝并发重载截断风险。
3. **安全重启与零重叠交接（`restart` / `reload`）**：
   - 先校验全部 UCI 参数（非法配置如 `ttl=999` 直接拒收，通过 `rc.common` 的 `service_started()` 钩子透传非零返回码，不中断正在运行的旧守护进程与现有防护）。
   - 预装安全规则并保留 `inet ua2f_rs` 表不撤销，停止旧进程后经 `wait_old_core_exit()` 最多等待 3 秒确认旧 PID 退出，避免新旧进程争抢队列。
   - 用户态 `ua2f-core` 绑定队列时内置 40×50ms 瞬态占用重试机制（兼容 Linux 内核对已占用队列返回 `EPERM` 的行为，并仅在 `/proc/net/netfilter/nfnetlink_queue` 佐证队列确有占用者时重试，真实权限错误立即失败）。
4. **崩溃自愈**：`procd_set_param respawn` 在进程异常退出（如 OOM/`SIGKILL`）时自动拉起；宕机窗口内受保护 HTTP/HTTPS 全程维持 Fail-Closed，拉起后自动重新绑定队列与 TCX。
5. **接口热插拔无感刷新**：`/etc/hotplug.d/iface/95-ua2f-rs` 在 `ifup`/`ifupdate`（如 PPPoE 重拨）时仅触发 `reload_fw`，刷新出接口与流表设备，不重启 `ua2f-core`、不丢失活跃 HTTP 会话。
6. **显式停用干净还原**：执行 `/etc/init.d/ua2f-rs stop`、设置 `enabled=0` 或 `handle_fw=0` 时，自动删除 `table inet ua2f_rs` 并通过 `fw4 reload` 恢复原始防火墙与流表规则。

---

## 9. LuCI 管理界面与中文国际化

安装 `luci-app-ua2f-rs` 后，可在 OpenWrt 后台 **服务 → UA2F-RS** 中完成全部可视化配置：

- **实时状态栏**：通过 UBUS `service.list` 周期轮询，实时展示 `运行中（绿色）` / `未运行（红色）`。
- **三大功能标签页**：
  1. **常规设置**：开关、自定义 User-Agent、工作队列数（1–16）、起始 NFQUEUE 编号、详细日志开关，以及一键打开外部 UA 检测页（`http://ua-check.stagoh.com/`）的快捷按钮。
  2. **eBPF 与流表卸载**：eBPF TC 开关、LAN 网卡选择器、TC 挂载方向、自动托管防火墙、绕过 HTTPS/443、绕过内网流量、Flowtable 卸载模式及自定义流表网卡。
  3. **L3/L4 与 DPI 防检测**：固定 IP TTL、IPv4 ID 清零、清除 TCP SYN 时间戳、TCP SYN 初始窗口、拦截 QUIC（UDP/443）、乱序分片、伪包注入、伪包 TTL 与目标端口配置。
- **全量简体中文支持**：所有页面标题、选项名、帮助提示均已完整翻译并通过 `scripts/test_openwrt_init.sh` 中的自动 i18n 完整性校验（46/46 字符串覆盖）。

---

## 10. 完整 UCI 与 CLI 参数参考

### 10.1 UCI 参数一览（`/etc/config/ua2f_rs`，节 `main`）

| UCI 选项 | 默认值 | 取值范围 / 格式 | 对应 `ua2f-core` CLI | 说明 |
|---|---|---|---|---|
| `enabled` | `0` | `0` \| `1` | — | 服务总开关 |
| `custom_ua` | `''` | 任意字符串（≤256B） | `-f <STR>` / `--ua` | 自定义替换 UA；留空为等长 `'F'` 填充 |
| `queues` | `4` | `1–16`（init 接受正整数） | `-n <N>` / `--queues` | 并行 NFQUEUE 工作线程数 |
| `queue_start` | `10010` | `0–65535`（区间不越界） | `-q <N>` / `--queue-start` | 起始 NFQUEUE 编号 |
| `verbose` | `0` | `0` \| `1` | `-v` / `--verbose` | 输出单流分类与改写诊断日志到 `logread` |
| `ebpf_enabled` | `1` | `0` \| `1` | `--ebpf /usr/lib/ua2f-rs/ua2f-ebpf` | 启用 Aya eBPF TC 快速路径 |
| `lan_iface` | `'br-lan'` | 合法接口名（≤15 字符） | `--ebpf-iface <IFACE>` | eBPF TC 挂载口及桥接流表发现入口 |
| `ebpf_dir` | `'ingress'` | `ingress` \| `egress` | `--ebpf-dir <DIR>` | TC Hook 方向 |
| `handle_fw` | `1` | `0` \| `1` | — | 是否自动托管 `nftables` 与 `fw4` 规则；为 `0` 时由管理员自管防火墙 |
| `bypass_443` | `1` | `0` \| `1` | — | 纯 UA 模式下跳过 TCP/443；开启 L3/L4 或 443 乱序时自动失效 |
| `bypass_intranet` | `1` | `0` \| `1` | `--bypass-intranet` / `--no-bypass-intranet` | 跳过 RFC1918/CGNAT/IPv6 ULA 等私网目标 |
| `flow_offload` | `'auto'` | `auto` \| `hardware` \| `software` \| `none` | — | Connmark 门控流表卸载模式；开启 `ttl`/`ipid_zero` 时强制为 `none` |
| `flow_devices` | `''` | 逗号/空格分隔网卡名 | — | 手动指定流表物理网卡；留空自动发现 |
| `ttl` | `0` | `0–255`（`0` 关闭） | `--ttl <N>` | 固定出站 IPv4 TTL / IPv6 Hop Limit（`<10` 原包不改写） |
| `ipid_zero` | `0` | `0` \| `1` | `--ipid-zero` | 对 `DF=1` 非分片 IPv4 报文将 IP ID 置 `0` |
| `tcp_ts_clear` | `0` | `0` \| `1` | `--tcp-ts-clear` | 清除 TCP SYN 中的 Timestamp 选项（含 443） |
| `tcp_win` | `0` | `0–65535`（`0` 关闭） | `--tcp-win <N>` | 改写 TCP SYN 初始窗口（含 443） |
| `block_quic` | `0` | `0` \| `1` | `--block-quic` | 拦截出站 IPv4/IPv6 UDP/443（QUIC） |
| `desync_reorder` | `0` | `0` \| `1` | `--desync-reorder` | 启用首包 TCP 载荷拆分乱序发送 |
| `desync_reorder_bytes` | `1500` | `0–1048576` | `--desync-reorder-bytes <N>` | 单连接乱序覆盖的最大字节预算 |
| `desync_reorder_packets` | `8` | `0–255` | `--desync-reorder-packets <N>` | 单连接乱序覆盖的最大数据包预算 |
| `desync_inject` | `0` | `0` \| `1` | `--desync-inject` | 在回复 `SYN-ACK` 上注入低 TTL 错校验和伪 `PSH+ACK` |
| `desync_inject_ttl` | `3` | `0–8` | `--desync-inject-ttl <N>` | 注入伪包的 TTL / Hop Limit |
| `desync_ports` | `''` | 最多 8 个端口（如 `80,443`） | `--desync-ports <CSV>` | 限定 DPI Desync 作用端口；留空表示全端口 |

> 补充：`ua2f-core` 另支持命令行参数 `--maxlen <N>`（默认 `16384`）调整单队列最大排队包数，供自管防火墙或高级手动运行场景使用。

---

## 11. 典型场景推荐配置

### 场景 A：日常高性能校园网 UA 改写（兼顾千兆硬件卸载）
```sh
uci set ua2f_rs.main.enabled='1'
uci set ua2f_rs.main.ebpf_enabled='1'
uci set ua2f_rs.main.handle_fw='1'
uci set ua2f_rs.main.bypass_443='1'
uci set ua2f_rs.main.bypass_intranet='1'
uci set ua2f_rs.main.flow_offload='auto'
uci set ua2f_rs.main.ttl='0'
uci set ua2f_rs.main.ipid_zero='0'
uci commit ua2f_rs && /etc/init.d/ua2f-rs restart
```
*特点*：HTTP 流量 100% 改写防泄漏，HTTPS/UDP/已分类非 HTTP 流量自动进入 `fw4` 硬件/软件流表卸载，几乎零 CPU 损耗。

### 场景 B：严格多维度防共享检测（UA + TTL + IPID + 时间戳 + QUIC + DPI）
```sh
uci set ua2f_rs.main.enabled='1'
uci set ua2f_rs.main.ebpf_enabled='1'
uci set ua2f_rs.main.ttl='64'
uci set ua2f_rs.main.ipid_zero='1'
uci set ua2f_rs.main.tcp_ts_clear='1'
uci set ua2f_rs.main.tcp_win='65535'
uci set ua2f_rs.main.block_quic='1'
uci set ua2f_rs.main.desync_reorder='1'
uci set ua2f_rs.main.desync_inject='1'
uci set ua2f_rs.main.desync_inject_ttl='3'
uci set ua2f_rs.main.desync_ports='80,443'
uci commit ua2f_rs && /etc/init.d/ua2f-rs restart
```
*特点*：覆盖 IPv4/IPv6 的 UA、TTL/Hop Limit、IPID、TCP Timestamp、SYN Window、QUIC 回退与首包乱序/伪包对抗；所有受保护流量（含 HTTPS/443 与非 HTTP TCP/UDP）自动采用逐包处理与崩溃 Fail-Closed 保护。

### 场景 C：仅消除时间戳与窗口特征（同时保留硬件卸载）
```sh
uci set ua2f_rs.main.enabled='1'
uci set ua2f_rs.main.ttl='0'
uci set ua2f_rs.main.ipid_zero='0'
uci set ua2f_rs.main.tcp_ts_clear='1'
uci set ua2f_rs.main.tcp_win='65535'
uci set ua2f_rs.main.flow_offload='auto'
uci commit ua2f_rs && /etc/init.d/ua2f-rs restart
```
*特点*：不触发逐包 L3 模式，非 HTTP 连接在 SYN 归一化后仍可进入硬件/软件流表卸载。

---

## 12. 常用运维诊断与相关文档

### 12.1 常用排查命令（路由器 SSH）

```sh
# 1. 查看服务与 UBUS 运行状态
ubus call service list '{"name":"ua2f-rs"}'

# 2. 查看 NFQUEUE 绑定、队列长度与 copy_range（应为 65531）
cat /proc/net/netfilter/nfnetlink_queue

# 3. 核验 eBPF TCX / TC 是否挂载成功
. /etc/init.d/ua2f-rs && ebpf_tc_attached br-lan && echo "ATTACHED" || echo "NOT ATTACHED"

# 4. 查看托管 nftables 规则与命中计数
nft list table inet ua2f_rs

# 5. 查看 fw4 门控流表卸载规则
nft -a list chain inet fw4 forward | head -n 15

# 6. 查看守护进程启动、告警与停机统计日志
logread -e ua2f | tail -n 30
```

### 12.2 相关项目文档

- **托管防火墙生命周期与安全边界**：[docs/service-lifecycle.md](service-lifecycle.md)
- **三方性能基准对比报告（RG-X60 实机）**：[docs/benchmarks.md](benchmarks.md)
- **物理路由器全功能验收测试标准（v2.0）**：[docs/testing-standard-full-features.md](testing-standard-full-features.md)
- **RG-X60（Linux 6.18.60）49/49 全功能实机验收报告**：[docs/validation-2026-12-02-router-full-features.md](validation-2026-12-02-router-full-features.md)

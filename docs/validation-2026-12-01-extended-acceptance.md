# 扩展验收：长时 PPE、IPv6 冷邻居与封装兼容性（2026-12-01）

本轮对应用户“把这些都测试一下”。基于工作区及真实路由器已安装的 `0.1.1-r4` 测试，不修改生产逻辑，不升级/重启实体路由器，不提交或推送 GitHub。测试中允许临时切换插件配置并重启服务，结束后恢复原配置。原有未提交改动均保留。

## 环境与证据边界

实机为 `root@192.168.23.1`，Ruijie RG-X60、ImmortalWrt、Linux 6.18.60、四核 ARM64。有线 LAN 客户端 `192.168.23.202` → 路由器 `br-lan` → 仅针对测试源/端口的临时 DNAT → 实体 WAN `eth1`、原有 SNAT `192.168.10.179` → WAN 侧接收端 `192.168.10.196`。接收端是同一主机的 Wi-Fi 接口，使用接口绑定区分收发路径。接收服务器和 iperf 服务不运行在路由器上。

这条路径可以用实际 PPE BND 和计数增长证明硬件转发，不是纯 namespace 压测；但 Wi-Fi 和接入点也在路径中，不能据此认定有线吞吐极限，或将丢包直接归因于插件。独立 WAN 有线电脑、多台独立物理客户端、真实 PPPoE/VLAN/IPv6 PPE 和多天稳定性仍不在已证明范围内。

所有本轮临时脚本、JSON、日志和 SHA256 清单位于 `dist/extended-acceptance-20261201/`。测试目录被 Git 忽略。完整本机路径 `/home/neon/ua2f-rs/dist/extended-acceptance-20261201/`。本报告不覆盖或重写之前的验收结果。

## 本地回归

- `cargo test --workspace --locked -j2`：82 通过、0 失败、0 ignored。
- `cargo test -p ua2f-core --no-default-features --locked -j2`：79 通过、0 失败、0 ignored；这是 core 单包，不冒称整个 workspace。
- init/hotplug 全部断言通过；benchmark 生命周期独立备份、失败复制/恢复、重复运行、TERM 测试通过。
- readiness 5/5 通过。生命周期单测中故意注入的恢复失败报错是预期测试，不是实体路由器恢复失败。

证据：`cargo-workspace.log`、`cargo-no-default.log`、`init-tests.log`、`lifecycle-tests.log`、`readiness-tests.log`。

## VLAN / PPPoE / IPv6 / 三模拟客户端

在独立可丢弃 x86 KVM 中完成，OpenWrt 24.10.4 / Linux 6.6.110，2 vCPU、768 MiB，使用原镜像副本，不修改真实路由器 WAN 协议。PPPoE 工具只装在 VM。

三个独立 namespace 源地址 `198.51.101.20/21/22`、`2001:db8:411::20/21/22` 经 LAN VLAN 17 转发。WAN 分别建立 VLAN 37、PPPoE、PPPoE-over-VLAN 37。PPPoE session、IPv6CP 和双层封装已取得取证；不是只创建一个同名网卡。

| 维度 | 覆盖 |
| --- | --- |
| 配置 | 仅 UA、全功能，分别 eBPF 关/开 |
| 协议族 | IPv4、IPv6 |
| 每组合源身份 | 三个模拟客户端，非三台实体电脑 |
| 协议 | 普通 HTTP、分段 UA、大 HTTP 头、二进制 TCP、128 KiB 二进制 TCP、UDP |
| 结果 | 144/144 协议组通过，合计 3888 请求/回显，其中 HTTP 1440 次 |

全功能开启 TTL=64、IPID zero、Timestamp clear、window=65535、QUIC block、reorder/inject；私网绕过为 1，使 ND 控制协议保持要求。此处验证应用兼容性和 UA，并非重新证明每种配置的全部报文字段；逐字段修改、注入、QUIC 阻断验收见前一轮全功能报告。这里同样不能证明 MediaTek PPE 支持上述封装。

最初 12 个 BusyBox `ping -M` 探针因工具不支持参数而未执行，不算产品失败，也不算通过。改用设置 PMTUDISC_DO 的专用 UDP 探针后，24/24 通过：VLAN MTU=1500，PPPoE MTU=1492；IPv4/IPv6 边界包回显正确，超过一字节返回 `EMSGSIZE=90`。

夹具首次漏配 IPv6 回程和临时 WAN ND INPUT 规则，导致 HostUnreachable；修正测试夹具后完成矩阵。保留原失败记录，不用后续通过掩盖工具问题。`pppoe-vlan-wire-metadata.txt` 记录自有 VM veth 上的 VLAN37 → PPPoE session → IPv4 UDP 双向帧元数据。VM 已关机；clone 磁盘保留，不修改旧镜像。

## 已确认问题及当前限制

### IPv6 冷邻居：真实缺陷，不是通过

x86 和真实路由器分别测试八组开关组合、每组三次冷启动邻居解析，各 24 次。两个平台都仅 **eBPF=1、TTL=64、bypass_intranet=0** 三次全失败，邻居为 FAILED；其余七组各 3/3 成功。此缺陷不局限于 ARM 硬件。

VM 使用文档前缀 /128；实机最终使用独立 namespace 的 `fe80::247:2`，到路由器已有 br-lan 链路本地地址，关闭该 namespace 的 RA/autoconf 并仅保留固定链路本地地址，ping 显式绑定 xn-cli。每次清空自有 namespace 的邻居表，删除路由器上对应的自有测试邻居，不清空现网邻居。

实机最初用文档前缀的夹具收到现网 RA 自动生成地址，出现“邻居已 REACHABLE 但 ping 不通”的无效对照；固定源地址的后续尝试又遇到临时路由 File exists。改用链路本地后，BusyBox 直接绑定未带作用域的源地址报 Invalid argument，修正为接口绑定及固定唯一源地址后，才取得有效 24 次矩阵。保留 `physical-neighbor-fixture-failure.*`、`physical-neighbor-fixture-route-conflict.log`、`physical-neighbor-fixture-bind-error.*`，不把这些工具/夹具失败计为产品故障或通过。

代码 `ua2f-ebpf/src/main.rs` 的 `handle_ipv6()` 在识别/排除 ICMPv6 邻居发现前就改写 Hop Limit；关闭私网绕过会让该类包命中。ND 要求 Hop Limit 为 255，而 ingress 路径会改为 65。配置矩阵及代码路径相符；本轮未修复。

### 长测 UDP 超时

硬件正向 600 秒阶段，UDP 控制成功 2931 次后，在开始约 279.55 秒出现一次 10 秒接收超时，此控制线程之后停止。不能把该阶段描述为“UDP 全程无丢包”。后来单独启动持续观察流，在超时后继续记录；它是另一条流、开始较晚，不能抹掉原失败。观察流使用 0.5 秒截止时间，超时不能单独区分延迟和真正丢包。

### 反向流仅部分绑定 PPE

反向长测四条 iperf 数据流均 mark 43，但两条为 `[HW_OFFLOAD]`，另两条为精确的 `[OFFLOAD]`（软件）。软件两条在 PPE1 `entries` 中为 UNB，不是 BND。硬件两条的实际 BND 计数增长。不能把 mark 43、flowtable 中 `flags offload` 或包含 OFFLOAD 的字符串直接等同全部硬件绑定。当前未定位部分未绑定原因，不猜测为 hash 冲突。

证据：`reverse-partial-offload-diagnostics.txt`、各阶段 `*-evidence.json`。最终汇总过滤对应 conntrack 的原/反向元组，iperf 进一步限定为本阶段 JSON `start.connected` 的数据源端口，排除控制连接和上一阶段旧流。按相同 PPE engine、original、translated 比较相邻快照；计数回退标为 reset，不能算增长。低速 UDP 的 HW 标记可能在关闭后短暂保留，所以主要硬件证明使用当前 iperf 数据流的 BND 计数增长，不以 UDP 的单次标记或条目数为依据。

## 复现入口与审计约定

本轮脚本使用本次运行专属备份和端口。不能脱离环境直接复制到其他路由器运行；`soak.py` 明确拒绝覆盖已有结果。物理路由器的配置测试必须串行，不与长测同时运行。

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -u dist/extended-acceptance-20261201/soak.py
PYTHONDONTWRITEBYTECODE=1 python3 -u dist/extended-acceptance-20261201/neighbor_matrix.py --platform physical
bash dist/extended-acceptance-20261201/run_cps.sh \
  --router root@192.168.23.1 --build-dir /tmp/ua2f-fix-selftest \
  --out-dir /home/neon/ua2f-rs/dist/extended-acceptance-20261201/cps \
  --modes full_desync --scale full
PYTHONDONTWRITEBYTECODE=1 python3 dist/extended-acceptance-20261201/analyze_cpu.py
PYTHONDONTWRITEBYTECODE=1 python3 dist/extended-acceptance-20261201/summarize.py
```

接收端逐条核对 HTTP 必须全 F，TLS 保持原 UA；HTTP/TLS/二进制 TCP 速率目标为每秒 10 次，UDP 主控制先快速完成前 300 次请求回显，再按 10 次/秒目标运行，独立 UDP 观察流始终以 10 次/秒为目标。这些不是严格恒定速率，实际受调度和 RTT 限制。CPU 按 router uptime 切分阶段，排除跨阶段采样；整机 100% 为四核全占用，进程 100% 为单核。约一秒采样的峰值不是任意微秒窗口的瞬时峰值。脚本保存每个协议线程的结束时间，失败后不继续的线程不能冒称覆盖完整 600 秒。

按 requesting-code-review 的审计检查项复核测试边界、统计和恢复逻辑；当前没有独立 reviewer 子代理工具，不声称第二人审查。没有修改本轮任务之外的用户文件。

长测运行中曾读取到采样器只写了一半的 `BEGIN ` 行，临时 CPU 分析器因此报 `IndexError`。已将本轮分析工具改成只解析以 END 完整结束的采样块；原始采样不变，结束后重新分析。这个并发读工具问题不属于插件崩溃，也不将半条记录计入统计。

## 实机压力与 CPU 完整结果

前 30 分钟三方向各 600 秒，进程 PID 始终为 11003，不在方向之间重启。之后软件对照三方向各 60 秒，最后硬件复测三方向各 60 秒，总计 2160 秒 iperf 负载。CPU 包含约一秒采样和每 30 秒 SSH 只读取证的开销，空闲基线整机约 1.00%。吞吐均取接收端统计。

| 模式 | 方向 | 时长 | 接收 Mbps（双向为正/反） | 整机平均 CPU | 插件平均 CPU（单核为 100%） |
| --- | --- | --- | --- | --- | --- |
| 硬件长测 | 正向 | 600s | 888.182 | 1.27% | 0.08% |
| 硬件长测 | 反向 | 600s | 938.300 | 2.21% | 0.10% |
| 硬件长测 | 双向 | 600s | 714.123 / 108.065 | 1.27% | 0.06% |
| 软件对照 | 正向 | 60s | 780.739 | 18.51% | 0.10% |
| 软件对照 | 反向 | 60s | 937.277 | 16.29% | 0.14% |
| 软件对照 | 双向 | 60s | 643.474 / 209.051 | 18.85% | 0.10% |
| 硬件复测 | 正向 | 60s | 841.826 | 1.37% | 0.07% |
| 硬件复测 | 反向 | 60s | 938.199 | 1.28% | 0.08% |
| 硬件复测 | 双向 | 60s | 721.193 / 106.781 | 1.31% | 0.05% |

这证明本条件下 PPE 显著降低整机 CPU，不保证提高所有方向的吞吐。双向结果受共享 Wi-Fi/AP 路径影响且方向明显不对称，不能当作对称双千兆验收。长测与对照非等长、样本有限，不能据此做严谨的故障率因果推断。

全部九阶段 HTTP 保持 mark 44、无软件/硬件卸载和对应 BND，接收端 19,353 次 UA 全 F；TLS 19,356 次保留原 UA，二进制 TCP 19,566 次回显正确。三个硬件长测及三个硬件复测均有本阶段 iperf 数据元组的实际 BND 计数增长；三个软件对照均无 BND。长测反向最终数据流为 2 HW + 2 SW，硬件复测反向为 4 HW；不能把后一次绑定成功解释为前一次问题已修复。

每阶段累计 NFQUEUE 丢包计数均为 0；采样最大队列深度 1，最高温度 51.982°C、最大插件 RSS 960 KiB。这里是有限采样和有限时长，不构成无内存泄漏或长期稳定的证明。

主 UDP 成功回显共 12,615 次，九阶段中五阶段出现超时后退出：

| 阶段 | 成功次数后超时 | 线程运行时长 |
| --- | --- | --- |
| 硬件长测正向 | 2931 | 279.55s |
| 硬件长测双向 | 193 | 14.77s |
| 软件对照双向 | 564 | 44.39s |
| 硬件复测反向 | 246 | 19.29s |
| 硬件复测双向 | 128 | 12.73s |

独立观察流的测量窗口合计发出 12,464 个探针、收到 12,385 个匹配回显、79 次 0.5 秒超时；无载荷不匹配记录。配置切换窗口另外统计、不混入测量。UDP 超时并非只出现在 PPE 模式；本轮没有无插件且完全独立有线的同条件基线，不能认定插件、Wi-Fi 或 PPE 中哪一方是根因。

## 全功能短连接：再次复现失败

实机 64 并发、五轮各 10,000 次计量请求，每轮另执行 1000 次预热；计量总共 **49,986 成功 / 50,000，14 次失败，失败率 0.028%**。各轮失败数为 **0、5、3、5、1**。错误均为 `WouldBlock/EAGAIN`，耗时约 15.0–15.5 秒，与设定的 15 秒 socket 超时吻合；现有日志没有标注具体在哪个 I/O 操作失败，不能推断为内存不足或认定根因已查清。

接收端 **49,986/49,986** 个计量请求 UA 全 F、原始 UA 为 0。未成功到达接收端的 14 次不计为已验证正确请求。成功样本 P95 约 209.5–209.6ms，不包括超时失败，因此不能用该分位数掩盖约 15 秒失败。各轮成功吞吐 209–306 req/s。

测试开启 TTL64、IPID zero、Timestamp clear、window65535、QUIC block、reorder8B/1packet、injectTTL3，desync_ports=80,18080；保留 bypass_443=1。拓扑为有线 LAN → router DNAT → 路由器内 ns_wan 服务端，不经过长测的 Wi-Fi 接收路径。因此不能把此次短连接失败笼统归因于 Wi-Fi；也不能仅凭此测试排除宿主机、namespace/NAT 或其他交互。该拓扑不测物理 PPE，CPU 包含路由器内服务端开销。

诊断时 NFQUEUE 累计丢包字段均为 0；隔离服务端 namespace 的 ListenOverflows、ListenDrops、TCPBacklogDrop、TCPMemoryPressures、TCPAbortOnMemory 和 TCPRcvQDrop 均为 0。这些快照不能定位丢失环节，也不足以断言没有其他错误。

完整原始五轮在 `cps/raw/wk_full_desync_cps*.json`，逐条错误见 `cps-console.log` 和 `final-summary.json.cps_summary.error_events`；五轮人工校验汇总为 `cps/five-round-summary.md`。通用渲染器的 `cps/report.md` 原本只展示首轮 CPS，已在顶部加明确警告，不能将首轮 0 错误当作全部 50,000 次通过。

## 恢复、归档与结论

最终再次核对本轮独立备份 `/tmp/ua2f-extended.ofnjif/`：UA、firewall、network 三份配置 `cmp` 完全相同，无 pending UCI。实体 core/init/eBPF SHA256 与开始前相同，未升级包。单 core、10010–10013 四队列和 ingress TCX 正常；软件/硬件卸载均恢复为 1，私网/443 绕过恢复为 1。WAN UP、IPv4 仍为 192.168.10.179、物理链路 1000Mbps。

本轮自有临时 DNAT 表、forward accept 规则、测试 namespace/veth、benchmark 服务端与 PID 文件、CPU 采样器、主机接收端及观察流均已移除或停止；可丢弃 VM 已关机，clone 磁盘和备份保留，原有文档 IPv6 路由不删除。`final-health.json` 的全部检查通过。没有刷机、整机重启、改现网 PPPoE/VLAN、提交或推送。

**结论：验收未全项通过，不能称插件已经完善。** 已证明仅 UA 模式可将不需修改 UA 的大流送入 PPE 并显著降低 CPU，HTTP 保持保护；虚拟封装兼容性及指定功能样本通过。但仍有 IPv6 冷邻居确定缺陷、全功能短连接间歇失败、未定位 UDP 超时和反向部分流未绑定 PPE。优先修复 ND 的 Hop Limit 保留，再按五轮失败日志定位短连接与 UDP 路径；此轮仅测试，不做生产逻辑修复。

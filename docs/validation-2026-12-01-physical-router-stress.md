# ARM64 实机功能与 CPU 压力验收（2026-12-01）

## 结论

已在 `root@192.168.23.1` 安装当前修复源码对应的 ARM64 核心包 `0.1.1-r4`，完成实机功能、五模式压力测试及 IPv6 定向对照。**不能宣称所有功能完全正常：存在已复现的特定 IPv6 配置缺陷，以及一次尚未定位的全功能短连接请求失败。** 本轮未修改生产逻辑，也未提交或推送 GitHub。

- 仅 UA HTTP 回归：22/22 通过。
- 全功能 HTTP 回归：44/44 通过，覆盖两个乱序预算和 eBPF 关/开。
- 全功能报文矩阵：79/81 通过；两个失败均为 eBPF 开启、TTL=64、`bypass_intranet=0` 时的 IPv6 冷邻居连接。
- 五模式 × 五工作负载均执行完成；24 项零错误，完整 desync 的 CPS 为 4999/5000 成功。整个主矩阵 5,145,640 次计量请求、5,145,639 成功、1 次错误。
- 启用插件的四种模式，接收端计量请求 **4,116,511/4,116,511 全部改写 UA，原始 UA 计数 0**。不把未收到的失败请求算入成功或泄露计数；direct 的原始 UA 为预期基线。
- eBPF 在下载负载下降低用户态 CPU 的效果可测；未验证 PPE 硬件命中。

## 设备、构建与部署

设备为 ImmortalWrt SNAPSHOT / Linux 6.18.60 / mediatek/filogic / `aarch64_cortex-a53`，四核，`MemTotal=494200 KiB`。原配置为仅 UA、eBPF 开、四队列、内网与 443 绕过开、`flow_offload=auto`。设备没有物理 WAN 默认路由。

源码基线为 `e7d3846ae69369e89adb5ec292ab2c40ebed2e00`，包含上一轮尚未提交的修复。ARM64 核心本轮重新构建；BPF 源码未变，复用已校验产物。包版本覆盖为 `0.1.1-r4`，不代表修改了 Cargo crate 版本。

```sh
CARGO_TARGET_DIR=/tmp/ua2f-fix-build \
RUSTFLAGS='-C linker=rust-lld -C target-feature=+crt-static' \
cargo build --release -p ua2f-core --target aarch64-unknown-linux-musl --locked

bash scripts/package_apk.sh \
  --bin /tmp/ua2f-fix-build/aarch64-unknown-linux-musl/release/ua2f-core \
  --ebpf /tmp/ua2f-fix-ebpf/bpfel-unknown-none/release/ua2f-ebpf \
  --apk-tool /home/neon/build/ponwrt/staging_dir/host/bin/apk \
  --po2lmo /home/neon/build/ponwrt/staging_dir/hostpkg/bin/po2lmo \
  --version 0.1.1-r4 --out-dir dist/physical-r4-20261201/packages
```

核心 ELF 为 AArch64，无 `PT_INTERP`。仅升级核心 APK，未更新没有逻辑变化的 LuCI。APK 使用 `--allow-untrusted --no-network` 从本地安装，没有更新系统仓库或安装其他依赖。仓库缓存缺失提示不表示包安装失败。打包脚本不是可执行文件，因此以 `bash` 调用；首次直接执行遇到 Permission denied，尚未执行安装，随后正确调用。

| 文件 | SHA256 |
| --- | --- |
| `ua2f-rs-0.1.1-r4.apk` | `c31b737ffda2ce1b2bf8fb6360ebe42a5e8c20817b0730063f61d670464785d9` |
| ARM64 `/usr/bin/ua2f-core` | `4ec5ea626ff7f78d742581ce193ee15a47b262c1a83b4732d3d1286efaf8223c` |
| `/etc/init.d/ua2f-rs` | `18e382cf865fc97be7b7b4dc5e85bd5b4347177c58f879c09b47c9059fffb8a5` |
| `/usr/lib/ua2f-rs/ua2f-ebpf` | `7622a939c7e82bbb19c346ba1a7002b369fe4279cfea6467a1e9dfc0d66825be` |
| 原始 `/etc/config/ua2f_rs` | `47ff48d7f0270558ca9a295b8b70826d1f792345b3b85deaad2eb8b722e610d8` |

实际安装文件已对照构建哈希；init 未被旧 `/etc` 文件挡住。包默认 UCI 生成的 `.apk-new` 已移到本轮备份目录，没有覆盖用户配置。

## 压测方法和 CPU 口径

使用现有 `scripts/router_bench/`，LAN 客户端为 `192.168.23.202`，路由器 DNAT 到隔离 namespace 内接收端 `198.51.101.2`。五模式为裸转发、仅 UA+eBPF、仅 UA+NFQUEUE、UA+L3/L4+QUIC、完整 desync。每个模式测试 1 KiB 长连接、64 KiB 下载、短连接、分段 UA、4 MiB close 下载，以及 5 秒 iperf3。

本轮复制 runner 到忽略的产物目录，仅将 full 规模的 1 KiB 请求数从 50000 提高至 **1000000**，并发 128，预热 10000；其余保持 full 参数。五个 1 KiB 阶段分别持续约 30–36 秒。这是有界压力测试，不是数小时/数天稳定性测试。

`run_stress.py` 使用一条持久 SSH 连接运行只读 `/proc` 采样，347 个完整采样点，间隔约一秒。开始有 10 秒空闲基线，按 router uptime 对齐工作负载阶段；跨阶段的采样区间不计入对应平均值。保留每核、整机、插件、接收端、SoftIRQ、队列、RSS、可用内存及温度。

- **整机 CPU**：四核总利用率归一到 0–100%。
- **插件 CPU**：`/proc/PID/stat` 的累计进程 user+system ticks，100% 代表占满一个核心，四核理论上限 400%。eBPF、内核网络栈与 SoftIRQ 不计入该进程值。
- 使用 Linux `USER_HZ=100`，以单调时间或 router uptime 计算差值，不使用设备墙钟相减。
- 接收端也在路由器运行，整机 CPU 包含其开销；不能把整机 80% 直接说成插件使用了四核的 80%。采样自身和 SSH 也有开销，带采样的空闲整机平均 1.11%。
- 单个 LAN 发包端与单个目标的队列哈希集中在一个队列；这是该拓扑观测，不是四队列多来源扩展能力的全面测试。
- `stress-matrix/report.md` 使用 workload 前后快照；下面使用连续采样完整区间。采样窗口不同，数值小幅不同并非改写原始测量结果。

### 1 KiB 长连接压力结果

| 模式 | 请求/秒 | 整机 CPU 平均 / 约 1 秒峰值 | 插件 CPU 平均（单核口径） |
| --- | ---: | ---: | ---: |
| 裸转发 | 33899.78 | 67.71% / 70.59% | 未运行 |
| 仅 UA + eBPF | 28284.37 | 79.16% / 80.49% | 62.14% |
| 仅 UA + NFQUEUE | 28265.92 | 79.10% / 79.91% | 62.69% |
| UA + L3/L4 + QUIC | 27889.14 | 79.85% / 80.88% | 63.10% |
| 完整 desync | 28106.82 | 80.58% / 81.76% | 62.64% |

五个长连接阶段均 1000000/1000000 成功。UA 改写仍由 NFQUEUE 完成，所以此负载下 eBPF 与纯 NFQUEUE 的用户态 CPU 接近，并不表示 eBPF 没有加载。

### eBPF 下载 CPU 效果

64 KiB 下载的连续采样中：

| 模式 | 响应吞吐 | 插件 CPU | 整机 CPU |
| --- | ---: | ---: | ---: |
| 仅 UA + eBPF | 940.05 Mbps | 9.96% | 62.12% |
| 仅 UA + NFQUEUE | 928.70 Mbps | 56.48% | 77.62% |

本次默认 eBPF 模式 TC 处理 1638114 包，NFQUEUE 总包数 1060029；纯 NFQUEUE 总包数 1619624。该差异与空 ACK 绕过一致。TC 的 `ua_rewritten=0` 符合当前 UA 统一归属用户态的设计，不是 UA 改写失效。

### 全功能代价及异常

- UA-only 的 iperf3 为约 940.8–941.0 Mbps；开启逐包 TTL/IPID 的 L3/L4 模式为 **420.93 Mbps**，完整 desync 为 **413.91 Mbps**。这是该拓扑的测量值，不能用 HTTP 下行约 940 Mbps 掩盖非 HTTP 路径的性能下降，也不能凭 CPU 平均值独自确定瓶颈。
- 完整 desync 的短连接为 **300.27 请求/秒、平均 208.27 ms**，而默认 eBPF 为 5882.38 请求/秒、10.825 ms。低 CPU 不代表该模式更快，主要可见的是等待/延迟代价。
- 完整 desync 的 4 MiB close 下载为 **713.97 Mbps**，不是默认模式的约 939 Mbps。
- 完整 desync CPS 出现 1 次请求错误，接收端只收到 4999 个计量请求且 UA 全部改写。原客户端仅计数、不输出错误类型，因此不能事后把它确定归因为 timeout、解析失败或原始 UA 泄露。追加三轮各 5000 次，**15000/15000 成功、错误 0、原始 UA 0**，平均延迟仍约 208 ms。复测使用临时诊断客户端，只增加错误日志，不更改生产逻辑，结果另存 `sustained/cps-repeat/`，不覆盖首次失败，也不宣称首次错误已解决。
- 主矩阵采样最高温度 **54.7℃**，插件 RSS 最大 **25672 KiB**，可用内存最低 **129420 KiB**。观察到队列深度最大 2709，但 queue/user dropped 字段始终为 0。不能从一秒采样推导出未采到的瞬时峰值。

## IPv6 缺陷定位

报文矩阵在 eBPF 开、TTL=64、`bypass_intranet=0` 时，两个乱序预算下均出现 IPv6 冷邻居新连接 HostUnreachable。已有邻居缓存的 IPv6 HTTP、binary、UDP 和 QUIC 阻断测试通过；纯 NFQUEUE 的冷邻居测试通过。

随后使用独立 `ua2f-nd` namespace，清空邻居表，逐项控制变量，结果为：

| eBPF | TTL | bypass_intranet | 冷邻居 ping |
| --- | ---: | ---: | --- |
| 开 | 64 | 0 | 失败，邻居状态 FAILED |
| 开 | 0 | 0 | 成功 |
| 关 | 64 | 0 | 成功 |
| 开 | 64 | 1 | 成功 |

代码证据位于 `ua2f-ebpf/src/main.rs:268`：`handle_ipv6()` 在检查上层协议之前修改 Hop Limit。关闭内网绕过后，ND 的 NS/NA 等要求 Hop Limit=255 的控制报文也可能被改为 ingress 目标 65，导致邻居发现失败。`bypass_intranet=1` 对 multicast/link-local 的提前返回，解释了先前部分测试为什么没有暴露该问题；不能称其为已经证明的 ARM 专有问题。

建议后续修复时保留 IPv6 邻居发现/路由发现控制报文的协议要求，增加独立于 `bypass_intranet` 的回归。**本轮用户要求测试，因此只定位记录，未擅自改写生产逻辑。** 恢复的原配置 TTL 关闭、内网绕过打开，不命中本次已复现组合。

## 测试资源、恢复与证据

部署前本轮备份位于路由器 `/tmp/ua2f-r4-physical.PLfDBe/`，本地副本位于 `dist/physical-r4-20261201/original/`。包含原 UCI、firewall、核心/BPF/init/hotplug 归档、APK world 和包信息。路由器 `/tmp` 会在重启丢失，本地副本不受其影响。回退文件不等于回退 APK 数据库元数据，完整降级应使用旧 APK。

路由器原先没有 tcpdump，本轮将已有 SDK 中 AArch64 tcpdump 与 libpcap 复制至专用 `/tmp` 目录，仅通过局部 `LD_LIBRARY_PATH` 调用，没有向系统安装额外包。抓包限定于隔离测试 namespace，不采集用户 LAN/WAN 报文。

完整报文 fixture 曾临时给真实 br-lan 加入文档 IPv6 /64。撤销后在本机 LAN 接口观察到该测试前缀的 deprecated SLAAC 地址，preferred_lft=0、无对应 IPv6 路由；它按 valid_lft 自动过期。本会话无本机管理员权限，不为清理一个废弃测试地址而重启/刷新主机网络。后续 ND 对照改为 router /128 + 显式 /128 测试路由，避免重复通告 /64。不能把路由器 UCI 已恢复说成所有客户端地址缓存均已立即消失。

本轮本地 init/hotplug、压测备份/TERM 生命周期、就绪探测五个单测全部通过；模拟恢复失败的报错是故意注入用例，不是本轮实机恢复失败。既有 workspace 修复未回退，用户的本地配置未纳入任何提交。独立子代理工具不可用，收尾按 review checklist 本地复核，不声称独立第二位审查者通过。

所有实机 JSON、CPU 原始采样和区间、脚本、抓包、包文件与复测保存在忽略目录 `dist/physical-r4-20261201/`。设备和主机墙钟存在偏差，保留日志原始时间，不为测试更改时钟。最终恢复与复测结果见同目录 health / summary 记录。

最终实机检查确认：原 UCI 和 firewall 配置均与部署前备份 `cmp` 一致、无待提交 UCI、单个核心进程、10010–10013 四个队列、ingress TCX 挂载、软件及硬件 offload UCI 均恢复为 1；默认 mark43/HTTPS/UDP 的选择性 flowtable 规则仍在。测试 namespace/veth/nft 表、放行规则、接收端和采样进程均已退出/移除。PPE0/PPE1 bind 表仍为空，无本轮 OOM/panic/Oops 迹象。保留专用 `/tmp` 备份和测试文件，不删除原有资料；新 r4 核心继续按原始仅 UA 配置运行。

## 边界

这是 LAN→DNAT→隔离 veth 接收端测试，不是物理 WAN/PPE 测试。全部五模式的 conntrack OFFLOAD 探测峰值为 0，即使原始 fw4 flowtable 有 `flags offload`，也不能据此声称硬件加速已生效。没有刷写固件、重启路由器、执行公网压测或证明全天候稳定性；不把本轮功能结果扩大为“所有功能完全正常”。

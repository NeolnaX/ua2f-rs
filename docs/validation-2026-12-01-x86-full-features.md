# x86 OpenWrt 全功能开启验收（2026-12-01）

## 结论

已实际在此前的 QEMU/KVM x86_64 OpenWrt 中同时开启 UA、TTL、IPID、Timestamp、初始窗口、QUIC 阻断、desync reorder 和 desync inject，分别测试 eBPF 关/开，以及两组 desync 预算。

**不能把结果表述为“所有配置下全部正常”。** eBPF 开启时的 40 项实时协议/报文检查均通过；纯 NFQUEUE 模式复现了两类 L3 功能漏改，合计触发 4 项失败。另外，原先 ignored 的 desync 校验和边界断言强制运行后仍失败。

| 验收组 | 结果 |
| --- | --- |
| HTTP 回归：两组预算 × eBPF 关/开 × 11 项 | **44/44 通过** |
| 协议/报文矩阵：四种组合及一个服务端存活检查 | **77/81 通过**；4 个失败断言对应下述两类问题 |
| 独立回读抓包，核对 IPv4/IPv6 真 SYN 的 TS/窗口 | **8/8 通过** |
| LAN virtio → WAN virtio 的 HTTP、真实 TLS、二进制 TCP、UDP 与并发负载 | **10/10 通过**，负载 HTTP **1600/1600 正确改写** |
| 自定义 UA：短原值截断、长原值补空格、跨段头名 | **10/10 通过** |
| 主机默认 Rust 单测 | **80 通过、1 ignored** |
| 强制运行既有 ignored 校验和边界用例 | **0/1，通过数为 0，明确失败** |

本次只测试和记录，没有修改生产源码、修复缺陷、提交、推送或发布 Release，没有访问实体路由器 `192.168.23.1`。不能将这里的正常连接或 eBPF 挂载当成硬件 PPE 验收。

## 环境与参数

复用 `/tmp/ua2f-x86vm.JxNmBt` 的双 virtio QEMU/KVM guest：OpenWrt 24.10.4 `r28959-29397011cc`、Linux 6.6.110、x86_64、2 vCPU、768 MiB RAM、512 MiB 可写 ext4。核心仍是已推送的 `e7d3846ae69369e89adb5ec292ab2c40ebed2e00` / `0.1.1-r3`，没有换用诊断补丁版程序。

安装文件 SHA256 与上一轮完全一致：

- core：`5575cf14ed6c724832cd4868b34e6818e72ebae080baa7722190b97d39675a04`
- BPF：`7622a939c7e82bbb19c346ba1a7002b369fe4279cfea6467a1e9dfc0d66825be`
- init：`b93d5b5f0b31dfcd2d578431671b9ab3687a82bae7e76a8333e6ecdc512eaad8`

全功能配置：`ttl=64`、`ipid_zero=1`、`tcp_ts_clear=1`、`tcp_win=65535`、`block_quic=1`、`desync_reorder=1`、`desync_inject=1`、`desync_inject_ttl=3`。队列 10010–10013，LAN 为 `br-lan`，保留 `bypass_443=1` / `bypass_intranet=1`。

显式设置 `desync_ports=443,8080,9000`，保证测试端口确实命中，而非只打开开关却没有执行 desync。两组预算分别为 **8 字节 / 1 包** 和正常配置的 **1500 字节 / 8 包**。每组均测试 `ebpf_enabled=0/1`、ingress 方向。自定义 UA 组另设置 `custom_ua=TestUA`。

开启 TTL/IPID 后，init 按设计把实际流量卸载策略收紧为 `none`；虽然 UCI 保留 `flow_offload=auto`，生效规则不再添加连接到 flowtable。Timestamp 开启后，TCP/443 也进入用户态处理 SYN。本轮没有观察到 `[OFFLOAD]` / `[HW_OFFLOAD]`，与该配置的预期一致，不是 UA-only 分流功能倒退。

## 已通过的实际功能

HTTP 回归覆盖普通 close、跨段头名/值、GET+POST 流水线、部分下一请求、HTTP/1.0 keep-alive、chunk 扩展、私网绕过、250 次请求期间 8 次防火墙重载，以及 close/分段 UA 改写后丢包重传、解析前缺口和乱序。丢包案例检查 nft counter，确保真的注入丢包。两组预算合计 **44/44**。

报文矩阵在 VM 内创建独立 LAN 客户端和 WAN 接收端 namespace，经 `br-lan` 和路由转发，避免 QEMU 的 TCP 代理改变报文选项。只抓本次构造的测试流量，不抓用户物理网络。

- IPv4 受控 SYN：源 TTL=42、IPID=`0x5a5a`、窗口=12345、携带 Timestamp；转发后 TTL=64、窗口=65535、TS 的 10 字节变为 NOP。覆盖普通选项和 40 字节长 options。
- DF-only 的 IPID 归零，非 DF 报文仍保留 `0x5a5a`，符合现有 RFC 6864 策略；受控报文 IP/TCP 校验和均有效。
- IPv4/IPv6 的真实连接 SYN 均实测去除 TS、窗口=65535、TTL/Hop Limit=64，另由离线回读程序完成 **8/8** 核对。
- IPv4/IPv6 接收端均观察到序列号较大的后半段先到、较小的 HTTP 头前半段后到，不只依赖 `desync_reordered` 日志。
- IPv4/IPv6 均抓到 TTL/Hop Limit=3、有效载荷为 `GET / HTTP/1.1\r\n`、TCP 校验和无效的注入包；正常应用数据仍能成功收发。
- UDP/443 探测包被阻断，普通 UDP/9001 正常回显。服务端 UDP/443 存活另做控制检查，避免把没有服务当作阻断成功。这里验证端口阻断策略，没有运行完整 QUIC 应用握手。
- eBPF 关/开各完成 800 次双网卡路径并发 HTTP，合计 **1600/1600** 正确。隔离 namespace 矩阵另有 **964/964** 次 HTTP（含四轮各 4 并发 × 50 次及冷邻居检查），均正确。
- 真实 TLS 完成握手并在解密端回显原始 UA，非 HTTP TCP / UDP 逐字节回显一致；HTTPS 加密 UA 不应被改写。
- 自定义 UA 的长度 1、3、6、30 与跨段头名，在两种 eBPF 状态下 **10/10** 正确。短原值截断模板，长原值右侧补空格，保持 TCP 字节长度。

eBPF 确实以 TCX ingress 挂载，且全开时产生 TTL、IPID、窗口、QUIC 的实际计数；Timestamp 和 UA 由用户态处理。没有把“开启开关”当作功能生效证据。

## 新确认的两个问题

### 1. 纯 NFQUEUE 的非 HTTP TCP 后续报文漏改 TTL/IPID

位置：`openwrt/ua2f-rs/files/ua2f-rs.init:450`。规则在非 HTTP 连接标为 `43` 后直接 `return`，位于 NFQUEUE 分发之前。用户态虽把 L3 修改放在 `NotHttp` 返回之前，但后续报文根本进不了用户态。

正常预算、IPv4 的实测对照：

| 路径 | 非 HTTP TCP 数据片段 | TTL | 符合 DF 条件但 IPID 未归零 |
| --- | --- | --- | --- |
| eBPF 关闭 | 22 个 | 4 个为 64，后续 18 个回到 **41** | **18 个** |
| eBPF 开启 | 22 个 | 全部为 **64** | **0 个** |

客户端真实数据 TTL 设为 42，因此只经过路由递减、未执行改写的值是 41。IPv6 的后续 Hop Limit 同样漏改。两组 desync 预算均复现。连接回显正确不代表 L3 选项有效；本轮不涉及 UA 原文泄露。

建议：当 TTL/IPID 等必须逐包执行时，不应让 mark 43 无条件跳过相应处理；要保留仅 UA 模式的快路径，同时为 L3 功能启用状态保留逐包处理。

### 2. 纯 NFQUEUE 的普通 UDP 没有进入 TTL/IPID 修改路径

位置：`openwrt/ua2f-rs/files/ua2f-rs.init:457` 附近。UDP/443 被 nft 直接阻断，但最终队列分发只有 TCP。普通 UDP 在 eBPF 关闭时没有 L3 改写执行者。

正常预算、IPv4 UDP/9001：NFQUEUE-only 下 **5/5** 个包 TTL 仍为 **63**，DF-only 的 IPID **5/5 未归零**；eBPF 开启则 **5/5** TTL=64、IPID=0。IPv6 UDP 的 Hop Limit 在 NFQUEUE-only 下也保持路由递减后的值。两组预算均复现。

建议：纯 NFQUEUE/fallback 模式需在有 L3 需求时分发相应 UDP，或用等价的逐包路径；不能仅关闭 flowtable 却省略实际修改。

这两类问题主要影响关闭/无法使用 eBPF 的部署。此次通过显式 `ebpf_enabled=0` 复现，没有另行伪造 BPF verifier 失败来测试自动回退流程。

## 已知边界和未就绪窗口

强制运行：

```sh
cargo test -p ua2f-core --locked \
  desync_inject_badsum_never_uses_ones_complement_zero -- --ignored
```

结果仍为失败：正确 TCP checksum 为 `0xaaaa` 时，当前 XOR 变换会生成 `0xffff`，违反该用例“不使用 one's-complement zero 表示”的断言，位置 `ua2f-core/src/l3_desync.rs:1541`。这是先前已记录的未修复边界，不是本次新引入的问题。**该断言失败本身不证明远端接受假包**；此次实抓普通注入包的校验和确为无效。不能把默认跳过用例的 80 通过写成全仓无已知失败。

初次直接复用旧回归脚本时，在服务重启尚未绑定队列的窗口观察到一次原始 UA 到达接收端；原始 JSON 的队列列表为空。后续测试脚本改为等待新 PID、全部四队列和正确参数，并在该就绪条件下完成 44/44。它不证明启动/重启全过程 fail-closed；重启未就绪期间的漏改观察保留在 `full-regressions-bounded.json`，不能以稳态结果抹除。用户是否要求启停时断流保密，需要另行明确和实现。

先前 ARM 路由器偶发重传超时的未明原因也不被此次 x86 稳态通过排除，详见先前实机报告。

## 测试工具校正与原始失败留存

测试过程中只修改临时测试程序，没有修改产品实现。所有诊断结果均保留：

- 等待条件最初误用 `--ebpf-obj` 而实际参数是 `--ebpf`，导致已就绪的 eBPF 模式被工具误判超时；修正后重跑。
- init 重启会重新载入 fw4，清掉临时 namespace 放行规则；测试工具需在每轮重启后重建专用规则，并允许该接口的 IPv6 ND 输入。未把这些 fixture 错误当成产品协议失败。
- tcpdump 的 `-U` 不会取消 packet socket 块等待；停止前增加 1.3 秒让尾部受控 SYN/负载进入用户态，避免最后一批没有写入 pcap。
- QEMU LAN 和 OpenWrt RA 会向临时客户端发布额外 IPv6 默认路由，导致少量请求绕过期望的 guest 路由路径。最终客户端禁用 RA/autoconf、固定本地 gateway 的 metric=10，仅有显式测试地址/路由；冷邻居和 IPv6 协议检查均通过。
- 自定义 UA 的服务端会保留尾随空格；初版工具错误地预期自动 trim。按实现的等长补空格规则核对后重跑 10/10，保留错误预期的 JSON。

普通虚拟网卡报文在抓包点可能仍携带 checksum-offload 元数据，不能把所有 tcpdump 显示的坏校验和都视为产品错误。校验和强断言使用自行构造的 raw SYN 及 raw 注入包；另有内核实际收发的端到端断言。

## 复现、产物与清理

脚本、最终/诊断 JSON、合成流量 pcap、解码记录、主机测试日志和恢复证据保存在本地 Git 忽略目录 `dist/x86-full-20261201/`，含 `SHA256SUMS`。没有复制 SSH/TLS 私钥或用户物理流量。原始执行目录为 `/tmp/ua2f-x86full.BbyZPF`；VM 镜像和工具仍在 `/tmp/ua2f-x86vm.JxNmBt`，临时目录重启可能丢失。

在端口空闲、原 VM 已启动、host `wan_peer.py` 已运行，且 UCI 按上文全功能配置后：

```sh
PATH="/tmp/ua2f-x86vm.JxNmBt/bin:$PATH" \
python3 /tmp/ua2f-x86full.BbyZPF/verify_full.py \
  --router root@ua2f-x86-vm --host 127.0.0.1 --guest-ip 198.51.101.1 \
  --server /tmp/ua2f-x86vm.JxNmBt/router_verify_server \
  --output /tmp/ua2f-x86full.BbyZPF/regressions-repeat.json
python3 /tmp/ua2f-x86full.BbyZPF/verify_packets.py
python3 /tmp/ua2f-x86full.BbyZPF/analyze_results.py
python3 /tmp/ua2f-x86full.BbyZPF/verify_full_wan.py
python3 /tmp/ua2f-x86full.BbyZPF/verify_custom_ua.py
```

`packet_peer.rs` 使用与核心相同的 musl 静态链接参数编译，不需 guest Python 或额外 Rust crate。所有修改 guest 配置的测试必须串行运行。测试后仍需按本次流程恢复原 UCI，不能把“脚本返回”当作整轮原配置已恢复。

最终恢复 guest 原 UA-only 配置，`cmp` 一致，前后 SHA256 都是 `af4ffb22bde59186b955b90c1ee877af5028e61c8ebe915e6b812f78632f4023`。检查无待提交 UCI、无测试 namespace/规则，四队列和 TCX 已恢复；删除专用 WAN DNAT 表。随后 `sync; poweroff` 正常关闭 guest，只停止核对 PID 后的 host peer；进程和测试监听端口均已消失，镜像未删除。

按计划及 requesting-code-review 清单本地复核了证据和源码定位；当前没有独立 reviewer 子代理，不能声称第二人审查。Git HEAD / origin/main 仍为 `e7d3846`，保留原有未跟踪用户配置和上轮文档。本次没有修复上述问题或推送新文档。

本轮不包含物理 PPE、裸机线速、完整 QUIC 应用、IPv6 扩展头所有组合、LuCI 浏览器点击或长期稳定性验收。全开负载的虚拟 WAN 并发轮约 16.65 秒，UA-only 先前约 4.24 秒；只表明此合成路径中 desync 有时延成本，不应换算成真实线路吞吐或固定性能倍率。

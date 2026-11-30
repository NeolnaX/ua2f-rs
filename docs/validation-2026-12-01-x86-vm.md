# x86 OpenWrt 虚拟机验收（2026-12-01）

## 结论

已实际启动 QEMU/KVM x86_64 OpenWrt，安装 `0.1.1-r3`，测试已推送的源码提交 `e7d3846ae69369e89adb5ec292ab2c40ebed2e00`。两轮功能回归 **44/44 通过**，LAN→WAN 的 UA-only 分流检查 **10/10 通过**，其中并发 HTTP 请求合计 **1600/1600 正确改写**。

仅开启 UA 修改、其他报文修改功能全部关闭时，HTTP 保持软件检查，HTTPS、UDP 和已识别的非 HTTP TCP 实际出现 conntrack `[OFFLOAD]`。这是 **x86 软件 flowtable 卸载**，不是物理路由器 PPE / `HW_OFFLOAD` 的证明。

本次无需修改生产源码；没有连接或修改实体路由器 `192.168.23.1`，没有提交、推送或创建 GitHub Release。测试结束已正常关闭 VM 并停止专用服务端，保留本地镜像供复现。

## 环境与隔离

| 项目 | 实际环境 |
| --- | --- |
| 系统 | 官方 OpenWrt 24.10.4，`r28959-29397011cc`，x86/64 |
| 内核 | Linux 6.6.110 |
| 虚拟机 | QEMU/KVM、Q35、2 vCPU、768 MiB RAM、512 MiB ext4 可写磁盘 |
| 内存观测 | `MemTotal: 750704 kB` |
| LAN / WAN | virtio，`br-lan` / `eth0` 为 `198.51.101.1/24`，`eth1` 为 `198.51.100.15/24` |
| 软件 / 硬件流量卸载 | `flow_offloading=1`，`flow_offloading_hw=0` |
| 核心 | 静态 `x86_64-unknown-linux-musl`，`0.1.1-r3`，4 个 NFQUEUE（10010–10013） |
| eBPF | NFQUEUE-only 与 eBPF ingress 两种模式；实际 TCX link，`attach_type: 46 (ingress)` |

QEMU 及缺失的共享库/固件下载后在临时目录解包，没有向宿主机安装服务。两张网卡均使用隔离的 user-mode networking；管理和测试转发端口只监听 `127.0.0.1`，没有更改宿主机路由、防火墙或物理网络。官方内核和 rootfs 的 SHA256 经下载清单核对：

- rootfs gzip：`f0c102b77223ab16aaee922edcd32dde8b539308174a6247820c332d6f5f3852`
- kernel：`06199141695a347a586964d89bffea5b2da3e75728e91fe826ed55e4b6aecc3c`

VM 中安装了 NFQUEUE、conntrack、BPF、veth 等依赖。启用服务后冷启动可自动启动核心并挂载 TCX。最后检查为单个核心进程、四队列、无待提交 UCI、无回归测试 namespace。

## 仅开启 UA 的配置

`enabled=1`、`handle_fw=1`、`flow_offload=auto`；`bypass_443=1`、`bypass_intranet=1`。`ttl`、`ipid_zero`、`tcp_ts_clear`、`tcp_win`、`block_quic`、`desync_reorder`、`desync_inject` 均为 **0**。分别切换 `ebpf_enabled=0/1` 验证。

LAN→WAN 测试通过专用 DNAT 转发到另一张虚拟网卡后的 HTTP、TLS、TCP、UDP 服务端；TLS 确实完成握手并在接收端解密检查 UA，不是向 443 端口发送明文来替代 HTTPS。HTTP 目标为测试非内网地址，避免把 `bypass_intranet` 当作 UA 改写成功。

## 功能回归

每轮在 eBPF 关、开两种模式各执行 11 项，共 22 项；连续两轮 **44/44 通过**：

- 普通 close 请求、跨段头名/值、GET+POST 流水线、部分下一请求、HTTP/1.0 keep-alive。
- 合法 chunk 扩展之后的下一请求 UA 改写、私网目的绕过。
- 250 次 keep-alive 请求期间并发执行 8 次 firewall reload，接收端 UA 均正确。
- close 报文改写后丢包重传、分段 UA 后段改写后丢包重传。
- 进入解析器前丢包，后续段先到，再靠 TCP 重传补齐。

故障注入检查 nft counter，要求实际丢掉 1 包，而非仅安装规则就算通过。脚本结束恢复 UA 配置并删除自身 namespace、veth 和规则。

本次使用仓库 `scripts/router_bench/verify_router.py` 的临时副本：增加宿主机连接地址与 guest DNAT 地址分离，使用 SSH 配置/旧 SCP 协议；QEMU user-mode 网络会重新终止 TCP，因此丢包匹配覆盖合法的 `tcp doff=5..15`，不再假定宿主机 TCP options 原样穿透。这些适配仅在测试副本，未修改生产脚本。

## LAN→WAN 分流与 eBPF

下表在 **eBPF 关闭与开启两种模式均通过**。每种模式有四项协议检查及一项 8 并发 × 100 次 HTTP 检查，共 **10/10**。

| 流量 | 接收端验证 | conntrack 观测 |
| --- | --- | --- |
| HTTP | `SecretUA/1.0` 变为等长 `F` | `mark=44`，无 `[OFFLOAD]` |
| 真实 TLS / HTTPS | 解密后 UA 保持原文 | `mark=0`，`[OFFLOAD]` |
| 非 HTTP 二进制 TCP | 逐字节回显一致 | `mark=43`，`[OFFLOAD]` |
| UDP | 逐字节回显一致 | `mark=0`，`[OFFLOAD]` |
| 并发 HTTP | 每模式 800 次，合计 1600 次全部正确 | 无 UA 泄露、无请求错误 |

fw4 flowtable 的设备为 `{ br-lan, eth1 }`。实际规则分别允许 UDP、TCP/443 和已检查的非 HTTP TCP（mark 43）进入 flowtable，不让待改写 HTTP 连接提前卸载。

eBPF 在 Linux 6.6.110 上成功以 TCX ingress 挂载，进程 fdinfo 与启动脚本附件检查均通过。WAN 测试的 eBPF 实例记录 `seen=3419`，用户态 `ua_rewritten=840`，而 TC `ua_rewritten=0`，符合 HTTP 统一在用户态解析的设计。关闭/开启 eBPF 的对应运行中，用户态 `l0_empty` 分别为 1716 / 19，符合空包快路径减少入队的预期；这是测试负载下的计数观测，不是严格性能对照。TTL/IPID/Timestamp/窗口/QUIC/desync 修改计数均为 0。

并发轮每模式耗时约 4.24 秒，包含测试服务端和虚拟网络成本，**不作为线速、吞吐或性能提升结论**。

## 构建与校验

```sh
CARGO_TARGET_DIR=/tmp/ua2f-x86vm-build \
RUSTFLAGS='-C linker=rust-lld -C target-feature=+crt-static' \
cargo build --release -p ua2f-core --target x86_64-unknown-linux-musl --locked

bash scripts/package_release.sh --target x86_64-unknown-linux-musl \
  --version 0.1.1-r3 \
  --bin /tmp/ua2f-x86vm-build/x86_64-unknown-linux-musl/release/ua2f-core \
  --ebpf /tmp/ua2f-fix-ebpf/bpfel-unknown-none/release/ua2f-ebpf \
  --out-dir /tmp/ua2f-x86vm.JxNmBt/packages

bash scripts/verify_package_release.sh --target x86_64-unknown-linux-musl \
  --version 0.1.1-r3 --dist-dir dist/x86-vm-20261201
```

核心为无 `PT_INTERP` 的静态 x86 ELF；BPF 使用最终修复构建的同一架构无关对象，且在此 VM 中实际加载成功。包内容验证通过；安装到 guest 的核心、BPF、init 哈希与构建/源码一致：

| 文件 | SHA256 |
| --- | --- |
| `/usr/bin/ua2f-core` | `5575cf14ed6c724832cd4868b34e6818e72ebae080baa7722190b97d39675a04` |
| `/usr/lib/ua2f-rs/ua2f-ebpf` | `7622a939c7e82bbb19c346ba1a7002b369fe4279cfea6467a1e9dfc0d66825be` |
| `/etc/init.d/ua2f-rs` | `b93d5b5f0b31dfcd2d578431671b9ab3687a82bae7e76a8333e6ecdc512eaad8` |
| x86_64 IPK | `fd8f2b31ddd3eed83a2e6e6c5047f56e30de2e35ca95f0ae70045b90b5c36ae6` |

## 产物、复现与清理

本地 `dist/x86-vm-20261201/`（Git 忽略）保留：

- `ua2f-rs_0.1.1-r3_x86_64.ipk`、对应静态 tar 包和 `SHA256SUMS`。
- `regressions-round1.json`、`regressions-round2.json`、`wan-results.json`。
- `guest-baseline.txt`、`guest-final-evidence.txt`、`wan-final-facts.txt`、`cleanup-evidence.txt`。
- 临时测试脚本副本、VM 启动脚本，用于解释和复现实验。

完整 VM 镜像、工具、启动脚本及 SSH 配置仍在 `/tmp/ua2f-x86vm.JxNmBt`，属于临时目录，重启可能丢失；SSH/TLS 私钥仅留在该目录，没有复制至报告产物或上传。

复现需先确认测试端口空闲，在此临时目录运行 `bash start-vm.sh`，另启动 `python3 wan_peer.py`，然后执行：

```sh
PATH="/tmp/ua2f-x86vm.JxNmBt/bin:$PATH" \
python3 /tmp/ua2f-x86vm.JxNmBt/verify_vm.py \
  --router root@ua2f-x86-vm --host 127.0.0.1 --guest-ip 198.51.101.1 \
  --server /tmp/ua2f-x86vm.JxNmBt/router_verify_server \
  --output /tmp/ua2f-x86vm.JxNmBt/regressions-repeat.json
python3 /tmp/ua2f-x86vm.JxNmBt/verify_wan.py
```

本次最终通过 guest `sync; poweroff` 正常关机，串口记录 ext4 只读重挂载与 `Power down`；仅终止已核对 PID 的专用 host peer。QEMU/peer 进程均已退出，测试端口不再监听，镜像和日志未删除。

## 限制与审查

- QEMU user-mode 网络会代理 TCP；虽然确实穿过 guest 的 LAN/WAN 两张 NIC 并命中内核软件 flowtable，但不能代替裸机、真实物理 WAN、交换芯片、PPE 或硬件卸载测试。
- 本次没有 LuCI 浏览器点击验收、IPv6 端到端测试、全协议覆盖或长期稳定性测试；不应解读为“所有需求已经完全证明”。
- 先前报告中的既有 ignored checksum 边界测试，以及较早 r2 偶发 close 重传超时的未明根因仍需保留；本次没有复现，不代表已排除。详见 [实机验收报告](validation-2026-12-01-openwrt.md)。
- 调试时有两次测试工具错误：nft 输入换行遗漏、conntrack 观察器只筛选 `ESTABLISHED` 而漏掉不带该字段的 `[OFFLOAD]` 行。修正测试工具后重新运行成功；没有将工具错误视为产品修复或隐藏失败的产品测试。
- 按验收计划逐项复核了计数、配置、哈希、TCX 和卸载原始记录；当前没有独立审查子代理可用，不能声称独立第二人审查。本地核对没有发现需要新增生产代码修复的问题。
- Git 源码仍为 `e7d3846`；仅新增本地计划/本报告，保留用户原有 `.compound-engineering/config.local.yaml`，未推送这些新增文档。

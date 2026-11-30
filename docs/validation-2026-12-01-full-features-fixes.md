# 全功能缺陷修复与 x86 回归（2026-12-01）

本轮基于 `e7d3846ae69369e89adb5ec292ab2c40ebed2e00` 修复上一轮确认的四个问题，不修改原先验证报告，不访问实体路由器 `192.168.23.1`，不提交或推送 GitHub。本报告对应工作区未提交改动及本地 `0.1.1-r4` x86 包。

## 实现

1. **纯 NFQUEUE 非 HTTP TCP 后续包漏改 L3**：当 TTL/IPID 开启时，不再生成 mark 43 的提前 `return`。后续包继续由现有 core 在非 HTTP 快速返回之前执行 L3 修改。仅 UA 模式仍保留 mark 43 快路径。
2. **纯 NFQUEUE 普通 UDP 漏改 L3**：TTL/IPID 开启时，在接口/私网豁免和 UDP/443 阻断之后分发 original-direction UDP。eBPF 开启时也保留该路径，避免依赖一次挂载探测；TC 已改成相同 TTL/IPID 的包无需重复修改。仅 UA 模式不新增 UDP 队列。
3. **desync checksum 边界**：IPv4/IPv6 使用同一 helper；通常 XOR `0x5555`，结果为 `0`/`0xffff` 时改用 XOR `0x5554`。原来 ignored 的 IPv4/IPv6 `correct=0xaaaa` fixture 已启用并通过；新增遍历全部 65,536 个输入的测试。该旧边界本身并不证明远端接受假包。
4. **重启未就绪窗口**：所有托管队列规则去掉 `bypass`。`restart` 先安装保守规则，再停止旧实例；stop/start 之间保留 dispatch，reload 走同一路径。预检查失败不停止旧进程，后续启动失败不主动删除保护。显式 stop、禁用插件或关闭托管防火墙仍是主动解除保护，详见 [生命周期说明](service-lifecycle.md)。

另修正仓库 `verify_router.py` 的就绪探测：必须为新 PID、全部配置队列、匹配的 `--ebpf` 实参，允许 PID 暂时缺席，不再只检查任意四个旧队列。按 NUL 分隔读取 cmdline，避免将自定义 UA 中的引号当作 shell 语法。五项无路由器单测已接入本机 selftest 和 CI。

## 已完成的稳态验收

| 检查 | 结果 |
| --- | --- |
| 默认 Rust workspace | **82 通过，0 失败，0 ignored** |
| `--no-default-features` workspace | **82 通过，0 失败，0 ignored** |
| init/hotplug，主机 sh 与 BusyBox sh | 全部断言通过 |
| benchmark 生命周期 | TERM、独立备份、失败复制/恢复及两次运行通过 |
| release packaging | x86、aarch64、mipsel 断言通过 |
| 就绪探测 | **5/5**，不访问路由器；亦在真实 VM 的 UA-only WAN 回归中调用 |
| 全功能报文矩阵，两组预算 × eBPF 关/开 | **81/81**（旧版为 77/81） |
| 独立回读 IPv4/IPv6 真 SYN 的 Timestamp/窗口/TTL | **8/8** |
| HTTP 回归，两组预算 × eBPF 关/开 | **44/44** |
| 全功能双 virtio WAN HTTP/TLS/二进制 TCP/UDP/负载 | **10/10**，并发 HTTP **1600/1600** 正确 |
| 全功能自定义 UA 截断、补空格、跨段头名 | **10/10** |
| 仅 UA 双 virtio WAN 选择性软件卸载 | **10/10**，并发 HTTP **1600/1600** 正确 |
| 阶段标记版生命周期故障注入 | **25/25**；受保护阶段 **640** 条接收记录，原始 UA **0** |

上述 full matrix 仍使用 TTL=64、IPID zero、Timestamp clear、window=65535、QUIC block、reorder/inject 全部开启；队列 10010–10013，预算 8 bytes/1 packet 与 1500 bytes/8 packets，`desync_ports=443,8080,9000`。协议矩阵的实际报文修改、乱序、注入假包、QUIC 阻断均由接收端/pcap 核对，不仅检查开关或进程状态。完整夹具和拓扑沿用 [上一轮报告](validation-2026-12-01-x86-full-features.md)。

正常预算的 NFQUEUE-only 非 HTTP IPv4 TCP **22/22** 个数据片段 TTL=64、符合 DF 条件的 IPID 全部为 0；UDP/9001 **5/5** TTL=64、IPID=0。两组预算及 IPv6 后续 Hop Limit 均通过，修复了旧报告明确失败的四个断言。

UA-only 的 HTTP 保持 mark 44、无 OFFLOAD；HTTPS、二进制 TCP（mark 43）、UDP 均实测 `[OFFLOAD]`，eBPF 关/开都成立。全功能 TTL/IPID 模式仍不添加 flowtable 项，符合逐包修改要求。这里的 OFFLOAD 是 x86 软件卸载，不是物理硬件 PPE。

## 重启、故障与主动停止验收

四种组合（全功能/仅 UA × eBPF 关/开）各测试正常 restart、配置 reload、SIGKILL 后 procd 恢复、延迟 3s 启动、完全没有队列监听者、UA 头跨越重启，共 **24/24**；另验证显式 stop 确实删除托管表并恢复原样转发，共 **25/25**。故障期间每次检查 SSH 仍可达、dispatch 仍存在且队列没有 `bypass`。延迟启动与无监听者案例实际观察到 0 个队列，不只是用未就绪的测试端猜测。

最终受保护阶段接收端审计 **640** 条、原始 UA **0**；完成阶段标记后，主动 stop 阶段另外观察到 **7** 条包含原始 Secret UA 的在途尾流和一个显式原样转发控制请求。这是停止保护后的允许行为，不能混入 protected 的零泄露统计。完整带时间、阶段的审计为 `lifecycle-receiver.jsonl`，退出 stop 前快照为 `lifecycle-protected-audit.json`。

该测试是保密性/故障恢复验收，不是无损连续服务验收。全功能组使用 `desync_ports` 默认空列表，覆盖生命周期测试端口 8082；频繁启停时 650ms worker 有大量预期超时，而 sanity 的重新连接能成功。原始失败与工具校正也保留在产物目录，不以最终通过覆盖早期证据。

## 构建与产物

环境为原隔离的 OpenWrt 24.10.4 / Linux 6.6.110 x86_64 QEMU/KVM，双 virtio，2 vCPU、768 MiB，管理端口仅监听主机回环。新 IPK 已通过 guest 的 opkg 从 r3 升级到 r4；保留原 UCI，包默认配置被 opkg 放入 `ua2f_rs-opkg`，不是配置安装失败。

```sh
CARGO_TARGET_DIR=/tmp/ua2f-x86vm-build \
RUSTFLAGS='-C linker=rust-lld -C target-feature=+crt-static' \
cargo build --release -p ua2f-core --target x86_64-unknown-linux-musl --locked

bash scripts/package_release.sh --target x86_64-unknown-linux-musl \
  --version 0.1.1-r4 \
  --bin /tmp/ua2f-x86vm-build/x86_64-unknown-linux-musl/release/ua2f-core \
  --ebpf /tmp/ua2f-fix-ebpf/bpfel-unknown-none/release/ua2f-ebpf \
  --out-dir /tmp/ua2f-x86fix.Adtb8j/packages
bash scripts/verify_package_release.sh --target x86_64-unknown-linux-musl \
  --version 0.1.1-r4 --dist-dir /tmp/ua2f-x86fix.Adtb8j/packages
```

安装文件 SHA256：

- core：`69fcc271353bdaac4e1972c80927db2e223217e8afc822c1ac685b8f0e321c4f`
- init：`18e382cf865fc97be7b7b4dc5e85bd5b4347177c58f879c09b47c9059fffb8a5`
- eBPF（无需修改，复用已验证对象）：`7622a939c7e82bbb19c346ba1a7002b369fe4279cfea6467a1e9dfc0d66825be`

IPK：`ua2f-rs_0.1.1-r4_x86_64.ipk`，SHA256 `94d8db5fdf55d791174fb3d8058a079d745084693f2d66d4e5a1dc735b11c4f7`。

包版本为 `0.1.1-r4`；未更改仓库既有 crate 版本。24.10 guest 使用 IPK，本轮不另构造未在 APK 系统验证的安装包。没有重新编译 ARM/MIPS 核心；打包测试通过不等于这些架构的新固件实机验收。

## 测试工具校正与边界

原临时自定义 UA 脚本在 PID 短暂消失时将 `pidof` 非零当成致命异常，修正为继续等待后 10/10 通过。临时生命周期脚本也曾立即检查旧队列尚未退出，或在主动制造“无监听者”后仍要求旧 PID 存在；诊断日志保留，最终应以阶段标记回归及接收端审计为准。

生命周期 HTTP sanity 不能复用故障注入 worker 的 650ms deadline：在 desync 命中该测试端口时，合成 NAT 路径可能需要 TCP 重试。本轮 sanity 使用每连接 5s、20s 内重新连接，worker 保留短 deadline 以观察不可用窗口。一次单连接 5s sanity 在频繁重启后仍曾超时，保留该次完整日志，不能将它默认为无损恢复。稳态全功能 WAN 测试使用原 10/15s deadline。不能把允许故障期间丢包的测试解释为无中断服务。

生命周期接收端记录时间和阶段，主动 stop 之前先审计 protected 阶段，再通过主机回环控制接口标记 intentional-stop。QEMU TCP 代理可能在客户端已经超时/关闭后仍持有在途数据，因此显式 stop 后的原始 UA 不能混算成重启窗口泄露。旧的未标阶段日志中确有此类尾流，保留在 `lifecycle-before-phase-labels.jsonl`，不将旧脚本的 25 个通过断言单独视为充分证据。被故意中断的半截 HTTP 头在对端 EOF 时也可能形成无 UA 的不完整请求；不算 UA 泄露，也不计入成功完成请求。

`cargo fmt --all -- --check` 仍报告 HEAD 已有的多处格式差异；没有为了本次修复重排无关文件。新增 Rust 代码按 rustfmt 布局，`git diff --check` 通过。

本轮范围不包括物理 PPE、实体路由器、裸机线速、完整 QUIC 应用握手、所有 IPv6 扩展头组合、LuCI 浏览器点击或长期稳定性认证。原 ARM 实机偶发重传超时的未明原因也不能由 x86 测试排除。

按 requesting-code-review 的检查项复核了完整生产代码、测试与 CI diff；没有独立 reviewer 子代理可用，不能声称第二人审查。没有自动提交或推送。

## 恢复与证据归档

guest 已恢复原 UA-only UCI，与本轮开始的备份 `cmp` 完全一致，前后 SHA256 均为 `af4ffb22bde59186b955b90c1ee877af5028e61c8ebe915e6b812f78632f4023`。无待提交 UCI、无测试 namespace，移除了本轮 WAN DNAT/生命周期专用 nft 表，确认四队列和 ingress TCX 恢复后 `sync; poweroff`。升级时产生的默认配置副本移到 guest 临时目录，不覆盖原配置。主机只停止核对 PID 后的两个 loopback 测试 peer，未删除 VM 镜像。

所有测试脚本、日志、合成流量 pcap/JSON、r4 IPK/tar 和 SHA256 清单保存在 Git 忽略目录 `dist/x86-fixes-20261201/`；原运行目录为 `/tmp/ua2f-x86fix.Adtb8j`。未归档 VM SSH/TLS 私钥或用户物理流量。仓库原用户配置和两轮未跟踪报告均保留。

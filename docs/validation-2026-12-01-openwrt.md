# UA2F-RS 修复与 OpenWrt 实机验收（2026-12-01）

## 结论与范围

用户最初列出的四项问题均成立，已修复并增加回归验证。实现还统一了 TC / NFQUEUE 的 HTTP 状态归属，修正 close 请求过早卸载、目的地址级非 HTTP 缓存、防火墙卸载失败路径、Timestamp 处理及规则重载间隙等相关问题。

测试目标为 `root@192.168.23.1`：ImmortalWrt SNAPSHOT、Linux 6.18.60、mediatek/filogic、`aarch64_cortex-a53`，四核、约 483 MiB RAM。实际包管理器为 APK3，故生成并安装原生 APK，另生成兼容旧版 OpenWrt 的 IPK。没有刷写固件或重启路由器；实机验收完成时改动尚未提交，之后按用户要求整理为源码提交。

源代码基于 `e49d8c1`，在当前工作区内修改；保留用户原有 `.compound-engineering/config.local.yaml`。当前环境没有子代理执行工具，采用本地逐项对照审查、并行主机检查及串行路由器测试，不能视作独立第二位审查者的签字。

## 问题与实现

| 问题 | 修复与验证 |
| --- | --- |
| 分段 UA 重传时，新建无状态解析器漏改 | 新增 `TcpStream`，以 TCP 序列范围保存改写区间与模板偏移；重传、重分段、重叠段从历史回放。单测及实机改写后丢包测试覆盖。 |
| INT / TERM 清理后继续执行 | 信号分别 `exit 130/143`，仅 EXIT 统一清理。模拟 TERM 验证退出码 143、无后续危险命令。 |
| chunk 扩展中的十六进制字符污染长度 | chunk 长度和扩展分别处理；扩展跳过至 CRLF。遍历每一个分段边界，覆盖引号扩展、trailer 和后续请求；实机验证。 |
| 固定旧备份覆盖新配置 | 每次 `mktemp` 创建独立备份，复制成功后才开始修改；恢复和服务重启成功后才删除备份。两次运行、期间改配置、备份/恢复失败均有模拟测试。 |
| TC 单包 HTTP 扫描与用户态状态冲突 | 删除 TC 的 HTTP 改写器；所有 UA 改写由同一有序流解析器处理。覆盖流水线、部分下一请求、HTTP/1.0 keep-alive 接 POST。 |
| close 请求过早 mark 45 / 卸载 | close 仍使用 mark 44，保留历史至连接销毁/超时；流表不再接收 mark 45，FIN 不立即销毁历史。实机验证丢包后的 close 重传。 |
| 目的地址级非 HTTP 缓存误判新连接 | 删除该 L1 缓存；非 HTTP 分类仅沿当前 conntrack 生效。SYN 必须进入 NFQUEUE 初始化序列。 |
| TC 内网绕过不一致 | 提前按 `bypass_intranet` 返回，避免先修改 TTL 等字段；实机验证私网目的 UA 不变。 |
| 较长 TCP options 中 Timestamp 漏处理 | 移除 TC 的短选项扫描，统一交给用户态；打开 `tcp_ts_clear` 时不因 TC 挂载恢复 443 绕过。单测覆盖 IPv4/IPv6、14 至 30 字节 NOP 前缀及校验和。 |
| fw4 门控插入失败仍留下无条件卸载 | 必须先成功禁用旧无条件卸载，才允许回退到自有 flowtable；删除失败明确返回失败。启动脚本模拟失败测试通过。 |
| 防火墙 reload 存在无 NFQUEUE 表的窗口 | 运行中测试发现并复现原始 UA 泄露。改为单次 nft 事务内 add/delete/recreate，不再先单独删表；事务失败保留旧规则。实机并发重载测试覆盖。 |

尝试扩大 TC Timestamp 扫描时，实机 verifier 成本过高，因此最终没有保留该方案。最终 BPF 仅负责 L3、SYN 初始窗口、QUIC 和部分空 ACK；保留的 UA 模板 map 仅用于加载器 ABI 兼容，不代表仍有 TC HTTP 改写。

## 最终构建

包版本：核心和 LuCI `0.1.1-r3`；中文语言包 `26.335.2`。中文沿用该设备已有日期式版本号，以确保 APK 升级顺序正确。

构建输出在 `dist/repair-20261201/`：

- `ua2f-rs-0.1.1-r3.apk`
- `luci-app-ua2f-rs-0.1.1-r3.apk`
- `luci-i18n-ua2f-rs-zh-cn-26.335.2.apk`
- `ua2f-rs_0.1.1-r3_aarch64_cortex-a53.ipk`
- `ua2f-rs_0.1.1-r3_aarch64_generic.ipk`
- `ua2f-rs-v0.1.1-r3-aarch64-unknown-linux-musl.tar.gz`

APK 由静态交叉编译产物及仓库内的权威 OpenWrt/LuCI 文件直接打包，不是重新编译路由器固件。包未签名，没有使用用户的签名私钥。此路由器使用 APK，不能把 IPK 当作本机安装包。

上述 `dist/` 路径指本地验收产物，不随源码提交；路由器原始备份、本地配置和原始调试日志也不上传。源码更新本身不等于创建 GitHub Release。

可复现构建命令：

```sh
CARGO_TARGET_DIR=/tmp/ua2f-fix-build \
RUSTFLAGS='-C linker=rust-lld -C target-feature=+crt-static' \
cargo build --release -p ua2f-core --target aarch64-unknown-linux-musl --locked

PATH="/home/neon/.cargo/bin:$PATH" CARGO_TARGET_DIR=/tmp/ua2f-fix-ebpf \
cargo +nightly-2025-12-01 build --manifest-path ua2f-ebpf/Cargo.toml \
  --target bpfel-unknown-none -Z build-std=core --release
```

APK 使用新增的 `scripts/package_apk.sh`；IPK / tar 使用现有 `scripts/package_release.sh`。AArch64 核心已验证无 `PT_INTERP`，BPF 为 Linux BPF ELF。APK 解包后核心、BPF、init 均与构建/源文件逐字节一致，安装后的相应文件再次校验一致：

| 文件 | SHA256 |
| --- | --- |
| `/usr/bin/ua2f-core` | `dd57acad43c8483e004f07a5f0c2396a12a1bf2118ab2052cbd0f732aa891af9` |
| `/usr/lib/ua2f-rs/ua2f-ebpf` | `7622a939c7e82bbb19c346ba1a7002b369fe4279cfea6467a1e9dfc0d66825be` |
| `/etc/init.d/ua2f-rs` | `b93d5b5f0b31dfcd2d578431671b9ab3687a82bae7e76a8333e6ecdc512eaad8` |
| 原始 UCI 配置 | `47ff48d7f0270558ca9a295b8b70826d1f792345b3b85deaad2eb8b722e610d8` |

APK 会保护 `/etc` 下本地修改，可能写出 `.apk-new`；不能把“包已升级”当成“新 init 已生效”。调试期间曾发现遗留 `.apk-new` 导致使用旧 init，已将该遗留文件移至此次备份目录，并按最终源文件校验实际 init。最终配置未被包内默认值覆盖。

## 主机验证

- `cargo test --workspace --locked`：80 通过、1 既有 ignored。
- `cargo test -p ua2f-core --no-default-features --locked`：77 通过、1 既有 ignored。
- `sh scripts/test_openwrt_init.sh`：全部启动、hotplug、防火墙失败路径、原子重载断言通过；58 条 LuCI 字符串均有翻译。
- `bash scripts/router_bench/test_lifecycle.sh`：独立备份、两轮恢复、复制失败、恢复失败保留备份、TERM 退出测试通过。输出的恢复失败提示来自故意注入的失败，不是本次实机恢复失败。
- `bash scripts/test_package_release.sh` 及最终 AArch64 包内容验证：通过。
- 最新压测套件在临时干净副本运行 `selftest.sh`：五步全部通过，含静态 AArch64 ELF、loopback API、所有工作负载和报告计算。未删除用户已有的忽略目录 `target`。
- 修改脚本语法与 `git diff --check`：通过。仓库原有格式不统一，没有宣称全仓 `cargo fmt --check` 通过。

既有忽略用例为 `desync_inject_badsum_never_uses_ones_complement_zero`：原先的 bad-checksum 变换存在边界值。这次没有修复，不能把测试结果表述成“没有任何已知缺陷”。

## 实机回归与剩余不确定性

最终已安装的 r3 不抓包、不打开 daemon verbose，连续三轮，每轮 eBPF 关/开各 11 项，共 **66/66 通过**。报告为 `hardware-final-r3-quiet-1.json`、`-2.json`、`-3.json`。

每个模式覆盖普通 close 请求、跨段头名/值、GET+POST 流水线、部分下一请求、HTTP/1.0 keep-alive、chunk 扩展后下一请求、私网绕过、250 次 keep-alive 请求期间 8 次 firewall reload、close 改写后丢包重传、分段 UA 后段改写后丢包重传、解析前丢包和乱序。丢包测试要求 nft counter 确认实际丢掉 1 包，不会在未注入故障时静默通过。

测试仅在路由器内创建专用 namespace/veth/nft 规则及临时服务端，恢复原 UCI，并移除测试网络资源。没有抓取用户 LAN/WAN 流量。最终 eBPF 挂载由进程 fdinfo 的 TCX link / attach_type 46 证实，不只依赖“没有报错”。

**仍需保留的风险：** 原子规则修复后，较早的 r2 调试中曾间歇出现“close 改写后丢包重传”超时，未观察到 UA 原文泄露，但没有定位到确定根因。带抓包复测改变时序，不能单独作为排除依据。之后不抓包的诊断版三轮及最终不抓包、不 verbose 的 r3 三轮均通过。这提高了信心，但不等于证明该偶发可用性问题已根除，仍建议后续长时间稳定性测试。

## 压测与恢复

最终五模式各五个工作负载，共 **25/25 完成、请求错误 0**。启用插件的四种模式合计 **16064/16064** 个计量请求在接收端验证 UA 已全部改写，原文泄露计数为 0；direct 的 4016 次未改写符合裸转发基线预期。预热请求不包含在上述计量数内。

| 模式 | 1 KiB keep-alive Req/s | 64 KiB 响应 Mbps | 短连接 Req/s | 4 MiB close 响应 Mbps |
| --- | ---: | ---: | ---: | ---: |
| direct | 43552 | 941.90 | 5679 | 939.11 |
| eBPF 默认 | 28191 | 941.75 | 5880 | 938.39 |
| 仅 NFQUEUE | 28016 | 941.57 | 4264 | 938.51 |
| eBPF + L3/L4 | 28090 | 950.37 | 5676 | 945.09 |
| 完整 desync | 27274 | 938.29 | 75 | 548.45 |

完整 desync 短连接平均延迟约 **208 ms**，明显高于默认模式约 2.69 ms，不能把该可选功能称为没有性能代价。此处的吞吐主要是服务端响应下行吞吐，不是同速率连续上传待改写 HTTP 请求体的证明。

TC 的实际报文计数分别为默认 48130、L3/L4 84551、desync 96916；L3/L4 模式记录 TTL 改写 84551、IPID 清零 84526、初始窗口改写 711，用户态 Timestamp 清除 711。TC `ua_rewritten=0` 与本次架构一致，UA 不再在 TC 改写。`iperf3` 为约 940–949 Mbps，但 `conntrack OFFLOAD` 峰值均为 0，不据此宣称 PPE 硬件卸载已通过。

原始 JSON 及 Markdown 位于 `dist/repair-20261201/benchmark-final-r3/`。修复了旧报告模板中写死并发数、过时的内网绕过/TC HTTP 说明及把启动观测时间称为 verifier 耗时的问题；报告按原始计量 JSON 重新渲染，未重写测量值。主机计时改用单调时钟，避免时钟跳变或 epoch 精度损失；最终所有 CPU 分母为正、数值处于物理范围。短测试仍有 ticks 采样和 SSH 取样误差，CPU 的 0 不表示绝对无开销。

最终运行文件、UCI、包版本及 TCX fdinfo 留档在 `dist/repair-20261201/router-final-health.txt`；包校验清单为 `SHA256SUMS-r3`。终态检查确认：SSH 可用、单个核心进程、10010–10013 四个 NFQUEUE、br-lan ingress TCX 挂载、服务保持启用、无待提交 UCI、配置 SHA256 与原值完全一致；没有留下本次测试的 namespace、veth 或 nft 放行规则。原始文件备份仍存在，新的 r3 程序继续运行。

文档/产物目录沿用任务日期；原始报告和路由器日志保留各机器的时钟值，未为测试修改设备时间。

压测使用 LAN 发包、路由器 DNAT、内部 namespace 接收端。TC 在 DNAT 前看到路由器私网 IP，因此启用插件的压测模式设置 `bypass_intranet=0`；这不是用户原始出厂配置的原样测试。压测结束恢复原始配置。

## 安全与性能边界

### 仅开启 UA 修改时的部分硬件卸载

关闭 TTL、IPID、Timestamp、窗口修改、QUIC 阻断及 desync，仅保留 UA 修改，不会全局关闭硬件卸载。默认允许绕过的 TCP/443、UDP，以及已确认为非 HTTP 的 TCP（mark 43）仍可进入 flowtable；是否最终硬件卸载取决于实际转发路径、驱动及连接条件。需要改写 UA 的明文 HTTP（包括 close）整条连接保留在软件路径，不能只在请求头改写后就交给硬件卸载。

只读核查确认设备的软件/硬件卸载配置均为 1，插件为 `auto`，fw4 flowtable 有 `flags offload`；核查时 `OFFLOAD` / `HW_OFFLOAD` 计数为 0，PPE0/PPE1 绑定表为空。因此这里只能确认部分流量的卸载规则已保留，**尚未验证真实 LAN→物理 WAN 的 PPE 命中效果**。约 942 Mbps 的 namespace 响应吞吐与 TCX 成功挂载均不能代替这一验收。

eBPF 与 PPE 是不同机制：仅开 UA 时，eBPF 仍可让符合条件的 IPv4 空 ACK 绕过 NFQUEUE，但 UA 本身由用户态处理；不能把 eBPF 挂载称为硬件加速已生效。

### 其他边界

- 改写历史按连接限制为 128 条记录 / 65536 字节；乱序缺口不缓存，而是丢弃等待 TCP 重传。历史过旧或已分类 HTTP 的状态丢失时拒绝数据，不会退回无状态扫描后原样放行。这是明确的安全/可用性取舍，长时空闲或插件重启可能打断现有连接。
- HTTP（包括 close）不再通过 flowtable 提前卸载；性能不能沿用原 TC HTTP 快速路径的旧测试结论。
- 内部 namespace/veth 测试不能证明物理 WAN、交换芯片/PPE 硬件卸载、真实公网全协议行为或所有异常 TCP/HTTP 语法。IPv6 长 options 在主机单测覆盖，不等于进行了 IPv6 公网实测。
- LuCI 已完成文件、翻译和实际安装检查，未进行浏览器逐项点击验收；本次验证服务重启和防火墙重载，没有重启整台路由器做冷启动验收。
- 本次是有界功能验收与短压测，不是对“所有需求完全满足”“永不泄露”“长期无故障”的形式化保证。

## 回退资料

路由器原始文件备份：`/tmp/ua2f-repair-backup.MMEefo/installed.tar.gz`、`luci-original.tar.gz`、`config`、`apk-world`、`package-info`。本地镜像：`dist/repair-20261201/router-original-files.tar.gz` 和 `router-original-luci.tar.gz`。路由器 `/tmp` 重启会消失，本地镜像应保留。

如需紧急恢复旧运行文件，先停止服务，检查备份清单，再解压 `installed.tar.gz` 到 `/` 并重启服务。LuCI 归档带有旧 APK 文件清单，不建议直接整包覆盖当前 APK 数据库；应按归档清单选择性恢复 UI 文件。**文件回退不会自动回退 APK 包版本元数据**，完整降级应另行准备对应旧版本包。本次没有执行回退，留下新程序运行。

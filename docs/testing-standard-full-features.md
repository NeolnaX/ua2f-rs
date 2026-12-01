# UA2F-RS Physical Router Full-Feature Acceptance Test Standard (v2.0)

本标准定义面向实机 OpenWrt / ImmortalWrt 路由器（基准环境：`192.168.23.1`，`mediatek/filogic` aarch64，Linux 6.18.60）的 **全功能端到端验收测试规范**。目标是以 **零外网污染、零配置残留、线速级/包头级真值观测** 的方式，完整覆盖 `ua2f-rs` 核心数据面、eBPF TCX、nftables/fw4 防火墙、DPI Desync、大包 UDP、故障恢复与 LuCI 控制面的全部功能。

---

## 1. 测试架构与安全隔离红线

### 1.1 隔离拓扑

测试脚本在路由器上创建严格命名的隔离网络资源，不触碰真实 WAN（`eth1`）与现有业务流：

```text
[宿主机 enp98s0: 192.168.23.202] ──(物理网口 lan1@eth0)──┐
                                                         ▼
[netns: ua2f-s-lan] ──(veth-s-lanh 桥接)──► [br-lan (TCX ingress)]
  192.168.23.250/24                          │  fw4 forward (selective flowtable)
  2001:db8:23::2/64                          │  ua2f_rs postrouting_mangle (NFQUEUE)
                                             ├──► veth-s-wanh ──► [netns: ua2f-s-wan]
                                             │     198.51.102.2 (公网 IPv4)
                                             │     10.231.0.2   (私网 RFC1918)
                                             │     2001:db8:102::2 (公网 IPv6)
                                             │     fd23:2a2f::2 (私网 ULA)
                                             │     239.255.255.250 / ff05::1:3 (组播)
                                             └──► tun-ua2f ────► [netns: ua2f-s-wan]
                                                   198.51.103.2 (TUN 豁免验证)
```

### 1.2 安全与清理红线

1. **前置检查（Fail-Fast）**：若目标路由器已存在同名测试资源（`ua2f-s-lan` / `ua2f-s-wan` / `veth-s-*` / `tun-ua2f` / `table inet ua2f_suite`），或存在未提交的 `uci changes ua2f_rs`，立即中止不覆盖。
2. **全量备份与无条件恢复**：执行前备份原始 `/etc/config/ua2f_rs`；无论测试通过或异常中断，`finally` 阶段必须删除全部临时命名空间、网卡、临时 IPv6 地址、临时 nft 表与 `fw4` 注释规则，恢复原始 UCI 并重启恢复至初始健康运行态。
3. **线级真值校验**：在 `ua2f-s-wan` 内运行零依赖静态 Rust 探针 `wire_inspector`，通过绑定到 `veth-s-wanc` 的 `AF_PACKET` 原始套接字逐包记录到达的 IPv4/IPv6 包头与 L4 校验和、TCP 选项、序列号到达顺序及载荷，禁止仅凭进程存活或日志关键字判通过。

---

## 2. 十大功能测试域与验收标准（42 项核心断言）

### 域 1：eBPF TCX 挂载与内核 Verifier（Linux 6.18）
| 用例 | 场景 | 通过标准 |
|---|---|---|
| `T1.1` | `ebpf_enabled=1, ebpf_dir=ingress` | `ebpf_tc_attached br-lan` 为真；`/proc/<pid>/fdinfo` 存在 `link_type: tcx` 与 `attach_type: 46`；日志无 verifier/load 错误；4 个 NFQUEUE 均为 `copy_range=65531` |
| `T1.2` | `ebpf_enabled=1, ebpf_dir=egress` | 进程成功以 `--ebpf-dir egress` 挂载 TCX（`attach_type: 47`），无错误日志 |
| `T1.3` | `ebpf_enabled=0`（纯 NFQUEUE） | 启动参数不含 `--ebpf`；无 TCX link；4 个队列全部就绪 |

### 域 2：HTTP User-Agent 流式改写（分别在 `ebpf=0` 与 `ebpf=1` 下全量执行）
| 用例 | 场景 | 通过标准 |
|---|---|---|
| `T2.1` | 标准 HTTP/1.1 单请求（`Connection: close`） | 默认 repeat-`'F'` 模式下服务端收到等长全 `'F'` UA，线级抓包无原始 UA 片段 |
| `T2.2` | 跨 TCP 分段拆分 Header（`User-Ag` / `ent: ...` / 后半段） | 流式 DFA 跨段匹配并改写完整，服务端收到全 `'F'` |
| `T2.3` | HTTP/1.1 Pipelining（单写 `GET` + `POST`） | 两条流水线请求 UA 均被精确改写 |
| `T2.4` | Keep-Alive 边界半包拼接（第 1 请求 + 第 2 请求前半 header） | 两条请求 UA 均被改写，连接不中断 |
| `T2.5` | HTTP/1.0 Keep-Alive + 后续 `POST` | 两条请求 UA 均被改写 |
| `T2.6` | `Transfer-Encoding: chunked`（带 chunk extension `1;ext=val`）+ 后续请求 | Chunked 边界解析正确，两条请求 UA 均被改写 |
| `T2.7` | 自定义 UA（`custom_ua='CustomUA/9.9'`） | 分别测试短于/等于/长于模板长度的原始 UA：长度严格不变（截断或右侧空格补齐），TCP 序列号不偏移 |
| `T2.8` | 丢包重传抗泄漏（在 `ua2f-s-wan` 注入首包 PSH+ACK 丢弃规则） | 客户端重传后服务端收到改写 UA；线级抓包中**首次与重传包均不得出现原始 UA** |
| `T2.9` | 物理宿主机网卡实路径（`192.168.23.202` -> `192.168.23.1:18081` DNAT） | 流量经真实 `lan1@eth0` -> `br-lan` 完整改写并返回 |

### 域 3：协议豁免、HTTPS 旁路与非 HTTP 分类
| 用例 | 场景 | 通过标准 |
|---|---|---|
| `T3.1` | 纯 UA 模式 + `bypass_443=1` | nft 含 `tcp dport 443 return` 且 `fw4` 含 `offload HTTPS`；发往 443 端口的明文 HTTP 不被改写 |
| `T3.2` | 纯 UA 模式 + `bypass_443=0` | nft 不含 `tcp dport 443 return`；发往 443 端口的 HTTP 被改写 |
| `T3.3` | SSH 22 端口豁免 | nft 含 `tcp dport 22 return`；即便停止 `ua2f-core`，22 端口 TCP 仍可连通回显 |
| `T3.4` | `bypass_intranet=1` vs `0`（IPv4 `10.231.0.2` 与 IPv6 ULA `fd23:2a2f::2`） | `=1` 时私网 UA 与 TTL/Hop Limit 保持原样；`=0` 时私网 UA 与 TTL/Hop Limit 均被改写 |
| `T3.5` | 非 HTTP 二进制 TCP 分类（端口 `9000`） | 建连收发多轮非 HTTP 数据正常回显，conntrack 条目标记为 `mark=43`（`0x2b`） |

### 域 4：L3 逐包归一化（IPv4 & IPv6，TCP & UDP，`ebpf=0` & `ebpf=1`）
| 用例 | 场景 | 通过标准 |
|---|---|---|
| `T4.1` | `ttl=64` IPv4（客户端发 `TTL=128`） | TCP/80、TCP/443、非 HTTP TCP/9000、UDP/9001 到达 WAN 侧线级 `TTL == 64`，IPv4 头部校验和有效 |
| `T4.2` | `ttl=64` IPv6（客户端发 `Hop Limit=128`） | IPv6 TCP/80、TCP/443、UDP/9001 到达 WAN 侧线级 `Hop Limit == 64` |
| `T4.3` | `ipid_zero=1` IPv4 | TCP/80、TCP/443、非 HTTP TCP/9000、UDP/9001 到达 WAN 侧线级 `ip_id == 0`，IPv4 校验和有效 |
| `T4.4` | L3 模式下自动禁用 offload 与强制保护 443 | `flow add` 不出现；即便 `ebpf_enabled=1` 且 TCX 已挂载，`tcp dport 443 return` 仍被抑制 |
| `T4.5` | 低 TTL 保护（`MIN_REWRITE_TTL=10`，客户端发 `TTL=5`） | 到达 WAN 侧 `TTL == 4`（仅正常路由减 1），不被改写为 64 |

### 域 5：L4 TCP 头部归一化（`tcp_ts_clear`, `tcp_win`，`ebpf=0` & `ebpf=1`）
| 用例 | 场景 | 通过标准 |
|---|---|---|
| `T5.1` | `tcp_ts_clear=1`（先验证基线 SYN 含 Timestamp `kind=8`） | 开启后 IPv4 & IPv6 的 80/443 端口 SYN 包线级 `has_tcp_ts == false` 且握手成功 |
| `T5.2` | `tcp_win=32120`（先验证基线 SYN 窗口 `!= 32120`） | 开启后 IPv4 & IPv6 的 80/443 端口 SYN 包线级 `tcp_win == 32120` 且握手成功 |
| `T5.3` | 组合开启 `tcp_ts_clear=1, tcp_win=32120, ebpf_enabled=1, bypass_443=1` | `bypass_443` 被抑制；80/443 同时满足 `has_tcp_ts == false` 且 `tcp_win == 32120` |

### 域 6：QUIC 拦截与广播/组播控制面无条件豁免
| 用例 | 场景 | 通过标准 |
|---|---|---|
| `T6.1` | `block_quic=1`（`ebpf=0` & `ebpf=1`） | IPv4/IPv6 UDP/443 被丢弃；UDP/9001 正常回显 |
| `T6.2` | `block_quic=0` | IPv4/IPv6 UDP/443 正常回显 |
| `T6.3` | 组播/广播无条件豁免（`bypass_intranet=0, ttl=64, block_quic=1, ebpf_enabled=1`） | 路由器发往 `veth-s-wanh` 的 IPv4 组播 `239.255.255.250:443`、受限广播 `255.255.255.255:67`、IPv6 组播 `ff05::1:3:443`（发包 `TTL/Hop=33`）在**核心运行与核心停止两种状态下**均能到达 `ua2f-s-wan`，且不被 QUIC 拦截、不被 TTL 改写（保持 `33`） |

### 域 7：DPI Desync（乱序分片、低 TTL 伪包注入与回复豁免）
| 用例 | 场景 | 通过标准 |
|---|---|---|
| `T7.1` | `desync_reorder=1, desync_ports='8080'` | 端口 `8080` 抓包观测到同一请求载荷拆分为两段且**高序号后半段先于低序号前半段到达**，两段均无原始 UA，服务端完整收到改写后 UA；非目标端口 `8081` 不乱序 |
| `T7.2` | `desync_reorder=1, desync_ports='443', bypass_443=1` | `bypass_443` 被覆盖，端口 `443` 正常触发乱序分片 |
| `T7.3` | `desync_inject=1, desync_inject_ttl=3, desync_ports='8080'`（IPv4 & IPv6） | WAN 抓包捕获到伪造 `PSH+ACK` 包：`ttl == 3` 且 **`l4_csum_ok == false`**（故意错校验和），同时真实 HTTP 请求正常完成且 UA 被改写 |
| `T7.4` | `desync_inject=1, bypass_443=1, desync_ports=''` | nft 回复规则含 `tcp sport != { 22, 443 }`，443 不触发伪包注入 |
| `T7.5` | `desync_inject=1` 且 `ua2f-core` 停止（无队列监听） | 公网 TCP `198.51.102.2:8080` 超时失败（fail-closed）；私网 `10.231.0.2:8080` 与 TUN 路径 `tun-ua2f -> 198.51.103.2:8080` 均可正常握手并回显 |

### 域 8：大包重组 UDP 完整性与 65531B NLA 上限 Fail-Closed（`ebpf=0` & `ebpf=1`）
| 用例 | 场景（`ttl=64, ipid_zero=1`） | 通过标准 |
|---|---|---|
| `T8.1` | IPv4 UDP 载荷 `15972B / 16000B / 32000B / 65503B` | 逐字节完整回显；线级首分片 `TTL == 64`、校验和有效，且 `DF=0` 分片遵循 RFC 6864 保留非零 `IPID` |
| `T8.2` | IPv4 UDP 载荷 `65507B`（IP 总长 `65535B > 65531B`） | Fail-closed 丢弃（超时），绝不截断损坏回注 |
| `T8.3` | IPv6 UDP 载荷 `15952B / 16000B / 32000B / 65483B` | 逐字节完整回显；线级首分片 `Hop Limit == 64` |
| `T8.4` | IPv6 UDP 载荷 `65527B`（IPv6 总长 `65575B > 65531B`） | Fail-closed 丢弃（超时） |

### 域 9：Fail-Closed 生命周期、重启交接、崩溃拉起、热插拔与 Offload 模式
| 用例 | 场景 | 通过标准 |
|---|---|---|
| `T9.1` | 连续 10 次 `/etc/init.d/ua2f-rs restart`（`ebpf=0` 5 次 + `ebpf=1` 5 次） | 10/10 成功切换新 PID，旧 PID 完全退出，4 队列全就绪（`copy_range=65531`），`ubus` `respawn_count == 0` |
| `T9.2` | `SIGKILL` 崩溃自愈（`ebpf=1, ttl=64, bypass_443=1`） | 宕机窗口内公网 HTTP/HTTPS 均 fail-closed 超时且绝不出现 `tcp dport 443 return`；`procd` 自动拉起新 PID、重挂 TCX、恢复 UA/TTL 改写 |
| `T9.3` | 非法 UCI（`ttl=999`）执行 `restart` | 命令返回非零退出码（经 `service_started` 透传）；原 PID 与 `inet ua2f_rs` 表不受影响，服务持续可用 |
| `T9.4` | 并发 `reload_fw` 压测（10 次快速重载同时进行 100 次 Keep-Alive 请求） | 100/100 UA 改写成功零泄漏；`/var/run/ua2f-rs.nft` 完整且无残留临时文件 |
| `T9.5` | Offload 模式切换（`auto` / `software` / `none`）与防火墙热插拔 | 各模式生成符合预期的 `fw4` 补丁或私有 flowtable；触发 `/etc/hotplug.d/firewall/95-ua2f-rs` 后规则保持完整 |
| `T9.6` | 显式 `stop`、`enabled=0`、`handle_fw=0` | `table inet ua2f_rs` 被彻底清理，`fw4` 原始 offload 规则恢复，无孤儿进程 |

### 域 10：LuCI 前端、UBUS/RPCD 状态与中文国际化
| 用例 | 场景 | 通过标准 |
|---|---|---|
| `T10.1` | `ubus call service list '{"name":"ua2f-rs"}'` | 返回结构包含 `ua2f-rs.instances.*.running == true`，与 `ua2f_rs.js` 状态轮询契约一致 |
| `T10.2` | 已安装 LuCI 资源与中文语言包完整性 | `/www/luci-static/resources/view/ua2f_rs.js`、menu JSON、ACL JSON、`/usr/lib/lua/luci/i18n/ua2f-rs.zh-cn.lmo` 均存在且覆盖核心配置项 |
| `T10.3` | Web 可达性验证 | `http://192.168.23.1/luci-static/resources/view/ua2f_rs.js` 返回 HTTP `200` 且内容非空 |

---

## 3. 判定门槛

- **全部 10 个域 100% PASS**，方可视为实机验收通过。
- 任一用例出现原始 UA 泄漏、绕过 fail-closed、进程崩溃或测试资源未清理，即判整轮验收 **FAIL**。

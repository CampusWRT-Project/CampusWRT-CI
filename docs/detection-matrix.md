# CampusWRT 校园网防检测覆盖矩阵

默认状态取自 `Packages/campusguard/campusguard/files/etc/config/campusguard`（`single_pc`）。表中 **自动** 指 `Scripts/test-x86-vm.sh` 的断言，**加固** 指 `fix/audit-hardening` 在 `78d697f` 基础上增加的自动检查。仅采集字段不代表已验证其值。

| 维度 | 实现位置 | 是否归一 | 默认状态 | 验证方式 |
| --- | --- | --- | --- | --- |
| TTL | `nft_rules.sh`、`uarf-ebpf` | 是 | 默认开启 | 自动：WAN1 出口 TTL=128，低 TTL 探测包从 5 递减至 4；切换双终端后 WAN2 出口 TTL=64。 |
| IPID | `uarf-ebpf`、`l3_desync.rs` | 是，仅 DF 报文 | 默认开启 | 自动：WAN1 转发 SYN 的 `ipid==0`；加固：同时断言 `df` 已置位。 |
| DSCP / ECN | `nft_rules.sh`、`etc/init.d/campusguard` | DSCP 清零 | 默认开启 | 自动：检查 WAN1 抓包的 ToS。手动：核对路由器 `tcp_ecn`；单次抓包不能证明所有连接的 ECN 行为。 |
| SYN Timestamp | `l3_desync.rs`、`etc/init.d/campusguard` | 是 | 默认开启 | 自动：WAN1 SYN `ts_present==false`，路由器 `tcp_timestamps=0`。 |
| SYN 初始窗口 | `etc/init.d/campusguard`、`uarf-ebpf`、`l3_desync.rs` | 是 | 默认开启（`tcpwin_norm=1`） | 启动参数 `--tcp-win 65535`；探针记录 `window`，需核对实测窗口值。 |
| TCP 选项格式 | `Scripts/probe/fingerprint_probe.py` | 否，探针校验 | 仅观测 | 加固：按 RFC 校验已知选项长度，排除 SYN+FIN、SYN+RST，断言 WAN1 SYN 的 `options_valid`。WAN2 的 TCP 选项需另行抓包核对。 |
| WS scale / MSS / SACK / 选项顺序 | `fingerprint_probe.py` | 否 | 仅观测 | 采集 `ws_scale`、`mss`、`sack_ok`、`option_order`，未断言统一取值或顺序。 |
| UA（HTTP） | `uarf-core/src/http_dfa.rs`、`uarf-core/src/main.rs` | 是 | 默认开启（`custom`） | 自动：检查单终端、双 WAN、MacBook 分类及 `f_fill` 的 HTTP 回显。 |
| UA（HTTPS） | `nft_rules.sh`、`uarf-core` | 否 | 不在范围 | 不解密 TLS。关闭逐包 L3 处理时，规则以 `ct mark & 0x000fffff == 43` 识别已标记的非 HTTP 流并跳过队列，保留高 12 位。 |
| DHCP 12/55/60/61 | `dhcp_fingerprint.sh`、`99-campusguard` | 部分 | 默认开启（Windows） | 自动：WAN1 Option 60 为 `MSFT 5.0`，检查主机名及 `udhcp` 泄漏；双 WAN 检查 WAN2 的 `android-dhcp-16` 和 `Xiaomi-15`。加固探针记录 `options_all`，完整选项值与顺序需人工核对。 |
| DNS / 遥测域名 | `dns_rules.sh`、`nft_rules.sh` | 重定向、过滤 | 默认开启 | 自动：外部 UDP/53 查询 `android.bugly.qq.com` 返回 `0.0.0.0`。 |
| TCP/53 | `nft_rules.sh` | 仅拒绝外部转发 | 默认开启 | 自动：外部连接被拒绝。加固：确认外部 TCP/53 服务正在监听且未收到连接，`cg_dns_tcp` 计数非零；路由器本地 TCP/53 可连接（RFC 7766）。 |
| HTTP-DNS / DoH / DoT | `nft_rules.sh` | 按策略过滤 | 默认 `smart` | 手动：`smart` 允许标准 DoH/DoT；可选 `strict` 另行拦截名单内直连 IP 的 DoH 及 853 端口的 DoT/DoQ。 |
| QUIC | `nft_rules.sh` | 可拒绝 UDP/443 | 可选开启 | 加固：关闭拦截时收到 UDP/443 回显且服务命中数增加；启用 `block_quic=1` 后收到拒绝，服务命中数不变且 `cg_quic` 计数非零。未执行 QUIC 握手。 |
| NTP | `nft_rules.sh`、`sysntpd` | 重定向 | 默认开启 | 自动：本机监听 UDP/123，WAN1 未见发往探测目标的 NTP 包。加固：确认重定向规则计数器增加。 |
| IPv6 防泄漏 | `ipv6_guard.sh`、`nft_rules.sh` | 拒绝转发 | 默认开启 | 手动：检查 LAN RA、DHCPv6、AAAA 过滤及 `reject with icmpv6 type admin-prohibited`。 |
| IPv6 Hop Limit / NAT66 | `ipv6_guard.sh`、`nft_rules.sh` | 是 | 可选开启 | 手动：关闭 `ipv6_guard` 并启用 `ipv6_nat66`，在原生 IPv6 网络核对 ULA、出口地址、Hop Limit 和 DSCP。 |
| WAN MAC OUI | `multidial-ctl` | 部分 | 多拨可选开启 | 手动：多拨虚拟口默认使用厂商 OUI，物理主 WAN 保留原 MAC，兼容端口及账号绑定。 |
| JA3/JA4 | 未实现 | 否 | 不在范围 | 自动测试仅验证启用 Desync 后的 HTTP 回显与零 `nf_ct_seqadj` 告警，未校验 TLS 指纹。 |
| PortalRelay | `portalrelay.sh`、`nft_rules.sh` | 临时豁免 | 可选开启 | 加固：创建 15 秒会话，确认 `inet campusguard` 的 `portal_lease` 集合包含客户端 IP，并在 22 秒内验证该临时元素自然过期。 |

### 流表与硬件计数

`auto` 可选择软件或硬件流表。`effective_offload` 表示已配置的后端，不能单独证明已授权或实际命中。`board_qualified`、`installed`、`observed` 分别报告签名资格、限时授权和独立命中证据。虚拟机中的故障切换测试使用专用 UDP 五元组构造流表条目，不能作为硬件认证结果。

### 验证边界

WAN1 的 SYN 断言只检查发往 `203.0.113.10:80` 的筛选样本。`fingerprint.json` 汇总 WS、MSS、SACK、选项顺序及样本数。WAN2 的路由、TTL、DHCP 和 HTTP 回显检查无法代替 TCP 选项检查。WS 与 MSS 参与端到端连接协商，强行改写可能造成窗口换算错误或路径 MTU 问题。HTTPS UA 位于加密载荷内，JA3/JA4 则描述握手特征；两者均不属于明文 HTTP UA 改写范围。

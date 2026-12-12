# 跨端代理环境优化与实测边界对照指南

先用本指南核对[各客户端的检查结果](docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md)，再决定是否需要调整设置。2026-12-13 新增的日志、域名和程序规则检查需要使用本次源码。旧版 `v0.4.5` 压缩包仍可用于原有检查。

> 阅读与交互入口：完整干净版 Markdown 报告见 [docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md](docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md)；也可以直接双击打开零依赖离线交互工作台 [docs/index.html](docs/index.html) 浏览可视化对比与实时生成配置。

## 一、核心发现到工具包能力的逐项映射

| 核对内容 | 判断范围 | 对应工具与规则 |
| --- | --- | --- |
| **核心与外围生态分裂出口**<br>遥测、风控、验证、支付、客服、Artifact 预览 CDN 与核验流量跨越 30 个条目（含 `datadoghq-browser-agent.com`、`hexagon-analytics.com`、`segment.com`、`statsigapi.net`、`claude.site`、`cdnjs.cloudflare.com`、`cdn.jsdelivr.net`）与官方 IPv4 网段 `160.79.104.0/21`（AS399358） | 仅将主域名走代理时，Sentry / Datadog RUM / Sift / Segment / Statsig / GrowthBook / Artifact CDN / Stripe / hCaptcha / Persona 等请求可能走直连或境内 DNS，形成双出口分裂 | 使用 [routing-claude-ecosystem.json](routing-claude-ecosystem.json)（分流模式）或 [routing-claude-global.json](routing-claude-global.json)（全局模式，配断网开关）；也可用 `build_routing.py generate ... --claude-ecosystem` 生成并校验；远程 DoH 域名清单见 [claude-doh-domains.txt](claude-doh-domains.txt)。副作用：30 项里包含 `cdnjs`、`jsdelivr`、`recaptcha.net`、`stripe.com`、`sentry.io` 等大量网站共用的域名，分流模式下其他网站加载这些资源也会走代理 |
| **Anthropic IPv6 引发 502**<br>`2607:6bc0::/48`、`2607:6bc0:11::/48` 在单 IPv4 出口节点上高频返回 502；UDP/443（QUIC）易出现非预期传输路径 | 会话频繁中断、重试或触发异常连接模式 | 上述两套路由模板（含分流版与全局版）均在顶部全局阻断经过代理客户端的所有应用 `udp/443`（HTTP/3），迫使连接回退 TCP/443，同时阻断 `2607:6bc0::/48`、`2607:6bc0:11::/48` |
| **更换路由器/热点后的物理网卡 DNS 旁路**<br>固定写死旧网关 IP 的规则在切换路由器后失效，绕过系统 DNS 直连局域网 53 端口的程序会泄露域名解析 | 分流模式下仍存在物理网卡明文 DNS 查询旁路风险 | 使用原生 PowerShell 脚本 [Manage-WindowsLanDnsGuard.ps1](Manage-WindowsLanDnsGuard.ps1)（支持 `Preview`/`Install`/`Status`/`Suspend`/`Resume`/`Remove`），在所有物理网卡上封堵去往 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`100.64.0.0/10`、`fc00::/7`、`fe80::/10` 的 TCP/UDP 53，不影响路由后台、DHCP 与 TUN 网卡 |
| **任意 Wi-Fi 切换、认证页与物理网卡自锁**<br>静态 53 端口阻断在无 TUN、切网、睡眠唤醒或 Captive Portal 酒店 Wi-Fi 下会自锁 DNS，并可能在 NCSI 探测时触发 `WLAN AutoConfig 4003` 无线驱动重置；关闭 `EnableActiveProbing` 又会破坏认证页检测 | 切网后全机断 DNS 或无线闪断，或者认证页弹不出 | 运行 [Watch-WindowsTunnelGuard.ps1](Watch-WindowsTunnelGuard.ps1) 联动隧道与上游签名（默认 15s 切网宽限期，支持 `-PortalPreset cn|global` 自动放行/恢复与退出自动挂起），保留 `EnableActiveProbing = 1`；用 [Inspect-WindowsFirewall.ps1](Inspect-WindowsFirewall.ps1) 复核 `WLAN 4003` 与 `NcsiActiveProbing`；客户端 DirectDNS 可用 IP 字面 DoH（`223.5.5.5` / `1.12.12.12`）配 `ServeStale` 并关闭 `ParallelQuery` 并发双发 |
| **Windows 客户端出站规则**<br>`19.9903.1` 的安装清单声明了两条出站 TCP 放行规则 | 安装包声明、电脑上已启用的规则和实际连接须分开确认 | 运行 `Inspect-WindowsFirewall.ps1`，看 `OutboundAllowProgramChecks` 里的 `ClaudeExe` 和 `CoworkSvcExe`。`Unavailable` 大于零时，能确认的只是最少条数。检查程序来源、规则适用条件与阻止规则，不要只凭名称删除规则 |
| **本地 MCP 桥接、客机功能与出口信誉**<br>宿主机上的 MCP 工具可能把系统时钟或文件信息带入会话。Desktop 的 WebGL 报错和 `no_tpm` 分别说明当次运行遇到图形或 TPM 功能限制 | 网络检查通过的范围仅限当次检查的连接。桌面日志无法单独说明网页版验证失败的原因。出口 IP 历史信誉在离线体检中为 `unknown` | 运行 `py -3 .\environment_report.py --html-out .\env-health.html` 查看三态摘要与 `localMcpBridges` 数量。遇到桌面端冷启动后客机断网，优先对齐启动、网关关闭和恢复时间 |
| **移动端授权和备份**<br>Android `1.261210.19` 和 iOS `1.261209.19` 只查到商店披露，Android 拆包样本是 `1.260817.0` | 旧包里的备份设置不能代表新版，商店列出的数据类别也不能说明用户已经授权 | 按[移动端指南](mobile/README.md)核对系统定位、日历、健康数据、第三方连接和备份。路由和 DNS 另行检查 |
| **邮件远程图片与防火墙第三方直连放行**<br>通知邮件中的远程 1x1 像素图片、以及宿主机防火墙上残留的第三方全地址直连放行规则 | 日常邮件客户端直连拉取追踪图片，或非预期软件绕过防火墙默认阻断 | 邮件客户端关闭「自动加载远程图片」；运行 `Inspect-WindowsFirewall.ps1` 核查 `EnabledOutboundAllowBreakdown` 与 `LanDnsPort53OutboundBlockCount`，按需在本地复核非系统第三方放行项 |

## 二、快速落地顺序（推荐）

1. **先只读体检**：
   ```powershell
   py -3 .\environment_report.py --html-out .\env-health.html
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Inspect-WindowsFirewall.ps1
   ```
   还可以运行 `py -3 .\build_routing.py audit-domains` 比较 24 个样本域名。未匹配的域名里有可选服务，不能据此判断发生了泄漏。体检单里的内容日志与普通遥测分开检查，具体见 `cliContentLogging`。
2. **桌面端备份并升级路由与远端加密 DNS**：
   - 先用 `config_snapshot.py backup` 备份现有配置目录（快照为未加密明文，含订阅链接和口令，Windows 上会拒绝 OneDrive 同步目录，请存放在本机私有目录）；
   - 分流用户导入 [routing-claude-ecosystem.json](routing-claude-ecosystem.json)；启用全局断网开关的用户导入 [routing-claude-global.json](routing-claude-global.json)（注意两套预设都会屏蔽经过代理的所有 `udp/443` HTTP/3 流量，且分流预设会让共用 `cdnjs`、`jsdelivr`、`recaptcha.net`、`stripe.com`、`sentry.io` 的其他站点资源一并走代理）；
   - 在代理客户端中将 [claude-doh-domains.txt](claude-doh-domains.txt) 内的 30 项条目绑定至远端加密 DoH（如 `https://cloudflare-dns.com/dns-query`），确保优先级高于境内 DNS；路由 `domainStrategy` 保持 `AsIs` 或确保解析仅走远端 DoH。其他域名策略没有测过：选了遇到 IP 规则就先解析域名的策略（如 `IPOnDemand`）时，解析到两个 Anthropic IPv6 前缀的主机名可能在 IPv6 阻断那一条就被拦下。
3. **Windows 物理网卡防 DNS 旁路（分流模式推荐；全局模式用 Kill Switch）**：
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsLanDnsGuard.ps1 -Action Preview -IncludeAllPhysicalAdapters
   # 管理员 PowerShell 安装（安装前导出 .wfw 备份，SHA-256 只记进日志、不比对；备份位置和导回的后果见 WINDOWS-KILL-SWITCH.md）：
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsLanDnsGuard.ps1 -Action Install -IncludeAllPhysicalAdapters
   ```
   > 副作用：装上后只要关掉代理客户端或 TUN，系统 DNS 指向路由器的网络就会全部解析失败；公司内网 `10.x` 等私网 DNS 也会被封。详见 [WINDOWS-KILL-SWITCH.md 里讲 LAN DNS Guard 的那一节](WINDOWS-KILL-SWITCH.md#补充保留国内直连分流时的物理网卡防路由器-dns-旁路)中的「装之前要知道的副作用」。
4. **移动端同步升级**：
   - **iOS**：按 [mobile/README.md](mobile/README.md) 导入 [mobile/shadowrocket-local-proxy.conf](mobile/shadowrocket-local-proxy.conf)（已开启 `ipv6 = true`、`hijack-dns = *:53`、`IP-CIDR6,::/0,REJECT,no-resolve` 与 `FINAL,PROXY`）；
   - **Android**：按 [mobile/README.md](mobile/README.md) 扫码或剪贴板导入 `v2rayNG` 新版 13 条规则、重连 VPN、配置 DoH 并开启系统防漏开关。
5. **定期做一次受控断线演练**：参考 [WINDOWS-KILL-SWITCH.md](WINDOWS-KILL-SWITCH.md) 的「断线演练」一节使用 `Test-ProxyState.ps1` 核验隧道断开后不会裸连回落。断网开关正常工作时，断线阶段常见的结果是 `inconclusive`（DNS 也被拦，没测到连接层），那一节写了怎么读、怎么补测。

## 三、清晰边界：网络与环境优化「能解决」vs「不能解决」

| 维度 | 网络与本机环境优化 **能解决** | 网络与本机环境优化 **不能解决** |
| --- | --- | --- |
| **出口与路由** | 消除核心与外围 30 项生态条目的分裂出口；避免 Anthropic IPv6 引起的 502；统一 DNS 解析路径 | 无法保证第三方共享代理 IP 声誉、历史滥用记录或平台地理合规政策 |
| **防泄漏保护** | 阻断物理网卡路由器 DNS 53 旁路、原生 IPv6 绕过、TUN 断线裸连与 QUIC 绕行 | 无法拦截 Android 等原生 App 通过系统本地 API 读取设备标识、物理网卡列表、SIM 或完整性 attestation |
| **客户端与账户合规** | 帮助盘点本机客户端足迹、提醒隔离宿主机与独立浏览器配置、安全备份工作区并防止配置内联密钥外泄 | 无法替代官方客户端协议完整性要求、付款方式/账单归属审查、使用政策（AUP）/服务条款（ToS）及[官方支持地区政策](https://www.anthropic.com/legal/supported-regions)（按用户实际物理位置判断，中国大陆、香港和澳门均不在支持名单内；防泄漏改变不了物理位置，在不支持地区用 VPN 访问仍可能违反条款并导致账号停用） |

## 四、登录异常从哪一步开始

在本地记录页面提示、首次出现时间和使用的客户端。验证框加载失败时，先看页面错误码。手动完成后反复出现时，检查浏览器支持情况、扩展和网络稳定性。验证通过后 Claude 才提示限制时，按站点提示向官方支持核实。分步记录方法见[隐私检查清单](PRIVACY-CHECKLIST.md)。

Desktop 的 WebGL 报错提示本机图形问题。只有账号提示、平台通知或支持回复才能帮助核实账号状态。公开分享时应省略原始日志、准确时间与个人标识，见[公开综合报告](docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md)。

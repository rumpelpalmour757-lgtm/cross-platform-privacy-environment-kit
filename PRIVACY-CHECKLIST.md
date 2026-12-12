# 浏览器、邮箱和 Claude 账号隐私检查

这份清单适用于日常使用自己的设备和账号。先记下客户端版本和核对日期。商店隐私说明、安装包声明、系统授权和实测流量请分开记录。下表中的程序文件名统计、内容日志检查和域名对照为 2026-12-13 源码新增，旧版发布包中没有。

| 检查项 | 怎么核对 | 结果的范围 |
| --- | --- | --- |
| 网页定位 | 在 Chrome 或 Edge 的站点资料里检查「位置」，平时按需求选询问或阻止 | 控制浏览器定位权限。服务仍可能将连接 IP 用于粗略的地区判断。[Chrome 站点权限](https://support.google.com/chrome/answer/114662) · [Claude 位置说明](https://privacy.claude.com/en/articles/11186740-does-claude-use-my-location) |
| 网页访问局域网和本机服务 | 查看站点的本地网络和本机设备访问权限。对不需要访问打印机、路由器或开发服务的网站可以关掉 | 适用于浏览器内的本地连接。原生应用的网卡枚举由操作系统治理。[Chrome 本地网络访问](https://developer.chrome.com/docs/modern-web-guidance/guides/security/local-network-access) |
| 浏览器数据同步 | 检查浏览器或配置文件的同步开关、同步项目和可访问该配置的人 | 以实际设置为准。部分浏览器的团队同步会将选定数据存到云端。[AdsPower 数据同步](https://help.adspower.com/docs/global_settings) |
| 邮件远程图片 | 核对邮件客户端的加载与跟踪保护选项 | 邮件远程资源和点击登录链接是不同的连接。[Proton 跟踪保护](https://proton.me/support/email-tracker-protection) |
| 路由器 DNS 旁路防护 | Windows 分流模式运行 `Manage-WindowsLanDnsGuard.ps1 -Action Status -IncludeAllPhysicalAdapters` 确认 `GuardState` 与规则现状 | 防止程序绕过系统 DNS 直查路由器 53 端口；不影响路由器后台管理、DHCP、局域网共享与 TUN 网卡。副作用：静态开启后一旦关掉代理/TUN 会锁死路由器/内网 DNS；请配合 `Watch-WindowsTunnelGuard.ps1` 或 `-Action Suspend` / `-Action Remove` |
| 任意 Wi-Fi 与防自锁状态 | 运行 `Watch-WindowsTunnelGuard.ps1 -Action Evaluate` 与 `Inspect-WindowsFirewall.ps1` 核查 `ActiveTunnelAdapterCount`、`CaptivePortalDetectionLikelyEnabled` 与 `WlanAutoConfig4003` | 保留系统原生 NCSI 探测（不设 `EnableActiveProbing = 0`）以便弹出酒店/校园认证页；切 Wi-Fi 与无隧道时通过守护 15s 宽限期挂起阻断；代理客户端直连建议用 IP 字面 DoH（`223.5.5.5` / `1.12.12.12` TCP/443 + UDP 兜底）、开启 `ServeStale` 并关闭 `ParallelQuery` 并发双发 |
| 断网开关 DHCP 例外 | 网卡用 DHCP 时，`Manage-WindowsKillSwitch.ps1` 已带 `-DhcpServer` | 不带时续租被拦、可能突然断网；v0.3.8 起 `Install` 会拒绝安装 |
| 宿主机与网页 | 运行 `py -3 .\environment_report.py --html-out .\env-health.html`，查看本机环境和客户端记录 | 桌面端内置网页资源不能代表线上登录后的会话。本机设置无法证明客户端发送了这些内容。导出前检查时区和区域语言 |
| macOS 桌面权限 | 在“隐私与安全性”里检查麦克风、摄像头、文件与自动化授权 | `19.9903.1` 只查看了包内权限声明，没有实测访问或传输 |
| CLI 隐私开关 | 运行 `py -3 .\audit_client_boundary.py`，查看 `cliPrivacyControls` 与 `cliAntiTelemetryFlags` | 11 月的未登录冷启动对照来自 `2.1.330`，`2.1.346` 只做了静态检查。单独设置 `DISABLE_TELEMETRY` 或 `DO_NOT_TRACK`，远程控制仍可能可用，取决于版本和组织的受信任设备要求。[官方远程控制说明](https://code.claude.com/docs/en/remote-control) |
| CLI 内容日志 | 在同一输出中查看 `cliContentLogging.flags`。使用 `--project-dir` 后，另查 `projectKeys` 和 `projectReadIncomplete` | 7 项 `OTEL_LOG_*` 的状态仅依据当前终端和用户设置。项目只列键名和读取情况。工具不读取实际日志，也不能确认内容已被记录或上传 |
| 域名清单 | 运行 `py -3 .\build_routing.py audit-domains`，离线对照 24 个主机名与现有 30 条规则 | 默认清单直接匹配 4 个，父域覆盖 3 个，未列入 17 个。命令不改路由，不测真实流量 |
| 本地 MCP 与宿主机桥接自查 | 运行 `py -3 .\environment_report.py --html-out .\env-health.html` 或 `py -3 .\audit_client_boundary.py` 核对 `localMcpBridges` | 本地 MCP 服务运行在宿主机语境下（只读统计配置数量，不输出名称与命令），可能把宿主机系统时钟、时区或本地文件元信息桥接入会话；需要严格隔离时应逐项复核已启用的桥接插件 |
| 出口 IP 历史信誉盲区 | 核对 `environment_report.py` 三态摘要中的 `exit_ip_reputation`（固定标为 `unknown`） | 离线本机脚本不查询外部 IP 信誉/代理池库（如 Spur、IPQS、MaxMind），也无法核实共享出口是否存在前任「坏邻居」记录；不要把“本地零泄露通过”等同于“出口信誉干净” |
| 虚拟机里的桌面客户端 | 若 Desktop 显示异常，核对同次启动的 WebGL 报错。出现 `no_tpm` 时核对客机是否提供 TPM。若整台客机短暂断网，另查网关关闭和恢复的时间 | WebGL 和 TPM 日志描述当时的本地功能。这些记录单独不足以解释网页验证失败或账号处置 |
| 手机权限和备份 | 核对定位精度、日历权限、健康服务授权、应用数据备份和可恢复备份的账号。见[手机端检查](mobile/README.md) | iOS 商店列出粗略位置，Android 商店列出大致和精确位置。披露无法证明已访问，旧 Android 拆包结果也不能代表新版 |
| Android VPN 状态 | 分别记录 Wi-Fi、蜂窝网络与唤醒后的连接状态 | 系统权限、应用分身和工作资料需要分别检查，不能只看 VPN 图标 |
| Windows 桌面出站规则 | 运行 `Inspect-WindowsFirewall.ps1`，查看 `OutboundAllowProgramChecks` 中的 `ClaudeExe`、`CoworkSvcExe` 和 `Unavailable` | 前两项按程序文件名精确匹配已启用的出站允许规则。若对象为 `null` 或 `Unavailable` 大于零，核查不完整。旧字段 `MsixClaudeOutboundAllowCount` 只按名称和分组提供线索。`19.9903.1` 安装清单的两条 TCP 声明无法证明实际放行或通信 |
| 闲置物理网卡 IPv6 绑定 | Windows 检查所有物理网卡（含当前断开的以太网）的 IPv6 绑定状态 | 避免日后切换有线网线或热点时从物理网卡直接走原生 IPv6 绕行 |
| 模型改进隐私选项 | 按实际偏好从账户隐私界面查看或调整 | Anthropic 说明关闭模型训练选项后，新的聊天和编码会话不会用于后续训练。[模型改进选项](https://privacy.claude.com/en/articles/12109829-how-do-i-change-my-model-improvement-privacy-settings) |
| 登录状态和错误 | 用已安装的官方客户端查看状态。CLI 可运行 `claude auth status --text`，对外汇报只记录是否登录和错误类别 | 不转发邮箱、令牌、验证码或完整配置。[CLI 参考](https://code.claude.com/docs/en/cli-reference) |
| 官方申诉或退款 | 分别使用 Anthropic 申诉、Apple 或购买渠道的退款页面，说明真实情况 | 账号处置与付款渠道分别调查，需等待正式回复。[Claude 申诉](https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals) · [Apple 退款](https://support.apple.com/en-us/118223) |

本地网络诊断只覆盖当时测试的连接和故障条件。服务资格请核对[官方支持地区](https://www.anthropic.com/legal/supported-regions)与使用条款。网络检查或网页自检评分无法预测账号处理结果。包里的脚本不要求你提供账号凭据。

## 网页登录遇到问题时

先在本地记下**第一次看到提示的日期、时间和时区**、当时用的客户端，以及页面或邮件的**提示原文**。登录要求验证、页面提示地区不可用、收到账号停用邮件，分别记录。若只能查到邮件到达或导出日志的时间，就将首次出现时间记为「未知」。

| 实际现象 | 下一步 |
| --- | --- |
| 验证框空白或加载失败 | 记下页面显示的错误码。例如 Turnstile 的 `200500` 表示验证框加载失败，可检查该页面是否成功加载 `challenges.cloudflare.com` 的资源。[Cloudflare 错误码说明](https://developers.cloudflare.com/turnstile/troubleshooting/client-side-errors/error-codes/) |
| 手动完成后又出现验证框 | 检查浏览器是否受支持，核对扩展和脚本加载情况。将完整的错误信息留在本机，公开记录仅描述出现问题的步骤。 |
| 验证通过后，Claude 才显示限制 | 另记 Claude 提示的原文和首次看到的时间。涉及账号停用时，通过官方支持核实处置类型和原因。 |

公开反馈前遮去邮箱、账号标识、令牌及带参数的链接。完整 Ray ID 留给官方支持。字体、无痕窗口、出口 IP 历史信誉或另一次 Desktop 的报错，单独都不足以认定账号受限的原因。详见[公开综合报告](docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md)。

更多基于逆向研究报告的代理层优化与边界说明，见 [CLAUDE-PROXY-OPTIMIZATION-GUIDE.md](CLAUDE-PROXY-OPTIMIZATION-GUIDE.md)。

# 浏览器、邮箱和 Claude 账号隐私检查

在自己的设备上检查时，先记下客户端版本。下面的样本来自 2026-12-13 的核对。商店披露、安装包声明、系统授权和实际流量要分开看。以下检查适用于 `v0.8.4`。

**只发检查结论时**，在桌面窗口点「导出脱敏结论」，或在个人体检单里点「一键脱敏分享 · 只导出检查结论」，或运行 `py -3 environment_report.py --share-out privacy-summary.html`。只发生成的 `privacy-summary.html`，里面只有检查名称、状态、固定依据标签和统计。完整 HTML 内嵌原始 JSON，打印完整报告也可能保留时间、时区和区域语言。两者都留在本机。

配置来源不全、项目开关是否生效不明、旧报告只剩结论时，相关项标为「待核实」。联网实测需要主动选择，见[实测指南](CLAUDE-PROXY-OPTIMIZATION-GUIDE.md)。

| 检查项 | 怎么核对 | 结果的范围 |
| --- | --- | --- |
| 网页定位 | 在 Chrome 或 Edge 的站点资料里检查「位置」，平时按需求选询问或阻止 | 控制浏览器定位权限。服务仍可能将连接 IP 用于粗略的地区判断。[Chrome 站点权限](https://support.google.com/chrome/answer/114662) · [Claude 位置说明](https://privacy.claude.com/en/articles/11186740-does-claude-use-my-location) |
| 网页访问局域网和本机服务 | 查看站点的本地网络和本机设备访问权限。对不需要访问打印机、路由器或开发服务的网站可以关掉 | 适用于浏览器内的本地连接。原生应用的网卡枚举由操作系统治理。[Chrome 本地网络访问](https://developer.chrome.com/docs/modern-web-guidance/guides/security/local-network-access) |
| 浏览器数据同步 | 检查浏览器或配置文件的同步开关、同步项目和可访问该配置的人 | 以实际设置为准。部分浏览器的团队同步会将选定数据存到云端。[AdsPower 数据同步](https://help.adspower.com/docs/global_settings) |
| 邮件远程图片 | 核对邮件客户端的图片加载和跟踪保护选项。[Proton 跟踪保护](https://proton.me/support/email-tracker-protection) | 邮件截图无法确认图片来自远端，也无法说明打开邮件时是否发出了请求 |
| 路由器 DNS 旁路防护 | Windows 分流模式运行 `Manage-WindowsLanDnsGuard.ps1 -Action Status -IncludeAllPhysicalAdapters`，核对 `GuardState` 和适用网卡 | 规则状态只说明当前配置。阻止物理网卡访问局域网 53 端口可能影响公司内网解析和酒店登录页，先阅读[影响与恢复步骤](WINDOWS-KILL-SWITCH.md) |
| 连接中途是否中断 | 在窗口中确认「连续采样 30 秒」，等出现换网提示再切换。命令行用 `--monitor 30` | 连接恢复后，之前的超时仍会计入结论。不能排除两轮之间的短暂异常 |
| Wi-Fi 切换与隧道断开 | 需要实测时，按[演练说明](README.md#选择联网实测或手动演练)分别选择 `--drill wifi` 或 `--drill disconnect` | 切网前后都能连接，无法说明切换过程中一直在线。仅凭断开时的连接超时，也不能认定防火墙已经拦截 |
| 断网开关 DHCP 例外 | 网卡用 DHCP 时，`Manage-WindowsKillSwitch.ps1` 已带 `-DhcpServer` | 缺少例外可能影响续租。v0.3.8 起 `Install` 会拒绝安装 |
| 宿主机与网页 | 运行 `py -3 environment_report.py --html-out env-health.html --quiet`，另查浏览器的站点授权 | 桌面端内置网页资源无法代表登录后的网页会话。本机有配置或缓存，也无法据此确认服务端收到了内容 |
| macOS 桌面权限 | 在“隐私与安全性”里检查麦克风、摄像头、文件与自动化授权 | `19.9903.1` 只查看了包内权限声明，没有实测访问或传输 |
| 项目中的 MCP 桥接 | 在 `environment_report.py` 后加 `--project-dir <项目目录>`，核对该项目的 `.mcp.json` | 桌面窗口只查默认位置。未指定项目时，即使没有发现桥接，也不能据此判为通过 |
| CLI 隐私开关 | 运行 `py -3 audit_client_boundary.py` 查看 `cliPrivacyControls` 和 `cliAntiTelemetryFlags`。远程控制另按[官方说明](https://code.claude.com/docs/en/remote-control)核对版本和组织要求 | 11 月的 `2.1.330` 冷启动记录里，代理拒绝了连接尝试。缓存大小只反映本地文件，不能用作上传量。`2.1.346` 只检查了静态配置 |
| CLI 内容日志 | 查看 `cliContentLogging.flags` 与 `cliContentLoggingUndetermined`，使用 `--project-dir` 时另查 `projectKeys` 和 `projectReadIncomplete` | 原始开关只反映当前终端和用户设置。项目里出现的键名不能确认已经生效。工具不读取日志正文，也不验证实际传输 |
| 域名清单 | 运行 `py -3 build_routing.py audit-domains`，离线对照 24 个主机名与现有 30 条规则 | 默认清单直接匹配 4 个，父域覆盖 3 个，未列入 17 个。命令不改路由，不测真实流量 |
| 本地工具与插件 | 在个人体检单里看 `localMcpBridges`，再到客户端核对插件和授权 | 数量只反映读到的配置，不能说明具体工具已经运行、读取过哪些文件或发送过什么内容 |
| 出口 IP 历史信誉 | 检查项 `exit_ip_reputation` 固定显示「待核实」 | 工具不查询外部信誉库。网络连通性无法解释账号状态 |
| 虚拟机里的桌面客户端 | 若 Desktop 显示异常，核对同次启动的 WebGL 报错。出现 `no_tpm` 时核对客机是否提供 TPM。若整台客机短暂断网，另查网关关闭和恢复的时间 | WebGL 和 TPM 日志描述当时的本地功能。这些记录单独不足以解释网页验证失败或账号处置 |
| 手机权限和备份 | 核对定位精度、日历权限、健康服务授权、应用数据备份和可恢复备份的账号。见[手机端检查](mobile/README.md) | iOS 商店列出粗略位置，Android 商店列出大致和精确位置。披露无法证明已访问，旧 Android 拆包结果也不能代表新版 |
| Android VPN 状态 | 分别记录 Wi-Fi、蜂窝网络与唤醒后的连接状态 | 系统权限、应用分身和工作资料需要分别检查，不能只看 VPN 图标 |
| Windows 桌面出站规则 | 运行 `Inspect-WindowsFirewall.ps1`，查看 `OutboundAllowProgramChecks` 中的 `ClaudeExe`、`CoworkSvcExe` 和 `Unavailable` | 前两项按程序文件名精确匹配已启用的出站允许规则。若对象为 `null` 或 `Unavailable` 大于零，核查不完整。旧字段 `MsixClaudeOutboundAllowCount` 只按名称和分组提供线索。`19.9903.1` 安装清单的两条 TCP 声明无法证明实际放行或通信 |
| IPv6 连通性 | 更换网卡或网络后可重新运行 `--live`。查看本机 IPv6 路由和该次连接结果 | 网卡启用 IPv6 不代表正在使用它。连通只说明本次能到达测试站点，无法确认其他程序的路径 |
| 模型改进隐私选项 | 按实际偏好从账户隐私界面查看或调整 | Anthropic 说明关闭模型训练选项后，新的聊天和编码会话不会用于后续训练。[模型改进选项](https://privacy.claude.com/en/articles/12109829-how-do-i-change-my-model-improvement-privacy-settings) |
| 登录状态和错误 | 用已安装的官方客户端查看状态。CLI 可运行 `claude auth status --text`，对外汇报只记录是否登录和错误类别 | 不转发邮箱、令牌、验证码或完整配置。[CLI 参考](https://code.claude.com/docs/en/cli-reference) |
| 官方账号导出包复盘 | 把同一次导出的 `manifest.json` 和各个 zip 放在一个目录，运行 `py -3 audit_account_export.py <导出目录>`。单独给 zip 时，把 `manifest.json` 也写在命令后面。缺少它，或其中的导出时间没有带时区时，时区一项显示「待核实」。不要混放不同次的导出。太大、空的或损坏的文件会跳过，并列在「未检查的内容」里 | 离线运行。省略邮箱、UUID、真实 IP、下载令牌和对话正文，未收录的系统、浏览器、登录方式等写成「其他」。报告仍有精确登录时间和国家代码，分享前先看一遍。`manifest.json` 可能含下载链接，不要外发。结果不含服务端风控依据 |
| 跨三层初级风险评估 | 运行 `py -3 risk_model.py --env-json <体检JSON> --routing-file <规则> --vaccess-log <日志> --export <导出目录>`（可加 `--append-jsonl <本地文件>` 沉淀脱敏样本） | 仅输出启发式可观测摩擦等级（`low`/`elevated`/`high`）与 4 项固定外部盲区，不是经过校准的封号概率模型 |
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

代理规则、联网实测和断线演练见[跨端代理环境指南](CLAUDE-PROXY-OPTIMIZATION-GUIDE.md)。

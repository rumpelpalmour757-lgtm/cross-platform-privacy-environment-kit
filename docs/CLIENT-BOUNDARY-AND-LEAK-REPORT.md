# Claude 五端隐私检查与外联记录（公开脱敏版）

**12 月 13 日的检查与 11 月的实验分开解读。** 2026 年 12 月 13 日核对了商店说明、安装包、公开网页资源和日志选项。第三节按 11 月 29 日的复核结果修订了 11 月 22 日至 23 日的旧版实验。此次只重算已保存的记录，没有运行客户端、登录账号或采集新流量。下文的结论分享和可选联网实测从 `v0.5.0` 起提供。

公开版只保留通用的核对方法、客户端版本和汇总结果。域名对照使用服务商公开主机名，不代表任何人的浏览、授权或购买记录。文中不含个人账号、设备标识、原始日志或私有文件链接。

11 月的独立复核报告可[在线阅读](CLAUDE-PRIVACY-REVIEW.md)或[下载 PDF](claude-privacy-review.pdf)。

## 一、研究范围、方法与合规边界

### 1.1 如何判断一条发现

商店列出某类数据，表示开发者做了相应披露。安装包声明权限，说明应用可能请求访问。要了解某台设备上的情况，还要分别核对系统授权、实际调用和网络记录。即使看到了连接，也不能只凭目标域名判断传了哪些内容。

### 1.2 2026 年 11 月的四层检查

| 依据 | 能核对的事实 | 仍需什么证据 |
| --- | --- | --- |
| 安装清单和代码 | 声明了哪些权限和功能 | 当前设备是否授权、执行或联网 |
| 本地代理和文件记录 | 发起连接的次数、文件大小和事件汇总 | 请求是否转发，远端是否收到 |
| 保存的路由规则匹配 | 该份配置对样本目标的选择 | 当前设备的实际路径 |
| 回环测试（本机程序发给本机接收器） | 接收器看到了哪些请求字段 | 远端接收、保存和使用的情况 |

即便能证明远端收到了某条请求，是否参与账号审核也要有独立证据。单凭本地编号、硬件功能、缓存文件或网页提示无法确认处置原因。

体检单把本机观测、静态配置、外部未知项分开记录。`pass` 只表示当前检查条件满足，`gap` 提醒复核，`unknown` 表示证据不足。

### 1.3 当前工具的检查范围

个人报告会保留详细观测。对外分享请在桌面窗口点「导出脱敏结论」，在个人体检单里点「一键脱敏分享」，或用 `--share-out`。导入旧 JSON 后，两种报告都会标明历史复核。工具只根据保存的观察重新判断，只有结论、没有依据的旧记录会标成“待核实”。

自用报告另列用户配置目录下 `telemetry` 第一层的普通文件总数和字节数。工具不读取文件内容，无法从数量判断事件类型或是否已传输。空目录、找不到目录和读取失败会分别显示。统计不会进入分享版，也不会把这批文件加入备份。

默认检查不联网。选择 `--live` 后，DNS 解析与 IPv6 连通性分别记录。`--drill wifi` 只比较切换前后。从 `v0.6.0` 起，也可单独选择 `--monitor 30`，在手动切换时记录多轮连通性。两次采样之间仍有空隙。从 `v0.6.1` 起，演练会先等用户确认，断网和组合演练还要确认隧道已连接才发出第一次请求。断网演练要求有正常连接、手动断开后两轮明确拒绝和恢复连接的对照。单次超时不能确认保护生效。新增检查没有复测下文旧客户端的行为，操作步骤和测试站点见[工具包说明](../README.md)。

### 1.4 使用范围

仅检查自己的设备、账号及有权使用的网络。请按服务商的[支持地区](https://www.anthropic.com/legal/supported-regions)与使用条款使用产品。网络检查不能判断服务资格，也不能解释账号处理原因。

## 二、2026-12-13 各客户端核对结果

| 客户端与样本 | 本次核对到的内容 | 还要单独确认什么 |
| --- | --- | --- |
| iOS `1.261209.19` | 仅查 App Store 隐私披露，其中列有粗略位置 | 没有拆包或手机实测。核对设备上的定位授权及精确位置选项 |
| macOS `19.9903.1` | 只核对包内麦克风、摄像头、文件访问和自动化等权限声明 | 在系统的“隐私与安全性”中查看实际授权。没有验证访问或传输 |
| Android `1.261210.19` | Google Play 的数据安全说明列有大致位置和精确位置。拆包样本是较早的 `1.260817.0` | 两个版本分开看。当前权限、调用和网络行为都需另查，不能用旧包推定新版 |
| Windows Desktop `19.9903.1` | 安装清单里有两条出站 TCP 声明，分别涉及 `Claude.exe` 和 `cowork-svc.exe` | 要在已安装的电脑上核对规则是否存在、是否启用、适用条件及连接记录 |
| 网页 | 核对公开提供的网页资源和桌面端随包附带的 Web 资源 | 线上页面可能独立更新。未观察登录后的页面、已启用的功能或实际请求 |
| Claude Code CLI `2.1.346` | 仅做静态检查 | 未复测冷启动、落盘或请求内容。第三节的连接尝试记录来自 `2.1.330` |

移动端还应分别核对日历、健康数据访问、第三方连接授权与设备备份。相关功能未启用或系统没有对应入口时，按实际情况记录。详见[手机端检查](../mobile/README.md)。

### 2.1 Windows 出站规则

在装有客户端的 Windows 电脑上运行 `Inspect-WindowsFirewall.ps1`。如果 `OutboundAllowProgramChecks` 为 `null`，或其中的 `Unavailable` 大于零，核查不完整。`OutboundAllowProgramChecks.ClaudeExe` 和 `OutboundAllowProgramChecks.CoworkSvcExe` 按程序文件名精确匹配已启用的出站允许规则，每条规则对同一程序最多计一次。同名文件可能来自其他软件。旧字段 `MsixClaudeOutboundAllowCount` 只按名称和分组提供线索。这些数字不能确认安装来源、实际出站次数或连接成功与否。

### 2.2 CLI 日志与远程控制

`python3 audit_client_boundary.py` 的 `cliContentLogging.flags` 根据当前终端环境和用户设置检查 7 个 `OTEL_LOG_*` 内容日志选项。它不读取日志正文，也不知道运行中的客户端是否写入或发送过内容。通过 `--project-dir` 指定项目时，项目里出现的键名单列在 `projectKeys`，`projectReadIncomplete` 提示读取是否完整。项目键名不参与上述开关判定。`OTEL_LOG_SYSTEM_PROMPTS` 仅在静态样本中观察到，不能由此推断客户端支持或启用了系统提示记录。

单独设置 `DISABLE_TELEMETRY` 或 `DO_NOT_TRACK`，远程控制仍可能可用。请按[官方远程控制说明](https://code.claude.com/docs/en/remote-control)核对客户端版本、组织是否要求受信任设备和会话自动连接设置。模型训练偏好另在账号隐私页核对。

### 2.3 域名清单能证明什么

运行 `python3 build_routing.py audit-domains` 可离线比较 24 个样本主机名和[现有 30 条规则](../claude-doh-domains.txt)。默认结果中，4 个直接匹配，3 个由父域覆盖，0 个仅命中关键词，17 个未列入。17 个未列入的主机名中有 12 个对应可选的第三方连接或云服务。该命令不发请求、不修改规则，结果无法证明发生过访问或泄漏。第三节另有一组历史规则匹配记录，不能与本次计数合并。

---

## 三、11 月旧版实验的复核结果

按保存的记录重新统计了连接尝试、缓存和规则匹配。原安装包、部分解析文件、完整事件原件及网页脚本未随本次复核材料提供，不能独立复现所有静态发现。文件清单校验一致只能说明所核对的内容没有偏离该清单。

### 3.1 第 1 层：离线查看旧版客户端

- **CLI `2.1.330` 与 `2.1.278`** 的代码包含遥测、实验配置、更新和请求元数据处理逻辑。配置自定义 API 地址不足以判断其他功能会联系哪台服务器。当时对照的五个开关为 `DISABLE_TELEMETRY`、`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`、`DISABLE_ERROR_REPORTING`、`DISABLE_AUTOUPDATER` 和 `DISABLE_GROWTHBOOK`。实验同时改变五项，不能确定某一项的独立效果。
- **网页**当时查看的是登录页和当时能获取的前端脚本。脚本中可见分析组件与相关域名，未确认某次登录实际发送的字段或服务端处理方式。
- **Windows Desktop `6.28899.6`** 当时只读查看了 MSIX 安装包，没有安装运行。`AppxManifest.xml` 声明了面向域、专用和公用网络的两条 TCP 出站允许规则，涉及 `app\Claude.exe` 与 `app\resources\cowork-svc.exe`。代码里还有自动更新、错误报告和区域设置处理逻辑。未测试安装后的有效规则、登录前的实际连接或断线行为。

### 3.2 本地代理拒绝了哪些请求

旧版 CLI `2.1.330` 在独立的临时目录里启动，没有登录账号。本地测试代理收到建连请求（`CONNECT`）后直接返回 502，没有向外转发。表中统计的是代理收到的请求，不代表建立了外部连接。

| 运行条件 | 代理收到的连接尝试 | 本地失败缓存 | 本地事件汇总 |
| --- | ---: | ---: | ---: |
| 只查询版本，默认或调整后分别运行 | 每次 0 次 | 未列出文件 | 无记录 |
| 默认设置，未登录冷启动 | 3 次 | 549,992 字节 | 241 条 |
| 同时调整五项设置后，未登录冷启动 | 0 次 | 未列出文件 | 无记录 |

默认组的事件分类加总为 241，和摘要中的计数相符。文件大小反映磁盘占用，不能用作上传量。调整组只在这次观察期间没看到请求，未列出文件也不能当作测得了零字节。两组同时改变多个选项，无法分离单个开关的效果。

### 3.3 39 个目标是旧配置的匹配记录

旧记录共 39 项，包括 37 个域名和 2 个 IP 类目标。37 个域名中，33 个命中当时同一条指定规则。其余 4 个的实际流量去向不能靠这个数推断。这次没有复测设备当前的 DNS、IPv6 或断网保护。

这些目标的明细没有公开。当前仓库有 30 条生态规则，第 2.3 节则用 24 个主机名做离线对照。三组数字分别描述历史目标、现行规则与对照样本，不能相加或拿来计算防护率。

### 3.4 本机回环接收器能证明什么

另一次实验把业务请求发给同一台电脑上的测试接收器。两组分别记录到一条本地请求，各有 21 个请求头字段，均未见 `Accept-Language`。请求体仍含会话相关标识。这个样本不足以推断所有请求都不带环境信息，也不足以判断其他版本是否保留某项行为。

默认组还记下 5 次代理连接尝试和 231,063 字节的本地失败缓存。这是另一轮实验，不能与冷启动那 3 次合并。回环接收器看到的内容只能说明本机接收结果。材料没有提供远端的接收记录或审核决定依据。

---

## 四、六个常见问题

| 问题 | 从这些样本能得出什么结论 |
| --- | --- |
| 包中提到硬件权限，应用就读取了设备信息吗？ | 先查系统授权和访问记录。是否调用、是否传输要分别核实。 |
| 修改 API 地址能说明所有外联去向吗？ | 该地址不足以说明更新、错误报告或可选集成的连接去向。 |
| 关闭遥测就不会发送业务元数据吗？ | 11 月的 CLI 回环样本仍包含会话标识。新版需单独验证。 |
| 同时安装两个应用就能说明它们互相读过数据吗？ | 安装记录只能证明存在相关文件。还需检查共享目录、插件权限与实际访问。 |
| 网页自检通过能说明原生应用的连接情况吗？ | 浏览器只覆盖本次网页测试，其他程序需分别观察。 |
| 桌面日志中的 `WebGL blocklisted` 和 `no_tpm` 能说明什么？ | 它们提示当时的图形或 TPM 功能受限。记录时间和对应的客户端，再核查具体故障。 |

### 4.1 从体检到实际使用还差哪些记录

- 浏览器能正常访问，只说明该次浏览器操作成功。其他应用、网络切换和设备功能需分别检查。
- 本地 MCP 桥接工具可能把宿主机文件或时间带进会话。体检只统计配置数量，不输出工具命令，是否调用需要另查。仅在指定 `--project-dir` 时才核对该项目的 `.mcp.json`。
- 体检不查询外部出口信誉数据库。`exit_ip_reputation` 始终显示“待核实”。
- Windows 单次连接失败或超时，无法确定是防火墙拒绝、目标不可用还是链路故障。新版 `Test-ProxyState.ps1` 在预期断开的阶段会把这类结果标为 `inconclusive`，退出码为 2。详情见[断线演练说明](../WINDOWS-KILL-SWITCH.md)。

---

### 4.2 网页登录与桌面故障如何分别排查

先判断是哪一步出了问题。桌面端图形报错、虚拟机网络中断和网页提示可能出现在相近的时间，单凭先后顺序无法认定它们有因果关系。需要进一步核实时，把带时间戳的原始记录保存在本机，分享时只写故障类别和相对顺序。

| 实际卡住的步骤 | 应保留的观察和下一步 |
| --- | --- |
| 验证框空白或加载失败 | 在本机记录浏览器版本、错误码和网络状态，核对页面所需资源能否正常加载。 |
| 手动操作后反复回到验证框 | 确认浏览器受支持，检查扩展、脚本加载和连接是否稳定。 |
| 验证完成，回到 Claude 后出现站点提示 | 区分登录验证、服务可用性与账号限制。需要确认账号状态时，向官方支持提供相关提示。 |

公开反馈可写客户端版本、脱敏提示和相对时间。完整 Ray ID 留给站点支持，登录链接与验证码留在自己的设备上。错误码与验证循环的释义见 [Cloudflare 错误码说明](https://developers.cloudflare.com/turnstile/troubleshooting/client-side-errors/error-codes/) 和 [Cloudflare 验证循环排查](https://developers.cloudflare.com/cloudflare-challenges/troubleshooting/challenge-solve-issues/)。

---

## 五、既有工具的用途和使用限制

| 要核对的问题 | 工具包对应脚本 / 配置 | 必须提前了解的副作用与取舍 |
| :--- | :--- | :--- |
| 不同目标的路由与 IPv6 连通性 | `build_routing.py`、`routing-claude-ecosystem.json`、`routing-claude-global.json`、`claude-doh-domains.txt` | **外溢与 HTTP/3 取舍**：分流模式下把 `cdnjs`、`jsdelivr`、`sentry.io`、`stripe.com`、`segment.com`、`recaptcha.net` 等公共域名置顶走代理，会让用到它们的其他网站资源也走代理；此外**分流预设与全局预设均在顶部屏蔽所有经过代理客户端的 `udp/443`（HTTP/3）**，应用能否回退至 TCP/443 需要另测。 |
| 断开隧道后连接是否仍可用、出站规则是否生效 | `Manage-WindowsKillSwitch.ps1`、`build_kill_switch.py`（显式物理网卡 Block 优先级高于 Allow；IPv6 拆分为 `::/1` + `8000::/1` 兼容 Win11；支持 `Suspend`/`Resume`） | **仅支持固定 IPv4 上游 & DHCP 例外必需**：节点换 IP 或共用 CDN 会把代理自身挡掉；网卡启用 DHCP 时必须指定 `-DhcpServer`；卸载时若同组或同前缀仍有外来/被改写规则，返回 `removed-other-rules-remain`（退出码 2）提示人工清理；新增网卡或换上游须先 `Remove` 再 `Install`。 |
| 分流模式下程序直查路由器 53 端口旁路 DNS | `Manage-WindowsLanDnsGuard.ps1`、`build_lan_dns_guard.py`（支持 `Suspend`/`Resume`、`-StartSuspended`、`-RequireActiveTunnel`） | **离线解析影响**：单独静态安装后一旦关闭代理或 TUN，系统 DNS 指向家用路由器或公司 `10.x` 内网 DNS 的网络会全部解析失败；请配合 `Watch-WindowsTunnelGuard.ps1` 或在停代理前运行 `-Action Suspend` / `-Action Remove`。 |
| 任意 Wi-Fi 切换自锁、Captive Portal 死锁与 `WLAN AutoConfig 4003` 重置 | `Watch-WindowsTunnelGuard.ps1`、`Inspect-WindowsFirewall.ps1`（`WLAN 4003` 与 `NcsiActiveProbing` 只读诊断） | **守护退避与探测端点说明**：切换网络或唤醒时应分别确认守护状态和实际连通性，尚未在真实切换场景验证；启用 `-PortalPreset global\|cn` 时会向对应公共 204 端点发起不含凭据的轻量 HTTP 探测；请勿通过设置 `EnableActiveProbing=0` 来躲避 4003。 |
| 宿主机时区/语言、CLI 防外联漏配与防火墙审计 | `audit_client_boundary.py`、`Inspect-WindowsFirewall.ps1`、`Inspect-WindowsProxy.ps1` | 默认全部只读并自动脱敏个人路径与网卡名；仅反映检查时刻的本机状态，不能替代受控断线演练。 |
| 报告范围与本地 MCP 权限 | `environment_report.py`（合并 `audit_client_boundary.py` + 三态摘要 + `--html-out` 离线可打印报告） | 离线报告将外部出口信誉、运行态 GPU/TPM 与平台政策固定标为 `unknown`，**不代表自动通过**；MCP 盘点输出数量，不输出命令和密钥，需人工核对具体桥接用途；体检单不含用户名路径，但带着宿主机时区、UTC 偏移和区域语言。 |
| Android 规则拼写错漏、后台杀进程与原生边界 | `mobile/android-v2rayng-claude-routing.json`、`mobile/validate_android_v2rayng.py`、`mobile/README.md` | 静态校验脚本不包含 Xray 核心，只做规则结构检查，不逐条比对 13 条规则，改过的文件也可能通过；导入后务必重启 VPN 服务并在真机核对「始终开启 VPN」与电池白名单。 |
| 客户端配置与本地数据损坏、误删或明文密钥外泄 | `config_snapshot.py`、`claude_local_data.py` | 两者生成的快照均为未加密明文，拒绝网络盘、符号链接与 Windows `OneDrive` 环境变量下的同步目录，Windows 自动设置私有 NTFS ACL。明文密钥检查只有 `claude_local_data.py` 有（仅查配置文件，不扫会话记录；可用 `--exclude-sessions` 排除 `projects/` 与 `history.jsonl` 对话历史）；`config_snapshot.py` 含明文订阅和口令。仍应保存在启用了磁盘加密的本机私人目录中。 |

---

## 六、公开参考资料索引（无原文镜像）

以下公开仓库与文档供查阅背景。第三方对其他版本的观察不能替代本机实测。仓库不附第三方原文、个人记录或原始实验数据。

- **客户端遥测与边界研究**：
  - `B1anYu/claude-telemetry-audit` — https://github.com/B1anYu/claude-telemetry-audit
  - `benbaobaoshigemi/ImNotDragon` — https://github.com/benbaobaoshigemi/ImNotDragon
  - `aaddrick/claude-desktop-debian`（`DeviceRegistry` 分析）— https://github.com/aaddrick/claude-desktop-debian
  - `ttfake92-lab/skills`（本地状态边界研究）— https://github.com/ttfake92-lab/skills
- **CLI 协议行为与历史机制研究**：
  - `BYK/loreai`（`cch` 归因头分析）— https://github.com/BYK/loreai
  - `pwguler/pengepul`（请求头与版本审计）— https://github.com/pwguler/pengepul
  - `6Kmfi6HP/opencode2api`（协议版本行为记录）— https://github.com/6Kmfi6HP/opencode2api
  - `itwanger/toBeBetterJavaer`（历史格式隐写分析）— https://github.com/itwanger/toBeBetterJavaer
  - `wquguru/one-exit`（外围域名清单参考）— https://github.com/wquguru/one-exit
- **平台官方文档与标准**：
  - Anthropic 支持地区政策 — https://www.anthropic.com/legal/supported-regions
  - Claude Code CLI 参考 — https://code.claude.com/docs/en/cli-reference
  - Android VPN 官方文档 — https://developer.android.com/develop/connectivity/vpn
  - Chrome 本地网络访问安全指南 — https://developer.chrome.com/docs/modern-web-guidance/guides/security/local-network-access
  - Proton 邮件追踪保护说明 — https://proton.me/support/email-tracker-protection

# 详细使用说明

[回到首页](../README.md)。这里是各项功能的完整步骤、命令和限制。断网时请先看[恢复说明](../RECOVERY.md)。

## 版本与升级

[最新正式版](https://github.com/rumpelpalmour757-lgtm/claude-haven/releases/latest) · [版本变化](../CHANGELOG.md) · [下载主分支源码](https://github.com/rumpelpalmour757-lgtm/claude-haven/archive/refs/heads/main.zip)

[正式发布记录](https://github.com/rumpelpalmour757-lgtm/claude-haven/releases)与主分支可能不同步。核对发布包时，确认页面路径以 `/releases/tag/` 加版本号结尾，并查看程序窗口中的版本。桌面版请选择对应系统和芯片的安装包，保留原包以便卸载。

升级时请解压到新目录，保留旧目录里的个人配置和历史报告。不要把旧版脚本和新文件混在一起。Windows 自动化若调用 `Test-ProxyState.ps1`，请先看[断线结果与退出码变化](../WINDOWS-KILL-SWITCH.md#断线结果与退出码变化)。在预期断开的阶段，未观察到连接的失败或超时现在返回 2，表示需要复核。

### 桌面版安装与卸载

桌面版和脚本版二选一。桌面版自带运行环境，下载入口在[首页](../README.md#下载安装)。`Start-*` 这些脚本入口在安装压缩包的 Toolkit 文件夹里，需要另装 Python 3.10 或更高版本。

**安装**　完整解压并保留原包。Windows 双击「安装.exe」，Mac 双击「Install.command」，按系统提示授权。日常从开始菜单或「应用程序」打开。Windows 版没有发布者签名，Mac 版使用临时签名且未经 Apple 公证，系统可能阻止安装。请勿关闭安全检查。

**装好以后**　后台会随电脑启动，等到有网络再检查路由和台北时区。无需登录，也不会自己弹窗。可在应用内查看「开机守护」。普通模式只读，不接管流量，不会替你购买线路、启动第三方代理或改变现有国内分流。

**卸载或更新**　先关闭应用，再双击原包里的「卸载.exe」或「Uninstall.command」。开过专用账户保护的，先注销那个账户，见[怎么撤掉](INSTALL.md#装过旧版的专用账户保护)。

### 网页打不开时（Windows 11 · v2rayN）

先把工具包完整解压到新目录，暂停敏感业务，再按顺序做：

1. 双击 [Start-Record.cmd](../Start-Record.cmd) 记录故障。网页卡住时回到窗口按一次回车。
2. 打开 v2rayN 主窗口，不要只留在托盘。
3. 双击 [Start-Recovery.cmd](../Start-Recovery.cmd)，输入 `1` 重启服务并复查。连接会短暂中断。

只想看状态就输入 `4`，不会改动任何设置。平时能用、偶尔掉线，可在网络正常时输入 `2`，开启两小时自动恢复。详见[使用说明](../RECOVERY.md)。

### 用窗口体检

先完整解压工具包。电脑需要 Python 3.10 或更高版本和 Tk 图形组件。Windows 双击 [Start-Check.cmd](../Start-Check.cmd)，macOS 和 Linux 在解压目录运行 `python3 -B desktop_check.py`。没有 Tk 时可用下方命令行。

1. 点「一键离线体检」。工具只读本机设置，不改网络或防火墙。顶部三态汇总卡片（已通过 / 存在缺口 / 待核实）和筛选条可直接定位缺口项，选中任意行可在下方看对应排查建议。窗口不会自动保存原始报告。
2. 看「结论」旁的「依据」。例如，IPv6 从未尝试连接时显示「未实测」，发起连接后超时显示「实测超时」。两种情况都归为「待核实」。
3. 点「导出多端路由…」可将 35 项生态规则一键预览、复制或另存为 **v2rayN**、**v2rayNG**、**Clash / Mihomo（YAML）** 或 **Sing-box（1.11+ JSON）**；点「恢复与验收… → 账号导出复盘」可离线脱敏核查官方账号导出包；底栏可一键打开随包离线工作台。
4. 点「导出脱敏结论」，选一个新的 HTML 文件名。**对外只发分享版**，默认名为 `privacy-summary.html`。桌面窗口不会覆盖同名文件。

「连续采样 30 秒」会在确认后联网，测试站点能看到来源 IP。等窗口提示后再手动切换 Wi-Fi，确保换网前有可用的连接记录。点「停止」后，当前检查可能还需片刻才能返回。手机上的网页工作台只提供说明和命令，不能直接读取你的设备。

### 主账户要保持联网时

**不要直接安装按网卡生效的断网规则。** 这类规则可能连带影响同机的主账户。先点「恢复与验收」里的「客户端检查」，核对多个程序、DNS 和 Windows 网卡规则的线索。检查结果只在本机显示，原有脱敏分享版保持不变。

| 需要做的事 | 从哪里开始 |
| --- | --- |
| 复查客户端和主账户风险 | 运行 [client_review.py](../client_review.py)，不会启动或停止客户端 |
| 更新前对比两份规则 | 打开「规则对比」，或运行 [routing_review.py](../routing_review.py)，只显示变更数量、顺序和动作 |
| 断网、重启、唤醒或换网后复测 | 两个账户分别运行 [account_review.py](../account_review.py)。每次确认后才联网，需在同一账户保留本轮复测码 |
| 恢复配置 | 新的 v2rayN 快照自带「断网急救.txt」。仅 Windows 可在明确授权后替换原配置，替换或复核失败时尝试撤回 |

[查看离线急救、恢复范围与双账户操作指南](../RECOVERY.md)。普通模式只检查状态。日常账户里的手动保护入口默认不开启，只覆盖明确接入的客户端，见[断线保护和台北时区](PROTECTION.md)。

### 生成体检单和分享版

请先完整解压工具包，在 `environment_report.py` 所在目录打开终端，用 Python 3.10 或更高版本运行。也可先打开 [docs/index.html](index.html)，在「五端检查与报告」中选择系统和检查方式，复制对应命令。

**Windows · PowerShell**

```powershell
py -3 .\environment_report.py --html-out env-health.html --share-out privacy-summary.html --quiet
```

**macOS / Linux · 终端**

```bash
python3 environment_report.py --html-out env-health.html --share-out privacy-summary.html --quiet
```

默认离线。`env-health.html` 是个人体检单，含时间、时区、区域语言、详细状态和嵌入的原始 JSON。要分享，点「一键脱敏分享 · 只导出检查结论」，或直接发送 `privacy-summary.html`。桌面窗口、个人报告中的按钮和命令行共用一份固定清单。分享版只列 16 个检查名称、三种状态、固定的依据标签和合计数，不含原始字段、账户、备注、网络标识、时间或设备资料。请勿把打印的完整体检单当成分享版。

只想生成结论时，保留 `--share-out privacy-summary.html` 即可。此选项也会关闭终端的原始 JSON 输出。要离线复核旧记录，可用 `python3 environment_report.py --from-json env-health.json --share-out privacy-summary.html`。Windows 上将 `python3` 换成 `py -3`。导入后，自用版和分享版都会标明“历史记录复核”。原始时间、版本和导入的附加字段只留在自用报告里。只有旧结论、缺少原始证据的项目会标为“待核实”。输入、个人报告和分享版应使用不同路径。

**个人报告请单独命名。** `--html-out` 和 `--json-out` 会拒绝写入 `privacy-summary.html`，也会拒绝覆盖能识别的已有分享版，包括改名的分享文件。请用 `--share-out` 生成分享版。

**本机遥测目录**　体检会单独统计用户配置目录下 `telemetry` 第一层的普通文件数和字节数。不会读正文或输出文件名。空目录、目录缺失与读不到会分开显示。遇到链接、子目录、条目超过 4,096 个或不支持的存储位置时，不给出部分数量。统计仅供自查，不计入工作文件总数，不改变备份范围，也不会进入分享版。文件大小不能用来判断上传量。

### 查连接是不是从代理出去（出口检查）

节点测着正常、网页却打不开时，先做这一步。打开体检窗口，点「出口检查…」，最多约 10 秒。命令行用 `py -3 .\exit_check.py`（macOS、Linux 用 `python3 exit_check.py`）。

| 结果 | 意思 | 怎么办 |
| --- | --- | --- |
| 连接从代理网卡出去，代理程序有回应 | 代理程序没卡住。没有测节点通不通 | 网页还打不开，就换个节点 |
| 代理网卡还在，但没有回应 | 代理程序卡住了，或者节点连不上 | 用断网急救选 1 重启，再不行换节点 |
| 没有走代理网卡 | 虚拟网卡没开或掉了，新连接会直连 | 在代理软件里打开虚拟网卡（TUN） |
| 直连被本机防火墙拦住了 | 连接没走代理网卡，试探的直连也出不去，多半是断网规则在拦 | 把代理软件的虚拟网卡（TUN）关掉再打开。要临时直连，先暂停断网规则 |
| IPv6 没走代理网卡 | 支持 IPv6 的网站能看到真实 IP | 让 TUN 接管 IPv6，或关掉网卡的 IPv6 |

它不联系任何网站，不改设置，也不显示或保存 IP。连接真的从代理网卡出去时，它才向电脑里已经设好的 DNS 服务器问一个随机的、不存在的域名，看有没有回应。没走代理网卡时，它会试着连一个没人使用的保留地址，看本机防火墙拦不拦，这一项只有 Windows 看得准。只代表检查的这一刻。代理软件里设成直连的网站仍会直连。

### 查浏览器的 WebRTC 有没有绕过代理

WebRTC 是网页语音、视频通话用的功能，有时会绕过代理，让网站看到你的真实 IP。

1. 双击解压目录里的 `leak-check.html`。常用几个浏览器，就在每个浏览器里各打开一次。
2. 想要确定的结论，先关掉代理，点「我已关掉代理，记下真实 IP」。不做这一步也能查。
3. 打开代理，点「开始检查」。大约 10 秒出结果。
4. 显示「WebRTC 露出了真实 IP」或「WebRTC 走了另一条路」时，按页面下方的办法处理，每种都写了撤回方法。

点按钮之前不联网。会联系哪些服务器、对方能看到什么，页面开头有写。结果只显示在浏览器里，不上传，也不进体检报告。它只查打开它的那个浏览器，不代表 Claude 桌面端和其他程序。

### 选择联网实测或手动演练

以下选项加在脚本名后面。`--live` 和 `--monitor` 运行后直接联网。`--drill` 在交互式终端等你确认后才联网。`disconnect` 和 `both` 还要先检查隧道，无法确认它已连接时会跳过测试。系统解析 `example.com`，每个可用地址族最多选一个公网地址，用 TCP 443 建立 TLS 连接并验证证书。不会发送 HTTP 请求、账号或浏览记录。解析器和测试站点可能分别看到域名与来源 IP。测试使用当前进程的系统网络路径，不加载浏览器代理配置。

| 选项 | 实际检查 | 判定范围 |
| --- | --- | --- |
| `--live` | 查询系统域名解析，分别尝试 IPv4 和 IPv6 连接 | 解析可能命中缓存。IPv6 可达只说明本次连接成功。无法证明 DNS 加密、应用流量路径或不存在泄漏 |
| `--monitor 30` | 连续采样约 30 秒，可选 10–300 秒整数。重复解析并测试 IPv4、IPv6，比较可读取的 Wi-Fi 记录 | 首个完整轮次用于 DNS 和 IPv6 单项判断。连续采样至少完成三轮，且每轮两种连接均成功、探测前后的隧道集合可以确认且保持一致才通过。两轮之间可能漏掉短暂变化 |
| `--drill wifi` | 按提示手动切换两个不同名称的 Wi-Fi，切换前后分别解析和测试 | 两次关联均稳定、网络确实变化且原可用的地址族恢复连通才通过。无法辨认网络、同名漫游或缺少对照时待核实。未连续监控切网瞬间 |
| `--drill disconnect` | 隧道连接时记录基线。手动断开隧道后，对相同地址测试两轮，再恢复隧道复测 | 只在识别到隧道状态变化、两种地址族前后均成功、断开时两轮均被本机明确拒绝时通过。仍可完成测试连接则提示缺口。仅有超时、断网、单栈或无法确认隧道状态时待核实 |
| `--drill both` | 先换网再演练断开 | 换网和断开分别记录开始时的连接状态。请按提示操作 |

想观察切换过程，可以运行 `python3 environment_report.py --monitor 30 --html-out env-health.html --share-out privacy-summary.html --quiet`。Windows 把 `python3` 换成 `py -3`。每轮开始至少相隔 3 秒，慢响应会延后下一轮。保持隧道连接，和断网演练分开运行。`--monitor` 不与 `--live`、`--drill` 或 `--from-json` 同用。

个人体检单可展开逐轮结果。最后一轮如果 IPv4 超时而 IPv6 还没开始，报告保留 IPv4 的超时记录，IPv6 标为未实测。域名解析超时和连接超时分开显示。分享版只显示固定结论和依据。超时不能证明防火墙成功拦截。按 Ctrl+C 停止命令行采样时，已完成的轮次仍可写入指定的个人报告，采样项标为待核实，退出码为 130。已发起的系统调用可能稍后才返回。

**开始演练前**，暂停敏感业务，确保可以在本机恢复连接。请勿通过远程会话断开隧道。若保护失效，测试连接也可能直接出网。工具不会修改防火墙、主动断线或自动切换网络。按回车确认当前步骤，输入 `q` 可跳过。无论是否中止，均请在恢复业务前确认隧道已重新连接。

Wi-Fi 只在本次进程内比较网络名称，不扫描周边网络，不把名称、地址或比较标识写入实测记录。隧道通过本机接口状态识别，多个隧道或未识别的驱动可能影响判断。实测不代表所有程序、目标或所有时间段。

**“待核实”是什么意思？** 工具分别列出配置记录和联网实测。配置来源不完整、项目设置是否生效不明、计数矛盾或未做演练时，相关项目显示“待核实”。例如，写入退出遥测的开关，无法证明客户端运行时采用了它。历史记录中单独的断网保护标记也不能证明保护生效。

### 五端隐私复核（2026-12-13）

解压工具包后，双击 [docs/index.html](index.html)，打开「五端检查与报告」。可以分别核对苹果手机和平板、Mac、Android、Windows、网页和命令行工具（CLI）。[五端隐私检查与外联记录（公开脱敏版）](CLIENT-BOUNDARY-AND-LEAK-REPORT.md)把商店披露、安装包声明和历史联网实测分开列出。

- **内容日志**　体检单会单独检查终端环境和用户设置中的 7 个 `OTEL_LOG_*` 选项。`cliContentLogging` 只记录状态和已知键名，不读取日志正文，不输出日志路径。`OTEL_LOG_SYSTEM_PROMPTS` 只在静态样本中发现，实际作用待核实。项目里出现的键名单列，不能据此推断程序实际记录了什么。可对照官方[环境变量](https://code.claude.com/docs/en/env-vars)、[设置范围](https://code.claude.com/docs/en/settings-reference)和[监控说明](https://code.claude.com/docs/en/monitoring-usage)。
- **域名对照**　运行 `python3 build_routing.py audit-domains`（Windows 可用 `py -3` 替换 `python3`）。24 个样本中有 5 个直接匹配内置清单，4 个由上级域名覆盖，15 个未列入。这些主机名是服务商通用地址，不代表个人访问记录。未列入不代表发生了访问或泄漏。也可以加 `--domains-file claude-doh-domains.txt` 指定本地 UTF-8 文本，每行一条 `domain:` 或 `keyword:` 规则，最大 1 MiB。检查过程不联网、不写入配置。

### 按平台选择入口

| 我想做什么 | 从这里开始 |
| --- | --- |
| 在电脑上一键检查并导出脱敏报告 | 按[窗口体检说明](#用窗口体检)启动桌面程序。 |
| 在浏览器预览配置、填写自检清单 | 解压后打开 [离线工作台](index.html)，填好的清单可导出为 Markdown 或 JSON。 |
| 在 Windows 核对 DNS、防火墙或断网行为 | 先读 [防火墙预览、已知问题和回退步骤](../WINDOWS-KILL-SWITCH.md)。安装规则可能中断家用或公司内网的 DNS 解析。 |
| 在 macOS / Linux 复核体检结果 | 对照 [跨平台隐私检查清单](../PRIVACY-CHECKLIST.md) 核查路由和 DNS。 |
| 在 Android 或 iPhone / iPad 上核对配置 | [移动端指南](../mobile/README.md) 分别说明 v2rayNG 和 Shadowrocket 的配置、备份及验证范围。 |
| 备份或恢复本地配置 | 按[配置快照操作说明](#5-配置目录与-claude-本地数据私有快照)分别备份代理客户端配置和 Claude 本地数据。两类快照均为未加密明文：代理配置含订阅地址和口令，Claude 备份默认含对话记录（可用 `--exclude-sessions` 排除）。 |

### Windows 常用命令（默认先只读）

**以下按网卡生效的规则会影响使用该网卡的其他账户。** 修改防火墙前请先读[使用限制与回退说明](../WINDOWS-KILL-SWITCH.md)。脚本未做代码签名。先预览或评估规则，保留恢复步骤，避免在受管设备上擅自更改配置。

#### 1. 只读体检与客户端边界核查

```powershell
py -3 .\environment_report.py --html-out .\env-health.html
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Inspect-WindowsProxy.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Inspect-WindowsFirewall.ps1
py -3 .\audit_client_boundary.py
```

`environment_report.py` 会调用 `audit_client_boundary.py`，在可离线阅读和打印的 HTML 体检单中标出「已通过」「存在缺口」「待核实」。报告会遮盖个人用户名、自定义网卡名和本地 MCP 命令。除了内容日志，还会核对 5 个后台请求开关和本地 MCP 桥接数量。桌面窗口和默认命令不会检查项目目录。未指定项目且未发现已知桥接时，MCP 项标为「待核实」。要查具体项目，请在命令行加 `--project-dir <项目目录>`，工具会检查项目里的 `.mcp.json`、`.claude/settings.json` 和 `.claude/settings.local.json`。读取失败时标为待核实。离线体检无法确认运行中的 CLI 是否信任该项目，或管理员策略是否生效。

桌面端的体检结果只反映本机是否留下了客户端相关文件。要看 Windows 已启用的出站放行规则，运行 [Inspect-WindowsFirewall.ps1](../Inspect-WindowsFirewall.ps1)。`MsixClaudeOutboundAllowCount` 用规则名和分组提供线索。`OutboundAllowProgramChecks` 按程序文件名分别统计 `ClaudeExe` 和 `CoworkSvcExe`。如果结果为空，或 `Unavailable` 大于零，就有规则没读全。匹配文件名无法证明安装来源和实际流量。

即使 Windows 所有网卡都登记了加密 DNS 自动升级，实际是否加密仍标为「待核实」。工具会检查隧道网卡、虚拟网卡、未连接的网卡和 IPv6 占位解析器，按「地址族 #接口编号」列出登记不完整的项目，可用 `Get-DnsClientServerAddress` 对照。只有路由表时也无法确认流量实际经过哪条链路。Windows 上出现 IPv6 默认路由，单凭这一点无法判定泄漏。

> **远程控制要单独确认。** 只设置 `DISABLE_TELEMETRY` 或 `DO_NOT_TRACK` 后，远程控制仍可能可用，取决于客户端版本和组织的受信任设备要求。`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` 还会影响自动更新等功能。请按[官方说明](https://code.claude.com/docs/en/remote-control)核对，账号的模型训练偏好另见 [PRIVACY-CHECKLIST.md](../PRIVACY-CHECKLIST.md)。

> 对外只分享 `privacy-summary.html`。完整报告会保留时区、区域语言和原始记录，导入的 JSON 也可能包含私有字段。源码和分发 ZIP 都包含 `.gitignore`，默认忽略根目录下的 `.html`、`env-health*.html`、`env-health*.json`、`evidence/`、`*.wfw` 和 `*.jsonl`；把工具包放进你自己的 Git 仓库时，也请别把这些本机输出提交上去。

#### 2. 跨端路由规则生成与静态校验

```powershell
py -3 .\build_routing.py validate .\routing-template.json
py -3 .\build_routing.py validate .\routing-claude-ecosystem.json --claude-ecosystem
py -3 .\build_routing.py validate .\routing-claude-global.json --global-proxy --claude-ecosystem
py -3 .\build_routing.py print-doh-domains
# 一键导出多客户端格式（v2rayn / v2rayng / clash / singbox）：
py -3 .\build_routing.py export-client --format clash --output .\clash-claude-split.yaml
py -3 .\build_routing.py export-client --format singbox --output .\singbox-claude-split.json
py -3 .\build_routing.py export-client --format v2rayng --output .\v2rayng-claude-split.json
```

- sing-box 在各预设中内置 `lan`、`local`、`localhost`、`home.arpa` 及其子域的直连规则，不依赖额外的私有域名库。阻断规则和 Claude 专用代理规则仍优先。
- **sing-box 分流导出需要规则集文件**：启动前把 [geosite-cn.srs](https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs) 和 [geoip-cn.srs](https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs) 放进 sing-box 的工作目录（可用 `-D <目录>` 指定），「外网优先」预设另需 [geosite-geolocation-!cn.srs](https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs)。缺文件时 sing-box 会启动失败，不会自动下载。全局预设不需要这些文件。导出内容只有 `route` 部分，要并入你自己的配置，并备好名为 `proxy` 和 `direct` 的出站。
- 启用严格断网开关或要求最高出口一致性时，建议使用 [routing-claude-global.json](../routing-claude-global.json)，将 `domainStrategy` 设为 `AsIs` 并把 [claude-doh-domains.txt](../claude-doh-domains.txt) 绑定到远端加密 DNS。其他域名策略没有测过：选了遇到 IP 规则就先解析域名的策略（如 `IPOnDemand`）时，解析到两个 Anthropic IPv6 前缀的主机名可能在 IPv6 阻断那一条就被拦下，表现为打不开。
- 保留国内直连分流时，建议使用 [routing-claude-ecosystem.json](../routing-claude-ecosystem.json)（35 项生态条目、IPv4 网段与 IPv6/QUIC 兜底均排在 `geosite:cn` 之前）。
- **路由预设的共享副作用**：35 项生态条目里包含 `cdnjs.cloudflare.com`、`cdn.jsdelivr.net`、`recaptcha.net`、`stripe.com`、`sentry.io`、`segment.com`、`hcaptcha.com` 等大量网站共用的公共资源，分流模式下其他网站访问它们时也会走代理；此外**分流预设（`routing-claude-ecosystem.json`）与全局预设（`routing-claude-global.json`）均在顶部屏蔽经过客户端的所有应用 `udp/443`（HTTP/3）**，强制回退 TCP/443。
- 使用 [refresh_allowlists.py](../refresh_allowlists.py) 拉取上游国内直连预览时，不带锁定参数默认拉取上游可变的 `release` 分支；建议加上 `--require-pinned` 并显式指定已审阅的 `--commit <40位SHA>` 或两侧 `--expected-*-sha256`（加了 `--require-pinned` 后未给锁定参数会直接拒绝联网）。需要沿用生态预设时加 `--claude-ecosystem`；新目录默认生成六条通用规则，使用过生态预览的目录再次刷新时须明确选择 `--claude-ecosystem` 或 `--generic`。`--output-directory` 必须给，请指向仓库外面的本机目录：预览写进跑自动同步的那份克隆，会成为未跟踪的文件，下一次自动同步会因为工作区不干净停下。

  ```powershell
  py -3 .\refresh_allowlists.py --require-pinned --claude-ecosystem --output-directory "<仓库外的本机目录>" --commit <40位SHA> --expected-direct-sha256 <64位十六进制> --expected-cidr-sha256 <64位十六进制>
  ```

#### 3. 物理网卡防路由器 DNS 旁路与任意 Wi-Fi 自适应守护（保留分流时推荐）

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsLanDnsGuard.ps1 -Action Preview -IncludeAllPhysicalAdapters
# 管理员 PowerShell 安装（安装前导出 .wfw 防火墙备份，SHA-256 记进日志）；
# 配合 Watch-WindowsTunnelGuard.ps1 使用时建议附加 -StartSuspended 仅在 TUN 就绪后武装：
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsLanDnsGuard.ps1 -Action Install -IncludeAllPhysicalAdapters -StartSuspended
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsLanDnsGuard.ps1 -Action Status -IncludeAllPhysicalAdapters

# 任意 Wi-Fi / 认证页自适应联动守护（切网 15 秒宽限期；正常退出挂起 DNS 规则，末次观测不明则保留；不关 NCSI）：
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Watch-WindowsTunnelGuard.ps1 -Action Evaluate
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Watch-WindowsTunnelGuard.ps1 -Action Watch -PortalPreset global
```

临时挂起（保留规则不删除）或永久卸载单独执行，不要和安装命令一起粘贴：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsLanDnsGuard.ps1 -Action Suspend
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsLanDnsGuard.ps1 -Action Resume -RequireActiveTunnel
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsLanDnsGuard.ps1 -Action Remove
```

> **明确副作用**：静态启用后只要关闭代理客户端或 TUN，系统 DNS 指向路由器（家用网络默认配置）的请求会全部解析失败，公司内网 `10.x` 等私网 DNS 也会被封，且切换 Wi-Fi 时可能触发 `WLAN AutoConfig 4003` 重置。**请不要关闭 Windows `EnableActiveProbing`**，改用 `-Action Suspend`/`Resume` 或 [Watch-WindowsTunnelGuard.ps1](../Watch-WindowsTunnelGuard.ps1) 自动随隧道和认证页状态挂起与恢复；`.wfw` 备份放在哪里、怎样导回、脚本跑不起来时的手工撤销，详见 [WINDOWS-KILL-SWITCH.md](../WINDOWS-KILL-SWITCH.md)。

#### 4. 严格断网开关与真实 TUN 连通校验

完整步骤见 [WINDOWS-KILL-SWITCH.md](../WINDOWS-KILL-SWITCH.md)（断网开关只接受字面固定 IPv4 上游，节点换 IP 或使用共享 CDN 会把代理自己也挡掉；使用 DHCP 网卡时**必须**传入 `-DhcpServer`，安装前先 `Preview`；那一节的命令要先在窗口里执行 `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force`，不加 `-Force` 时 Windows PowerShell 5.1 会先问是否更改、默认答“否”；工具目录须避免给普通共享用户组写入或变更权限；`v0.4.4` 已支持 `-Action Suspend`/`Resume`、`-RequireActiveTunnel` 及日志目录失败时的强制解锁，`v0.4.3` 已修复 `C:\Program Files` 只读执行权限误判、Windows 11 `::/0` 安装报错与卸载残留规则静默提示，详见该文档末尾的「已知问题与版本修复记录」）。需要观察 TUN 开着时能不能连通时，用普通用户执行：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-ProxyState.ps1 -Stage normal -AsJson
```

它只向一个网址发一次 HTTPS `HEAD` 请求，看连没连上，不报告出口 IP；默认探测地址是 `https://example.com/`，会真的向这个站点发请求，可以用 `-ProbeUrl` 换成自己的站点。未检测到活动 TUN 隧道路由时，`-Stage normal` 会默认拒绝发包，防止误用真实 IP 直连测试站点；TUN 只接管 IPv4 时请加 `-AddressFamily ipv4`。`tun-down`、`client-down` 等断线阶段怎么做、结果怎么读，见 [WINDOWS-KILL-SWITCH.md](../WINDOWS-KILL-SWITCH.md) 的「断线演练」一节。

新版脚本在预期断开时遇到连接失败或超时，且未观察到 TCP 连接，会返回 `inconclusive`（待核实），退出码从 0 改为 2。自动化脚本请同时读取 `Verdict`。观察到意外连通也会返回 2。

#### 5. 配置目录与 Claude 本地数据私有快照

两个脚本生成的快照都是**不加密的明文目录**，分工不同：`config_snapshot.py` 备份 v2rayN 的配置目录，**不做明文密钥检查**，里面有订阅地址和节点口令；`claude_local_data.py` 备份 Claude Code 本地数据，只对配置文件做启发式明文密钥检查，**默认包含 `projects/` 和 `history.jsonl` 对话历史且不对会话正文扫密钥**（只想备份配置与记忆、不带对话记录时加 `--exclude-sessions`）。两者都只写本机磁盘、拒绝符号链接，Windows 上拒绝 `OneDrive` 环境变量下的同步目录并给快照设当前账户私有的 NTFS 权限。存放快照的目录要事先建好，只有你自己能访问，最好放在已启用磁盘加密的本机盘上（脚本不检查磁盘是否加密）。

```powershell
# 代理客户端配置快照：不加 --backup-root 时放在 ~/clash-guard-backup（即 %USERPROFILE%\clash-guard-backup）
py -3 .\config_snapshot.py backup --config-dir "C:\实际路径\guiConfigs" --backup-root "<只有自己能访问的本机目录>"
py -3 .\config_snapshot.py verify "<生成的快照目录>"
# 恢复到一个新目录（不动原配置）：
py -3 .\config_snapshot.py recover "<快照目录>" --destination "<已存在的本机目录>"
# 原位还原：默认只预览、不改文件；加 --apply --client-stopped 才替换，且只支持 Windows
py -3 .\config_snapshot.py restore "<快照目录>" --config-dir "C:\实际路径\guiConfigs"
py -3 .\config_snapshot.py restore "<快照目录>" --config-dir "C:\实际路径\guiConfigs" --apply --client-stopped
```

- 原电脑打不开时，可以把快照拿到另一台电脑上提取，Windows 的快照也能在 Mac 或 Linux 上提取。请用新版工具包里的脚本运行 `verify` 和 `recover`，旧快照自带的脚本不支持。
- `restore --apply` 先确认 v2rayN 和代理核心都已退出，替换下来的旧配置留在命令打印的 `Prior config retained at:` 路径里。其他平台用 `recover` 恢复到新目录，在客户端关闭时自己替换数据目录。

```powershell
# Claude Code 本地数据：盘点、备份、校验、恢复到新目录
py -3 .\claude_local_data.py audit
py -3 .\claude_local_data.py backup --destination "C:\Users\<USER>\claude-backups"
# 只备份配置、记忆与插件元数据，排除 projects/ 与 history.jsonl 对话记录：
py -3 .\claude_local_data.py backup --exclude-sessions --destination "C:\Users\<USER>\claude-backups"
py -3 .\claude_local_data.py verify "<生成的快照目录>"
py -3 .\claude_local_data.py recover "<快照目录>" --destination "<已存在的本机目录>"
```

- 备份排除 `~/.claude.json`。默认的 `claude mcp add`（local 作用域）和 user 作用域的 MCP 配置保存在这个用户文件中。迁移时单独记录服务器名称、作用域和所需环境变量，在新设备上重新添加。项目作用域的配置保存在 `.mcp.json`，备份时可用 `--project-dir` 选取对应项目。详见 [MCP 作用域说明](https://code.claude.com/docs/en/mcp#mcp-installation-scopes)。
- `--destination` 指向的目录要事先建好，而且只有你自己能访问；不存在时报 `The destination directory does not exist.`。`recover` 恢复到一个新目录，可以直接选放快照的那个目录，但不能选快照里面。
- Windows 默认不支持超过 260 个字符的路径。Claude Code 按项目路径给会话目录起名，名字本来就长，再放进快照目录后可能超长，这时备份或恢复会停下并提示路径过长（快照在发布前按最终路径的长度校验过，不会出现“备份报成功、事后打不开”）。把 `--destination` 选在短一点的位置（如 `D:\cb`），或者开启长路径支持：python.org 安装程序最后一页的 “Disable path length limit”，或把注册表里的 `LongPathsEnabled` 设为 1。
- 备份前对 `settings.json`、`settings.local.json`、`.mcp.json` 做启发式的明文密钥检查（键名、常见密钥形状、URL 里的口令、命令行参数里的密钥）；这些文件不是严格 JSON（带注释、尾逗号）时按“无法确认”拒绝。藏在 URL 路径里的令牌、写成 JSON 数字的值、`-p` 这类短参数后面的值、hook 或 statusLine 命令里用空格隔开的 `--api-key 值`、`--token 值`（值是常见密钥形状的照样能查出；`.mcp.json` 参数列表里分成两项的 `--api-key`、`值`，以及命令里的 `--token=值` 也能查出）、命令里加了引号的赋值（如 `export API_TOKEN="…"`、PowerShell 的 `$env:API_TOKEN="…"`；值是 `sk-ant-`、`ghp_` 这类常见密钥形状的除外）查不出来。下面这些不算明文密钥：权限规则里的命令名（如 `Bash(gh auth token:*)`）、`--key` 后面的文件路径、对环境变量的引用（`${变量}`、`$变量`，PowerShell 的 `$env:变量`，cmd 的 `%变量%`）、grep 或 rg 的匹配模式（`'token=|password='`、`'token=\w+'`；只看第一个字符：命令里以 `|`、`\`、`(`、`[` 开头的值一律当成匹配模式放过，真密钥以这几个字符开头时也会漏掉）、`echo 'Password: not stored here'` 这类冒号后面是几个词的提示文字（`Authorization`、`Cookie`、`X-Api-Key` 等认证请求头，以及 `-H`、`--header` 后面的请求头除外，写成一项、不带空格的 `--header=名字: 值`、`-H=名字: 值` 也算）、`--token-limit=200000`、`TOKEN_LIMIT`、`COOKIE_DOMAIN` 这类以 limit、max、count、size、length、domain 等结尾的名字。hook 或 statusLine 命令里出现“名字=一个词”“名字: 一个词”时仍可能误报：看报错列出的键路径，确认不是密钥后加 `--allow-inline-secrets`。会话记录（`history.jsonl`、`projects/`）默认一并明文复制且不扫描密钥；不希望快照携带对话历史时，在 `audit` 或 `backup` 加 `--exclude-sessions`（清单里会记 `sessions_excluded: true`）。加 `--allow-inline-secrets` 会照样备份，并列出放过了哪些文件和键名。
- 按文件名排除的东西不进备份：`.env*`、`*.key`、`*.pem` 这类密钥文件、`auth.json`、`token.json`、`credentials.json` 等凭据文件和 `.git`。排除了几个，备份完成时会打印一行，并记进快照的 `manifest.json`。
- “只允许本机盘”实际查了什么：Linux 按 `/proc/mounts` 拒绝 NFS、SMB、9p、sshfs 等网络或共享文件系统；macOS 只拦 iCloud（`~/Library/Mobile Documents`）和 `~/Library/CloudStorage` 下的目录，不查 `/Volumes` 下的网络卷；Windows 拒绝网络驱动器，并拦截环境变量 `OneDrive`、`OneDriveConsumer`、`OneDriveCommercial` 指向的同步目录（Dropbox、坚果云等其他第三方同步盘目录不自动识别，仍须自行避开）。`claude_local_data.py audit` 只读元数据，在网络盘或同步目录上照常盘点，结果里注明 `network_or_synced_storage`；`backup` 直接拒绝。


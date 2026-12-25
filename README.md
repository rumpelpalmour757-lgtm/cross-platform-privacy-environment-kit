<p align="center">
  <img src="docs/images/logo.svg" alt="" width="76" height="76">
</p>

<h1 align="center">跨平台网络隐私与本机环境工具包</h1>

<p align="center">
  <b>只读体检、统一路由、Windows 防泄漏护盾、配置安全快照、干净原创实测报告与离线交互工作台——按需取用，不做黑箱。</b>
</p>

<p align="center">
  <a href="#这是什么"><b>这是什么</b></a>
  &nbsp;·&nbsp;
  <a href="#交互式展示与配置工作台ui"><b>交互工作台</b></a>
  &nbsp;·&nbsp;
  <a href="#快速开始"><b>快速开始</b></a>
  &nbsp;·&nbsp;
  <a href="#五端隐私检查与历史记录"><b>综合报告</b></a>
  &nbsp;·&nbsp;
  <a href="#验证到哪一步"><b>验证边界</b></a>
  &nbsp;·&nbsp;
  <a href="#包内目录与模块"><b>包内目录</b></a>
  &nbsp;·&nbsp;
  <a href="#许可与署名"><b>许可与署名</b></a>
</p>

<p align="center">
  <a href="https://github.com/rumpelpalmour757-lgtm/cross-platform-privacy-environment-kit/blob/main/CHANGELOG.md"><img alt="版本 v0.8.4" src="docs/images/home/badge-version.svg" width="95" height="26"></a>
  <a href="claude-doh-domains.txt"><img alt="生态置顶条目 34 项" src="docs/images/home/badge-domains.svg" width="113" height="26"></a>
  <a href="#验证到哪一步"><img alt="离线单元测试" src="docs/images/home/badge-tests.svg" width="106" height="26"></a>
  <img alt="需要 Python 3.10+" src="docs/images/home/badge-python.svg" width="106" height="26">
  <a href="LICENSE"><img alt="许可 MIT" src="docs/images/home/badge-license.svg" width="79" height="26"></a>
  <a href="https://github.com/rumpelpalmour757-lgtm/cross-platform-privacy-environment-kit/actions/workflows/tests.yml"><img alt="GitHub Actions 测试状态" src="https://github.com/rumpelpalmour757-lgtm/cross-platform-privacy-environment-kit/actions/workflows/tests.yml/badge.svg"></a>
</p>

<p align="center">
  <a href="https://rumpelpalmour757-lgtm.github.io/cross-platform-privacy-environment-kit/"><img alt="打开交互式工作台（GitHub Pages）" src="docs/images/home/cta-workbench.svg" width="151" height="38"></a>
  <a href="https://github.com/rumpelpalmour757-lgtm/cross-platform-privacy-environment-kit/releases/latest"><img alt="查看最新正式版" src="docs/images/home/cta-download.svg" width="171" height="38"></a>
  <a href="docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md"><img alt="干净版综合报告" src="docs/images/home/cta-report.svg" width="151" height="38"></a>
</p>

![跨平台网络隐私与本机环境工具包四层架构图：从只读边界与链路体检，到跨端 34 项生态条目置顶路由与加密 DNS，再到 Windows 物理网卡防 DNS 旁路与含 DHCP 保护的断网开关，以及本地私有权限配置快照与离线交互展示台](docs/images/architecture-cover.svg)

![开箱即用预览：桌面一键体检窗口三态汇总卡片、状态筛选条、单行排查建议，以及 34 项生态规则一键导出 v2rayN / v2rayNG / Clash·Mihomo / Sing-box 四端格式与账号导出复盘](docs/images/desktop-preview.svg)

**Claude 客户端隐私研究 · 公开脱敏版**　[在线阅读](docs/CLAUDE-PRIVACY-REVIEW.md) · [下载 PDF](docs/claude-privacy-review.pdf)

## 快速开始

**v0.8.4 · 修正账号导出包自查的时区误报、大文件中断和桌面端误判**；Windows 11 网页一直加载时，建议先用 [Start-Record.cmd](Start-Record.cmd) 记录故障，再展开 v2rayN 主窗口，暂停敏感业务。完整解压到新目录后双击 [Start-Recovery.cmd](Start-Recovery.cmd)，输入 `1` 请求重启服务并复查，或用 `4` 只读检查。重启会短暂中断连接。网络正常时可选 `2` 开启两小时自动恢复。详见[使用说明](RECOVERY.md)。[查看本版变化](CHANGELOG.md) · [下载主分支源码](https://github.com/rumpelpalmour757-lgtm/cross-platform-privacy-environment-kit/archive/refs/heads/main.zip)

[正式发布记录](https://github.com/rumpelpalmour757-lgtm/cross-platform-privacy-environment-kit/releases)与主分支可能不同步。核对 v0.8.4 发布包时，确认页面路径以 `/releases/tag/v0.8.4` 结尾，并查看程序窗口中的版本。若当前只有试用分支，请核对下载包内的版本和对应提交。

升级时请解压到新目录，保留旧目录里的个人配置和历史报告。不要把旧版脚本和新文件混在一起。Windows 自动化若调用 `Test-ProxyState.ps1`，请先看[断线结果与退出码变化](WINDOWS-KILL-SWITCH.md#断线结果与退出码变化)。在预期断开的阶段，未观察到连接的失败或超时现在返回 2，表示需要复核。

### 用窗口体检

先完整解压工具包。电脑需要 Python 3.10 或更高版本和 Tk 图形组件。Windows 双击 [Start-Check.cmd](Start-Check.cmd)，macOS 和 Linux 在解压目录运行 `python3 -B desktop_check.py`。没有 Tk 时可用下方命令行。

1. 点「一键离线体检」。工具只读本机设置，不改网络或防火墙。顶部三态汇总卡片（已通过 / 存在缺口 / 待核实）和筛选条可直接定位缺口项，选中任意行可在下方看对应排查建议。窗口不会自动保存原始报告。
2. 看「结论」旁的「依据」。例如，IPv6 从未尝试连接时显示「未实测」，发起连接后超时显示「实测超时」。两种情况都归为「待核实」。
3. 点「导出多端路由…」可将 34 项生态规则一键预览、复制或另存为 **v2rayN**、**v2rayNG**、**Clash / Mihomo（YAML）** 或 **Sing-box（1.11+ JSON）**；点「恢复与验收… → 账号导出复盘」可离线脱敏核查官方账号导出包；底栏可一键打开随包离线工作台。
4. 点「导出脱敏结论」，选一个新的 HTML 文件名。**对外只发分享版**，默认名为 `privacy-summary.html`。桌面窗口不会覆盖同名文件。

「连续采样 30 秒」会在确认后联网，测试站点能看到来源 IP。等窗口提示后再手动切换 Wi-Fi，确保换网前有可用的连接记录。点「停止」后，当前检查可能还需片刻才能返回。手机上的网页工作台只提供说明和命令，不能直接读取你的设备。

### 主账户要保持联网时

**不要直接安装按网卡生效的断网规则。** 这类规则可能连带影响同机的主账户。先点「恢复与验收」里的「客户端检查」，核对多个程序、DNS 和 Windows 网卡规则的线索。检查结果只在本机显示，原有脱敏分享版保持不变。

| 需要做的事 | 从哪里开始 |
| --- | --- |
| 复查客户端和主账户风险 | 运行 [client_review.py](client_review.py)，不会启动或停止客户端 |
| 更新前对比两份规则 | 打开「规则对比」，或运行 [routing_review.py](routing_review.py)，只显示变更数量、顺序和动作 |
| 断网、重启、唤醒或换网后复测 | 两个账户分别运行 [account_review.py](account_review.py)。每次确认后才联网，需在同一账户保留本轮复测码 |
| 恢复配置 | 新的 v2rayN 快照自带「断网急救.txt」。仅 Windows 可在明确授权后替换原配置，替换或复核失败时尝试撤回 |

[查看离线急救、恢复范围与双账户操作指南](RECOVERY.md)。这套工具不负责安装、切换或移除账户级网络限制。

### 生成体检单和分享版

请先完整解压工具包，在 `environment_report.py` 所在目录打开终端，用 Python 3.10 或更高版本运行。也可先打开 [docs/index.html](docs/index.html)，在「五端检查与报告」中选择系统和检查方式，复制对应命令。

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

解压工具包后，双击 [docs/index.html](docs/index.html)，打开「五端检查与报告」。可以分别核对苹果手机和平板、Mac、Android、Windows、网页和命令行工具（CLI）。[五端隐私检查与外联记录（公开脱敏版）](docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md)把商店披露、安装包声明和历史联网实测分开列出。

- **内容日志**　体检单会单独检查终端环境和用户设置中的 7 个 `OTEL_LOG_*` 选项。`cliContentLogging` 只记录状态和已知键名，不读取日志正文，不输出日志路径。`OTEL_LOG_SYSTEM_PROMPTS` 只在静态样本中发现，实际作用待核实。项目里出现的键名单列，不能据此推断程序实际记录了什么。可对照官方[环境变量](https://code.claude.com/docs/en/env-vars)、[设置范围](https://code.claude.com/docs/en/settings-reference)和[监控说明](https://code.claude.com/docs/en/monitoring-usage)。
- **域名对照**　运行 `python3 build_routing.py audit-domains`（Windows 可用 `py -3` 替换 `python3`）。24 个样本中有 5 个直接匹配内置清单，4 个由上级域名覆盖，15 个未列入。这些主机名是服务商通用地址，不代表个人访问记录。未列入不代表发生了访问或泄漏。也可以加 `--domains-file claude-doh-domains.txt` 指定本地 UTF-8 文本，每行一条 `domain:` 或 `keyword:` 规则，最大 1 MiB。检查过程不联网、不写入配置。

### 按平台选择入口

| 我想做什么 | 从这里开始 |
| --- | --- |
| 在电脑上一键检查并导出脱敏报告 | 按[窗口体检说明](#用窗口体检)启动桌面程序。 |
| 在浏览器预览配置、填写自检清单 | 解压后打开 [离线工作台](docs/index.html)，填好的清单可导出为 Markdown 或 JSON。 |
| 在 Windows 核对 DNS、防火墙或断网行为 | 先读 [防火墙预览、已知问题和回退步骤](WINDOWS-KILL-SWITCH.md)。安装规则可能中断家用或公司内网的 DNS 解析。 |
| 在 macOS / Linux 复核体检结果 | 对照 [跨平台隐私检查清单](PRIVACY-CHECKLIST.md) 核查路由和 DNS。 |
| 在 Android 或 iPhone / iPad 上核对配置 | [移动端指南](mobile/README.md) 分别说明 v2rayNG 和 Shadowrocket 的配置、备份及验证范围。 |
| 备份或恢复本地配置 | 按[配置快照操作说明](#5-配置目录与-claude-本地数据私有快照)分别备份代理客户端配置和 Claude 本地数据。两类快照均为未加密明文：代理配置含订阅地址和口令，Claude 备份默认含对话记录（可用 `--exclude-sessions` 排除）。 |

### Windows 常用命令（默认先只读）

**以下按网卡生效的规则会影响使用该网卡的其他账户。** 修改防火墙前请先读[使用限制与回退说明](WINDOWS-KILL-SWITCH.md)。脚本未做代码签名。先预览或评估规则，保留恢复步骤，避免在受管设备上擅自更改配置。

<details>
<summary>只读体检与结果判读</summary>

#### 1. 只读体检与客户端边界核查

```powershell
py -3 .\environment_report.py --html-out .\env-health.html
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Inspect-WindowsProxy.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Inspect-WindowsFirewall.ps1
py -3 .\audit_client_boundary.py
```

`environment_report.py` 会调用 `audit_client_boundary.py`，在可离线阅读和打印的 HTML 体检单中标出「已通过」「存在缺口」「待核实」。报告会遮盖个人用户名、自定义网卡名和本地 MCP 命令。除了内容日志，还会核对 5 个后台请求开关和本地 MCP 桥接数量。桌面窗口和默认命令不会检查项目目录。未指定项目且未发现已知桥接时，MCP 项标为「待核实」。要查具体项目，请在命令行加 `--project-dir <项目目录>`，工具会检查项目里的 `.mcp.json`、`.claude/settings.json` 和 `.claude/settings.local.json`。读取失败时标为待核实。离线体检无法确认运行中的 CLI 是否信任该项目，或管理员策略是否生效。

桌面端的体检结果只反映本机是否留下了客户端相关文件。要看 Windows 已启用的出站放行规则，运行 [Inspect-WindowsFirewall.ps1](Inspect-WindowsFirewall.ps1)。`MsixClaudeOutboundAllowCount` 用规则名和分组提供线索。`OutboundAllowProgramChecks` 按程序文件名分别统计 `ClaudeExe` 和 `CoworkSvcExe`。如果结果为空，或 `Unavailable` 大于零，就有规则没读全。匹配文件名无法证明安装来源和实际流量。

即使 Windows 所有网卡都登记了加密 DNS 自动升级，实际是否加密仍标为「待核实」。工具会检查隧道网卡、虚拟网卡、未连接的网卡和 IPv6 占位解析器，按「地址族 #接口编号」列出登记不完整的项目，可用 `Get-DnsClientServerAddress` 对照。只有路由表时也无法确认流量实际经过哪条链路。Windows 上出现 IPv6 默认路由，单凭这一点无法判定泄漏。

> **远程控制要单独确认。** 只设置 `DISABLE_TELEMETRY` 或 `DO_NOT_TRACK` 后，远程控制仍可能可用，取决于客户端版本和组织的受信任设备要求。`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` 还会影响自动更新等功能。请按[官方说明](https://code.claude.com/docs/en/remote-control)核对，账号的模型训练偏好另见 [PRIVACY-CHECKLIST.md](PRIVACY-CHECKLIST.md)。

> 对外只分享 `privacy-summary.html`。完整报告会保留时区、区域语言和原始记录，导入的 JSON 也可能包含私有字段。源码和分发 ZIP 都包含 `.gitignore`，默认忽略根目录下的 `.html`、`env-health*.html`、`env-health*.json`、`evidence/`、`*.wfw` 和 `*.jsonl`；把工具包放进你自己的 Git 仓库时，也请别把这些本机输出提交上去。

</details>

<details>
<summary>路由配置的生成与静态校验</summary>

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

- 启用严格断网开关或要求最高出口一致性时，建议使用 [routing-claude-global.json](routing-claude-global.json)，将 `domainStrategy` 设为 `AsIs` 并把 [claude-doh-domains.txt](claude-doh-domains.txt) 绑定到远端加密 DNS。其他域名策略没有测过：选了遇到 IP 规则就先解析域名的策略（如 `IPOnDemand`）时，解析到两个 Anthropic IPv6 前缀的主机名可能在 IPv6 阻断那一条就被拦下，表现为打不开。
- 保留国内直连分流时，建议使用 [routing-claude-ecosystem.json](routing-claude-ecosystem.json)（30 项生态条目、IPv4 网段与 IPv6/QUIC 兜底均排在 `geosite:cn` 之前）。
- **路由预设的共享副作用**：30 项生态条目里包含 `cdnjs.cloudflare.com`、`cdn.jsdelivr.net`、`recaptcha.net`、`stripe.com`、`sentry.io`、`segment.com`、`hcaptcha.com` 等大量网站共用的公共资源，分流模式下其他网站访问它们时也会走代理；此外**分流预设（`routing-claude-ecosystem.json`）与全局预设（`routing-claude-global.json`）均在顶部屏蔽经过客户端的所有应用 `udp/443`（HTTP/3）**，强制回退 TCP/443。
- 使用 [refresh_allowlists.py](refresh_allowlists.py) 拉取上游国内直连预览时，不带锁定参数默认拉取上游可变的 `release` 分支；建议加上 `--require-pinned` 并显式指定已审阅的 `--commit <40位SHA>` 或两侧 `--expected-*-sha256`（加了 `--require-pinned` 后未给锁定参数会直接拒绝联网）。需要沿用生态预设时加 `--claude-ecosystem`；新目录默认生成六条通用规则，使用过生态预览的目录再次刷新时须明确选择 `--claude-ecosystem` 或 `--generic`。`--output-directory` 必须给，请指向仓库外面的本机目录：预览写进跑自动同步的那份克隆，会成为未跟踪的文件，下一次自动同步会因为工作区不干净停下。

  ```powershell
  py -3 .\refresh_allowlists.py --require-pinned --claude-ecosystem --output-directory "<仓库外的本机目录>" --commit <40位SHA> --expected-direct-sha256 <64位十六进制> --expected-cidr-sha256 <64位十六进制>
  ```

</details>

<details>
<summary>Windows 物理网卡的 DNS 防护、安装影响与撤销</summary>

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

> **明确副作用**：静态启用后只要关闭代理客户端或 TUN，系统 DNS 指向路由器（家用网络默认配置）的请求会全部解析失败，公司内网 `10.x` 等私网 DNS 也会被封，且切换 Wi-Fi 时可能触发 `WLAN AutoConfig 4003` 重置。**请不要关闭 Windows `EnableActiveProbing`**，改用 `-Action Suspend`/`Resume` 或 [Watch-WindowsTunnelGuard.ps1](Watch-WindowsTunnelGuard.ps1) 自动随隧道和认证页状态挂起与恢复；`.wfw` 备份放在哪里、怎样导回、脚本跑不起来时的手工撤销，详见 [WINDOWS-KILL-SWITCH.md](WINDOWS-KILL-SWITCH.md)。

</details>

<details>
<summary>Windows 断网开关与连通性测试</summary>

#### 4. 严格断网开关与真实 TUN 连通校验

完整步骤见 [WINDOWS-KILL-SWITCH.md](WINDOWS-KILL-SWITCH.md)（断网开关只接受字面固定 IPv4 上游，节点换 IP 或使用共享 CDN 会把代理自己也挡掉；使用 DHCP 网卡时**必须**传入 `-DhcpServer`，安装前先 `Preview`；那一节的命令要先在窗口里执行 `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force`，不加 `-Force` 时 Windows PowerShell 5.1 会先问是否更改、默认答“否”；工具目录须避免给普通共享用户组写入或变更权限；`v0.4.4` 已支持 `-Action Suspend`/`Resume`、`-RequireActiveTunnel` 及日志目录失败时的强制解锁，`v0.4.3` 已修复 `C:\Program Files` 只读执行权限误判、Windows 11 `::/0` 安装报错与卸载残留规则静默提示，详见该文档末尾的「已知问题与版本修复记录」）。需要观察 TUN 开着时能不能连通时，用普通用户执行：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-ProxyState.ps1 -Stage normal -AsJson
```

它只向一个网址发一次 HTTPS `HEAD` 请求，看连没连上，不报告出口 IP；默认探测地址是 `https://example.com/`，会真的向这个站点发请求，可以用 `-ProbeUrl` 换成自己的站点。未检测到活动 TUN 隧道路由时，`-Stage normal` 会默认拒绝发包，防止误用真实 IP 直连测试站点；TUN 只接管 IPv4 时请加 `-AddressFamily ipv4`。`tun-down`、`client-down` 等断线阶段怎么做、结果怎么读，见 [WINDOWS-KILL-SWITCH.md](WINDOWS-KILL-SWITCH.md) 的「断线演练」一节。

新版脚本在预期断开时遇到连接失败或超时，且未观察到 TCP 连接，会返回 `inconclusive`（待核实），退出码从 0 改为 2。自动化脚本请同时读取 `Verdict`。观察到意外连通也会返回 2。

</details>

<details>
<summary>配置目录与 Claude 本地数据私有快照</summary>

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

</details>

## 这是什么

查看电脑当前的路由、DNS 和防火墙状态，生成一份可离线阅读的体检单。Windows 另有防火墙规则预览和回退工具。手机端提供配置模板和核对清单。

<details>
<summary>工具设计与平台差异</summary>

- **先预览、后变更、随时可回退** — Windows 防火墙与断网脚本均强制区分 `Preview` / `Install` / `Status` / `Remove`；断网开关检测到 DHCP 网卡但漏填 `-DhcpServer` 时直接拒绝安装，避免续租被拦锁死网络。断网开关的回退办法是 `-Action Remove` 和文档里的手工撤销命令；LAN DNS Guard 安装前另外导出一份 `.wfw` 防火墙策略备份，并在日志里记录它的 SHA-256（只记录，不比对），备份位置和导回的后果见 [WINDOWS-KILL-SWITCH.md](WINDOWS-KILL-SWITCH.md)。
- **桌面与 Android 共用同一份生态清单、离线 UI 与 Python 对账** — Windows（v2rayN）的两份生态置顶预设与 Android（v2rayNG + 离线二维码）规则包的前 4 条：30 项生态条目、`160.79.104.0/21` 与两个 Anthropic IPv6 前缀逐项相同，也都置顶阻断 UDP/443；iOS（Shadowrocket）模板是另一种写法：本地地址直连、公网 IPv6 在隧道内拒绝、其余全部走代理，没有国内直连分流，也没有 UDP/443 阻断。macOS 与 Linux 不带路由规则。离线工作台生成的路由 JSON 在单测中与 `build_routing.py` 的输出逐项比对，断网规划器在单测中与 `build_kill_switch.py` 比对规则表。
- **干净原创、无第三方原文镜像** — `v0.4.0` 公开前已彻底移除此前私有备份里的第三方文章与微信转发镜像目录，并重建干净的 Git 提交历史；所有外部背景仅保留公开出处链接（见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)）。
- **明确的能力与合规边界** — 本项目中的外围域名同出口路由、宿主机时区/语言自查与前端脚本静态分析，作用是排查分流配置带来的双出口分裂与断线泄漏；Anthropic 的[支持地区政策](https://www.anthropic.com/legal/supported-regions)按用户实际物理位置判断（中国大陆、香港和澳门均不在支持名单内），防泄漏改变不了实际所在地，从不支持的地区经代理或 VPN 访问仍可能违反条款并导致账号被停用。在受支持地区用于常规网络防泄漏与隐私加固时不受此限。

</details>

## 交互式展示与配置工作台（UI）

工作台可在浏览器中预览配置、规划 Windows 防火墙规则、导出自检清单和对照实测报告。离线使用时，用浏览器打开发布包里的 [docs/index.html](docs/index.html)。

<details>
<summary>查看五个面板与协作说明</summary>

<table>
  <tr>
    <td width="112" align="center">
      <img src="docs/images/hajimi-mascot.svg" alt="哈基米 (Gemini) 协作徽章" width="84" height="84">
    </td>
    <td>
      <b>五大交互面板 + 哈基米（Gemini）协作小助手</b><br>
      1. <b>总览与架构</b>：五端入口矩阵、四层纵深防护说明，以及 <b>Celeste × 哈基米（Gemini）</b> 共创名片与互动避坑贴士。<br>
      2. <b>路由工作台</b>：与 <code>build_routing.py</code> 同源的 5 套预设（分流 + 生态置顶、全公网 + 生态置顶、标准国内直连分流、标准全公网代理、外网优先分流），实时预览、复制或下载路由 JSON 与 30 项加密 DNS 清单。<br>
      3. <b>Windows 防火墙规划器</b>：与 <code>build_kill_switch.py</code> 同源的规则表与 IPv4 补集区间计算、DHCP 漏填预警、断网开关与 LAN DNS 旁路防护命令生成（卸载命令单独一块）与副作用提示。<br>
      4. <b>跨端隐私自检清单</b>：参考 <code>PRIVACY-CHECKLIST.md</code> 整理（条目与文档不一一对应），可勾选并自动保存在本地浏览器 <code>localStorage</code>，支持一键导出 Markdown / JSON 验收记录。<br>
      5. <b>五端检查与报告</b>　按平台查看权限和日志核对项，筛选 24 个样本域名，另可查阅旧版 CLI 冷启动记录和 Windows 安装包声明。
    </td>
  </tr>
</table>

</details>

## 五端隐私检查与历史记录

**11 月旧版记录已按 11 月 29 日的复核结果修订。** 默认冷启动时，客户端向本地代理发起 3 次连接尝试，代理全部拒绝。549,992 字节是本地失败缓存，无法据此确认上传量。12 月 13 日的新版检查没有重复该实验。[查看公开脱敏报告](docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md)

<details>
<summary>报告章节与证据来源</summary>

对照 [日常检查清单](PRIVACY-CHECKLIST.md) 和 [排查指南](CLAUDE-PROXY-OPTIMIZATION-GUIDE.md) 阅读时，建议先看样本版本和观测方法。

1. **判断依据**　分开记录代码声明、代理连接尝试、本机接收与远端接收。
2. **五端隐私检查**　苹果端分开列出 iOS 和 macOS，另有 Android、Windows、网页和 CLI。每项都标出样本范围和需要在本机确认的内容。
3. **历史记录复核**　CLI `2.1.330` 调整五项设置后，当次未见连接尝试，缓存文件也没有列出。无法证明其他场景都不会联网。Desktop `6.28899.6` 只查了安装包。39 个历史目标是旧配置的匹配样本。
4. **本机检查的局限**　报告第 4 节说明如何分别核对桌面图形报错、网络中断和网页登录提示，以及公开反馈时应省略哪些信息。
5. **工具使用限制**　列出各脚本能测什么，以及修改配置前要考虑的影响。
6. **参考资料**　更多公开资料见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。

</details>

## 包内目录与模块

<details>
<summary>展开文件和脚本索引</summary>

| 路径 / 文件 | 说明 |
| :--- | :--- |
| [docs/index.html](docs/index.html) · `docs/styles.css` · `docs/app.js` | 零外部依赖的离线交互式展示与配置工作台 UI（GitHub Pages 入口） |
| [docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md](docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md) | 五端隐私检查、历史记录复核及网络体检说明 |
| [架构总览图](docs/images/architecture-cover.svg) | 项目徽标 `logo.svg`、架构总览图 `architecture-cover.svg` 与哈基米徽章 `hajimi-mascot.svg` |
| [CLAUDE-PROXY-OPTIMIZATION-GUIDE.md](CLAUDE-PROXY-OPTIMIZATION-GUIDE.md) · [PRIVACY-CHECKLIST.md](PRIVACY-CHECKLIST.md) | 代理与分流落地优化指南、全平台日常/排错核对清单 |
| [build_routing.py](build_routing.py) · [claude-doh-domains.txt](claude-doh-domains.txt) · `routing-*.json` | 30 项生态条目置顶的路由生成器、DoH 域名清单与 3 套开箱即用路由模板 |
| [Manage-WindowsLanDnsGuard.ps1](Manage-WindowsLanDnsGuard.ps1) · [build_lan_dns_guard.py](build_lan_dns_guard.py) | Windows 物理网卡防路由器 53 端口旁路脚本（支持 `Suspend`/`Resume`、`-StartSuspended`、`-RequireActiveTunnel`，安装前导出 `.wfw` 备份并记录 SHA-256）与对照规划器 |
| [Watch-WindowsTunnelGuard.ps1](Watch-WindowsTunnelGuard.ps1) | Windows 任意 Wi-Fi / Captive Portal / 隧道生命周期自适应联动守护（切网 15 秒宽限期、认证页放行、TTL 暂停标记与退出自动挂起防自锁；`Evaluate` 只读无须管理员） |
| [Manage-WindowsKillSwitch.ps1](Manage-WindowsKillSwitch.ps1) · [build_kill_switch.py](build_kill_switch.py) · [WINDOWS-KILL-SWITCH.md](WINDOWS-KILL-SWITCH.md) | Windows 严格断网开关（支持 `Suspend`/`Resume`、日志失败强制解锁与 DHCP 防误锁；回退靠 `-Action Remove` 与手工撤销命令，不导出 `.wfw`）及说明、已知问题 |
| [Inspect-WindowsProxy.ps1](Inspect-WindowsProxy.ps1) · [Inspect-WindowsFirewall.ps1](Inspect-WindowsFirewall.ps1) · [Test-ProxyState.ps1](Test-ProxyState.ps1) | Windows 只读代理/防火墙体检、MSIX 放行规则、孤立 53 端口自锁与 `WLAN 4003` / NCSI 诊断，以及按阶段观察 TUN 与断线时的连通性 |
| [Collect-WindowsEvidence.ps1](Collect-WindowsEvidence.ps1) · [Get-WindowsKillSwitchEvidence.ps1](Get-WindowsKillSwitchEvidence.ps1) | 统一体检在 Windows 上调用的只读采集器（汇总路由、DNS 与防火墙现状）；把一次受控探测与安全日志 5157 阻断事件关联起来的验收脚本 |
| [desktop_check.py](desktop_check.py) · [Start-Check.cmd](Start-Check.cmd) | 本地图形体检、主动联网采样、脱敏分享 |
| [network_monitor.py](network_monitor.py) · [live_network.py](live_network.py) · [share_report.py](share_report.py) | 持续采样、分阶段演练和固定字段导出 |
| [environment_report.py](environment_report.py) · [audit_client_boundary.py](audit_client_boundary.py) · [audit_account_export.py](audit_account_export.py) · [risk_model.py](risk_model.py) · [inspect_unix_network.py](inspect_unix_network.py) | 统一三态环境体检与离线可打印 HTML 体检单导出、本地 MCP 桥接盘点、Claude 账号导出包离线脱敏自查、跨三层初级规则风险评估模型（`heuristic-v1`，含脱敏 JSONL 特征导出）与跨平台只读网络审计 |
| [config_snapshot.py](config_snapshot.py) · [claude_local_data.py](claude_local_data.py) · [refresh_allowlists.py](refresh_allowlists.py) | 私有权限配置快照备份/还原（两者都拒绝符号链接；明文密钥检查只有 `claude_local_data.py` 有）与上游直连名单预览 |
| [mobile/README.md](mobile/README.md) · `mobile/` | Android `v2rayNG` 8 条精简可扫规则（v28 纯 ASCII 二维码 + 显式代理兜底）、静态校验器与 iOS Shadowrocket 模板 |
| [CHANGELOG.md](CHANGELOG.md) · [LICENSE](LICENSE) · [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) · [AUTO-UPDATE.md](AUTO-UPDATE.md) | 版本记录、MIT 许可、第三方参考声明与作者本机自动同步脚本的说明（默认不推送；脚本在 `tools/`，发布包里没有） |

</details>

## 验证到哪一步

自动测试覆盖报告生成、规则预览、静态校验和本地快照。Windows 防火墙规则的安装、卸载和断线回退仍需在个人主机上验证。移动端模板做过静态检查，macOS 部分依据 Unix 单测与静态审查。

<details>
<summary>查看各版本的测试记录与实机验证范围</summary>

### 做过的

- **连续采样和脱敏**　用模拟记录覆盖中途超时、恢复、取消和缺少 IPv6 地址。对比个人报告下载按钮、桌面导出和命令行的分享内容。自动测试不替代你设备上的换网和断网实测。
- **发布前检查**　测试会核对手动发布文件是否与审查版本一致。若误把临时发布配置合入主分支，测试会报错。维护者应检查差异后再决定是否更新校验值。测试不会替仓库启用强制合并限制。

- **跨平台离线单元测试**：全套 `test_*.py`（项数以运行结果为准），覆盖统一三态体检与可打印 HTML 渲染/转义、本地 MCP 桥接脱敏盘点、路由生成与校验、Windows 断网开关与 LAN DNS Guard（含 `Suspend`/`Resume`、`-StartSuspended`、`-RequireActiveTunnel` 与日志故障解锁）、[Watch-WindowsTunnelGuard.ps1](Watch-WindowsTunnelGuard.ps1) 任意 Wi-Fi / 认证页状态机与 TTL 暂停标记、配置快照安全边界（含 Windows OneDrive 同步目录拦截与 `--exclude-sessions`）、Android/iOS 规则静态校验、自动同步脚本在临时仓库里的同步、还原与隐私闸门、MIT 与零镜像回归检查、GitHub Actions 提交哈希固定检查、全仓 Markdown 相对链接与发布包断链检查，以及通过 Node.js 对 `docs/app.js` 与 Python `build_routing.py` / `build_kill_switch.py` 的一致性交叉对账（平台专属用例按运行环境显式跳过）。CI 在 `ubuntu-latest`（Python 3.10、3.13 及 `tools/ci/sitecustomize.py` Windows 模拟）与 `windows-latest`（Python 3.13）上运行，并通过 `archive` 任务把 `git archive` 生成的发布包解到带空格和中文的目录后在双系统各跑一遍全套；发布工作流打包前要求目标提交上的测试全绿。`v0.4.4` 另已在简体中文 Windows 11（Python 3.12、Node.js、Windows PowerShell）实机上跑通全套离线测试。
- **PowerShell 语法与桩逻辑核验**：所有 `.ps1` 脚本经解析与逻辑核查，确认 DHCP 漏填拦截、PowerShell 5.1 严格模式空数组分支、目录 ACL 写权限位掩码、IPv6 `@('::/1', '8000::/1')` 拆分、LAN DNS Guard 分阶段回退、`Suspend`/`Resume` 恢复、日志不可写强制解锁、`Watch-WindowsTunnelGuard.ps1` 宽限期与 Captive Portal 退避、以及两份管理脚本卸载残留规则退出码 `2` 分支已通过 Windows PowerShell 桩测试与 `Preview` 对账；仍保留的限制见 [WINDOWS-KILL-SWITCH.md](WINDOWS-KILL-SWITCH.md) 末尾的「已知问题与版本修复记录」。
- **历史记录和页面核对**　11 月的 CLI 冷启动、回环接收、安装清单和路由匹配只反映当时的样本。页面中的历史记录与当前设备的检查结果分开显示。
- **公开前隐私与历史核查**：公开前重建单提交干净历史，确认仓库工作区与 Git 历史中均无本机用户名路径、个人代理节点链接、第三方原文镜像或微信转发原文。

### 没做的

- **未在 CI 中修改真实防火墙或连真实代理节点**：单元测试与 PowerShell 桩测试覆盖规则规划、参数拦截，以及两份管理脚本 `Install`、`Remove`、`Status`、分阶段回退与外来规则检测的逻辑分支，但不会在 CI runner 上真实改写系统防火墙或联网拨号；CI 里的 GitHub Actions 已按完整 40 位提交哈希固定，但项目仍是个人维护，脚本未做代码签名。真实断网与断线演练需在个人主机先审阅脚本后按 [WINDOWS-KILL-SWITCH.md](WINDOWS-KILL-SWITCH.md) 受控执行。
- **包内不含 Xray 二进制**：`mobile/` 的校验器只做静态结构检查，不做真实内核路由回放；Android 校验器不逐条比对 8 条规则，也不强制要求兜底规则，改过的文件也可能通过（具体查哪几项见 [mobile/README.md](mobile/README.md)）。
- **未在 macOS 真机与旧版 PowerShell 5.1 实跑全部脚本**：macOS 侧逻辑按 Unix 网络接口单测与静态审查验证；PowerShell 5.1 兼容性通过静态语法与空集合边界修复保障，未在独立 Win10 5.1 环境全量实机安装断网开关。
- **不承诺账号结果或规避平台政策**：网络层防泄漏与出口一致性无法改变实际物理位置，也无法替代服务商的使用条款或[支持地区政策](https://www.anthropic.com/legal/supported-regions)。

</details>

## 离线自检命令

在仓库根目录运行全套测试。Windows 使用 `py -3`，macOS 和 Linux 使用 `python3`。

```bash
python3 -B -m unittest discover -p "test_*.py" -v
```

<details>
<summary>平台跳过项、Node.js 依赖与维护脚本</summary>

在仓库根目录执行以下命令即可离线复核全部测试（包含 UI 算法与文档链接回归检查；网页算法与 Python 对账的 3 项要用 Node.js，没装时显示为跳过）。只能在 Windows 上跑的用例，在 Linux 和 macOS 上会显示为跳过；只在 Linux 上跑的挂载表用例和只在 POSIX 上跑的文件权限用例，在 Windows 上会显示为跳过（挂载表那项在 macOS 上也跳过）；Windows 上不能建符号链接时（没开开发者模式，也不是管理员），用到符号链接的几项也会跳过；发布包里没有 `tools/`、`docs/releases/` 和 `.gitattributes`，自动同步相关的用例和几项只在完整仓库里才有意义的检查在包里也会跳过，这些都会标为跳过。

Windows 上写成 `py -3 -B -m unittest discover -p "test_*.py" -v`：python.org 的安装程序默认不把 `python` 加进 PATH，这时敲 `python` 会被系统自带的 Microsoft Store 别名接走。

如果你要复用本仓库的本地自动同步与干净打包脚本，请参阅 [AUTO-UPDATE.md](AUTO-UPDATE.md)：默认只在本机提交、不推送（要推送必须加 `--push`），工作区不干净时拒绝运行，源目录里的新文件要用 `--allow-new` 点名，仓库里人工改过的文件不会被源目录悄悄覆盖；提交前照旧执行隐私与版权闸门（只是辅助检查）。脚本在 `tools/` 下，发布包里没有。

</details>

## 许可与署名

- **许可协议**：本仓库按 **MIT License** 开源发布，版权人 **Celeste**，全文见 [LICENSE](LICENSE)。外部背景链接与许可边界见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
- **作者与协作**：
  - 作者：**Celeste**（GitHub：[rumpelpalmour757-lgtm](https://github.com/rumpelpalmour757-lgtm)）
  - 协作开发与公开版重构：**哈基米（Gemini）** 与 AI 助手参与完成了 `v0.4.0–v0.4.1` 的 MIT 公开化整理、干净版原创综合报告归纳、三态可打印 HTML 体检单、零依赖离线交互工作台 UI（[docs/index.html](docs/index.html)）与配套矢量视觉资产；项目定位、隐私边界与公开发布均由作者审核拍板。
- **同系列公开项目**：[novel-workshop（小说写作工坊）](https://github.com/rumpelpalmour757-lgtm/novel-workshop)（[展示台](https://rumpelpalmour757-lgtm.github.io/novel-workshop/)） · [bjm-portable（BJM 通用迁移包）](https://github.com/rumpelpalmour757-lgtm/bjm-portable)（[展示台](https://rumpelpalmour757-lgtm.github.io/bjm-portable/)） · [rule-conflict-constitution（AI 协作宪法）](https://github.com/rumpelpalmour757-lgtm/rule-conflict-constitution)（[展示台](https://rumpelpalmour757-lgtm.github.io/rule-conflict-constitution/)）

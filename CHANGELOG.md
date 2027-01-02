# 版本记录

## 未发布

- iPhone 新增[导入步骤](mobile/IPHONE.md)，用仓库原有的小火箭配置。
- 安卓新增[部署说明](mobile/ANDROID.md)和小脚本：电脑上的 AI 通过数据线装好官方 v2rayNG，订阅、规则导入和授权由手机主人自己来。规则用仓库原有的文件。
- Windows 改成一个双击就装好的安装程序，不用先装 Python。中途失败自动撤回，在「设置 > 应用」里卸载。[安装说明](docs/INSTALL.md)
- 新增苹果电脑的拖入安装（.dmg）和 Linux 安装包（.deb），和 Windows 共用一套界面。
- [AI 安装说明](AI-SETUP.md)改成三个系统通用：AI 认出系统，从正式版下载、核对、安装。
- 全新界面：总览、断网急救、防护、备份。能看出断在代理、出口还是网站，查不出来的写“待核实”。
- 旧版界面不再随安装包提供。整机分流搬到「防护」页，导出电脑用的分流规则搬到「手机」页，规则还是仓库原有的那一套。长时间观察只留在源码工具里，断线由「断网急救」页记录。
- 取消专用账户保护。装过的人更新时，安装包会先让旧版把自己的保护撤掉，账户和文件都留着。[怎么撤掉](docs/INSTALL.md#装过旧版的专用账户保护)
- 「备份」页新增「清理 Claude Code」：清缓存和日志、关掉用不上的工具（插件、技能、外部工具）、用官方方式退出登录、清空桌面版数据、移除桌面版。先看清单，完整备份并核对，你确认一次才动，移走的文件能放回。聊天记录、CLAUDE.md、Skills、Hooks 和设备标识都不碰。
- 第一次打开会列出缺什么。缺 Claude Code 时先问，再从官方地址安装，装不上会撤回。
- 新增「手机」页：安卓和 iPhone 的二维码、规则另存、安装步骤和逐项核对。规则就是仓库原有的文件，没有核对的写“待核实”。
- 装好就能接上电脑里已有的代理软件：把仓库原有的生态分流放进 v2rayN、Clash Verge 或 Clash Party，更新订阅后还在，一键拿掉。线路、订阅和你自己的规则不动。其他代理软件认得出，规则可以另存后自己导入。
- Windows 上没有代理软件时，同意后代装官方 v2rayN，放好生态分流和你填的订阅。能打开网站了才开系统代理，中途出错全部撤回。
- v0.9.0 可以直接用新安装包更新，不用先卸载。
- 「设置」页新增三样，都是点了才做：把时区对齐到台北，去 GitHub 查有没有新版（只告诉你，不自己装），导出诊断报告（先看全文，只存在本机，不含地址、节点、订阅、密码、账号和路径）。
- 「防护」页能开关掉线自动恢复，能做断网演练。Linux 也有了断线保护的开关，卸载软件时会先关掉它。
- 新增掉线提醒和开机自动检查，都不改网络设置。
- 新界面暂停或恢复「断线保护」时只动这一项，局域网 DNS 防护保持原样。命令成功并且读回的状态对了，才显示成功。
- 域名没查出来时不再说成线路断了。IPv6 走哪里读不到时不再显示一切正常。重启后要新查一遍通过才说好了。
- 断线从确认那一刻就记下来。没看到恢复的写“待核实”，系统记录读不到时导出也会写明。
- 安装或更新写到一半失败时会清掉半个文件，旧版能完整换回去。
- 「立即解除」会把手动装的断线规则和后台的断网保护都关掉，两样都从 Windows 读回来确认没了，才说已经解除。读不到就写待核实。没打开成功时写明原因。
- 装有后台自动恢复时，防护页显示它现在的状态。设置文件读不出来、网卡列表对不上、有别的代理在用，都会写明。
- 三份 Windows 日志（系统、无线网络、应用程序）有一份没读到或读到上限，就写没读全和是哪一份，不再写“没有记到”。
- 「联网检查」关掉后一次都不往外发，域名测试也不发，也不连本机的代理端口。没查的地方写“没有查”。
- 更新或卸载时有文件没删掉，会说出来，并写明留在哪里。
- 安装包预留了后台自动恢复和防泄漏的入口：更新前暂停、更新后按原设置接着运行，卸载时先恢复上网再删掉。停不下来或删不掉就说明原因，不动程序。没有这两项功能时照常安装和卸载。
- 从 PowerShell 7 里打开 Claude Haven 时，断线保护也能恢复了。之前能暂停，但恢复每次都失败。
- 修好安装包里的 v2rayN 配置备份：之前少带一个文件，每次都失败。
- 图标统一成首页的小房子，安装程序、窗口、任务栏和快捷方式都一样。
- 守护不再把 IPv6 时有时无当成换了网络。以前每波动一次就会关掉局域网 DNS 防护，再等 15 秒才重新启用。
- 守护读网卡和路由加了 20 秒时限。Windows 在睡眠唤醒后偶尔会一直不回答，以前整个守护会跟着停住。

- Windows 工作台用仓库首页的「Claude Haven」名称和小屋图标。新建桌面入口支持多种图标尺寸，已部署的旧名称仍可校验和撤销。
- 环境总览和网络页区分 v2rayN、CAGE 等客户端直接启动的内核，资源页分列内存。仅显示已核实的启动关系，不改变网络接管条件。

- Windows 新增[本地工作台](AI-SETUP.md)。可让 AI 从仓库部署到公共桌面，打开时只查看本机状态。网络配置、专用账户保护和撤销各自需要确认。
- 集中查看网卡、分流、DNS、旧守护、防火墙和内存。支持断流观察、按台北时间核对系统事件及手动备份提取。没有开启断流自动恢复。
- 优化 Windows 采集和取消，统计本地资料时减少临时对象。

- Windows 工具包增加可选的三天被动观察。区分连续单向、连接积压、读数不全和多隧道共存，结束时汇总本地时间线。保留原两小时检查、开机守护和恢复策略。
- 整机隧道：修正后台程序核对自己的配置文件时被自己的文件锁挡住、一启动就退出的问题。
- 整机隧道：线路没有 IPv6 时，同时有 IPv6 地址的网站以前全都打不开，现在域名只给出 IPv4 地址。只有 IPv6 地址的网站因此打不开。IPv6 流量仍然由隧道接管，不会绕出去。
- 整机隧道：内核中途退出会自动重新启动，代理客户端晚些打开也能接上，不再悄悄停掉。旧的虚拟网卡消失得慢、Cage 或别的虚拟网卡正在用时，它会一直等，不会抢，也不会退出，超过一分钟会弹窗说明原因。
- 电脑里留着旧版断网规则时，整机隧道重启后照常启动。电脑上不了网时，会弹窗说明可能是旧规则拦住的，点一下就能停用。读不到旧规则的状态时不做任何改动。两套保护不能再同时安装。
- 新增可选的[后台自动恢复](docs/NETWORK-RECOVERY.md)，默认关闭。登录后一直运行，能认出假在线、代理端口失效、只剩 IPv6、域名解析失败，确认后才处理，并记下每次断流的时间、原因、动作、耗时和结果。也可以只记录不处理。
- 自动重启 v2rayN 服务时，窗口刚画出来、按钮还没就绪会等最多 3 秒。以前看一眼没找到就放弃，或者误以为你关掉了虚拟网卡。
- 新增可选的[整机防泄漏](docs/LEAK-PROTECTION.md)，默认关闭。代理连着时，所有程序都不能绕开虚拟网卡，包括 WebRTC、IPv6 和发给路由器的域名查询。「代理断了就断网」和「检查通过才联网」是另外两个开关。分流规则没有变。
- 断网保护可以演练：断开代理约 10 秒，试几种绕开代理的办法，看有没有真的拦住，然后自动恢复。程序中途被关掉，网络也会自己恢复。
- Mac 和 Linux 也有了可选的整机防泄漏，默认关闭，同样三个开关。系统只能按账户分辨程序，代理内核要以管理员或专门的账户运行。
- 同步工具排除虚拟网卡观察报告，包括子目录中的副本。
- 规则校验、刷新直连名单、安卓和 Shadowrocket 配置检查读文件更严格：文件在检查和打开之间被换掉，或读取途中变得过大时，会拒绝读取。正常使用不受影响。
- 精简重复代码，功能和输出不变。

## v0.9.0 — 桌面安装包、开机守护与专用账户保护（2027-01-02）

- Windows x64、Mac Apple 芯片和 Mac Intel 版自带运行环境。普通安装后开机自动等待联网，检查路由和台北时区，不改日常账户分流。
- 可选的 Claude 专用账户保护会核对系统隔离规则、固定台北时区和预期代理出口。断网或换网后重新检查，未通过时暂停转发。
- Windows 新增虚拟网卡只读观察入口。守护和恢复流程改进了对睡眠、读数积压、断线及恢复的判断。
- 增加账号导出复盘和分享前的隐私检查。完善专用保护的安装回退和卸载，保留用户账户及个人资料。

- 刷新国内直连名单恢复可用：上游把名单里的单引号换成了双引号，`refresh_allowlists.py` 读到第 2 行就停下。现在两种引号都能读；已有的规则文件不受影响。
- 自动同步的隐私检查：分享链接和带口令的代理地址前面紧贴汉字、数字或下划线时，以前查不出来，现在能拦下。文件名不是 UTF-8 的文件（例如 Linux 上解压中文 Windows 的 ZIP 得到的 GBK 文件名）以前会被跳过，现在照常检查。用过 `auto_update.py` 推送公开仓库的，建议升级后用 `--no-sync` 重查一遍。
- Claude 本地数据备份的明文密钥检查：带口令的网址、`Bearer` 令牌、`token=…`、`Authorization: …` 前面紧贴汉字或全角标点时，以前查不出来，会照常备份；现在会拦下并指出位置。
- 自动同步遇到源目录里读不了的文件夹或文件时，动手之前就停下。以前会把里面的文件当成已经删除，从仓库里删掉。
- 自动同步不再漏提交：新旧文件大小和修改时间都相同时，以前 Git 会以为没变，改动留在工作区没提交，日志仍显示完成。
- 风险模型和 Android 规则校验会拒绝排在 Claude 规则前面、可能让 Claude 直连的规则。以前在最前面加一条 `claude.ai` 直连，仍会判为有效。

## v0.8.6 — 断线保护如实显示状态，新增出口和 WebRTC 检查（2027-01-01）

- 新增出口检查（体检窗口的「出口检查…」，或 `exit_check.py`）：看连接是不是从代理网卡出去，能分清代理程序有回应、没走代理、代理网卡还在但没有回应，以及连接被本机防火墙拦住。不联系任何网站，也不测节点通不通，支持 fake-ip 和只有 IPv4 的网络。
- 新增 `leak-check.html`：在浏览器里查网页流量和 WebRTC 有没有绕过代理，并写明怎么关、怎么撤回。点按钮才联网，结果只留在浏览器里。
- 断网急救的自动恢复（选项 2）不再在网络已经自己恢复后重启 v2rayN。它会按时间逐条核对积压的读数，复核期间看到恢复、读数中断或进程信息矛盾，就取消这次重启。
- Windows 的 v2rayN 快照现在能在 Mac 或 Linux 上校验和提取，反过来也可以。以前会误报快照格式无效，原电脑坏了就取不出配置。
- 备份和恢复命令会用中文说明哪里出错、下一步做什么，例如目录写错、选错文件夹或客户端没有退出。原有的英文提示保留。
- 个人体检单里的路由、DNS、防火墙、网络采集和本地数据盘点说明改成中文。判定标准和分享版不变。
- 守护（`Watch-WindowsTunnelGuard.ps1`）运行时，手动暂停断网规则会一直有效，直到手动恢复或重启守护，状态显示 `HeldByUser`。代理断开期间或暂停标记生效期间手动暂停也算。以前几秒后就被重新启用，断网时解除不了。
- 守护运行时执行 `Suspend` 或 `Remove`，会等守护当前这次检查结束再做，不再随机报 `Another operation is already managing these rules`。
- 守护正常工作过以后，连续读取失败不再退出，改为放慢重试。以前退出后规则可能留在启用状态，代理一掉线就解析不了域名。
- 断网规则缺了几条，或换了网卡没绑上时，`Status`、`Resume` 和守护都会写「未完全保护」。以前仍显示已启用。缺规则时 `Resume` 不再启用半套规则。
- 卸载断网规则时，会先通知本工具包的守护退出，再删规则并清掉守护的挂起记录，同时写明日志和备份留在哪里。不会结束别的 PowerShell。
- 只装局域网 DNS 防护时，状态和说明会写明它只防 DNS，不是断线保护。
- `Start-Recovery.cmd` 打开时会写明环境包的断网规则有没有在拦，以及临时解除的命令。
- v2rayN 主窗口关到托盘、由其他账户运行或找不到按钮时，恢复工具会写明没有发出重启请求。以前只说无法确认是否送达。

## v0.8.5 — 多端路由导出与修复（2027-01-01）

- 新增四端路由导出：v2rayN、v2rayNG、Clash / Mihomo 和 Sing-box，可在网页工作台、桌面体检窗口和命令行使用。域名规则从 30 条扩充到 35 条，Android 二维码同步更新。
- sing-box 分流导出引用本地 `.srs` 规则集，启动前需自行下载，见 [README.md](README.md)。导出带 `sniff`，只有 IP 的连接（如 TUN）也能按域名分流。
- sing-box 和 Clash 导出把 Anthropic IPv6 阻断放在域名规则之前，避免开启域名嗅探时被绕过。
- 客户端边界检查支持 Microsoft Store 版 Claude 和重定位目录，新增桌面端遥测痕迹、CLI 遥测积压和 `ANTHROPIC_BASE_URL` 提醒。
- 防火墙检查排除 `ClaudeCage` 等第三方规则，单独统计 Claude 的 `AllCapabilities` 放行规则。
- 断线监控识别系统睡眠造成的时间跳变和漏采轮次。采集子进程改用隔离参数启动。
- 桌面体检窗口新增结果筛选、逐项排查提示和路由导出。
- 新增离线摩擦评估 `risk_model.py`。分值没有经过校准，不代表封号概率，也不能判断是否符合平台政策。
- 项目显示名称改为 Claude Haven，并更换图标。仓库地址和下载地址不变。
- 新增 CI 实跑：用固定版本的 sing-box、mihomo 和 Xray 启动四种导出的规则，核对每条连接走的出站。

## v0.8.4 — 账号导出包自查修正（2026-12-22）

- 时区核对只用 `manifest.json` 里的导出时间。以前缺少它时会改用最后一次登录时间，可能报出 UTC+446 这类假冲突。现在显示「待核实」并提示补上 `manifest.json`。导出时间没有带时区，或多份 `manifest.json` 中有一份缺少可用的导出时间，也显示「待核实」。推算结果超过 UTC+14 时，参考时间视为无效，也显示「待核实」。
- 对话文件超过 16 MB、压缩包超过 32 MB、条目超过 256 个，或有一个无关的空文件、损坏文件时，不再整个中断。压缩包上限改为 512 MB，其中 JSON 和 zip 条目最多 10,000 个，目录信息超过 4 MB 时整包跳过。单个 JSON 仍为 16 MB，名称能识别的合计最多读 256 MB，其他合计 64 MB。文件夹里先读名称能识别的文件，无关文件不再占满 256 个的上限。跳过的内容按类别列在「未检查的内容」里，不显示原文件名。输入有缺漏的检查不会判为「未见信号」。跳过的 JSON 文件，只要文件名里有 `login_history` 这类已知名称，就算作该类输入有缺漏。文件名里没有已知名称、内容也认不出的，只列出来，不影响检查结果。
- 读入后只保留检查要用的字段，避免很小的压缩包占用数 GB 内存。
- 切换检查逐个时段判断，不再只看登录最多的那一小时，避免漏掉其他时段的切换。短时间内多次登录，其中有的缺少可用的 IP、系统或浏览器，又没有其他切换信号时，显示「待核实」。缺少的字段不算作另一台设备，不是 IP 地址的文字按缺少处理。zip 和解压出来的副本放在一起时，相同的登录和使用时长只算一次。
- 登录方式、系统、浏览器和作品类型只输出固定名单里的写法，国家只输出两位字母代码，其余写成「其他」。文字报告和 `--json` 一致。
- Windows、macOS、Linux 上的 Claude 桌面端登录不再算作移动端。先看系统，系统未知时才参考浏览器名称。没有手机验证字段时写明缺少该字段，不再写成未验证；该项没有其他信号时显示「待核实」。
- 损坏的压缩数据、错误的字段类型、无穷大等异常数值和超出范围的日期，会跳过对应条目，或给出一行错误，不再输出 Python 报错堆栈。
- 未验证：真实的账号导出包、Windows 10/11 个人电脑。

## v0.8.3 — Android 精简可扫规则与账号导出包离线脱敏自查（2026-12-22）

- 新增纯本地只读工具 [audit_account_export.py](audit_account_export.py) 与单测 [test_audit_account_export.py](test_audit_account_export.py)：零联网离线解析 Claude 官方账号导出包（`.zip` / `.json` / 目录），默认完全省略邮箱、姓名、UUID、真实 IP、下载令牌与对话正文，重点核查 `time_spent.json` 本地日期与出口国家时区跨日冲突、短时多端/多系统/多网段高频切换、原生移动端介入与手机验证基线，并显式保留服务端风控/IP 信誉库盲区边界。
- 精简重构 Android `v2rayNG` 随包规则为 8 条纯 ASCII 规则（[mobile/android-v2rayng-claude-routing.json](mobile/android-v2rayng-claude-routing.json)，1,486 字节）：二维码从版本 39（173×173、2,776 字节、含 UTF-8 ECI 头）降至版本 28（129×129、无 ECI 头），大幅提升 `v2rayNG` 720p 摄像头与相册扫码成功率；同时补齐末条显式 `0-65535 -> proxy` 全端口兜底，并将 30 项生态与 `geosite:google` 代理规则前置至 Anthropic IPv6 阻断规则之前，避免 `IPOnDemand` 策略误封域名。
- 同步更新 `test_android_v2rayng.py` 校验哈希、`test_routing_review.py`、[mobile/README.md](mobile/README.md)、[PRIVACY-CHECKLIST.md](PRIVACY-CHECKLIST.md)、[docs/app.js](docs/app.js) 与 [docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md](docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md)。

## v0.8.2 — Windows WMI 瞬时中断容错与假死恢复指引（2026-12-20）

- `Watch-WindowsTunnelGuard.ps1` 将睡眠唤醒或提供程序重启时的瞬时 WMI/CIM 错误（如 `WBEM_E_CALL_CANCELLED` /「调用已取消」）与真实空结果（`ObjectNotFound`）分开处理：`Get-NetIPAddress` 读取失败不再被当作空地址拼入网络签名，避免误判换网并错误挂起 `CPPEK-LanDnsGuard-v1`；空路由表（`ObjectNotFound`）明确归为 `WaitingForNetwork`。
- `Watch-WindowsTunnelGuard.ps1` 写日志受阻时仅在标准错误输出提示，不再中断本轮防护对账或累计数次导致守护退出。
- `v2rayn_watch.py` 将空路由表（`ObjectNotFound`）与 WMI 读取失败分开输出（`[]` 与 `null`），`v2rayn_recovery.py` 的 WMI 进程核验补充 3 秒超时限制（`-OperationTimeoutSec 3`）。
- [RECOVERY.md](RECOVERY.md) 与 [WINDOWS-KILL-SWITCH.md](WINDOWS-KILL-SWITCH.md) 补充核心在场但隧道假死的排查与恢复说明，以及睡眠唤醒后 WMI 瞬时中断的处理边界。

## v0.8.1 — Windows 断线监控与恢复稳定性修复（2026-12-20）

- 自动恢复会核对当前客户端的代理进程组合。部分进程或部分路由消失时先提醒，其他虚拟网卡接管路由时暂停自动重启。
- 修复短时缺少系统读数后无法继续恢复的问题。采样进程中断后限次重建，缺测期间不触发重启，新的完整读数重新计时。
- 增加 Hyper-V 主机上行识别和分协议本机代理端口检查。普通 TLS 握手中断不再误报证书验证失败，受限账户复测仍保留警报。
- 可选 Windows 守护识别繁体中文 Wi-Fi 状态。已由持续守护暂停的严格保护到期时，即使没有上游也会尝试恢复。

## v0.8.0 — Windows 11 与 v2rayN 掉线恢复（2026-12-19）

- 用 `Start-Recovery.cmd` 请求当前账户的 v2rayN 重启服务、复查本地路由，或单独选择清除系统 DNS 缓存。需要手动确认的操作不会在启动时自动执行。
- 可选择两小时自动恢复。有正常基线后，内核、隧道或路由持续异常且确认 Tun 仍开，才请求原客户端重启。需要重新确认身份、控件不可用或权限不足时停下并提示手动恢复。
- 用 `Start-Record.cmd` 只读记录掉线前后的变化，不读取节点、订阅和浏览记录。按回车标记网页故障，约 20 秒后结束。
- Windows 防护守护脚本在同一网络上重新出现完整路由或采样长时间中断后，重新计算局域网 DNS 稳定时间。可指定目标网卡，多条隧道不清楚时不切换 DNS 规则。不自动改写节点地址或解除严格断网限制。
- 连续体检会核对每轮前后的隧道集合。Windows 在轮次间等待时也会检查本机网卡，不增加外部请求。检测到隧道变化时停止采样，保留已有结果，两次读取之间仍可能漏掉短时异常。

## v0.7.0 — 网络恢复与双账户验收（2026-12-16）

- 桌面「恢复与验收」提供客户端检查、规则对比、双账户复测说明和离线急救。默认只读，本地结果不进入原有分享报告。
- Windows、macOS、Linux 可查看多个客户端与 DNS 冲突线索。Windows 额外标出本工具两组网卡规则对其他账户的影响。
- 新版 v2rayN 快照附带完整性校验的急救文本。Windows 原位替换后重新核对目录和清单，出错时尝试回滚并保留异常副本。无法确认磁盘支持访问控制时不写快照。兼容旧快照校验和副本提取。
- 两个操作系统账户可分别记录基线，在限制期间、重启或切换网络后和撤回后复测。只在用户明确同意后连接测试站点。缺少一个地址族时保留待核实，不把从未能测的地址算作主账户退化。
- 新旧 JSON 规则预览支持离线对比，不显示域名、IP 或节点值。不接管任何网络策略。详见 [恢复指南](RECOVERY.md)。

## v0.6.1 — 修复演练提前联网、分享文件误覆盖和体检误判（2026-12-13）

- `--drill` 在用户确认后才联网。`disconnect` 和 `both` 先检查活动隧道，无法确认连接时跳过。单独选择 `--live` 或 `--monitor` 仍直接联网。
- `--html-out` 和 `--json-out` 拒绝写入默认分享文件名 `privacy-summary.html`，也拒绝覆盖能识别的已有分享版。
- 连续采样保留末轮已测的 IPv4 超时，未测的 IPv6 单独标明。域名解析超时和连接超时分开显示。
- 桌面窗口等采到可用连接后再提示换网，明确提示采集失败。停止后不再启动后续检查。
- 未指定项目且未发现已知 MCP 桥接时，相关项标为「待核实」。使用 `--project-dir` 可核对具体项目。
- 离线复核时，盘点数量相互矛盾的记录不再判通过。缺少首轮副本时，从有效的连续采样记录复核 DNS 和 IPv6 结果。

## v0.6.0 — 桌面一键体检、连续网络采样与脱敏依据（2026-12-13）

### 桌面和分享

- Windows 双击 `Start-Check.cmd`，macOS 和 Linux 运行 `python3 -B desktop_check.py`。需要 Python 3.10+ 和 Tk。默认离线只读，窗口不自动保存原始数据。导出脱敏结论时要求新文件名。
- 新增「连续网络采样」，共 16 项。分享版在三种结论旁增加固定的依据标签，例如「未实测」「实测超时」「证据不足」「已取消」。不导出详细原因、逐轮记录、身份或网络标识。
- 离线复核历史 JSON 时，连续采样与首轮记录冲突的联网项标为「待核实」。历史报告缺少主要采集部分时，不给出通过结论。个人版和分享版同步重算。

### 主动选择联网

- 桌面窗口确认后采样 30 秒。命令行用 `--monitor 30`，可选 10–300 秒。每轮至少间隔 3 秒，系统解析 `example.com` 并尝试 IPv4 和 IPv6 加密连接。测试站点可见来源 IP。支持手动换 Wi-Fi，不主动断线或修改配置。
- 个人报告可展开逐轮结果。至少三轮、每轮两种连接均成功且采样完整才通过。中途超时即使恢复也要复核。采样间隙仍可能漏掉短暂中断。
- 命令行中按 Ctrl+C 终止采样后可保存已完成的记录，返回 130。桌面窗口点「停止」会丢弃本次结果。离线入口和旧版演练命令保留。

### 发布检查

- 检查手动发布文件是否与审查过的版本一致，防止误把一次性发布流程带入主分支。临时发布文件出现在合并请求或主分支时会报错。保留原有测试要求和默认不覆盖旧版本的设置。

## v0.5.0 — 一键脱敏分享、历史复核与可选联网体检（2026-12-13）

### 体检单和分享

- `environment_report.py` 默认离线。个人体检单可一键导出 `privacy-summary.html`。用 `--share-out` 也能只生成分享版，同时关闭终端的原始 JSON 输出。分享版只列 15 个固定检查项、状态和统计。
- `--from-json` 离线重算旧记录。自用和分享版都会注明历史复核。旧结论缺少原始证据时标为“待核实”，重复字段会被拒绝。
- 自用报告单独统计用户遥测目录第一层的普通文件数量和字节数，区分空目录、目录缺失和读取不完整。不读正文，不输出文件名，不计入分享版或工作文件备份。文件大小不能用来判断上传量。
- 体检单新增中文排查提示和手机分行显示。项目设置、继承项、路由优先级或防火墙状态无法确认时，标为“待核实”。

### 联网体检和 Windows 兼容性

- `--live` 可检查系统域名解析和 IPv6 连通性。没有可测 IPv6 地址时显示“未实测”。Windows 逐项核对解析器、自动升级和回退记录，实际 DNS 是否加密仍需另查。
- `--drill wifi` 对比换网前后，`--drill disconnect` 对比隧道连接、断开及恢复三个阶段，`--drill both` 依次执行两项。演练包含联网体检，由用户手动切网和断开隧道。测试站点可能看到来源 IP，开始前请暂停敏感业务，避免在远程会话中断线。
- **退出码变更**　`Test-ProxyState.ps1` 在预期断开时遇到 curl 退出码 7 或 28，且未观察到连接，判为 `inconclusive`，脚本退出码由 0 改为 2。单次探测的 `FailClosedVerified` 始终为 `false`。自动化脚本请同时检查 `Verdict`。
- `Inspect-WindowsFirewall.ps1` 按程序文件名统计启用的出站允许规则，另列未能完整读取的规则数量。原有按名称和分组统计的字段保留。

### 五端检查与公开资料

- 离线工作台新增「五端检查与报告」，可按电脑系统和体检方式复制命令。苹果手机与 Mac 分开核对，商店披露、安装声明和运行记录分开列出。
- `build_routing.py audit-domains` 可将 24 个样本与内置清单或本地文本对照。命令不会发起网络请求，默认路由和 DNS 清单不变。体检单单独核对 7 个命令行内容日志选项，不读日志正文。
- 新增[公开脱敏研究报告](docs/CLAUDE-PRIVACY-REVIEW.md)及 [PDF](docs/claude-privacy-review.pdf)，修订 11 月历史记录，分开说明连接尝试、本地缓存、回环接收和规则匹配。12 月 13 日的新版检查没有复测旧版客户端的网络行为。

## v0.4.5 — 守护不再自己放开断网开关、退出恢复、解锁不受目录检查阻拦

这一段的改动有两层验证。桩测试：CI 的 ubuntu 任务用 PowerShell 7、windows 任务用 Windows PowerShell 5.1 运行，不碰防火墙。实跑：新增的 `windows-live.yml` 在 GitHub 的 Windows Server 2025 云主机（build 26100.33828） 上对真实防火墙跑安装、`Status`、拦截核对、挂起、恢复、守护与卸载，Windows PowerShell 5.1 和 PowerShell 7 各一遍，各 60 项检查通过。**Windows 10/11 客户端版、Wi-Fi 切换、睡眠唤醒、真实认证页和隧道在时的行为没有验证**，清单见 [WINDOWS-KILL-SWITCH.md](WINDOWS-KILL-SWITCH.md) 的“在 Windows 云主机上实跑过什么”。

### 守护（`Watch-WindowsTunnelGuard.ps1`）

- **修复：带 `-ManageKillSwitch` 时守护会自己放开断网开关。** v0.4.4 把探测全部失败（`000`：超时、被拦、解析失败，或系统里没有 `curl.exe`）判成认证页（`Blocked`）。断网开关已武装、隧道还没起来（切 Wi-Fi、睡眠唤醒、刚开机）时，探测必然被断网开关拦下，守护随即挂起断网开关；探测地址被封的网络上会一直开着。现在全部失败记为 `PortalStatus = Unknown`，不挂起任何规则；只有探测拿到 `200` 或跳转（而不是 `204`）才算认证页（`Portal`）。
- **新增 `-PortalSuspendMaxSeconds`（默认 `300`，范围 `30`–`3600`）**：`Watch` 里每次认证页挂起最长这么久。到时不再按认证页处理，改按隧道状态决定：带 `-ManageKillSwitch` 时断网开关重新武装，LAN DNS Guard 要等隧道起来才武装；之后守护看到另一个网络之前，不再把这个网络当作认证页（短暂断网、暂停后回到同一网络不算换网）。`SyncOnce` 跑一次就退出、没法到时收回，所以遇到认证页不挂起断网开关，登录认证页请用暂停标记。
- **修复：守护退出后不恢复它挂起过的断网开关。** 现在 `Watch` 在退出时（`finally` 块，加上 `PowerShell.Exiting` 处理）重新武装它自己挂起的断网开关，不受 `-KeepStateOnExit` 影响；启动前就已挂起的，退出时不去武装（运行期间检查结果是应当武装时照样会重新启用，所以守护运行时手工 `-Action Suspend` 会被撤回，要先停守护或用暂停标记）。持有挂起期间在 `-LogDirectory` 里写 `CPPEK-TunnelGuard-KillSwitchSuspended.json`（记录归属、进程号和进程启动时间）；窗口被强关、进程被结束或重启后，下次 `SyncOnce`/`Watch` 发现写记录的进程已不在或记录已过期，就恢复断网开关并打印警告（带 `-ManageKillSwitch` 时由新守护接管）。`Evaluate` 新增 `WatcherKillSwitchSuspension` 字段，`SyncOnce` 新增 `StaleKillSwitchSuspension` 字段，`Watch -MaxIterations` 的输出新增 `FinalKillSwitchState`。脚本开头的说明不再声称“绝不留下孤立规则”，改为如实说明强关窗口时靠下次运行兜底。记录先写到新建的临时文件再改名替换，不会顺着别人放在 `%LOCALAPPDATA%` 里的链接写文件、改权限；读记录时也不顺着链接读。`SyncOnce` 因暂停标记挂起断网开关时，记录的过期时间就是标记的 `expiresAt`，到期前之后的运行不动它，到期后下一次运行（包括正在运行的 `Watch`）恢复。`Manage-WindowsKillSwitch.ps1 -Action Suspend`/`Resume` 成功后删掉这条记录，免得之后的守护撤回手工操作。
- **修复：暂停标记损坏或缺 `expiresAt` 时无限期暂停。** 现在不是 JSON、没有 `expiresAt`、时间解析不出来或超过 64 KB 的标记一律按已过期处理（保持武装）并打印警告，但不删除该文件（可能是误填路径指到的用户文件）；只删除合法且已过期的标记（`Evaluate` 只读不删）。也兼容 PowerShell 7 的 `ConvertFrom-Json` 把时间转成 `DateTime` 的情况；不带时区的时间在 5.1 和 7 上都按 UTC 计。
- **修复：守护循环里一次异常就整个退出。** 现在单次检查出错记日志、打印警告后继续，连续 5 次出错才退出并给出提示（退出前照样恢复）。

### 管理脚本（`Manage-WindowsKillSwitch.ps1`、`Manage-WindowsLanDnsGuard.ps1`）

- **修复：解锁被脚本目录检查挡住。** 脚本放在 `C:\` 下新建的文件夹（`Authenticated Users` 可改）或 OneDrive 桌面（重定向目录）时，`Remove` 和 `Suspend` 也会被拒绝，把人锁在网外。现在 `Remove`、`Suspend` 只打印警告并继续（它们只关闭或删除本工具包建的规则）；`Install`、`Resume` 仍然拒绝，报错里附上不用脚本、手工关闭规则的命令。做法参考 PR #3 的同一处改动，只挑了这一条。
- **修复：`-IncludeAllPhysicalAdapters` 遇到没有 IP 接口的物理网卡时 `Install` 失败。** 云主机实跑时发现：Hyper-V 网卡背后的 SR-IOV 虚拟功能网卡是处于连接状态的物理网卡，却没有 IP 接口，Windows 防火墙拒绝把规则绑到它上面，两个脚本的 `Install` 都报 `The specified interface was not found on the system`。现在跳过这种网卡并提示，它不算“没覆盖的活动物理网卡”，`Status` 列在 `PhysicalAdaptersWithoutIpInterface` 里；用 `-InterfaceAlias` 点名它会被拒绝并说明原因。网卡组合或网桥的成员、绑在 Hyper-V 外部虚拟交换机上的网卡按同样的道理处理（没有在这几种机器上实跑）。没处于连接状态的网卡和读不到 IP 接口列表时，处理方式不变。
- **修复：LAN DNS Guard 启用规则后自己的核对通不过。** 云主机实跑时发现：脚本要求有效规则的 `EnforcementStatus` 是单独一个 `Full`，Windows Server 2025 对正在生效的规则报告的是列表 `ProfileInactive, Enforced`。`Resume` 启用规则后报核对失败，`Status` 的 `MatchedPlan` 一直是 `false`，不带 `-StartSuspended` 的 `Install` 会回退。现在列表里有 `Enforced`（或 `Full`、`1`）且其余只有 `ProfileInactive` 时算生效。

### CI

- 新增 `.github/workflows/windows-live.yml` 和 `tools/ci/windows-live.ps1`：改动 `.ps1` 的 pull request 上，在 `windows-latest` 云主机上对真实防火墙实跑（会让云主机短暂断网；脚本的 `finally` 一定执行 `Remove` 并按规则组名再删一遍，另有看门狗进程）。结果写在每次运行的 Summary 里，包括这台云主机验证不了的项目。它不在 `release.yml` 的发布门槛里。

### 文档

- [WINDOWS-KILL-SWITCH.md](WINDOWS-KILL-SWITCH.md)：守护一节按新行为重写（`Unknown`、认证页挂起时限、退出恢复与下次运行兜底、带断网开关时如何登录认证页）；已知问题第 7、8 条写明在 Windows Server 2025 云主机上实跑过什么、Windows 11 客户端和 Wi-Fi 切换未验证，“消除 4003”一类说法改为“设计上避免切网时立即触发，真机未验证”；新增第 9 条记录本段修复与仍未验证的部分，第 10、11 条记录云主机实跑时发现的两个问题；新增“在 Windows 云主机上实跑过什么”一小节；`DnsCachedBeforeProbe` 注明非管理员窗口里 `Get-DnsClientCache` 返回 0 行，要用管理员窗口。
- 离线工作台（[docs/index.html](docs/index.html)、[docs/app.js](docs/app.js)）与 v0.4.3、v0.4.4 发布说明里的同类说法一并加了限定。

### 未处理

- `Test-ProxyState.ps1` 默认把两个地址族混在一起预检（见 WINDOWS-KILL-SWITCH.md 已知问题第 4 条）、体检按规则名把第三方规则算作微软自带、几处退出码与网卡口径不一致，这一版没有改。

## v0.4.4（2026-12-02）— 任意 Wi-Fi 自适应防护、防火墙挂起恢复、防自锁加固与无线 4003 诊断

本版本针对实机使用静态物理网卡防 DNS 旁路与断网开关时暴露的「断 TUN 全机 DNS 自锁」「酒店/校园认证页死锁」「`WLAN AutoConfig` 事件 4003 无线驱动重置」以及「日志目录失败阻断卸载」等关键痛点进行系统性加固。

### 任意 Wi-Fi 自适应与防自锁守护（`Watch-WindowsTunnelGuard.ps1`）

- **新增隧道与上游网络生命周期联动守护**（支持 `-Action Evaluate` / `SyncOnce` / `Watch`）：
  - `Evaluate` 支持普通用户只读执行，输出完全脱敏的上游可用性、16 位 SHA-256 网络签名（绝不打印原始 SSID 或内网 IP）、隧道激活状态、Windows NCSI 状态、托管规则状态及建议决策。
  - `Watch` 在物理网卡切换 Wi-Fi 或网络签名变化时立即挂起 `CPPEK-LanDnsGuard-v1` 并进入可配置的切网宽限期（`-GraceSeconds`，默认 `15` 秒），留足 DHCP 续租与 NCSI 探测窗口，设计上避免切网瞬间立即触发 `WLAN AutoConfig 4003` 重置无线驱动（Windows 真机未验证），**无需关闭系统 `EnableActiveProbing`**。
  - 可选 `-PortalPreset global|cn` 与受限验证的纯 `http://` `-PortalProbeUrl`（拒绝 `https://`、私网 IP、凭据与参数）：在认证页未放行（`Portal`/`Blocked`）时保持阻断挂起，在已连通巡检中连续 2 次确认被劫持（忽略单次偶发或 `000` 超时）才退避放行；认证返回 `204` 后按宽限期重新武装。
  - 支持 `-ManageKillSwitch`（默认关闭，按需在认证页或暂停期联动挂起/恢复 `CPPEK-KillSwitch-v1`）与 `-PauseFilePath`（支持 JSON `{"expiresAt": "..."}` 到期自动清理恢复）。
  - `Watch` 退出时（`finally`）默认自动挂起 `CPPEK-LanDnsGuard-v1`（加 `-KeepStateOnExit` 才保留），避免守护停止后残留孤立静态 53 端口封锁。

### Windows 防火墙挂起 / 恢复与解锁兜底（`Manage-WindowsKillSwitch.ps1`、`Manage-WindowsLanDnsGuard.ps1`）

- **新增 `-Action Suspend` 与 `-Action Resume`（及 `-RequireActiveTunnel`）**：两份管理脚本均支持在不删除规则、不导丢参数的前提下临时挂起并在隧道就绪后恢复（加 `-RequireActiveTunnel` 时若无活动隧道默认/分裂默认路由则拒绝启用并以退出码 `2` 返回 `deferred-no-tunnel`）；`-Action Status` 同步报告 `GuardState`（`not-installed`/`armed`/`suspended`/`partial`），LAN DNS Guard 另增加 `ArmedCount` 与 `SuspendedCount` 及 `-StartSuspended` 安装选项。
- **日志失败强制解锁修复**：同步把 `Manage-WindowsLanDnsGuard.ps1` 的容错日志机制补齐至 `Manage-WindowsKillSwitch.ps1`——`Remove` 与 `Suspend` 在 `-LogDirectory` 不可写、不存在或被重定向时仅打印告警并返回 `LogPath = null`，**绝不中断解锁流程**；同时若存在未修改/外来已启用规则，返回 `suspended-other-rules-remain`（退出码 `2`）明确提示。

### 只读防火墙、NCSI 与无线 4003 诊断（`Inspect-WindowsFirewall.ps1`）

- **新增 4 项零敏感信息诊断字段与自锁告警**：增加 `ActiveTunnelAdapterCount`、`ManagedGuardRules`（`PersistentStore` 下两套托管规则集的启用/禁用计数）、`NcsiActiveProbing`（读取 `EnableActiveProbing` 与策略 `NoActiveProbe` 判断原生认证页探测是否被误关）及 `WlanAutoConfig4003`（统计过去 24 小时 `Microsoft-Windows-WLAN-AutoConfig/Operational` 事件 4003 次数，日志不可用时安全记为 `unavailable`）。若检测到无活动隧道却残留启用的 53 端口阻断、或 `EnableActiveProbing` 被关闭、或过去 24 小时发生过 4003 重置，自动在 `Warnings` 中发出提示。

### 文档、离线工作台与回归测试

- 更新 [WINDOWS-KILL-SWITCH.md](WINDOWS-KILL-SWITCH.md)、[CLAUDE-PROXY-OPTIMIZATION-GUIDE.md](CLAUDE-PROXY-OPTIMIZATION-GUIDE.md)、[PRIVACY-CHECKLIST.md](PRIVACY-CHECKLIST.md)、[docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md](docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md)、[README.md](README.md) 与离线工作台 UI（[docs/index.html](docs/index.html)、[docs/app.js](docs/app.js)），补充任意 Wi-Fi 联动指南、TCP/443 IP 直连 DoH（`223.5.5.5`/`1.12.12.12`）、开启 `ServeStale` 并关闭并发双发（`ParallelQuery = false`）防 DoH 风暴建议及无线网卡调优安全提示。
- 新增 [test_tunnel_guard_watcher.py](test_tunnel_guard_watcher.py)（全桩模拟，覆盖 `Evaluate`/`SyncOnce`/`Watch` 宽限期、Captive Portal 联动与 2 次劫持防抖、TTL 暂停标记、退出自动挂起与不安全探测 URL 拦截），并扩展 `test_kill_switch_powershell.py`、`test_lan_dns_guard_safety.py` 与 `test_tunnel_names.py` 跨脚本隧道正则及 ACL 位掩码一致检查。

## v0.4.3（2026-11-29）— Windows 防火墙与断网开关修复、备份防同步与排除会话、供应链锁定与边界说明补全

本版本汇总 `v0.4.2` 之后的全部修复，修复 Windows 11 断网开关 `::/0` 安装报错与卸载残留规则静默返回问题，收紧 LAN DNS Guard 分阶段安装与回退，支持 Windows 备份拦截 OneDrive 同步目录与排除 Claude 会话记录，增加上游名单刷新哈希锁定开关，将 CI/发布工作流的 GitHub Actions 固定为完整 40 位提交哈希，并在文档中补齐环境变量功能取舍、路由公共域名与 `udp/443` 副作用及地区政策边界。

### Windows 防火墙与断网开关（`Manage-WindowsKillSwitch.ps1`、`Manage-WindowsLanDnsGuard.ps1`、`build_kill_switch.py`、`docs/app.js`）

- **修复 Windows 11 拒绝 `::/0` 导致断网开关无法安装**（桩测试通过；v0.4.5 开发期间在 Windows Server 2025 云主机上建成并读回两段规则，Windows 11 客户端未验证）：Windows 11（如 Build 26200）的 `New-NetFirewallRule` 拒绝 `-RemoteAddress '::/0'` 并抛出 `CimException`（地址无效）。现将断网开关 IPv6 阻断规则拆分为等价的 `@('::/1', '8000::/1')` 两段，同步更新 `Manage-WindowsKillSwitch.ps1`（含地址归一化）、`build_kill_switch.py` 与离线工作台 `docs/app.js` 规划器。
- **修复断网开关 `Remove` 在残留规则存在时仍输出 `removed`**：`Manage-WindowsKillSwitch.ps1` 的规则枚举同时纳入同名前缀 `CPPEK-KillSwitch-v1-*`；`-Action Remove` 删除归属本工具包的规则后复查 `ForeignOrUnexpectedRules`，若仍有描述被修改或同组/同前缀外来规则，返回 `Status = removed-other-rules-remain`、列出 `RemovedRules` 与 `RemainingRules` 并以退出码 `2` 结束。
- **修正两份管理脚本的目录 ACL 写权限掩码与 LAN DNS Guard 分阶段回退**：正常读取和执行授权（如 `C:\Program Files` 下的受保护子目录）不再触发写权限误判。`Manage-WindowsLanDnsGuard.ps1` 安装前检查有效防火墙配置排除的网卡、持久与有效规则来源；用互斥锁串行执行安装与删除，分阶段创建禁用规则、复核、启用并再次检查，出错时撤销已创建规则并明确报告回退结果；卸载遇到外来规则时同样返回 `removed-other-rules-remain`（退出码 `2`）。
- **补齐 PowerShell 管理脚本的行为级桩测试**：`test_kill_switch_powershell.py` 与 `test_lan_dns_guard_safety.py` 在 Windows PowerShell 中用桩命令覆盖断网开关（`Install` 传入 `::/1` + `8000::/1`、`Remove` 残留规则返回退出码 `2`）和 LAN DNS Guard（分阶段安装、中途失败回退、外来规则拦截）的核心分支。

### 环境审计与备份

- **Windows 备份拦截 OneDrive 同步目录**：`config_snapshot.py` 在 Windows 上检测环境变量 `OneDrive`、`OneDriveConsumer`、`OneDriveCommercial` 指向的同步目录，`config_snapshot.py backup` 与 `claude_local_data.py backup` 直接拒绝写入或从同步目录备份，`claude_local_data.py audit` 将其标为 `network_or_synced_storage: true`。
- **Claude 本地数据备份支持 `--exclude-sessions`**：`claude_local_data.py` 的 `audit` 与 `backup` 新增 `--exclude-sessions`，可在备份配置、记忆与插件元数据时排除含明文对话记录的 `projects/` 与 `history.jsonl`，并在 `audit` 输出与快照 `manifest.json` 中记录 `sessions_excluded: true`。
- Unix 和 Windows 的隧道识别支持 `Meta`、`Meta0` 等编号名称，以及 `meta_tun`、`Meta-TUN1` 等明确标识隧道的名称。探测按活动路由的接口判断，避开名称相似的物理网卡；已有的分地址族验收限制见 [Windows 说明](WINDOWS-KILL-SWITCH.md)。
- Claude Code 配置审计按控制用途合并环境变量别名，分别报告反馈调查和 WebFetch 安全预检的配置。读取用户配置和所选项目的共享/本地配置，来源损坏或项目是否受信任会改变结论时保留未知。输出不包含服务器地址、命令或变量值。参考 [环境变量](https://code.claude.com/docs/en/env-vars) 和 [设置项](https://code.claude.com/docs/en/settings-reference)。
- **上游名单刷新新增 `--require-pinned` 与模式显式切换**：`refresh_allowlists.py` 新增 `--require-pinned`，开启后若未提供 `--from-directory`、`--commit <40位SHA>` 或同时提供两侧 `--expected-*-sha256` 摘要，拒绝从上游可变的 `release` 分支拉取；同时支持 `--claude-ecosystem` 沿用随包四条生态前缀或 `--generic` 生成六条通用分流规则，新旧模式使用独立预览文件。
- 备份扫描区分短选项 `-H` 和 `-h`；写成一项、不带空格的 `--header=名字: 值`、`-H=名字: 值`（`.mcp.json` 的参数列表里，以及 hook 或 statusLine 命令里）也按请求头查明文密钥（`--header=Accept: application/json` 与环境变量引用照旧放行）。迁移说明补充了用户状态文件中 local/user 作用域的 MCP 配置。Windows 的进程停用检查和体检共用系统 PowerShell 定位，在 WOW64 中优先使用可用的 Sysnative。
- 导出 ZIP 时保留 `.gitignore`，以便在解压目录新建 Git 仓库时自动忽略本机体检报告、日志和防火墙备份。以 `env-health` 开头的 JSON 体检报告也留在本机。

### CI 和发布流程（`.github/workflows/`、`tools/ci/`）

- **GitHub Actions 固定完整 40 位提交哈希**：`tests.yml` 与 `release.yml` 中引用的 GitHub Actions 全部从主版本标签改为完整 40 位 commit SHA，并在 `test_public_release.py` 新增 `test_github_actions_workflows_pin_full_commit_shas` 回归门禁。
- `tests.yml`：ubuntu 的两个任务（Python 3.10、3.13）跑完全套以后，在“Windows 模拟”下再跑一遍全套：临时目录是指向真实目录的符号链接（像 Windows runner 临时目录的 8.3 短名，拿到的路径和解析以后的不一样），路径里有空格和中文（其中几个字 cp950 里没有）；交给子进程的文本输入和只写模式（`w`、`a`、`x`）打开的文本文件用 CRLF 换行（读写模式 `r+`、`w+`、`a+` 不改：改了读回来的换行就和 Windows 不一样了，所以这几种模式的写入没有模拟，自检里查 `w+` 读回来是 `\n`）；`~名字` 按 ntpath 的规则展开成家目录旁边的同名目录；输出编码 cp950。模拟用的 `tools/ci/sitecustomize.py` 只在这一步经 `PYTHONPATH` 加载，在 Windows 上什么都不做，不进发布包；先跑一遍自检，确认几样模拟确实生效。它只是近似：不改 `os.sep`、`sys.platform`、盘符、文件名大小写和路径长度规则，只能在 Windows 上跑的用例照旧跳过，真正的 Windows 结果仍看 windows-latest。拿 PR #1 当时在 Windows CI 上红过的两个提交（`439f2c0`、`087e96d`）试过：在本机原样跑全绿；在模拟下，Windows CI 上红过的那 4 项都红了，另外还红了两项后来已经修掉的问题（`config_snapshot.py` 打印路径遇到 cp950 里没有的字就报错，`087e96d` 修了；Linux 挂载表用例遇到带空格的临时路径不对，`80dc14d` 修了）。
- `tests.yml`：Windows 任务在跑测试之前打印 Python、git、Node.js、PowerShell 7 和 Windows PowerShell 的版本，系统 ANSI/OEM 代码页和控制台代码页，Python 看到的编码，临时目录和它解析以后的路径。
- `tests.yml` 新增 `archive` 任务：用和 `release.yml` 相同的 `git archive` 命令打包，解到带空格和中文的目录，在 ubuntu-latest 和 windows-latest 上各用 Python 3.13 跑一遍全套；先确认包里没有 `tools/`、`.github/`、`.gitattributes`、`docs/releases/`，日志里打印包内文件数和内容摘要，两种系统可以对照是不是同一份内容。包里没有 `tools/`，自动同步的用例在这个任务里显示为跳过。
- `tests.yml` 可以手动运行（`workflow_dispatch`），给发布前补跑用。
- `release.yml` 打包前查要打包的那个提交上“测试”工作流的结果：只认 push 和手动运行（pull request 测的是合并结果，不是这个提交本身）；这个提交上还有没跑完的就拒绝；取最近开始的一次，结论必须是 success，`tests` 的三个任务和 `archive` 的两个任务都要在、都要是 success（这次运行里另有别的任务的，也要是 success）。没有记录、还在跑、少了任务、有任务没过都拒绝发布，什么都不建；加 `archive` 任务以前的提交（v0.4.2 和更早）上没有发布包两项，用这个工作流发不了；重跑办法写在 `release.yml` 开头（Re-run all jobs；没有记录时在“测试”里 Run workflow，选指向这个提交的分支或标签）。工作流的权限加了 `actions: read`，用来读运行记录。
- `test_public_release.py` 新增检查：`release.yml` 闸门里列的五个任务名（`tests` 三个、`archive` 两个）和 `tests.yml` 的矩阵对得上，查测试结果在打包之前，`tests.yml` 可以手动运行。
- `test_public_release.py` 新增发布闸门的行为测试：从 `release.yml` 里取出“查测试结果”那一步的脚本原样运行，`gh` 换成假的（按构造的运行记录回答，`--jq` 的过滤式交给 jq），试全绿、重跑转绿、没有记录、别的提交上的运行、只有 pull request 的运行、最近一次没过、还在跑或排队、结论不是 success、少了任务（包括整次运行里没有发布包两项）、有任务没过或被跳过、接口出错，核对退出码和拒绝的原因。闸门里的每一项检查（只认 push 和手动运行、按提交查、取最近开始的一次、没跑完就拒绝、结论必须是 success、逐个任务查）改松了，都有用例变红。只在 Linux 上跑（发布工作流跑在 ubuntu-latest），没有 bash 或 jq 时跳过，在 GitHub Actions 上缺了就报错、不跳过；发布包里没有 `.github/`，在包里显示为跳过。

### 自动同步（`tools/auto_update.py`、`AUTO-UPDATE.md`）

- 标准错误也设成 UTF-8（写不出的字符转义成 `\uXXXX` 这类写法）：参数解析出错的提示和脚本自己的记录编码一致，`>> 日志 2>&1` 写出来的日志不再混着两种编码。Python 打不开脚本（`can't open file`）的那一行在脚本运行之前写出，仍按系统代码页。`AUTO-UPDATE.md` 里日志编码的说明照改。
- 新增测试：输出编码是 cp950 时，参数解析出错的提示按 UTF-8 写出，简体字不再变成 `\uXXXX`；在本进程里调用 `main()` 的那项测试同时接管标准错误，不再改动测试运行器自己的输出流。

### 文档、取舍与边界说明（`README.md`、`PRIVACY-CHECKLIST.md`、`CLAUDE-PROXY-OPTIMIZATION-GUIDE.md`、`WINDOWS-KILL-SWITCH.md`、`docs/`）

- **补齐 `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` 等环境变量的功能取舍**：明确说明开启后会一并停用远程特性开关评估（Channels、`/rc` 远程控制等受控功能会静默不可用，参见 `anthropics/claude-code#36460`），同时关闭自动更新、错误上报与 `/feedback`（需手动跟进版本升级）；部分变量按“已设置”生效，恢复默认须删除变量键而非改成 `0` 或 `false`；这 5 项仅管运营遥测，不涉及模型训练设置。
- **补齐路由预设的公共域名外溢与全局 `udp/443` 副作用**：明确说明 30 项生态条目含 `cdnjs`、`jsdelivr`、`recaptcha.net`、`stripe.com`、`sentry.io` 等共用域名（分流模式下其他网站用到它们也走代理），且分流预设与全局预设均在顶部屏蔽所有经过代理客户端的 `udp/443`（HTTP/3）。
- **明确快照未加密前提、未签名脚本注意事项与地区合规边界**：写清两类快照均为明文、`.ps1` 脚本未做代码签名（需先审阅源码、每步先 `Preview`、预先保存手工撤销命令、勿在公司电脑盲试），以及 Anthropic 支持地区政策按实际物理位置判定（中国大陆、香港和澳门不在支持名单内，防泄漏改变不了物理位置，不能规避平台条款）。

### 升级要注意

- **已安装过旧版 Windows 断网开关的机器**：旧版规则使用 `::/0`（若曾在较老系统上装成），升级到 `v0.4.3` 后 `Status` 会判定与新的 `@('::/1', '8000::/1')` 计划不一致；请先运行 `-Action Remove` 清理旧规则，再用新脚本 `-Action Preview`、`Install`、`Status`。
- **使用自动同步（`tools/auto_update.py`）的维护者**：这一版在仓库里修改了多个本机源目录维护的 `.py`、`.ps1`、单测与 [WINDOWS-KILL-SWITCH.md](WINDOWS-KILL-SWITCH.md)。下次运行自动同步前，请先把这些文件拷回本机源目录，否则同步脚本会把它们列为人工改动并停下（详见 [AUTO-UPDATE.md](AUTO-UPDATE.md) 的“仓库里人工改过的文件”）。

### 已知问题与验证边界

- **仍保留的已知限制**（详见 [WINDOWS-KILL-SWITCH.md](WINDOWS-KILL-SWITCH.md) 的「已知问题与版本修复记录」）：`Test-ProxyState.ps1` 默认 `-AddressFamily auto` 混检 IPv4 与 IPv6（单 IPv4 TUN 请加 `-AddressFamily ipv4`）；个别网卡 `Get-NetAdapter -Physical` 与 `HardwareInterface` 口径可能不一致；虚拟网卡（如 Hyper-V 外部虚拟交换机 `vEthernet`）不纳入保护范围；Windows 备份只自动识别 `OneDrive*` 环境变量同步目录，第三方网盘目录仍需自行避开。
- **验证范围**：在简体中文 Windows 11 真机上用 Python、Node.js 与 Windows PowerShell 跑通全套离线测试（含 PowerShell 桩测试下的断网开关与 LAN DNS Guard 安装/卸载/回退分支、离线网页算法对账与链接锚点校验）；CI 不会改动 runner 的真实系统防火墙或连接真实代理节点，真实主机上的断线与 5157 阻断事件仍须按文档受控实测；macOS 路由判定仍基于合成 `netstat` 样本；`release.yml` 发布闸门需推送到 GitHub 待 `tests.yml` 全绿后实跑验收。

## v0.4.2（2026-11-27）— 自动同步默认不推送、体检与备份检查收紧、文档与脚本行为对齐

> **升级前先看：自动同步的行为变了。** 默认不再推送，要推必须加 `--push`；工作区不干净时拒绝运行；源目录里的新文件要用 `--allow-new` 点名；仓库里人工改过的文件不会再被源目录悄悄覆盖。靠定时任务自动推送的，要自己改任务的命令行，详见 [AUTO-UPDATE.md](AUTO-UPDATE.md)。这一版没有改任何 `.ps1` 脚本。

### 补记：2026-11-25 的修复（提交 `db8187e`）

这次修复在 v0.4.1 标签之后提交，当时没有记进版本记录，也没有单独发布，所以从发布页下载 v0.4.1 的人没有拿到它。它改了 `config_snapshot.py`、`environment_report.py`、`inspect_unix_network.py` 和 `test_environment_report.py`：

- 体检报告按 Unix 采集器实际输出的 `candidate_interface_types` 字段读取默认路由的接口类型。
- 采集器不可用时，相关检查记为 `unknown`，不再拿缺省数据判定。
- 调用子进程时标准输入改为空设备，不再继承终端。

### 自动同步（`tools/auto_update.py`、`AUTO-UPDATE.md`、`.gitignore`）

- **默认不推送**，新增 `--push`：只推 `main` 或本机记录的 origin 默认分支；待推送的提交里作者或提交者邮箱不是 noreply 地址时不推。旧的 `--no-push` 照旧能用，和 `--push` 同时给会报错。推送前不会先 `git fetch`。
- 开工前工作区必须干净，否则列出文件、什么都不动（退出码 2）。未跟踪的文件不受 `status.showUntrackedFiles` 配置影响，照样算不干净；已跟踪的文件标记了 assume-unchanged 或 skip-worktree（`git status` 看不到它们的本地改动）也拒绝。
- 动手之前再查一遍：要写入或删除的文件是符号链接或 Windows 目录联接（junction），或在这样的目录里、要新增的文件在工作区里已有同名文件、要覆盖或删除的文件在工作区里和最后一次提交不一样，都停下列出（退出码 2）。源目录里的新文件和已跟踪的文件名只差大小写时也停下，提示先在仓库里 `git mv`：Windows 和 macOS 把两个名字当成同一个文件。
- git 拒绝在仓库里工作时（例如目录所有者是别的账户，git 报 `detected dubious ownership`），拒绝信息里带上 git 的原话和它给出的 `safe.directory` 处理办法，不再只说“不是 git 工作区”。
- 单元测试和名单预览子进程的输出按子进程实际写出的编码读取（中文 Windows 上是 cp950 或 cp936），测试失败时日志里的中文路径和断言信息不再是乱码。
- 失败时只还原这次同步动过的文件：覆盖和删除的用 `git checkout HEAD --` 取回，新写入的删掉；不再执行 `git reset --hard` 和 `git clean`。`--no-sync` 下失败不回滚；提交以后的失败（打包、推送）退出码 3，提交保留；提交刚做完、还没来得及记下就按了 Ctrl+C 的，也按提交以后处理，不再把已提交的新文件从工作区删掉。回滚日志只计实际取回和删掉的文件。
- 源目录里仓库没跟踪过的新文件要用 `--allow-new 路径` 逐个点名，点名的照样过闸门；文档教人生成的本机输出（`env-health.html`、`evidence/`、`*.wfw`、`*.jsonl`）和 `.gitignore` 忽略的文件不拷。
- 仓库里人工改过的文件（最后一次提交不是 `auto-update:` 开头）要被源目录覆盖或删除时停下列出；`--source-wins` 放行。
- 只删除已跟踪、源目录里已经没有的文件；仓库目录里没跟踪的和被忽略的本机文件不删不改。
- 本机打包改用 `git archive`，排除规则和发布工作流相同；日志列出新增、覆盖、删除的文件和 `git diff --stat`，被跳过的测试逐条写进日志，被 `.gitignore` 忽略而没拷的文件按顶层目录合并计数；打包失败时删掉 `.part`；版本号改从 `environment_report.KIT_VERSION` 取。
- 隐私闸门加固：识别 UTF-8/16/32 的 BOM 后再扫；协议名不分大小写，补了 `hy2`；带账号口令的 socks、http(s) 地址；不依赖本机用户名的用户目录路径规则（占位符和 `alice`、`john` 这类文档示例名放行，但当前账户名照查，只有 CI、容器和系统账户例外）；符号链接按它指向的路径文字扫描；不在允许清单里的邮箱和 noreply 背后的登录名；已跟踪或要加入的文件里任意层级的私有目录名（根目录下被 `.gitignore` 忽略的本机副本不再拦）；没有 BOM 的未知二进制文件直接拦下；扫描范围改为 git 已跟踪和这次要加入的文件，被忽略的不扫。闸门仍然只是辅助检查，不查的东西见 `AUTO-UPDATE.md`。
- `AUTO-UPDATE.md`：Windows 定时任务改成经 `cmd.exe` 把输出追加到日志文件，脚本写绝对路径，写明“起始于”不加引号、路径末尾不带 `\`、运行中别关弹出的窗口（关窗口、结束任务不会还原，以及之后怎样手工还原）、退出码 2 时怎样从日志分辨原因；手动运行改用 `py -3`。
- `.gitignore` 增加本机输出（根目录 `.html`、证据目录、防火墙备份和日志）、本机环境与编辑器杂项、私有资料目录。
- 新增 `test_auto_update.py`：在临时目录里建源目录、仓库和本机裸仓库来跑脚本；没有 `tools/` 或 `git` 时跳过。

### 统一体检（`environment_report.py`、`audit_client_boundary.py`、`inspect_unix_network.py`）

- 「默认路由与 IPv6 暴露面」：macOS 上带 `I` 标志的接口作用域默认路由不再算作可转发候选，单独计数；IPv6 同时有隧道和非隧道默认路由时，Linux 记 `unknown`，macOS 只有隧道分流路由覆盖 `2000::/3` 才算通过；IPv6 路由表读不到记 `unknown`，并和“内核没开 IPv6”分开；隧道网卡名补了 `ipsec`。
- Windows 的系统 DNS 检查要所有有解析器的网卡都满足才算通过，否则 `unknown`，说明里按“地址族 #接口编号”列出不满足的行（TUN 网卡、虚拟网卡和 IPv6 记录也算在内）；Windows 路由检查的说明写明没有采集接口类型。
- 本地 MCP 计数：计入 `~/.claude.json` 里 `projects.*.mcpServers`；给了 `--project-dir` 时计入项目的 `.mcp.json`（`audit_client_boundary.py` 也新增 `--project-dir`）；读取上限放到 32 MiB；读不了的配置单独计数，数到 0 而又有读不了的记 `unknown`；设了 `CLAUDE_CONFIG_DIR` 或 `--config-dir` 时也读该目录下的 `.claude.json`（客户端是否这样存放没有核对）。
- CLI 五个开关：`settings.json` 读不了（符号链接、过大、不是合法 JSON）、值认不出（例如 `on`）、进程环境和 `settings.json` 不一致时记 `unknown`，不再记缺口。
- 本地数据盘点有进不去的位置时记 `unknown`，提示可用 `--config-dir` 传真实路径。
- `--json-out`、`--html-out` 在 macOS 和 Linux 上写成只有自己能读写的文件（0600；Windows 上沿用所在文件夹的权限），两份输出都先生成再写盘，写不进去时报一行错；`--from-json` 遇到字段类型不对或超过 16 MiB 的文件报一行错（退出码 2），不再打出 traceback。
- HTML 体检单的范围说明写明包含宿主机时区、UTC 偏移与区域语言。
- JSON 新增字段：`clientBoundary.data` 里的 `localMcpBridges.claudeDesktopMcpUnreadableConfigCount`、`localMcpBridges.claudeCliMcpUnreadableConfigCount`、`localMcpBridges.projectMcpConfigInspected`、`cliSettingsReadState`、`cliAntiTelemetryUndetermined`；macOS 的 `network.data` 里的 `interface_scoped_route_count` 与 `tunnel_split_prefixes`。旧的报告 JSON 用 `--from-json` 照样能读。

### 备份（`claude_local_data.py`、`config_snapshot.py`）

- `claude_local_data.py` 的明文密钥检查覆盖面加宽：`.mcp.json` 参数列表里的每个字符串都查，认得 `--api-key 值`、`--token=值` 和请求头写法；`env`、`headers` 下按整词认 `TOKEN`、`KEY`、`SECRET`、`PASSWORD`、`PWD`、`PAT`、`COOKIE` 等，以及以 `Auth` 结尾的名字（如 `X-Auth`）；任何位置以 `token` 结尾的键名（`auth.token`、`apiToken`）；URL 里的 `用户:口令@`、`?token=` 和 `#access_token=`；常见密钥形状不再要求出现在开头；新增 PEM 私钥头；重复键两个值都查。`apiKeyHelper` 这类值是脚本路径的设置、权限规则里的命令名（如 `Bash(gh auth token:*)`）、`--key` 后面的文件路径、对环境变量的引用（`${变量}`、`$变量`、PowerShell 的 `$env:变量` 和 `${env:变量}`、cmd 的 `%变量%`）不再误报。藏在 URL 路径里的令牌、写成 JSON 数字的值、`-p` 这类短参数后面的值、hook 或 statusLine 命令里用空格隔开的 `--api-key 值`、命令里加了引号的赋值（`export API_TOKEN="…"`、`$env:API_TOKEN="…"`，常见密钥形状除外）仍然查不出来。
- 新的“名字=值”“名字: 值”扫描不把这些当成密钥：grep 或 rg 的匹配模式（值以 `|`、`\`、`(`、`[` 开头，如 `'token=|password='`、`'token=\w+'`）；冒号后面是几个词的提示文字（如 `echo 'Password: not stored here'`），但 `Authorization`、`Cookie`、`X-Api-Key` 等认证请求头和 `-H`/`--header` 后面的请求头照查；以 `limit`、`max`、`min`、`count`、`size`、`length`、`domain` 结尾的名字（`--token-limit=200000`、`TOKEN_LIMIT`、`COOKIE_DOMAIN`）。hook 或 statusLine 命令里的“名字=一个词”“名字: 一个词”仍可能误报，报错会列出键路径，确认后可加 `--allow-inline-secrets`。
- 不是严格 JSON 的 `settings.json`、`settings.local.json`、`.mcp.json`（带注释、尾逗号、非 UTF-8、嵌套过深）按“无法确认”拒绝，以前是静默放行；空文件照常通过，`audit_client_boundary.py` 和统一体检也把空文件当成“读到了、什么都没配”，不再记成读不了。
- `claude_local_data.py` 的快照先在一个和最终路径一样长的暂存目录里建好、校验，再改名发布：Windows 没开长路径时，以前可能在暂存目录里校验通过，改成更长的最终名字以后却打不开。路径超过 Windows 长度上限时，报错多一句说明（只说长度，不打印路径）。`config_snapshot.py` 的暂存方式没有改，发布名仍比暂存名长 1 个字符。
- 三个脚本（`config_snapshot.py`、`claude_local_data.py`、`refresh_allowlists.py`）打印路径时，遇到输出编码里没有的字（输出重定向或经管道时，繁体中文 Windows 用 cp950，没有简体字）改成 `\uXXXX` 输出，不再在备份、快照或预览已经做完以后报“stopped”。
- `--allow-inline-secrets` 照样检查、照样备份，并在 stderr 列出放过了哪些文件和键名；报错最多列 10 处“文件标签: 键路径”，不打印值。
- 备份成功后打印按文件名排除了几个条目（`.env*`、密钥和凭据文件、`.git`），`manifest.json` 新增 `excluded_secret_entries`；格式号仍是 2，新旧版本的快照互相读得回。
- 快照目录里多出的文件（例如 `.DS_Store`）在报错里点名；符号链接导致拒绝时说出处数和所在类别；两个工具的 `recover` 统一成“恢复目录不能在快照里面”，放快照的那个目录可以用。
- `claude_local_data.py audit` 在网络盘或同步目录上照常盘点，结果里注明 `network_or_synced_storage`；`backup` 仍然拒绝。
- Linux 挂载表：同一挂载点以后出现的记录为准，八进制转义全部解码，补了 ceph、glusterfs、virtiofs、vboxsf 等网络和共享文件系统。
- 超深嵌套、无法展开的 `~用户` 路径等引起的 `RuntimeError`、`RecursionError` 输出一行错误、返回 1。
- 导入时不再要求有家目录（默认备份目录用到时才计算）；`--backup-root` 的帮助写出默认位置；非 Windows 上 `restore --apply` 的报错提示改用 `recover`。

### 路由与移动端（`refresh_allowlists.py`、`mobile/`）

- Android 校验器：以前会打出 traceback 的输入（字段类型不对，比如 `domain` 写成数字、`outboundTag` 写成数组，或者嵌套过深）改为报一行错；以前能通过的文件照旧通过，检查没有加严（`domain`、`ip` 写成字符串而不是数组时照旧不一定报错）。通过时的文字改为实际检查的项目，并写明只做结构检查、不逐条比对。
- `refresh_allowlists.py`：拉到的网段和私网、CGNAT、链路本地、文档示例等保留段有重叠就拒绝（以前只拒绝完全落在保留段里的）；请求头不再带版本号。
- Shadowrocket 校验器的 `unsupported [General] setting` 报错补了一句检查范围。
- `mobile/README.md`：13 条规则逐条列出、没有兜底规则、导入前怎样备份和恢复、三端局域网直连写法的差别、域名策略没有实测、二维码容量、校验器实际查什么；iOS 模板改称“全代理模板”；出处改为公开链接。
- 测试：DoH 清单与代码里的清单一致；钉住 Android 紧凑版 JSON 和二维码的 SHA-256；去掉“文件存在才校验”。

### 文档与离线网页

- `WINDOWS-KILL-SWITCH.md`：断网开关一节先设执行策略（`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force`，不加 `-Force` 时 Windows PowerShell 5.1 会先问、默认答“否”），`Remove` 另给不依赖会话设置的写法；更新保护范围要先 `Remove` 再 `Install`，两步之间不受保护；虚拟网卡选不进保护范围；断网开关不导出 `.wfw`；LAN DNS Guard 的 `.wfw` 备份和日志在哪里、怎样导回、整份覆盖的后果；两个脚本的手工撤销与查看命令；参数表；断线演练各阶段和结果怎么读；5157 验收前先关 TUN；副作用集中列出；已知问题。
- README、代理指南、综合报告：代理指南里指向 LAN DNS Guard 副作用的链接改为指到那一节；README 补了 `refresh_allowlists.py` 的完整命令（输出目录放在仓库外）、Windows 上的 `py -3` 自检命令和备份的长路径说明；`.wfw` 备份只属于 LAN DNS Guard，“校验 SHA-256”改为“记录”；明文密钥检查只有 `claude_local_data.py` 有，备份一节补全各命令、默认位置和各平台实际查了什么；统一体检只报告是否装了桌面端，MSIX 放行规则看 `Inspect-WindowsFirewall.ps1`；三端规则的说法照实写；MSIX 防火墙冲突标为静态分析的推断；“39 个目标”的清单没有随仓库发布；手机端结论标明来自公开研究；测试项数不再写死；“全部公开链接”改为“主要背景来源”。`THIRD-PARTY-NOTICES.md` 里 `refresh_allowlists.py` 的上游改为它实际拉取的 `Loyalsoldier/clash-rules`。
- 离线网页：断网规划器的预览改用和脚本一样的规则名、端口区间与 `::/0`（`SchemaVersion` 2），规则数改为“共 N 条”；生成的命令改成和文档一样的 `Set-ExecutionPolicy -Scope Process … -Force` 加 `& .\Manage-WindowsKillSwitch.ps1 @settings`；卸载命令单独一块、单独复制；网卡名拒绝不可见字符和弯单引号；端口框清空时报错；本地存储被改坏时页面不再初始化到一半停下；勾选和切换后键盘焦点留在原处，选中的按钮加 `aria-pressed`；导出用本地日期；深色主题的主按钮改用深色字；按 Esc 收起小贴士；跟随系统的“减少动态效果”；清单页改称“参考 `PRIVACY-CHECKLIST.md` 整理”。
- 架构图：第 1 层补上 `environment_report.py`，去掉“加密盘”的说法和过时的版本号。
- `test_public_release.py` 新增检查：Markdown 里的 HTML 链接和页内锚点、离线网页的本地链接和脚本用到的元素、发布包里会断的链接（指向 `export-ignore` 的路径）、公开文件不得引用私有研究资料、网页断网预览与 `build_kill_switch.py` 整张规则表对账、网页命令里预览安装和卸载分开、各处版本号一致。
- CI：`tests.yml` 的注释照实写测试矩阵，加 20 分钟超时，`checkout` 不保留凭据。

### 已知问题（下一个版本修，要在 Windows 真机上验证）

这一版没有改任何 `.ps1`，下面几条照旧存在，手工处理办法见 [WINDOWS-KILL-SWITCH.md](WINDOWS-KILL-SWITCH.md) 的「已知问题」：

- 两个管理脚本的目录权限检查掩码算错，工具包放在 `C:\Program Files` 下时 `Install`、`Remove` 都被拒。
- 断网开关 `Remove` 只删名字、规则组、描述都对得上的规则，可能输出 `removed` 而同组规则还在，输出也不带 `ForeignOrUnexpectedRules`。
- LAN DNS Guard 的 `Install` 中途失败时不恢复原有规则；同组里有对不上的规则时整体拒绝卸载。
- `Test-ProxyState.ps1` 默认把 IPv4 和 IPv6 混在一起预检。
- 虚拟网卡选不进保护范围，建了外部虚拟交换机以后是否仍然覆盖没有实测，`Install`、`Status` 也不发警告。
- 其余较小的：DHCP 检测查不到接口时按没开处理、上游和 DHCP 同址时无法安装、两种“物理网卡”口径、OneDrive 目录和非 NTFS 卷的处理、PowerShell 与 Python 规划器的细节差异、`Install` 和 `Status` 的标准输出没有脱敏、两份管理脚本的同名函数和流程走样、防火墙体检的分类正则、隧道网卡正则各写一份、部分报错不够具体。

### 没有验证的

- PowerShell 脚本只在 CI 的 windows-latest（英文系统）上做过语法解析，并运行了两个管理脚本的 `Preview` 和验收脚本的一项参数检查；`Install`、`Remove`、`Status` 没有在 Windows 上运行过，离线网页生成的命令也没有在 PowerShell 里执行过。
- 没有 Mac 真机：macOS 的路由判定只用合成的 `netstat` 输出测过。
- 没有联网核对域名和网段清单（30 项生态条目、`160.79.104.0/21`、两个 IPv6 前缀）现在是否仍然准确，也没有核对上游名单会不会被新的网段检查误拒。
- 自动同步的新保护只在临时仓库里测过，没有在作者的机器和定时任务上跑过，也没有真推到 GitHub。
- 全套测试由 CI 在 ubuntu-latest 的 Python 3.10、3.13 和 windows-latest 的 Python 3.13 上跑（以合并前最后一次 CI 结果为准），本地另在 Linux 上用 Python 3.11、3.12、3.13 跑过。没有在中文（繁体或简体）Windows 上跑过：代码页、长路径、目录联接、文件名大小写这几类 Windows 情况是用模拟测的，`AUTO-UPDATE.md` 里把输出写进日志的 Windows 定时任务配法也没有在任务计划程序里实际建过。
- 离线网页没有在真实浏览器里打开过：焦点和深色主题对比度是按代码和公式核对的。
- 客户端的行为（Claude Code 的设置名和配置存放位置、v2rayNG 导入规则集是替换还是追加等）是凭了解写的，没有核对。

## 2026-11-24 文档修订（适用 v0.4.1）

- 公开综合报告补充了桌面图形报错和网络中断的排查方法，说明网关日志间隔与实际断网时长的区别。
- 检查清单、代理指南与离线工作台加入网页登录分步排查，记录提示原文、首次可见时间和对照结果。账号状态须由平台确认。

## v0.4.1（2026-11-23）— 统一三态体检单与工程边界补强

- **合并客户端边界审计与三态安全摘要**：`environment_report.py` 现自动合并 `audit_client_boundary.py`，新增 10 项三态核验摘要（`pass` 已通过 / `gap` 存在缺口 / `unknown` 未知盲区）与三层证据分级（`observed_local` / `static_config` / `external_blind_spot`），强制把外部出口 IP 信誉、运行态 GPU/TPM 健康度与平台地区政策显式标为 `unknown`。
- **一键导出离线可打印 HTML 体检单**：`environment_report.py` 新增 `--html-out`、`--json-out`、`--from-json` 与 `--quiet` 参数，输出零外部 CDN、全量 HTML 转义、支持直接打印存 PDF 的单文件离线体检单（拒绝通过符号链接写入）。
- **本地 MCP 桥接只读盘点**：`audit_client_boundary.py` 新增 `--config-dir` 参数与 `localMcpBridges` 字段，只读统计 Desktop/CLI 本地 MCP Server 配置数量（绝不输出名称、命令、参数或密钥）并在配置存在时提醒复核宿主机跨界元信息。
- **补强文档、清单与交互工作台**：在 `PRIVACY-CHECKLIST.md`、`docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md`、`CLAUDE-PROXY-OPTIMIZATION-GUIDE.md` 与 `docs/index.html` 中增补本地 MCP 桥接自查、出口 IP 历史信誉盲区提示、第 6 条误区（「网络层零泄露 ≠ 虚拟化/运行态无异常」的工程权衡）及对应交互检查项，并修正 UI 中 Unix 体检命令示例。

## v0.4.0（2026-11-23）— MIT 公开开源版

- **正式以 MIT 许可公开发布**：新增根目录 [LICENSE](LICENSE)（Copyright (c) 2026 Celeste）与清晰的 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
- **清理第三方原文镜像并重写干净版综合报告**：彻底移除此前私有备份中包含第三方原文和微信文章的 `research-reports/` 镜像目录，并重建干净的提交历史；将全部跨端客户端边界、独立四层实测数据、五大常见误区纠偏与工具包落地映射整合为一份干净原创报告 [docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md](docs/CLIENT-BOUNDARY-AND-LEAK-REPORT.md)。
- **全新离线交互式展示与配置工作台 UI**：新增零外部依赖、可在线（GitHub Pages）亦可本地离线打开的 [docs/index.html](docs/index.html)（含路由生成器、Windows 断网开关与 LAN DNS 规划器、可持久化跨端隐私自检清单、原创实测报告阅读器，以及协作伙伴 **哈基米 (Gemini)** 署名与互动小助手）。
- **项目展示与工程基建对齐**：补齐统一风格的矢量图标（`docs/images/logo.svg`）、架构总览图（`docs/images/architecture-cover.svg`）、哈基米徽章（`docs/images/hajimi-mascot.svg`）、GitHub Actions 跨平台自动测试（`.github/workflows/tests.yml`）与版本发布工作流（`.github/workflows/release.yml`）。
- **公开仓库安全同步闸门**：升级 `tools/auto_update.py`，默认排除本机私有的 `research-reports/` 与镜像目录，并在隐私闸门中新增版权镜像拦截，防止后续每周自动同步误把私人资料推上公开仓库。

## v0.3.8（2026-11-23）— 外部审查修复版

- **修复 Linux 测试失败**：`test_claude_local_data.py` 的 `Path.open` 桩放行 `/proc/mounts` 挂载表读取，消除 Linux 下误报。
- **修复断网开关 DHCP 检测与 PowerShell 5.1 崩溃**：`Manage-WindowsKillSwitch.ps1` 新增 `Get-DhcpEnabledAliases`，所选网卡启用 DHCP 且未指定 `-DhcpServer` 时 `Preview` 发出告警、`Install` 拒绝安装；同时修复不带 `-DhcpServer` 时 `$dhcpAddressInts` 为 `$null` 在 PowerShell 5.1 严格模式触发崩溃的既有缺陷。
- **补全副作用与校验范围说明**：在 `WINDOWS-KILL-SWITCH.md`、`CLAUDE-PROXY-OPTIMIZATION-GUIDE.md`、`PRIVACY-CHECKLIST.md`、`README.md` 与 `mobile/README.md` 中补全路由器 DNS 旁路防护在关代理后的解析副作用，以及静态路由校验的范围边界。

## v0.3.7（2026-11-23）— 脱敏与移动端细节补全

- 清理旧报告中残留的本机路径标识；使 `build_routing.py` 帮助文案中的域名计数动态计算。
- 补充 Android 保活、开机自连、改设置后重启服务、网页认证 Wi-Fi 冲突与应用分身边界说明。

## v0.3.6（2026-11-23）— 全端实测补强

- 将 `CLAUDE_ECOSYSTEM_DOMAINS` 与 `claude-doh-domains.txt` 扩充至 30 项，补齐实测发现的外围与 Artifact 预览域名。
- `audit_client_boundary.py` 新增 5 项 CLI 防后台外联环境变量核查；`Inspect-WindowsFirewall.ps1` 新增 MSIX 显式出站放行规则检测。
- 更新 Android 13 条路由规则与配套离线二维码。

## v0.3.4 ~ v0.3.5（2026-11-22）— 跨平台安全加固基线

- 建立 `Manage-WindowsLanDnsGuard.ps1` 与 `build_lan_dns_guard.py` 物理网卡防路由器 53 端口旁路方案。
- 强化 `config_snapshot.py` 与 `claude_local_data.py` 的本地卷策略、符号链接拒绝、明文密钥拦截与 Windows 私有 NTFS ACL。

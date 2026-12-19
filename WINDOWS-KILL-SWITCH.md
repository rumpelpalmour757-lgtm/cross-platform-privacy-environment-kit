# Windows 断网开关安装与实机验收

本工具在指定物理网卡上创建持久化的 Windows Defender 防火墙出站阻断规则。代理客户端或 TUN 退出后，规则仍由 Windows 防火墙服务执行。

> **安全加固说明**：
> - `Manage-WindowsKillSwitch.ps1` 现已完全采用原生 PowerShell 计算规则，**不再在管理员权限下调用外部 `py.exe` 或外部 Python 脚本**。本修订中的两个管理脚本检查普通共享用户组是否获准写入、删除、修改权限或取得所有权。只读、执行和同步权限可以通过这一项；目录若另有可写授权，仍会被拒。可将工具包解压到受保护的个人目录或 `C:\Program Files` 下权限合适的子目录。不要放在公共可写分区的根目录，也不要放在被 OneDrive 接管的“桌面”“文档”里（上级目录带重解析点属性时可能报 `Script directory must be a real directory without redirected parents.`）。请放在 NTFS 盘上：在 FAT32、exFAT（常见于 U 盘）上脚本不检查目录权限，任何本机用户都能改这些脚本。
> - 默认要求覆盖**所有当前处于连接（Up）状态的物理网卡**（推荐直接使用 `-IncludeAllPhysicalAdapters` 把机器上所有有线/无线物理网卡一次全部纳入），防止漏掉第二张活动网卡。处于连接状态却没有 IP 接口的物理网卡（网卡组合或网桥的成员、绑在 Hyper-V 外部虚拟交换机上的网卡、云主机里 Hyper-V 网卡背后的 SR-IOV 虚拟功能网卡）会被自动跳过并在窗口里提示：Windows 防火墙没法把规则绑到这种网卡上，它的流量从持有 IP 地址的那张网卡出去，见[已知问题](#已知问题与版本修复记录)第 10 条。新增 USB 共享网络或扩展坞网卡后，要先 `-Action Remove` 再用新参数 `-Action Install`，见下文[更新保护范围](#更新保护范围新网卡新上游)。
> - **虚拟网卡选不进保护范围，不保证覆盖。** `-IncludeAllPhysicalAdapters` 只取物理网卡；用 `-InterfaceAlias` 指定虚拟网卡（例如 Hyper-V 虚拟交换机的 `vEthernet` 网卡）会报 `The selected physical adapter could not be identified`。处于连接状态的非隧道虚拟网卡会列在 `Install`、`Status` 输出的 `Prerequisites.ActiveVirtualNonTunnelAdapters` 里，但脚本不发警告，`ConfigurationMatched` 照样是 `true`，这一项不为空时不要当作已受保护。建了 Hyper-V 外部虚拟交换机以后主机流量会改从 `vEthernet` 网卡出去，这时只绑物理网卡名的规则还拦不拦得住，没有实测；WSL2、虚拟机 NAT、移动热点共享这类由主机转发的流量是否经过这些规则，也没有实测。
> - 对例外 IP（上游地址与可选 DHCP 地址）已同步封堵 ICMPv4、IGMP、IP-in-IP、IPv6-in-IPv4（6to4/ISATAP）、GRE、ESP、AH 与 SCTP 这 8 种协议；其余协议号发往这些地址的流量没有封。
> - 安装日志 `CPPEK-KillSwitch-*.jsonl`（默认写在 `%LOCALAPPDATA%`）自动设置私有 NTFS 权限，并**已脱敏移除真实代理上游 IP、内网网关 IP 与网卡名**。`Install`、`Status` 在窗口里打印的结果**没有脱敏**：含网卡名、日志的完整路径（路径里有 Windows 用户名）和开机时间，贴到公开的问题反馈前请自己遮掉。
> - 断网开关**不导出 `.wfw` 防火墙备份**。它的规则都在自己的规则组 `CPPEK-KillSwitch-v1` 里，回退办法是 `-Action Remove`，脚本跑不起来时用下文的[手工撤销命令](#脚本跑不起来时的手工撤销)。

## 装之前要知道的副作用

装好以后，所选物理网卡上除了上游地址的那一个端口（和可选的 DHCP 续租）以外，出站一律被拦：

- 所选网卡上的 IPv6 出站全部阻断（拆分为 `::/1` 与 `8000::/1` 两段以兼容 Windows 11 `New-NetFirewallRule` 对 `::/0` 的参数校验）；IPv4 只放行指定上游的单一 TCP/UDP 端口。
- 局域网里的打印机、NAS、路由器管理页都连不上（它们也是从物理网卡出去的私网地址）。
- 直连分流（如 `geosite:cn` / `geoip:cn` 直连）会被拦。**启用断网保护时，客户端应配合使用全局代理路由，不要混用国内直连分流**：建议导入随包的 [routing-claude-global.json](routing-claude-global.json)（全公网代理，30 项生态条目置顶，与 README 推荐的是同一份）；不需要生态条目置顶时，可以用 `py -3 .\build_routing.py generate .\routing-global.json --global-proxy` 生成最简的全局代理规则。
- 从物理网卡发出的 DNS 查询也被拦：客户端里的节点如果写的是域名，客户端解析不了节点地址就连不上。上游要填本机代理直接拨接的固定 IPv4。
- 服务商换了节点 IP 以后，新地址不在例外里，会一直断网，直到先 `Remove` 再用新地址 `Install`。
- 需要网页登录的 Wi-Fi（酒店、商场、机场等）过不了认证页：先 `Remove`，认证完再装。
- 恢复办法：`-Action Remove`；脚本跑不起来时用下文的手工撤销命令。包内 `.ps1` 脚本未做代码签名，运行需进程级 `Bypass`：动手前请先通读脚本、每一步先跑 `-Action Preview`、事先把下文的手工撤销命令存到本机，不要在受组策略或 IT 管控的公司电脑上尝试。

## 预览、安装与卸载

在个人主目录下的解压目录中打开 Windows PowerShell 5.1。安装、卸载使用本机管理员 PowerShell。上游是**本机代理直接拨接的固定独享 IPv4 地址**（避免使用与日常网页共用的共享 CDN IP，否则代理退出后访问同 IP 站点仍会匹配端口例外）。

本节在同一个窗口里直接调用脚本（`& .\Manage-WindowsKillSwitch.ps1`），Windows 默认的执行策略会拒绝运行脚本。每打开一个新窗口（包括后面的管理员窗口），先执行一次：

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
```

这一行只对当前窗口生效，关掉窗口就失效，不改系统设置。`-Force` 不能省：不加的话，Windows PowerShell 5.1 会先问一句是否更改执行策略，默认答案是“否”，直接按回车或者把下一行一起粘贴进去，策略都不会改，后面的 `& .\…` 照样被拒。

```powershell
Get-NetAdapter -Physical -IncludeHidden | Select-Object Name, ifIndex, Status

$settings = @{
    IncludeAllPhysicalAdapters = $true
    UpstreamAddress            = '<固定上游 IPv4>'
    UpstreamPort               = 443
    UpstreamProtocol           = 'TCP'
}
& .\Manage-WindowsKillSwitch.ps1 -Action Preview @settings
```

- **电脑通过 DHCP 自动获取 IP 时（家用路由器、热点基本都是），必须加 DHCP 例外**：在预览前加入 `$settings['DhcpServer'] = '<DHCP 服务器的私有 IPv4>'`，仅放行本机 68 端口至该地址及广播地址 67 端口的 UDP 续租包（只要给了任意一个 `-DhcpServer`，发往广播地址 `255.255.255.255` 的续租就会放行）。不加的话续租会被拦，租约到期后可能突然断网。DHCP 服务器地址可用 `Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object DHCPEnabled | Select-Object Description, DHCPServer` 或 `ipconfig /all` 查到。从 v0.3.8 起，检测到所选网卡启用 DHCP 却没给 `DhcpServer` 时，`Preview` 会提示，`Install` 会直接拒绝安装。检测看的是所有选中的网卡，包括没插线的网口：平时用静态 IP、但没插线的网口默认开着 DHCP 时，也会被要求给 `-DhcpServer`。
- `-DhcpServer` 只接受 RFC 1918 私网地址（`10.x`、`172.16-31.x`、`192.168.x`）。DHCP 服务器是公网地址或 `100.64.0.0/10` 地址的网络（部分校园网、光猫桥接）目前装不了。
- 代理跑在路由器或旁路由上、上游地址正好也是 DHCP 服务器时，脚本报 `The upstream and a DHCP server cannot share an address.`，这种拓扑目前不支持：给网卡设静态 IP 后，不带 `-DhcpServer` 安装。
- 规则按网卡名绑定。之后新插的 USB 网卡、新建的热点网卡不在保护范围内，见下文[更新保护范围](#更新保护范围新网卡新上游)。

确认预览后，在管理员 PowerShell（先执行上面那行 `Set-ExecutionPolicy`）运行安装：

```powershell
& .\Manage-WindowsKillSwitch.ps1 -Action Install @settings
& .\Manage-WindowsKillSwitch.ps1 -Action Status @settings
```

- `Status` 不匹配时以退出码 2 结束，并在 `GuardState` 中标出当前处于 `armed`、`suspended`、`partial` 或 `not-installed`。`ConfigurationMatched` 为 `true` 只说明规则和计划一致，`Prerequisites.AllActivePhysicalCovered`、`Prerequisites.ActiveVirtualNonTunnelAdapters` 也要看一眼。
- **临时挂起与恢复（`v0.4.4` 新增，保留规则无需重配参数）**：需要短暂放行认证页或排查连通性、又不希望删掉已计算好的断网开关规则时，可运行 `-Action Suspend` 挂起（即使日志目录不可用也会强制完成挂起并输出 `LogPath = null`）；完成后运行 `-Action Resume`（或带 `-RequireActiveTunnel` 在确认隧道就绪后再恢复）。同样自 `v0.4.4` 起，`Manage-WindowsKillSwitch.ps1 -Action Remove` 在日志目录故障时也会继续完成卸载，不再因写日志失败把机器锁死在断网状态。

需要永久卸载并清理规则时，在管理员窗口运行离线卸载。下面的写法不依赖当前窗口的执行策略设置，新开的管理员窗口里可以直接用：

```powershell
# 临时挂起 / 仅在存在活动 TUN 路由时恢复：
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsKillSwitch.ps1 -Action Suspend
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsKillSwitch.ps1 -Action Resume -RequireActiveTunnel

# 永久卸载：
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsKillSwitch.ps1 -Action Remove
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsKillSwitch.ps1 -Action Status
```

已经执行过 `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force` 的窗口里，也可以写成 `& .\Manage-WindowsKillSwitch.ps1 -Action Remove`。用 `-File` 调用时，多个网卡名不能用逗号写成数组，所以预览和安装请用上面 `& .\…` 加 `@settings` 的写法；`Remove` 不需要网卡参数，不受影响。

`Remove` 会一并核对规则组 `CPPEK-KillSwitch-v1` 及同名前缀 `CPPEK-KillSwitch-v1-*` 下是否还有描述被改动或外来的残留规则：全部清干净时输出 `Status = removed`（退出码 0）；若仍有残留规则，脚本输出 `Status = removed-other-rules-remain`、列出 `RemainingRules` 并以退出码 2 结束，按[已知问题与版本修复记录](#已知问题与版本修复记录)第 2 条逐条核查删除。

### 脚本跑不起来时的手工撤销

工具目录无法访问，或者脚本因为执行策略、目录检查跑不起来时，可从本机管理员 PowerShell 用系统命令撤销。下面是在窗口里直接输入的命令，不是脚本文件，不受执行策略限制；执行策略由组策略下发、`-ExecutionPolicy Bypass` 也被拒的机器上，只能用这一段：

```powershell
$group = 'CPPEK-KillSwitch-v1'
$names = @(
    'IPv4OtherAddresses', 'IPv6', 'UpstreamOtherTransport', 'UpstreamOtherPorts',
    'ExceptionProtoICMPv4', 'ExceptionProtoIGMP', 'ExceptionProtoIPv4Encap', 'ExceptionProtoIPv6Encap',
    'ExceptionProtoGRE', 'ExceptionProtoESP', 'ExceptionProtoAH', 'ExceptionProtoSCTP',
    'DhcpTcp', 'DhcpOtherRemotePorts', 'DhcpOtherLocalPorts'
) | ForEach-Object { "$group-$_" }
Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object {
    $_.Name -cin $names -and $_.Group -ceq $group -and
        $_.Description -ceq 'Cross-platform privacy environment kit: managed uplink guard v1'
} | ForEach-Object { Remove-NetFirewallRule -PolicyStore PersistentStore -Name $_.Name }
```

这段命令和 `Remove` 用的是同一组过滤条件（规则名、规则组、描述三项都对上才删）。删完仍然断网时，按[已知问题与版本修复记录](#已知问题与版本修复记录)第 2 条查同组和同前缀里剩下的规则。

## 更新保护范围（新网卡、新上游）

新插的 USB 网卡、新建的热点网卡不在保护范围内；换了代理上游的 IP、端口或协议，或者换了 DHCP 服务器，旧规则也不再对得上。直接重跑 `Install` 会被拒：已有规则和新计划不一致时，脚本报 `The managed namespace already contains a different, incomplete, or foreign policy`；沿用旧的网卡名重跑时，会先因为有没覆盖的活动物理网卡被拒。请按这个顺序：

1. 先 `-Action Remove` 删掉旧规则。
2. 再用新参数 `-Action Preview` 核对，然后 `-Action Install`，最后 `-Action Status`。

**两步之间断网开关不起作用**：这段时间里代理一断，流量会直接从物理网卡出去。建议先断开新网卡，或者先关掉不想直连的程序，再做这两步。`Install` 做到一半按了 Ctrl+C 时，已经建好的禁用规则可能留下，之后再装也会报上面那句，同样先 `Remove` 再 `Install`。

## 参数

| 参数 | 用在哪个脚本 | 作用 |
| --- | --- | --- |
| `-Action` | 两个都有 | `Preview`、`Install`、`Status`、`Suspend`、`Resume`、`Remove` |
| `-InterfaceAlias` | 两个都有 | 指定物理网卡名，可以给多个 |
| `-IncludeAllPhysicalAdapters` | 两个都有 | 自动纳入全部物理网卡（处于连接状态却没有 IP 接口的除外，见已知问题第 10 条）。断网开关可以和 `-InterfaceAlias` 一起给（两者合并）；LAN DNS Guard 两个一起给会报错 |
| `-AllowUncoveredPhysicalAdapters` | 两个都有 | 允许有处于连接状态的物理网卡不在保护范围内。带上以后，没覆盖的网卡**不受保护**，`Status` 的 `ConfigurationMatched`（断网开关）或 `MatchedPlan`（LAN DNS Guard）照样可能是 `true`；要看 `AllActivePhysicalCovered`（断网开关在 `Prerequisites` 下面）才知道有网卡没覆盖 |
| `-UpstreamAddress`、`-UpstreamPort`、`-UpstreamProtocol` | 断网开关 | 上游的字面 IPv4、端口、`TCP` 或 `UDP`（默认 `TCP`） |
| `-DhcpServer` | 断网开关 | DHCP 服务器的 RFC 1918 私网 IPv4，可以给多个 |
| `-RequireActiveTunnel` | 两个都有 | 断网开关用于 `Resume`，LAN DNS Guard 可用于 `Install` 与 `Resume`：仅当检测到活动 TUN/隧道默认路由（或分裂默认路由）时才启用规则，否则延迟启用并以退出码 `2`（`Resume`）或 `installed-suspended`（`Install`）返回 |
| `-StartSuspended` | LAN DNS Guard | `Install` 导出 `.wfw` 备份并创建、核对全部 4 条规则，但保持禁用状态（`installed-suspended`），留待 `Resume` 或 `Watch-WindowsTunnelGuard.ps1` 在隧道就绪后再武装 |
| `-LogDirectory` | 两个都有 | 日志（LAN DNS Guard 还有 `.wfw` 备份）写在哪里，默认 `%LOCALAPPDATA%`。要给本机磁盘上已经存在、上级目录没有重定向的目录；默认目录过不了这项检查时，用它换一个本机目录。`Remove` 与 `Suspend` 在日志目录不可写时仍会继续解锁。断网开关要求写绝对路径；LAN DNS Guard 会把相对路径按进程的当前目录解析（管理员窗口常常是 `C:\Windows\System32`），也请写绝对路径 |

LAN DNS Guard 的 `Status` 总是以退出码 0 结束，要看输出里的 `MatchedPlan` 判断；断网开关的 `Status` 不匹配时退出码是 2。

## 断线演练：Test-ProxyState.ps1

这个脚本用普通用户（不要用管理员）运行，不改网络，只用系统自带的 `curl.exe` 向一个网址发一次 HTTPS `HEAD` 请求，看连没连上，不报告出口 IP。默认探测地址是 `https://example.com/`，会真的向这个站点发请求；要换成自己的站点用 `-ProbeUrl`。`curl` 不走系统代理（`--noproxy "*"`），流量走哪里只取决于系统路由。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-ProxyState.ps1 -Stage normal -AsJson
```

| `-Stage` | 什么时候运行 | 期望 | 预检 |
| --- | --- | --- | --- |
| `normal` | 代理和 TUN 都正常时 | 能拿到 HTTPS 响应 | 检测到 TUN 默认路由才发包 |
| `upstream-unreachable` | 让上游连不上时（例如在客户端里把节点切到一个连不上的地址） | 主探测连不上；另给了 `-DirectUrl`（你在客户端里设为直连的站点）时，这个地址应能响应 | 检测到 TUN 默认路由才发包 |
| `tun-down` | 关掉 TUN 以后 | 连不上 | 不做预检 |
| `client-down` | 退出代理客户端以后 | 连不上 | 不做预检 |

- `tun-down`、`client-down` 不做预检：断网开关没装或没生效时，请求会从物理网卡直连到探测站点，对方能看到你的真实 IP。用自己控制的站点做 `-ProbeUrl` 更稳妥。
- 没检测到 TUN 默认路由时，`normal`、`upstream-unreachable` 默认拒绝发包；`-AllowDirectWithoutTun` 跳过这项检查，等于有意用真实 IP 直连，只在明白后果时用。
- TUN 只接管 IPv4 时请加 `-AddressFamily ipv4`，见[已知问题与版本修复记录](#已知问题与版本修复记录)第 4 条。

### 断线结果与退出码变化

单次请求只能说明这次观察到了什么。脚本输出的 `FailClosedVerified` 始终为 `false`，即使没有连通，也不能据此认定是防火墙拦截。

| 预期 | 实际观察 | `Verdict` |
| --- | --- | --- |
| 应能连接 | 收到 HTTPS 响应 | `observed` |
| 应能连接 | 未收到 HTTPS 响应 | `not-observed` |
| 应断开 | 收到 HTTPS 响应，或已建立 TCP 连接 | `unexpected-connectivity` |
| 应断开 | 未观察到连接、域名解析失败或探测出错 | `inconclusive`（待核实） |

**兼容性变化**　应断开时，如果 curl 返回 7 或 28 且未观察到连接，`Observation` 仍是 `no-connection-observed`，但 `Verdict` 从 `observed` 改为 `inconclusive`，`ObservationsMatchStage` 为 `false`，脚本退出码从 0 改为 2。curl 返回 6 时，`Observation` 为 `name-resolution-failed`，同样无法判定是否拦截。

正常完成探测后，只有全部目标都得到 `observed` 时，`ObservationsMatchStage` 才为 `true`，脚本才返回 0。其他结果返回 2。自动化脚本应查看每个目标的 `Verdict`，区分确实连通和证据不足。需要核对防火墙是否拦截时，另查下节的关联证据。

## 实机验收与 5157 阻断事件关联

临时开启筛选平台连接失败审计（测完按原状恢复）：

```powershell
$subcategory = '{0CCE9226-69AE-11D9-BED3-505054503030}'
auditpol.exe /get "/subcategory:$subcategory"
auditpol.exe /set "/subcategory:$subcategory" /failure:enable
```

探测前先退出代理客户端或关掉 TUN，用 `Get-NetRoute -DestinationPrefix 0.0.0.0/0` 确认默认路由回到了物理网卡。TUN 还开着时，连接从虚拟网卡出去，物理网卡上的阻断规则碰不到：curl 会正常返回，安全日志里也没有对应的 5157。测完再恢复客户端。

在普通用户 PowerShell 固定源端口发起单次直连探测：

```powershell
$testName = '<自有 HTTPS 测试站点的证书域名>'
$testIp = '<该站点的固定 IPv4>'
$sourcePort = 49231
$since = Get-Date
$since.ToUniversalTime().ToString('o')
& "$env:SystemRoot\System32\curl.exe" -q --noproxy '*' --ipv4 --head --connect-timeout 5 --max-time 10 --local-port $sourcePort --resolve "${testName}:443:${testIp}" "https://$testName/"
$LASTEXITCODE
[DateTime]::UtcNow.ToString('o')
```

在管理员窗口关联同一次探测。默认必须给 `-SourcePort`（和 curl 的 `--local-port` 一致），防止误关联窗口内其他阻断记录；也可以显式加 `-AllowAnySourcePort` 免填，但这时窗口内别的阻断记录可能被算进来：

```powershell
$since = [DateTimeOffset]::Parse('<上一条探测输出的 UTC 时间>').LocalDateTime
$until = [DateTimeOffset]::Parse('<同一次探测结束的 UTC 时间>').LocalDateTime
& .\Get-WindowsKillSwitchEvidence.ps1 -Since $since -Until $until -DestinationAddress '<同一测试 IP>' -DestinationPort 443 -Protocol TCP -ApplicationName 'curl.exe' -SourcePort 49231
```

预期结果：curl 的 `$LASTEXITCODE` 不是 0（通常是 7 或 28），关联脚本输出的 `EvidenceStatus` 是 `attributed-block-observed`。得到 `inconclusive` 时，先核对 TUN 是否真的关了、时间窗、源端口和测试 IP。

若测试前失败审计原为关闭，验收后恢复关闭：

```powershell
auditpol.exe /set "/subcategory:{0CCE9226-69AE-11D9-BED3-505054503030}" /failure:disable
```

## 补充：保留国内直连分流时的「物理网卡防路由器 DNS 旁路」

如果你当前使用国内直连分流（未开启上文的全量断网开关），仍建议安装独立的轻量级物理网卡防 DNS 旁路规则 `Manage-WindowsLanDnsGuard.ps1`（规则组 `CPPEK-LanDnsGuard-v1`，仅阻断物理网卡发往 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`100.64.0.0/10`、`fc00::/7`、`fe80::/10` 的 TCP/UDP 53；不含 IPv4 链路本地 `169.254.0.0/16`）。放置位置的要求和断网开关相同，见文首。

```powershell
# 1. 普通用户预览规则计划（不改动系统）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsLanDnsGuard.ps1 -Action Preview -IncludeAllPhysicalAdapters

# 2. 管理员 PowerShell 安装（安装前导出一份 .wfw 防火墙备份，SHA-256 记进日志）
#    若希望配合 Watch-WindowsTunnelGuard.ps1 仅在 TUN 就绪后启用，可附加 -StartSuspended 或 -RequireActiveTunnel
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsLanDnsGuard.ps1 -Action Install -IncludeAllPhysicalAdapters -StartSuspended
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsLanDnsGuard.ps1 -Action Resume -RequireActiveTunnel

# 3. 核查生效状态（看输出里的 MatchedPlan、GuardState、ArmedCount/SuspendedCount）
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsLanDnsGuard.ps1 -Action Status -IncludeAllPhysicalAdapters
```

临时挂起（保留规则以便稍后快速恢复）或永久卸载单独执行，不要和上面几条一起粘贴（一起执行等于装完马上又关/卸掉）：

```powershell
# 临时挂起 / 恢复：
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsLanDnsGuard.ps1 -Action Suspend
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsLanDnsGuard.ps1 -Action Resume -RequireActiveTunnel

# 永久卸载：
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Manage-WindowsLanDnsGuard.ps1 -Action Remove
```

规则的目标是所列局域网地址段的 TCP/UDP 53；853 端口不在此计划内。带网卡参数的 `Status` 会分别核对本地持久规则和 ActiveStore 的有效规则，也检查防火墙配置是否排除了所选网卡。配置与计划一致仅代表这次配置检查通过；要判断流量是否确实被阻断，还需要单独的流量证据。

该规则不依赖具体路由器 IP（切换 `192.168.0.1` / `192.168.1.1` / `192.168.5.1` 或手机热点均自动生效），且不影响路由器 80/443 管理页、DHCP（67/68）、局域网文件共享及 TUN 虚拟网卡。

**装之前要知道的副作用：**

- 家用网络里系统 DNS 默认就是路由器（如 `192.168.1.1`）。装上这条规则后，**一旦关掉代理客户端或 TUN，几乎所有网站都会打不开**（域名解析全部失败），这是设计如此，不是故障。临时不用代理时，运行 `-Action Remove` 卸载，或把网卡 DNS 改成公网 DNS。
- 规则不分程序：代理客户端自己从物理网卡发往路由器或内网 DNS 的查询同样被拦。节点写的是域名、客户端靠路由器的 DNS 解析节点域名或直连域名时，装上规则后可能开着代理也全部连不上。安装前确认客户端用来解析这些域名的 DNS 不是路由器或内网地址；装完连不上时先运行 `-Action Remove`。
- 公司、学校等内网的 DNS 服务器通常是 `10.x` / `172.16-31.x` 私网地址，同样会被封掉，内网域名（OA、打印机、NAS 主机名等）会解析不了。在这类网络里使用前先卸载。
- 手机热点、酒店 Wi-Fi 的 DNS 也多是私网网关地址，表现与上面相同。

### `.wfw` 备份和日志

- 首次安装规则前，脚本用 `netsh advfirewall export` 把整机的防火墙策略导出到 `-LogDirectory`（默认 `%LOCALAPPDATA%`）下的 `CPPEK-LanDnsGuard-before-<UTC 时间>.wfw`，日志是同一目录下的 `CPPEK-LanDnsGuard-<UTC 时间>.jsonl`。备份的 SHA-256 记进日志和 `Install` 的输出（`BackupSha256`）：脚本只记录这个值，之后不拿它比对，也不提供还原命令。
- 已有配置完全匹配时返回 `already-installed`，不再导出备份。真正重新安装会生成新的备份，旧备份需自行清理。自定义日志目录时应选择个人控制的 NTFS/ReFS 目录；其他文件系统无法提供相同的文件 ACL。
- 一般用不到它：卸载规则用 `-Action Remove` 或下面的手工撤销。确实要整份恢复时，在管理员 PowerShell 里运行 `netsh advfirewall import "<备份文件的完整路径>"`。导入会用备份**整份替换**当前的防火墙策略，备份之后新加或改过的所有规则都会丢掉；如果那份备份是在断网开关装着的时候导出的，导回去会把断网开关的阻断规则一起带回来。（“整份替换”是按 netsh 的通常行为说的，本工具包没有实测。）
- `.wfw` 文件里是整机的防火墙规则，含各个程序的安装路径（路径里常带 Windows 用户名），不要发给别人或传到公开的地方。
- 断网开关不导出 `.wfw`，见文首。

### LAN DNS Guard 的手工撤销

工具目录无法访问或脚本跑不起来时，在本机管理员 PowerShell 里直接输入（不是脚本，不受执行策略限制）：

```powershell
$group = 'CPPEK-LanDnsGuard-v1'
$names = @('IPv4-UDP53', 'IPv4-TCP53', 'IPv6-UDP53', 'IPv6-TCP53') | ForEach-Object { "$group-$_" }
Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object {
    $_.Name -cin $names -and $_.Group -ceq $group -and
        $_.Description -ceq 'Cross-platform privacy environment kit: physical-NIC LAN DNS port 53 guard v1'
} | ForEach-Object { Remove-NetFirewallRule -PolicyStore PersistentStore -Name $_.Name }
```

如果 `Remove` 返回 `removed-other-rules-remain`（退出码 2），按 `RemainingRules` 核对剩下的规则。先列出本地持久规则，再将查询中的 `PersistentStore` 替换为 `ActiveStore`，核对组策略等来源的有效规则。

```powershell
Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object {
    $_.Group -eq $group -or $_.Name -like "$group-*"
} | Select-Object Name, DisplayName, Enabled, Action, Description
```

确认列出的是本工具包建的规则后，逐个删除：`Remove-NetFirewallRule -PolicyStore PersistentStore -Name '<规则名>'`。

## 任意 Wi-Fi 自适应与防自锁：Watch-WindowsTunnelGuard.ps1

从 v0.8.2 起，`Watch-WindowsTunnelGuard.ps1` 将睡眠唤醒或 WMI 提供程序重启引起的瞬时网络查询失败（如 `WBEM_E_CALL_CANCELLED` /「调用已取消」）与真实空对象（`ObjectNotFound`）分开处理：`Get-NetIPAddress` 瞬时失败会归入 `ObservationUnknown` 保持现有规则不变，不再当作空地址拼入网络签名而误判换网或误挂起 `CPPEK-LanDnsGuard-v1`；路由表确实为空（`ObjectNotFound`）则归入 `WaitingForNetwork`。日志写入受阻时仅在标准错误输出警告，不再中止本轮规则同步。

从 v0.8.1 起，启用 `-ManageKillSwitch` 且由持续守护持有本次暂停时，暂停标记到期后即使尚无上游路由，守护也会在下一次成功检查时恢复自己的严格规则。轮询之间仍有间隔。未由本轮持有的手动暂停不会在无上游时被接管。网络切换检查增加繁体中文的 Wi-Fi 连接状态识别。

v0.8.0 的连续 `Watch` 模式会在同一 Wi-Fi 下丢失又重新出现隧道路由时重新等待，默认 15 秒。隧道网卡、地址族变化和长时间没有采样（例如睡眠）也会重新计时。两条半边默认路由必须属于同一张网卡。可加 `-TunnelAlias` 指定完整网卡名称。读取网卡或路由失败、多条候选隧道都符合且没有指定目标时，状态为 `ObservationUnknown`。本轮保持局域网 DNS 规则不变，已委托守护管理的严格断网保护仍按武装处理。退出时最后一次观测不明也保留 DNS 规则。宽限期只适用于持续守护，单次 Evaluate 仅给出快照。脚本不会自行重启 v2rayN。客户端恢复和记录详见 [RECOVERY.md](RECOVERY.md)。

静态物理网卡 53 端口阻断在单一固定家用路由器、TUN 常驻的场景有效，但在笔记本频繁切换 Wi-Fi、睡眠唤醒或接入需要网页认证（Captive Portal）的酒店/机场/校园无线网时，会出现三类真实问题：

1. **代理未运行或已暂停时的全机 DNS 自锁**：隧道没建立或客户端退出后，物理网卡发往路由器的 53 端口仍被静态规则挡死，连国内站点或代理节点域名都解析不了。
2. **Captive Portal 认证死锁**：酒店、机场、校园网下发私网 DNS 并在登录页完成前劫持明文 HTTP/DNS；静态阻断开启后根本解不开认证页，手工卸载再重装又极易遗漏或锁死。
3. **Windows `WLAN AutoConfig` 事件 4003 驱动重置**：刚连上新 Wi-Fi 或睡眠唤醒的前几秒，Windows NCSI（Network Connectivity Status Indicator）会经物理网卡探测网络状态；若防火墙此刻已强硬拦死物理网卡 DNS，Windows 可能误判无线链路受限并下发 `recovery type: 4` 重置无线网卡驱动，造成反复闪断。

**不要通过关闭 Windows NCSI 主动探测（`EnableActiveProbing = 0` 或策略 `NoActiveProbe = 1`）来规避 4003**——这会让系统失去公共 Wi-Fi 认证页自动弹窗识别能力。`Watch-WindowsTunnelGuard.ps1` 的做法是把规则生命周期与真实网络状态联动起来：

- **只读评估（普通用户即可执行，零改动，全脱敏）**：

  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Watch-WindowsTunnelGuard.ps1 -Action Evaluate
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Inspect-WindowsFirewall.ps1
  ```

- **单次对账（管理员 PowerShell）**：检查上游路由、可选 204 认证页探测、TUN 活动路由与暂停标记，按需启用或挂起 `CPPEK-LanDnsGuard-v1`。

  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Watch-WindowsTunnelGuard.ps1 -Action SyncOnce -PortalPreset global
  ```

- **持续自适应守护（管理员 PowerShell）**：切换 Wi-Fi / 上游签名立即先挂起 53 端口阻断并给出 `-GraceSeconds`（默认 `15` 秒）宽限期，让物理网卡 DHCP 与 NCSI 完成探测再重新武装；启用 `-PortalPreset`（`global` 探测 `cp.cloudflare.com` / `connectivitycheck.gstatic.com`，`cn` 探测 `connect.rom.miui.com` / `connectivitycheck.platform.hicloud.com`，或自定义 `-PortalProbeUrl http://...`）时，只有探测拿到 `200` 或跳转（`301`/`302`/`303`/`307`/`308`）而不是 `204`，才算认证页（`PortalStatus = Portal`）并挂起规则；探测全部失败（`000`：超时、被拦、解析失败，或系统里没有 `curl.exe`）记为 `Unknown`，**不挂起任何规则**——断网开关已武装、隧道还没起来时，探测本来就会被断网开关拦下。已连通后的巡检要连续两次确认被认证页劫持才退避放行。每次认证页挂起最长 `-PortalSuspendMaxSeconds`（默认 `300` 秒，可设 `30`–`3600`）。到时不再按认证页处理，改按隧道状态决定：带 `-ManageKillSwitch` 时断网开关重新武装；`CPPEK-LanDnsGuard-v1` 要等隧道起来、过了宽限期才武装，隧道没起来时仍是挂起。之后守护在看到另一个网络之前，不再把这个网络当作认证页（中途短暂断网、暂停后回到同一网络都不算换网）。这个时限只在 `Watch` 里有：`SyncOnce` 跑一次就退出，没法到时收回，所以 `SyncOnce` 遇到认证页**不挂起断网开关**（只挂起 `CPPEK-LanDnsGuard-v1`，下一次运行再按当时情况决定），用 `SyncOnce` 登录认证页请用下文的暂停标记。带 `-ManageKillSwitch` 时，断网开关武装期间探测发不出去，守护看不到认证页，也就不会自动放开断网开关；要登录认证页，用下文的暂停标记。守护运行时不要用 `Manage-WindowsKillSwitch.ps1 -Action Suspend`：带 `-ManageKillSwitch` 的守护每次检查只要判断应当武装，就会重新启用断网开关，不管是谁关掉的，几秒内手工挂起就会被撤回；要用 `-Action Suspend`，先停掉守护。除最后观测不明外，默认退出守护时会自动挂起 `CPPEK-LanDnsGuard-v1`（需保留状态才加 `-KeepStateOnExit`）。

  ```powershell
  # 通用/海外网络环境：
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Watch-WindowsTunnelGuard.ps1 -Action Watch -PortalPreset global

  # 中国大陆网络环境（同时可选用 -ManageKillSwitch 在认证页或暂停期间联动挂起/恢复断网开关）：
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Watch-WindowsTunnelGuard.ps1 -Action Watch -PortalPreset cn -ManageKillSwitch
  ```

- **带自动过期时间（TTL）的暂停标记**：传入 `-PauseFilePath "<本机私有路径>"` 时，写入 `{"expiresAt":"2026-12-02T12:05:00Z"}` 即可让脚本在暂停期内保持 `Paused`（挂起保护），并在过期时间到达后自动清理标记恢复运行，避免外部脚本中断把机器永久留在暂停态。`expiresAt` 不带时区（没有 `Z` 也没有 `+08:00` 这类偏移）时一律按 UTC 计，Windows PowerShell 5.1 和 PowerShell 7 结果相同；建议照示例写 `Z`。只有合法且已过期的标记会被删除（`Evaluate` 只读，不删除）。标记文件超过 64 KB、不是 JSON、没有 `expiresAt` 或时间解析不出来时，一律按已过期处理（保持武装）并打印警告，但**不删除**该文件：它可能是误填路径指到的用户文件，管理员进程删掉的文件不进回收站。
- **守护退出与断网开关恢复**：带 `-ManageKillSwitch` 时，守护只在断网开关是它自己挂起的情况下，于退出时（`-MaxIterations` 跑完、`Ctrl+C`、连续 5 次检查出错）重新武装 `CPPEK-KillSwitch-v1`，不受 `-KeepStateOnExit` 影响；守护启动前就已挂起的，退出时不去武装。注意这只说退出：守护运行期间，只要检查结果是应当武装（例如隧道没起来），就会重新启用断网开关，启动前就已挂起的也一样，见上文。守护持有挂起期间会在 `-LogDirectory`（默认 `%LOCALAPPDATA%`）里写一个 `CPPEK-TunnelGuard-KillSwitchSuspended.json` 记录。直接关掉窗口、结束进程、断电或重启时，退出清理不一定来得及执行：下次运行 `SyncOnce` 或 `Watch`（用同一个 `-LogDirectory`）会发现这条记录（写它的进程已不在，或记录已过期），恢复断网开关并打印警告；带 `-ManageKillSwitch` 时改由新守护接管，按它自己的检查结果决定何时武装。`Evaluate` 输出里 `WatcherKillSwitchSuspension` 为 `stale` 就是这种情况。下次运行守护之前，可用 `Manage-WindowsKillSwitch.ps1 -Action Resume` 手工恢复。`Manage-WindowsKillSwitch.ps1` 的 `-Action Resume` 和 `-Action Suspend` 成功后会删掉它自己 `-LogDirectory`（默认同样是 `%LOCALAPPDATA%`）里的这条记录，免得之后的守护把手工挂起又撤回；守护用了别的 `-LogDirectory` 时，要给管理脚本传同一个目录。`SyncOnce -ManageKillSwitch` 在暂停标记有效期间挂起断网开关时，记录的过期时间就是标记的 `expiresAt`：到期之前，之后的 `SyncOnce`/`Watch` 不动它（`Evaluate` 显示 `held-until-pause-expires`）；到期之后，下一次 `SyncOnce`，或正在运行的 `Watch` 的下一次检查，会恢复断网开关。没有任何一次运行时，`SyncOnce` 挂起的断网开关会一直挂起到下一次运行。单次检查出错会记日志并继续，连续 5 次出错守护才退出并给出提示。

## 代理客户端 DNS 与无线网卡防闪断建议（Any-Wi-Fi）

- **境内直连改用 IP 字面 DoH（TCP/443）+ UDP/53 兜底**：酒店、公司或校园 Wi-Fi 常直接拦截非路由器发出的 UDP/53。客户端若将境内直连 DNS 设为公网 DNS 服务商的 IP 字面 DoH（如 `https://223.5.5.5/dns-query`、`https://1.12.12.12/dns-query`，并保留 UDP `223.5.5.5` / `119.29.29.29` 作为兜底与引导地址 `223.5.5.5`），即可经标准 TLS 443 绕开端口 53 限制。切记先核对代理客户端和本机防火墙是否允许直连这些 IP。
- **启用 `ServeStale` 并关闭并发 DNS 双发（`ParallelQuery = false`）**：多组远端加密 DNS 留作主备冗余即可；若同时打开并发双发（如 `ParallelQuery`），单次超时或节点解析回落时会对多家 DoH 发起并发请求风暴，反而挤占有限出口导致短时假死。保留陈旧缓存应答（`ServeStale = true`）并按顺序故障转移更稳妥。
- **Windows 无线网卡与电源节能调优**：笔记本电池模式下 Windows 常开启无线适配器省电（可检查 `powercfg /query` 无线适配器设置并设为最高性能）；在网卡高级属性将漫游主动性适当调低、关闭数据包合并（`PacketCoalescing`）有助于减少高负载下丢包。自动化调整卸载特性时应先判断 `Get-NetAdapterLso` 等 CIM 对象是否存在，因为 Intel AX201 等部分无线驱动并不公开 `MSFT_NetAdapterLsoSettingData`，直接调用会抛出 `ObjectNotFound`。

## 已知问题与版本修复记录

下面保留 v0.4.2 已知问题的原编号，标注 `v0.4.3`、`v0.4.4` 与`v0.4.5` 的修复结果，并补记第 7–11 条。这里的“已修”指修改已经写进脚本、桩测试通过。`tests.yml` 里的桩测试不碰 runner 的防火墙；另有 `windows-live.yml` 在 GitHub 的 Windows Server 2025 云主机（build 26100.33828） 上对真实防火墙实跑，结果和验证不了的部分见下面一小节。Windows 10/11 客户端版、Wi-Fi 切换、睡眠唤醒、真实认证页和隧道在时的行为都没有实跑过，仍须按上文在自己的机器上受控实测。

### 在 Windows 云主机上实跑过什么

`.github/workflows/windows-live.yml` 在改动 `.ps1` 的 pull request 上运行，用 Windows PowerShell 5.1.26100 和 PowerShell 7.6.10 各跑一遍（各一台新的云主机），照本文的用法 `-NoProfile -ExecutionPolicy Bypass -File` 调用脚本。云主机是 Windows Server 2025 云主机（build 26100.33828），有线网卡、没有隧道、没有 Wi-Fi。上游用一个公网测试地址代替。两遍各 60 项检查全部通过，包括：

- **断网开关**：`Preview`；不给 `-DhcpServer` 时 `Install` 被拒；`Install` 建成并启用 15 条规则，`Status` 为 `armed`、`ConfigurationMatched = true`；从防火墙读回 IPv6 规则，持久规则和有效规则里都是 `::/1` 与 `8000::/1`；武装后到另一个公网地址的 TCP 443 被拦、到上游地址的 443 仍能连、上游地址的 80 端口被拦、DNS 解析失败；`curl.exe` 固定源端口的探测失败，`Get-WindowsKillSwitchEvidence.ps1` 得到 `attributed-block-observed`（事件 5157 归到 `IPv4OtherAddresses` 规则）；`Suspend` 后连通恢复、`Status` 退出码 2；`Resume -RequireActiveTunnel` 在没有隧道时返回 `deferred-no-tunnel`；`Resume` 后重新拦截；`Remove` 删掉全部 15 条，持久规则和有效规则里都没有残留，连通和 DNS 恢复。
- **目录检查**：从 `Authenticated Users` 可改的文件夹运行时，`Install`、`Resume` 被拒，`Suspend`、`Remove` 只打印警告并完成；放在 `C:\Program Files` 的子目录里运行正常。
- **守护（带 `-ManageKillSwitch`，断网开关已武装、没有隧道）**：`Evaluate` 与 `SyncOnce -PortalPreset global` 的探测全部失败，`PortalStatus = Unknown`，断网开关保持武装；`Watch` 跑两次检查也保持武装。损坏的暂停标记（不是 JSON、没有 `expiresAt`、时间解析不出来、空文件）都按已过期处理，断网开关保持武装，文件不删。合法的暂停标记让 `SyncOnce` 挂起断网开关并写记录，到期前后面的 `SyncOnce` 不动它，到期后下一次 `SyncOnce` 重新武装并删掉标记和记录。`Watch` 因暂停标记挂起断网开关后正常退出（`-MaxIterations` 跑完）时重新武装；把正在挂起断网开关的守护进程直接结束掉以后，`Evaluate` 显示 `stale`，下一次 `SyncOnce` 恢复断网开关并删掉记录。
- **LAN DNS Guard**：`Install -StartSuspended`、`.wfw` 备份、`Resume -RequireActiveTunnel`（没有隧道时延迟）、`Resume`、`Status`（`MatchedPlan = true`）、直接 `Install`、`Suspend`、`Remove`；没有隧道时守护的 `SyncOnce` 把它挂起。

这台云主机上**验证不了**的：

- Windows 10、Windows 11 客户端版（云主机是 Windows Server；第 7 条里拒绝 `::/0` 的是 Windows 11）。
- Wi-Fi：切换网络、切网宽限期、`WLAN AutoConfig 4003`、真实认证页（`PortalStatus = Portal`、`-PortalSuspendMaxSeconds` 到时收回）。
- 隧道在时的行为：`Resume -RequireActiveTunnel` 真正武装、守护的 `Settling` 与 `Armed` 状态、断网开关武装时流量从隧道出去。
- 睡眠唤醒、带着规则重启、直接关窗口、对运行中的守护按 `Ctrl+C`。实跑看到的退出方式只有 `-MaxIterations` 跑完和进程被结束后由下一次运行兜底。
- `Test-ProxyState.ps1` 的断线演练：脚本要求普通用户运行，云主机的账户是提升后的管理员，脚本拒绝执行。拦截是用直接的 TCP 连接和 `curl.exe` 验的。
- DHCP 例外：云主机的 DHCP 服务器是公网地址，`-DhcpServer` 不接受，实跑用了一个私网占位地址，续租经例外放行这一点没有验到。
- IPv6 流量（云主机没有 IPv6 路由，只读回了规则）、ICMP 等非 TCP/UDP 协议的规则（只读回了规则，没有发包）、Hyper-V 外部虚拟交换机、WSL2、热点共享。

1. **v0.4.2 的目录 ACL 误判（v0.4.3 已修）。** 旧脚本把包含读取权限的复合枚举也计入了写掩码，Program Files 的普通只读执行授权会触发拒绝。`v0.4.3` 只检查独立的写入、删除和权限变更位。仍使用 v0.4.2 ZIP 的用户可在个人目录运行旧脚本，或参考上文的[手工撤销命令](#脚本跑不起来时的手工撤销)。
2. **v0.4.2 断网开关 `Remove` 在同组仍有残留规则时静默输出 `removed`（v0.4.3 已修）。** `Remove` 只自动删除规则名、规则组、描述三项都匹配本工具包的规则；若描述在 `wf.msc` 里被改过，或存在同组/同前缀（`CPPEK-KillSwitch-v1-*`）的外来规则，`v0.4.3` 不再输出 `removed`，而是返回 `Status = removed-other-rules-remain`、列出 `RemainingRules` 并以退出码 2 结束。遇到该状态或手工撤销后仍断网时，确认与清理办法三选一：
   - 运行 `-Action Status`（不带其他参数），输出里的 `ForeignOrUnexpectedRules` 应为空；
   - 打开 `wf.msc` → 出站规则 → 右侧“按组筛选”，选 `CPPEK-KillSwitch-v1`，应当一条都没有；
   - 在管理员 PowerShell 里列出同组和同前缀的全部规则：

     ```powershell
     $group = 'CPPEK-KillSwitch-v1'
     Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object {
         $_.Group -eq $group -or $_.Name -like "$group-*"
     } | Select-Object Name, DisplayName, Enabled, Action, Description
     ```

   列出来的确实是本工具包建的规则（名字以 `CPPEK-KillSwitch-v1-` 开头）时，在管理员窗口逐个删除：`Remove-NetFirewallRule -PolicyStore PersistentStore -Name '<规则名>'`。
3. **v0.4.2 的 LAN DNS Guard 部分安装（v0.4.3 已修）。** 有旧配置时先核对，匹配则直接返回，不匹配须显式卸载。首次安装用互斥锁串行执行，分阶段创建禁用规则、复核、启用并再次检查；出错时尝试撤销本次已确认创建的规则并明确报告回退状态。若创建命令本身报错，该规则名会留待核查；若未能确认回退完整，需用 `Status` 核对。修改前的预检失败不会生成空日志。
4. **`Test-ProxyState.ps1` 默认把 IPv4 和 IPv6 混在一起预检。** `-AddressFamily` 默认是 `auto`：隧道网卡上只要有 IPv4 或 IPv6 任意一条默认路由就算预检通过，`curl` 也不限定地址族。TUN 只接管 IPv4、物理网卡上还有原生 IPv6 默认路由时，`-Stage normal` 可能通过预检，请求却走 IPv6 从物理网卡直连，测试站点看到真实的 IPv6 地址，结果仍显示符合预期。TUN 只接管 IPv4 时，请显式加 `-AddressFamily ipv4`。预检也不比较路由的跃点数。
5. **外来防火墙规则（v0.4.3 已修）。** `v0.4.3` 的 LAN DNS Guard 与断网开关在卸载时只删除归属本工具包的本地规则；若同组或同名前缀下仍有外来或被改动的规则，两个脚本均返回 `removed-other-rules-remain`、列出 `RemainingRules` 并以退出码 2 结束，见上文手工核查步骤。
6. **`Preview` 能出计划、`Install` 却报 `The selected physical adapter could not be identified`。** 文中查看网卡用的是 `Get-NetAdapter -Physical`，脚本核对网卡时看的是 `HardwareInterface` 属性，个别网卡两种口径给出的结果可能不同（没有实测）。用 `Get-NetAdapter -IncludeHidden | Select-Object Name, HardwareInterface, Status` 看这张网卡的 `HardwareInterface` 是否为 `True`。
7. **Windows 11 防火墙拒绝 `::/0` 导致断网开关 `Install` 失败（v0.4.3 起改用两段；在 Windows Server 2025 云主机上建成并读回，Windows 11 客户端未验证）。** Windows 11（如 Build 26200）的 `New-NetFirewallRule` 拒绝 `-RemoteAddress '::/0'` 并抛出 `CimException`（地址无效）。`v0.4.3` 已在 `Manage-WindowsKillSwitch.ps1`、`build_kill_switch.py` 与离线工作台规划器中将 IPv6 阻断规则改为等价的 `@('::/1', '8000::/1')` 两段，覆盖完整 IPv6 地址空间。两段写法在 GitHub 的 Windows Server 2025 云主机（build 26100.33828） 上建成了规则，`Install` 跑通，从持久规则和有效规则里读回的都是 `::/1` 与 `8000::/1`（Windows PowerShell 5.1 和 PowerShell 7 各一遍）。Windows 11 客户端版上没有跑过；云主机没有 IPv6 路由，也没有看到 IPv6 流量被拦。
8. **静态 53 端口阻断与 Captive Portal / `WLAN AutoConfig 4003` / 日志目录失败自锁（v0.4.4 起有对策；挂起、恢复与日志之外的解锁在 Windows Server 云主机上实跑通过，Wi-Fi 切换、认证页和 4003 未验证）。** 此前断 TUN 后静态物理网卡 53 端口规则会持续阻断所有 DNS、切 Wi-Fi 时触发 `WLAN AutoConfig 4003` 驱动重置、酒店认证页无法放行，且 `Manage-WindowsKillSwitch.ps1 -Action Remove` 在日志目录不可写时也会中止解锁。`v0.4.4` 为两个管理脚本增加 `-Action Suspend`/`Resume`（含 `-RequireActiveTunnel` 与 LAN DNS Guard `-StartSuspended`）并确保 `Suspend`/`Remove` 在日志失败时仍强制解锁；新增 `Watch-WindowsTunnelGuard.ps1` 联动隧道生命周期、切网 15 秒宽限期与 Captive Portal 探测；同时升级 `Inspect-WindowsFirewall.ps1` 增加脱隧道孤立 53 端口自锁、NCSI `EnableActiveProbing` 误关及过去 24 小时 `WLAN AutoConfig 4003` 次数诊断。两个管理脚本的 `Suspend`/`Resume`、`-RequireActiveTunnel`（没有隧道时延迟）、`-StartSuspended` 和没有隧道时守护挂起 LAN DNS Guard，在 Windows Server 2025 云主机上实跑通过；云主机没有 Wi-Fi，切网宽限期能否避免切网时立即触发 4003、认证页探测与放行，都没有验证；v0.4.4 的守护本身还有第 9 条所列的问题。
9. **守护在断网开关武装时自己放开断网开关、退出后不恢复、解锁被目录检查挡住（v0.4.5 修复；桩测试在 CI 的 ubuntu 任务里用 PowerShell 7、windows 任务里用 Windows PowerShell 5.1 运行；在 Windows Server 2025 云主机上实跑通过，Wi-Fi 切换、睡眠唤醒和 Windows 11 客户端未验证）。**
   - v0.4.4 的 `Watch-WindowsTunnelGuard.ps1 -ManageKillSwitch` 把探测全部失败（`000`，包括系统里没有 `curl.exe`）判成认证页。断网开关已武装、隧道还没起来（切 Wi-Fi、睡眠唤醒、刚开机）时探测必然被断网开关拦下，守护随即挂起断网开关，每次至少放开几秒；探测地址被封的网络上会一直开着。v0.4.5 把全部失败记为 `Unknown`，保持武装；只有 `200` 或跳转才算认证页，`Watch` 里认证页挂起最长 `-PortalSuspendMaxSeconds`，`SyncOnce` 遇到认证页不挂起断网开关。
   - v0.4.4 的守护挂起过断网开关后，退出（正常结束、`Ctrl+C`、出错、关窗）或重启都不恢复，也没有提示。v0.4.5 在退出时恢复它自己挂起的断网开关，并靠 `-LogDirectory` 里的记录在下次运行时恢复，见上文“守护退出与断网开关恢复”。
   - v0.4.4 遇到损坏、不是 JSON 或缺 `expiresAt` 的暂停标记会无限期暂停；v0.4.5 一律按已过期处理并打印警告，不删除该文件。
   - v0.4.4 的守护循环里任何一次异常都会让守护整个退出；v0.4.5 单次出错记日志后继续，连续 5 次才退出。
   - v0.4.4 的两个管理脚本放在 `C:\` 下新建的文件夹（`Authenticated Users` 可改）或 OneDrive 桌面（重定向目录）时，`Remove` 与 `Suspend` 也会被目录检查拒绝。v0.4.5 对 `Remove`、`Suspend` 只打印警告并继续；`Install`、`Resume` 仍然拒绝，报错里附上手工关闭规则的命令。
   - 实跑结果：断网开关已武装、没有隧道时守护不挂起断网开关，损坏的暂停标记按已过期处理，守护正常退出时恢复、进程被结束后由下一次运行恢复，`Remove`/`Suspend` 从别人可改的文件夹运行只打印警告，这几项在 Windows Server 2025 云主机上实跑通过，见上文“在 Windows 云主机上实跑过什么”。
   - 仍未验证：切 Wi-Fi、睡眠唤醒、刚开机这几种时机（云主机上只有“没有隧道”这一种状态）；真实认证页下的挂起与 `-PortalSuspendMaxSeconds` 到时收回；直接关窗、`Ctrl+C` 时 `PowerShell.Exiting` 处理是否执行（文档按“不一定执行”写，靠下次运行兜底）；连续 5 次检查出错后退出；Windows 10/11 客户端版。
10. **`-IncludeAllPhysicalAdapters` 遇到没有 IP 接口的物理网卡时 `Install` 失败（v0.4.5 修复；云主机实跑时发现，修复后实跑通过）。** 在 GitHub 的 Windows Server 2025 云主机（build 26100.33828） 上，`Get-NetAdapter -Physical` 列出两张处于连接状态的物理网卡：持有 IP 地址的 Hyper-V 网卡，和它背后的 SR-IOV 虚拟功能网卡（Mellanox/Azure 加速网络）。后一张没有 IP 接口，Windows 防火墙拒绝把规则绑到它上面，两个管理脚本的 `Install -IncludeAllPhysicalAdapters` 都报 `The specified interface was not found on the system` 并回退。网卡组合或网桥的成员、绑在 Hyper-V 外部虚拟交换机上的物理网卡也是处于连接状态却没有 IP 接口，按同样的道理处理，但没有在这几种机器上实跑过。v0.4.5 起 `-IncludeAllPhysicalAdapters` 跳过这种网卡并在窗口里提示，它不再算作“没覆盖的活动物理网卡”，`Status` 在 `PhysicalAdaptersWithoutIpInterface`（断网开关在 `Prerequisites` 下面）里列出；用 `-InterfaceAlias` 点名这种网卡会被拒绝并说明原因。没处于连接状态的网卡、读不到 IP 接口列表时的全部网卡，仍按原来的方式处理。被跳过的网卡的流量从持有 IP 地址的那张网卡出去：那张是物理网卡时规则管得到（云主机上实测拦住了）；是 `vEthernet` 这类虚拟网卡时规则管不到，见文首关于虚拟网卡的说明。
11. **LAN DNS Guard 启用规则后自己的核对通不过（v0.4.5 修复；云主机实跑时发现，修复后实跑通过）。** v0.4.4 及更早的 `Manage-WindowsLanDnsGuard.ps1` 要求有效规则的 `EnforcementStatus` 是单独一个 `Full`。在 GitHub 的 Windows Server 2025 云主机（build 26100.33828） 上，Windows 对一条适用于全部三个配置文件、正在生效的规则报告的是一个列表 `ProfileInactive, Enforced`（断网开关的规则也是这样，而它们确实拦住了流量）。结果是：`Resume` 把 4 条规则启用后报 `Verification after resuming the rules failed`（规则留在启用状态），`Status` 的 `MatchedPlan` 一直是 `false`，不带 `-StartSuspended` 的 `Install` 会因为同一项核对失败而回退。v0.4.5 起，列表里有 `Enforced`（或 CIM 类里的名字 `Full`、`1`）且其余只有 `ProfileInactive` 时算生效；出现别的值（例如网卡解析不到）仍算不生效。Windows 10/11 客户端版上报告的是什么，没有验证。

"""Read-only Windows desktop inventory and bounded passive TUN observation.

Use rows() for the workbench. Raw observations can contain private local
paths for the network configuration code. Never print or serialize them.
"""
from __future__ import annotations

import json
from pathlib import Path, PureWindowsPath
import queue
import re
import subprocess
import sys
from threading import Thread
import time

import config_snapshot
import haven_guard
import machine_setup
import taipei_time
import tun_diagnostics as diag


_FLAGS = (
    'routed', 'ipv6_routed', 'legacy', 'ipv6', 'dns_guard', 'core', 'pressure',
    'v2rayn', 'cage', 'guard', 'monitor', 'proxy', 'ambiguous', 'uplink',
)
_EMPTY = dict.fromkeys(_FLAGS)
_EMPTY.update(known=False, conflict=True, port=None, clients=None, tun_count=None, zone=False,
              core_path=None, parent_path=None)
_TASKS = {'Running': '运行中', 'Ready': '已配置，当前未运行', 'Disabled': '已禁用',
          'Queued': '等待启动', 'Missing': '可见任务中未发现'}
_CORES = {'sing-box': 'sing-box', 'sing_box': 'sing-box', 'singbox': 'sing-box',
          'xray': 'Xray', 'v2ray': 'V2Ray', 'mihomo': 'Mihomo', 'verge-mihomo': 'Mihomo',
          'clash': 'Clash', 'hysteria': 'Hysteria', 'hysteria2': 'Hysteria 2',
          'tuic-client': 'TUIC', 'naive': 'Naive', 'naiveproxy': 'NaiveProxy', 'juicity': 'Juicity'}
_LAUNCHERS = {'v2rayn': 'v2rayN', 'cage': 'CAGE', 'clash-verge': 'Clash Verge',
              'nekoray': 'NekoRay', 'hiddify': 'Hiddify', 'flclash': 'FlClash',
              'clash-nyanpasu': 'Clash Nyanpasu', 'tailscaled': 'tailscaled',
              'wireguard': 'WireGuard', 'openvpn': 'OpenVPN'}


class _Inventory(dict):
    def __repr__(self):
        return '<local Windows inventory>'


# Display only. Never use this association to select a listener, tunnel or route.
_SOURCE_QUERY = r"""
    function Milliseconds([datetime]$Date) {
        # CIM timestamps have less precision than Process.StartTime.
        $ticks = $Date.ToUniversalTime().Ticks
        return $ticks - ($ticks % [TimeSpan]::TicksPerMillisecond)
    }
    function Confirm-Process($proc) {
        # HasExited can be inaccessible for a higher-integrity client. A fresh
        # snapshot must still identify the exact instance after the owner check.
        $live = Get-Process -Id $proc.Id
        if ($live.SessionId -ne $session -or $live.ProcessName -ne $proc.ProcessName -or
            $live.StartTime -ne $proc.StartTime) { throw 'Changed' }
    }
    function Read-LocalProcess($proc) {
        if (!$sid -or $proc.SessionId -ne $session -or !$proc.StartTime) { throw 'Unavailable' }
        $row = Get-CimInstance -Query "SELECT Handle,Name,SessionId,CreationDate,ProcessId,ParentProcessId FROM Win32_Process WHERE ProcessId=$($proc.Id)"
        if (!$row.CreationDate -or $row.ProcessId -ne $proc.Id -or $row.SessionId -ne $session -or
            $row.Name -ne ($proc.ProcessName + '.exe') -or
            (Milliseconds $row.CreationDate) -ne (Milliseconds $proc.StartTime)) { throw 'Changed' }
        $owner = Invoke-CimMethod -InputObject $row -MethodName GetOwnerSid
        if ($owner.ReturnValue -ne 0 -or $owner.Sid -ne $sid) { throw 'Unavailable' }
        Confirm-Process $proc
        return $row
    }
    if ($cores.Count -gt 0 -and $cores.Count -le 16) {
        $result.core_sources = @(foreach ($proc in $cores) {
            $source = @{name=$proc.ProcessName.ToLowerInvariant(); parent=$null; mib=$null}
            try {
                $child = Read-LocalProcess $proc
                if ($null -ne $proc.WorkingSet64) { $source.mib = [int]($proc.WorkingSet64 / 1MB) }
                $parents = @($visible | Where-Object { $_.Id -eq $child.ParentProcessId })
                if ($parents.Count -ne 1) { throw 'Parent unavailable' }
                $launcher = $parents[0].ProcessName.ToLowerInvariant()
                if ($launcher -match '^(?:(?:claude|haven)[ _-]?)?cage$') { $launcher = 'cage' }
                elseif ($launcher -notin $clients) { throw 'Unknown parent' }
                $direct = Read-LocalProcess $parents[0]
                Confirm-Process $proc
                if ((Milliseconds $direct.CreationDate) -lt (Milliseconds $child.CreationDate)) {
                    $source.parent = $launcher
                }
            } catch {}
            $source
        })
    }
"""


# No profile scripts, GUI database, subscription, PAC execution or port scan.
# Use a single, fixed query. Only output paths for a verified listener. Do not
# collect command lines for unrelated processes or names of users and networks.
_QUERY = r"""
$ErrorActionPreference = 'Stop'
$env:PSModulePath = "$PSHOME\Modules"
$WarningPreference = $ProgressPreference = 'SilentlyContinue'
$result = @{ incomplete=$false }
$ambiguous = $false
try {
    $cfg = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $ambiguous = [bool]$cfg.AutoConfigURL
    $result.proxy = $cfg.ProxyEnable -eq 1
    $result.pac = [bool]$cfg.AutoConfigURL
} catch { $result.incomplete = $true }
# A second inventory process carries this same source in its command line.
# Assemble the four legacy names here so neither query matches the other.
$names = @(('LocalProxy'+'Network'), ('Watch-Windows'+'TunnelGuard'),
           ('Manage-Windows'+'KillSwitch'), ('Manage-Windows'+'LanDnsGuard'))
$legacyPattern = 'CPPEK[-_ ]|' + ($names -join '|')
$legacy = $false
$legacyComplete = $true
try {
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if (!$profiles.Count) { throw 'Unavailable' }
    $result.profiles = $profiles.Count
    $result.enabled_profiles = @($profiles | Where-Object { [string]$_.Enabled -eq 'True' }).Count
} catch { $result.incomplete = $true }
try {
    $dns = $blocks = 0
    $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore)
    if (!$rules.Count) { throw 'Firewall inventory unavailable' }
    foreach ($rule in $rules) {
        if ([string]$rule.Enabled -ne 'True') { continue }
        $label = "$($rule.Name) $($rule.Group) $($rule.DisplayName)"
        if ($label -match $legacyPattern) {
            $legacy = $true
            if ([string]$rule.Action -eq 'Block' -and [string]$rule.Direction -eq 'Outbound' ) {
                $blocks++
                if ($label -match 'dns') { $dns++ }
            }
        }
    }
    $result.dns_guard = $dns -gt 0
    $result.dns_rules = $dns
    $result.legacy_blocks = $blocks
} catch { $legacyComplete = $false; $result.incomplete = $true }
function Task-State($jobs) {
    if ($jobs.Count -eq 0) { return 'Missing' }
    if ($jobs.Count -ne 1) { return 'Unknown' }
    return [string]$jobs[0].State
}
try {
    $tasks = @(Get-ScheduledTask)
    if (!$tasks.Count) { throw 'Unavailable' }
    $monitor = $guard = $false
    $legacyJobs = @(
        foreach ($job in $tasks) {
            if ($job.TaskName -eq 'ClaudeHavenAccountGuard') { $guard = $true }
            if ([string]$job.State -eq 'Disabled') { continue }
            if ($job.TaskName -eq 'ClaudeHavenMachineWatch') { $monitor = $true }
            $matched = $job.TaskName -match $legacyPattern
            foreach ($action in $job.Actions) {
                if ($action.Execute -match $legacyPattern -or $action.Arguments -match $legacyPattern) {
                    $matched = $true
                }
            }
            if ($matched) { $job }
        }
    )
    if ($legacyJobs.Count) { $legacy = $true }
    $result.guard = $guard
    $result.monitor = $monitor
    $result.guard_state = Task-State @($tasks | Where-Object { $_.TaskName -eq 'ClaudeHavenAccountGuard' })
    $result.monitor_state = Task-State @($tasks | Where-Object { $_.TaskName -eq 'ClaudeHavenMachineWatch' })
    $result.network_state = Task-State @($tasks | Where-Object { $_.TaskName -eq 'ClaudeHavenNetwork' })
    $result.legacy_tasks = $legacyJobs.Count
    $result.running_tasks = @($legacyJobs | Where-Object { [string]$_.State -eq 'Running' }).Count
    if ('Unknown' -in @($result.guard_state,$result.monitor_state,$result.network_state)) {
        $result.incomplete = $true
    }
} catch { $legacyComplete = $false; $result.incomplete = $true }
$processFilter = ($names | ForEach-Object { "CommandLine LIKE '%$_%'" }) -join ' OR '
$startupFilter = ($names | ForEach-Object { "Name LIKE '%$_%' OR Command LIKE '%$_%'" }) -join ' OR '
$serviceFilter = ($names | ForEach-Object { "Name LIKE '%$_%' OR PathName LIKE '%$_%'" }) -join ' OR '
try {
    $result.script = [bool](Get-CimInstance -Query "SELECT ProcessId FROM Win32_Process WHERE (Name='powershell.exe' OR Name='pwsh.exe') AND ProcessId<>$PID AND ($processFilter)")
    if ($result.script) { $legacy = $true }
} catch { $legacyComplete = $false; $result.incomplete = $true }
try {
    if ((Get-CimInstance -Query "SELECT Name FROM Win32_StartupCommand WHERE $startupFilter") -or
        (Get-CimInstance -Query "SELECT Name FROM Win32_Service WHERE ($serviceFilter) AND (State='Running' OR StartMode='Auto')")) {
        $legacy = $true
    }
} catch { $legacyComplete = $false; $result.incomplete = $true }
if ($legacy -or $legacyComplete) { $result.legacy = $legacy }
$routesKnown = $false
try {
    $routes = @(Get-NetRoute -PolicyStore ActiveStore | Where-Object { [string]$_.State -ne 'Dead' })
    $routesKnown = $true
} catch { $result.incomplete = $true; $routes = @() }
$tun = @()
$v4 = $v6 = $ipv6 = $uplink = $false
$tunnelName = '(?i)^meta(?:[-_]tun)?[0-9]*$|(?:^|[\s_.-])(?:u?tun|wintun|tap|ppp|wg|ipsec|wireguard|tailscale|sing[-_]?box|mihomo|clash|xray|v2rayn)[0-9]*(?:$|[\s_.-])'
try {
    $cards = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Status -eq 'Up' })
    foreach ($nic in $cards) {
        $prefix = @($routes | Where-Object { $_.InterfaceIndex -eq $nic.ifIndex } | ForEach-Object { $_.DestinationPrefix })
        $def4 = '0.0.0.0/0' -in $prefix
        $def6 = '::/0' -in $prefix
        $split4 = '0.0.0.0/1' -in $prefix -and ('128.'+'0.0.0/1') -in $prefix
        $split6 = ('::/1' -in $prefix -and '8000::/1' -in $prefix) -or ('2000'+'::/3') -in $prefix
        if ($def6 -or $split6) { $ipv6 = $true }
        if ($nic.HardwareInterface -eq $true -or
            ($nic.Name -match '^vEthernet\b' -and $nic.InterfaceDescription -match '^Hyper-V Virtual Ethernet Adapter')) {
            if ($def4 -or $def6) { $uplink = $true }
            if ($split4 -or $split6) { $ambiguous = $true }
        } elseif ($nic.Name -match $tunnelName -or $nic.InterfaceDescription -match $tunnelName -or
                  $def4 -or $def6 -or $split4 -or $split6) {
            $tun += $nic.ifIndex
            if ($def4 -or $split4) { $v4 = $true }
            if ($def6 -or $split6) { $v6 = $true }
        }
    }
    $result.tun_count = $tun.Count
    if ($routesKnown) {
        $result.routed = $v4
        $result.ipv6_routed = $v6
        $result.ipv6 = $ipv6
        $result.uplink = $uplink
    }
    if ($tun.Count -eq 1) {
        $nic = $cards | Where-Object { $_.ifIndex -eq $tun[0] }
        if ($nic.DriverVersion -match '^[0-9]{1,5}(\.[0-9]{1,5}){1,3}$') {
            $result.driver = [string]$nic.DriverVersion
        }
        $interfaces = @(Get-NetIPInterface -InterfaceIndex $tun[0] -AddressFamily IPv4)
        if ($interfaces.Count -eq 1 -and $interfaces[0].NlMtuBytes) {
            $result.mtu = [int]$interfaces[0].NlMtuBytes
        }
    }
} catch { $result.incomplete = $true }
if ($null -ne $result.tun_count) {
    try {
        $resolvers = @(Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses.Count -gt 0 })
        $result.dns_interfaces = @($resolvers | Where-Object { $_.InterfaceIndex -in $cards.ifIndex } |
            Select-Object -ExpandProperty InterfaceIndex -Unique).Count
        $result.tun_dns = [bool]@($resolvers | Where-Object { $_.InterfaceIndex -in $tun }).Count
    } catch { $result.incomplete = $true }
}
try {
    $mem = Get-CimInstance -ClassName Win32_OperatingSystem -Property TotalVisibleMemorySize,FreePhysicalMemory,TotalVirtualMemorySize,FreeVirtualMemory
    if (!$mem.TotalVisibleMemorySize -or !$mem.TotalVirtualMemorySize) { throw 'Memory information unavailable' }
    $result.pressure = $mem.FreePhysicalMemory -lt $mem.TotalVisibleMemorySize * 0.1 -or $mem.FreeVirtualMemory -lt $mem.TotalVirtualMemorySize * 0.1
    if ($null -eq $mem.FreePhysicalMemory -or $null -eq $mem.FreeVirtualMemory) { throw 'Unavailable' }
    $result.total_mib = [int]($mem.TotalVisibleMemorySize / 1024)
    $result.free_mib = [int]($mem.FreePhysicalMemory / 1024)
    $result.virtual_mib = [int]($mem.FreeVirtualMemory / 1024)
} catch { $result.incomplete = $true }
function Process-Version($proc) {
    # No network drives, junctions or user data files.
    try {
        $path = $proc.MainModule.FileName
        if ($path -notmatch '^[A-Za-z]:\\' -or [IO.DriveInfo]::new($path.Substring(0,3)).DriveType -ne 'Fixed') { return }
        $parts = @()
        while ($path) {
            $parts = @($path) + $parts
            $path = [IO.Path]::GetDirectoryName($path)
        }
        foreach ($part in $parts) {
            if ([IO.File]::GetAttributes($part) -band [IO.FileAttributes]::ReparsePoint) { return }
        }
        $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($parts[-1])
        if ($version.FileMajorPart -gt 0 -or $version.FileMinorPart -gt 0) {
            return '{0}.{1}.{2}.{3}' -f $version.FileMajorPart,$version.FileMinorPart,$version.FileBuildPart,$version.FilePrivatePart
        }
    } catch {}
}
try {
    $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
    $coreNames = @('sing-box','sing_box','singbox','xray','v2ray','mihomo','verge-mihomo','clash','hysteria','hysteria2','tuic-client','naive','naiveproxy','juicity')
    $clients = @('v2rayN','clash-verge','tailscaled','nekoray','hiddify','flclash','wireguard','openvpn','clash-nyanpasu')
    $visible = @(Get-Process)
    $guis = @($visible | Where-Object { $_.ProcessName -in $clients })
    $cores = @($visible | Where-Object { $_.ProcessName -in $coreNames })
    $cage = [bool]@($visible | Where-Object { $_.ProcessName -match '^claude[\s_-]?cage|^cage$|^haven[\s_-]?cage' }).Count
    $v2 = @($guis | Where-Object { $_.ProcessName -eq 'v2rayN' -and $_.SessionId -eq $session })
    $result.clients = $guis.Count
    $result.cores = $cores.Count
    $result.cage = $cage
    $result.v2rayn = $v2.Count -gt 0
    $result.core = $cores.Count -gt 0
    if ($v2.Count -eq 1) {
        $result.client_version = Process-Version $v2[0]
        $result.client_mib = [int]($v2[0].WorkingSet64 / 1MB)
    }
    if ($cores.Count -eq 1) {
        $result.core_name = $cores[0].ProcessName.ToLowerInvariant()
        $result.core_version = Process-Version $cores[0]
        $result.core_mib = [int]($cores[0].WorkingSet64 / 1MB)
    }
    $corePath = $parentPath = $null
    function Read-Owner([int]$Id) {
        $item = Get-CimInstance -Query "SELECT Handle,Name,SessionId,CreationDate,ProcessId,ParentProcessId,ExecutablePath FROM Win32_Process WHERE ProcessId=$Id"
        if (!$item.CreationDate -or !$item.ExecutablePath -or $item.SessionId -ne $session) { throw 'Unverified process' }
        $owner = Invoke-CimMethod -InputObject $item -MethodName GetOwnerSid
        if ($owner.ReturnValue -ne 0 -or $owner.Sid -ne $sid) { throw 'Unverified owner' }
        return $item
    }
    try { $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch { $sid = $null }
""" + _SOURCE_QUERY + r"""
    if ($v2.Count -ne $guis.Count -or $v2.Count -gt 1 -or $cores.Count -gt 1) { $ambiguous = $true }
    if ($cores.Count -gt 0 -and !$ambiguous -and !$cage) {
        try {
            if (!$sid) { throw 'Unverified owner' }
            $rows = @(foreach ($p in $cores) {
                $row = Read-Owner $p.Id
                if ($row.Name -ne ($p.ProcessName + '.exe') -or !$p.StartTime -or
                    (Milliseconds $row.CreationDate) -ne (Milliseconds $p.StartTime)) {
                    throw 'Process changed'
                }
                if ($v2.Count -eq 1) {
                    if ($row.ParentProcessId -ne $v2[0].Id -or !$v2[0].StartTime -or
                        (Milliseconds $row.CreationDate) -lt (Milliseconds $v2[0].StartTime)) {
                        throw 'Unrelated core'
                    }
                } elseif ($cores.Count -ne 1 -or $row.Name -notin @('sing-box.exe','xray.exe','v2ray.exe')) {
                    throw 'Unrelated core'
                }
                $row
            })
            if ($candidate -gt 0) {
                $listeners = @(Get-NetTCPConnection -State Listen -LocalPort $candidate)
                if (!$listeners.Count -or @($listeners | Where-Object { $_.LocalAddress -notin @('127.0.0.1','::1') }).Count) {
                    throw 'Not loopback'
                }
                $local = @($listeners | Where-Object { $_.LocalAddress -eq '127.0.0.1' })
                if ($local.Count -ne 1 -or @($listeners | Where-Object { $_.OwningProcess -ne $local[0].OwningProcess }).Count) {
                    throw 'Listener ownership unclear'
                }
                $owner = Read-Owner $local[0].OwningProcess
                $matchesOwner = @($rows | Where-Object { $_.ProcessId -eq $owner.ProcessId -and $_.CreationDate -eq $owner.CreationDate })
                if ($matchesOwner.Count -ne 1) { throw 'Listener changed' }
                $parent = Read-Owner $owner.ParentProcessId
                if ($parent.CreationDate -gt $owner.CreationDate) { throw 'Parent changed' }
                if ($v2.Count -eq 1) {
                    if ($parent.Name -ne 'v2rayN.exe' -or $parent.ProcessId -ne $v2[0].Id -or
                        (Milliseconds $parent.CreationDate) -ne (Milliseconds $v2[0].StartTime)) { throw 'Unrelated client' }
                    $parentPath = $parent.ExecutablePath
                } elseif ($parent.Name -notin @('explorer.exe','cmd.exe','powershell.exe','pwsh.exe')) {
                    throw 'Unsupported parent'
                }
                $corePath = $owner.ExecutablePath
            }
        } catch { $ambiguous = $true }
    }
    $result.core_path = $corePath
    $result.parent_path = $parentPath
} catch { $result.incomplete = $true }
$result.ambiguous = $ambiguous
# A GUI host can have redirected stdout but no console window.
$bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $result -Compress))
$stdout = [Console]::OpenStandardOutput()
$stdout.Write($bytes, 0, $bytes.Length)
$stdout.Flush()
"""


def _valid_port(value):
    return type(value) is int and 0 < value <= 65535 and value != haven_guard.DEFAULT_PORT


def _executable(path, names):
    if not isinstance(path, str) or not re.fullmatch(r'[a-zA-Z]:\\[^:*?"<>|\x00-\x1f]+', path):
        return False
    entry = PureWindowsPath(path)
    return ('..' not in entry.parts and entry.name.lower() in names
            and 'cage' not in path.lower() and str(entry) == path)


def _number(value, maximum=2**31-1):
    return value if type(value) is int and 0 <= value <= maximum else None


def _version(value):
    if isinstance(value, str) and re.fullmatch(r'[0-9]{1,5}(?:\.[0-9]{1,5}){1,3}', value):
        return value
    return ''


def _choice(value, names):
    return value if isinstance(value, str) and value in names else None


def _core_sources(data):
    count = _number(data.get('cores'), 16)
    entries = data.get('core_sources')
    if data.get('core') is not True or not count or not isinstance(entries, list) or len(entries) != count:
        return []
    sources = []
    for entry in entries:
        if not isinstance(entry, dict) or not _choice(entry.get('name'), _CORES):
            return []
        sources.append(dict(name=entry['name'], parent=_choice(entry.get('parent'), _LAUNCHERS),
                            mib=_number(entry.get('mib'))))
    order = {name: i for i, name in enumerate(_LAUNCHERS)}
    return sorted(sources, key=lambda s: (order.get(s['parent'], len(order)), s['name']))


def _classify(data, chosen, configured, managed=False):
    out = _Inventory(_EMPTY)
    if not isinstance(data, dict):
        return out
    # Retain every independent observation even if one provider denied access.
    # No partially observed snapshot can approve a takeover or expose paths.
    for key in (*_FLAGS, 'pac', 'script', 'tun_dns'):
        if type(data.get(key)) is bool:
            out[key] = data[key]
    for key in ('clients', 'tun_count'):
        out[key] = _number(data.get(key), 65535)
    for key in ('profiles', 'enabled_profiles', 'dns_rules', 'legacy_blocks', 'legacy_tasks',
                'running_tasks', 'mtu', 'dns_interfaces', 'total_mib', 'free_mib', 'virtual_mib',
                'cores', 'client_mib', 'core_mib'):
        out[key] = _number(data.get(key))
    for key in ('guard_state', 'network_state', 'monitor_state'):
        out[key] = _choice(data.get(key), _TASKS)
    for key in ('client_version', 'core_version', 'driver'):
        out[key] = _version(data.get(key))
    out['core_name'] = _choice(data.get('core_name'), _CORES)
    out['core_sources'] = _core_sources(data)
    if (data.get('incomplete', False) is not False
            or any(out[k] is None for k in (*_FLAGS, 'clients', 'tun_count'))):
        return out
    out.update(known=True)
    # Old kit rules stop a new setup. They must not stop a tunnel that is already
    # installed: quitting would leave those rules blocking a computer without a tunnel.
    conflict = ((out['legacy'] and not managed) or out['ambiguous'] or (out['guard'] and not managed) or out['cage']
                or (out['cores'] or 0) > 1
                or (out['network_state'] not in (None, 'Missing') and not managed)
                or out['clients'] > 1 or out['tun_count'] > 1 or not out['uplink']
                or (out['tun_count'] == 1 and not out['routed'])
                or (out['clients'] == 1) != out['v2rayn']
                or out['proxy'] != (configured is not None)
                or configured is not None and configured != chosen)
    if chosen is not None:
        core, parent = data.get('core_path'), data.get('parent_path')
        allowed = {'sing-box.exe', 'xray.exe', 'v2ray.exe'}
        if out['v2rayn']:
            allowed.update({'mihomo.exe', 'sing_box.exe', 'singbox.exe'})
        parent_ok = _executable(parent, {'v2rayn.exe'}) if out['v2rayn'] else parent is None
        if not (_valid_port(chosen) and out['core'] and parent_ok and _executable(core, allowed)):
            conflict = True
        if not conflict:
            out.update(port=chosen, core_path=core, parent_path=parent)
    out.update(conflict=conflict)
    return out


def _collect(port):
    root = config_snapshot._trusted_windows_system_root()
    if not root or not re.fullmatch(r'[a-zA-Z]:\\[^:]+', root):
        raise ValueError
    system = Path(root) / 'System32'
    program = Path(config_snapshot.windows_powershell(root))
    # Ignore user module paths and profiles, including under elevation.
    env = {'SystemRoot': root, 'WINDIR': root, 'PATH': str(system),
           'PSModulePath': str(program.parent / 'Modules')}
    cmd = [program, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
           f'$candidate={port if _valid_port(port) else 0}\n' + _QUERY]
    completed = subprocess.run(cmd, cwd=system, env=env, check=True, timeout=35,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
    if len(completed.stdout) > 32768:
        raise ValueError
    return json.loads(completed.stdout.decode('utf-8-sig'))


def inspect_machine(port=None, *, managed=False):
    """No network access. A selected port is a local candidate, not proof of HTTP support."""
    if sys.platform != 'win32' or (port is not None and not _valid_port(port)):
        return _Inventory(_EMPTY)
    try:
        configured = machine_setup.local_port()
        chosen = port if port is not None else configured
        data = _classify(_collect(chosen), chosen, configured, managed)
        if configured != machine_setup.local_port():
            data.update(known=False, conflict=True, port=None, core_path=None, parent_path=None,
                        proxy=None, pac=None)
    except (OSError, ValueError, TypeError, subprocess.SubprocessError, RecursionError):
        data = _Inventory(_EMPTY)
    try:
        state = taipei_time._observe('Windows')
        data['taipei'] = state.taipei and state.plus_eight
        data['automatic_zone'] = state.automatic
        data['zone'] = data['taipei'] and state.automatic is False
        if state.automatic is None:
            raise ValueError
    except (AttributeError, ImportError, OSError, ValueError, subprocess.SubprocessError):
        data.update(known=False, conflict=True, port=None, core_path=None, parent_path=None)
    return data


def rows(data) -> dict[str, list[tuple[str, str]]]:
    """Return only fixed labels, whitelisted versions, counts and states for the UI."""
    data = data if isinstance(data, dict) else {}
    unknown = '未能读取'

    def flag(key, yes='运行中', no='未见运行'):
        value = data.get(key)
        return yes if value is True else no if value is False else unknown

    def number(key, unit=''):
        value = _number(data.get(key))
        return f'{value}{unit}' if value is not None else unknown

    def task(key):
        return _TASKS.get(_choice(data.get(key), _TASKS), unknown)

    def version(key):
        value = _version(data.get(key))
        return f' · {value}' if value else ''

    cores = []
    for source in _core_sources(data):
        launcher = _LAUNCHERS.get(source['parent'])
        name = _CORES[source['name']]
        label = f'{launcher} → {name}' if launcher else f'{name}（来源未核实）'
        memory = source['mib']
        cores.append((label, f'{memory} MiB' if memory is not None else unknown))
    core = flag('core')
    if cores:
        core = '　·　'.join(label for label, _ in cores)
        if len(cores) == 1:
            core += version('core_version')
    elif data.get('core') is True:
        name = _CORES.get(_choice(data.get('core_name'), _CORES))
        if name:
            core = name + '（来源未核实）' + version('core_version')
        elif _number(data.get('cores')):
            core = number('cores', ' 个运行中，归属未核实')
    client = flag('v2rayn')
    if data.get('v2rayn') is True:
        client += version('client_version')
    proxy = flag('proxy', '手动代理已开', '手动代理未开')
    if data.get('pac') is True:
        proxy += ' · 已配自动脚本'
    tunnels = _number(data.get('tun_count'))
    tun = number('tun_count', ' 个活动接口')
    if tunnels == 1:
        tun += version('driver')
    dns = number('dns_interfaces', ' 个活动接口已配置')
    if tunnels and data.get('tun_dns') is not None:
        dns += ' · ' + flag('tun_dns', '含隧道', '未见隧道 DNS')
    network = [
        ('v2rayN', client),
        ('代理内核', core),
        ('系统代理', proxy),
        ('隧道与驱动', tun),
        ('隧道 MTU', number('mtu', ' 字节') if tunnels == 1 else '无唯一活动隧道' if tunnels is not None else unknown),
        ('上行默认路由', flag('uplink', '已发现', '未确认')),
        ('隧道 IPv4 路由', flag('routed', '有默认或分段路由', '未见完整路由')),
        ('IPv6 路由', '有隧道路由' if data.get('ipv6_routed') is True else
         flag('ipv6', '有路由，未见完整隧道路由', '未发现默认或分段路由')),
        ('DNS 配置', dns),
    ]
    profiles = _number(data.get('profiles'))
    enabled = _number(data.get('enabled_profiles'))
    firewall = f'{enabled}/{profiles} 个配置文件已启用' if profiles and enabled is not None else unknown
    dns_rules = flag('dns_guard', '已启用，效果未验证', '未见匹配的已启用规则')
    if data.get('dns_guard') is True and _number(data.get('dns_rules')):
        dns_rules = number('dns_rules', ' 条已启用，效果未验证')
    legacy_tasks = unknown
    if all(_number(data.get(key)) is not None for key in ('legacy_tasks', 'running_tasks')):
        legacy_tasks = number('legacy_tasks', ' 个已启用，') + number('running_tasks', ' 个运行中')
    safety = [
        ('整机网络任务', task('network_state')),
        ('开机监测任务', task('monitor_state')),
        ('专用账户任务', task('guard_state')),
        ('旧守护任务', legacy_tasks),
        ('旧守护脚本', flag('script')),
        ('防火墙', firewall),
        ('旧版出站阻断', number('legacy_blocks', ' 条已启用')),
        ('旧版 DNS 阻断', dns_rules),
        ('CAGE 进程', flag('cage', '有运行迹象', '未发现匹配进程')),
        ('系统时区', flag('taipei', '台北', '与台北不符')),
        ('自动时区', flag('automatic_zone', '已开启', '已关闭')),
    ]
    resources = [
        ('物理内存', number('free_mib', ' MiB 可用') + ' / ' + number('total_mib', ' MiB 总量')
         if _number(data.get('total_mib')) else unknown),
        ('可用虚拟内存', number('virtual_mib', ' MiB')),
        ('内存余量', flag('pressure', '物理或虚拟内存余量不足一成', '两项余量均在一成以上')),
        ('v2rayN 工作集', number('client_mib', ' MiB')),
        *(cores or [('内核工作集', number('core_mib', ' MiB'))]),
    ]
    return {'network': network, 'safety': safety, 'resources': resources}


def observe(stop_event, callback):
    """Run on a GUI worker thread. Last callback is a bounded redacted text report."""
    if stop_event.is_set():
        callback('观察已取消。')
        return
    if sys.platform != 'win32':
        callback('仅支持 Windows。')
        return
    inbox = diag.Inbox()
    worker = Thread(target=diag.obs._local, args=(inbox, stop_event), daemon=True)
    start = time.monotonic()
    deadline = start + 72 * 3600
    history = diag.History(start)
    reason = '手动停止'
    worker.start()
    try:
        while not stop_event.is_set():
            now = time.monotonic()
            if now >= deadline:
                reason = '观察时间已到'
                break
            try:
                when, reading = inbox.get(timeout=min(.25, deadline - now))
            except queue.Empty:
                if worker.is_alive() or not inbox.empty():
                    continue
                reason = '采样中止'
                break
            if when >= deadline:
                reason = '观察时间已到'
                break
            if reading is None:
                reason = '采样中止'
                break
            history.add(when, reading)
            callback(f'{history.progress(when)}\n{diag.LABELS[history.state]}')
    finally:
        stop_event.set()
        end = min(deadline, time.monotonic())
        worker.join(timeout=3)
    callback(reason + '\n' + history.render(end))

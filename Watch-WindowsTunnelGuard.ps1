#Requires -Version 5.1
<#
.SYNOPSIS
Synchronize CPPEK Windows firewall guards with live upstream network, captive portal, and tunnel state.
.DESCRIPTION
Prevents static physical-NIC port-53 DNS blocks from locking out DNS resolution or triggering
WLAN AutoConfig 4003 driver resets when switching Wi-Fi networks, waking from sleep, logging into
captive-portal Wi-Fi, or running without an active tunnel route.
Evaluate runs without administrator privileges and emits redacted JSON.
-TunnelAlias selects one non-hardware adapter by its literal name when several VPNs coexist.
Watch starts a fresh LAN DNS grace period after the selected route returns, its interface
changes, or observations have a long gap. Route presence is not a connectivity test.
Failed adapter/route reads and conflicting routes leave the LAN DNS state unchanged.
SyncOnce and Watch require an elevated local Windows console, validate script and log directory
permissions, and toggle only rules owned by CPPEK-LanDnsGuard-v1 (plus CPPEK-KillSwitch-v1 when
-ManageKillSwitch is passed).
Captive-portal probes that all fail (timeouts, refused connections, no curl.exe) give the status
Unknown, which never suspends anything: with the kill switch armed and the tunnel still down every
probe fails because the kill switch blocks it. Only a 200 or a redirect instead of 204 counts as a
portal. In Watch a portal suspension ends after -PortalSuspendMaxSeconds. SyncOnce never suspends
the kill switch for a portal, because a one-shot run cannot end that suspension later; to log in
with SyncOnce, use a pause marker (-PauseFilePath) with an expiresAt time.
When Watch exits through its finally block (end of -MaxIterations, Ctrl+C, too many failed checks)
it suspends CPPEK-LanDnsGuard-v1 unless -KeepStateOnExit is set or the last observation was
unknown, and re-arms CPPEK-KillSwitch-v1
if this watcher had suspended it (regardless of -KeepStateOnExit). If the process is killed or the
console window is closed, the finally block and the PowerShell.Exiting handler may not run; the
watcher leaves a record in -LogDirectory while it holds the kill switch suspended, and the next
SyncOnce or Watch run restores (or, with -ManageKillSwitch, takes over) that suspension and prints
a warning. Until then, Manage-WindowsKillSwitch.ps1 -Action Resume re-arms it by hand.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Evaluate', 'SyncOnce', 'Watch')]
    [string]$Action,

    [ValidateSet('auto', 'ipv4', 'ipv6')]
    [string]$AddressFamily = 'auto',

    [ValidateRange(0, 120)]
    [int]$GraceSeconds = 15,

    [ValidateRange(2, 60)]
    [int]$PollIntervalSeconds = 5,

    [ValidateSet('off', 'global', 'cn')]
    [string]$PortalPreset = 'off',

    [string[]]$PortalProbeUrl = @(),

    [ValidateRange(15, 600)]
    [int]$PortalRecheckSeconds = 60,

    [ValidateRange(30, 3600)]
    [int]$PortalSuspendMaxSeconds = 300,

    [switch]$ManageKillSwitch,

    [string]$PauseFilePath,

    [ValidateRange(0, 100000)]
    [int]$MaxIterations = 0,

    [switch]$KeepStateOnExit,

    [string]$LogDirectory = $env:LOCALAPPDATA,

    [ValidateNotNullOrEmpty()]
    [string]$TunnelAlias
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'Run this script in Windows PowerShell 5.1 or newer on the target computer.'
}
try {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
} catch {
    # Output may not be attached to a console.
}

$tunnelPattern = '(?i)^meta(?:[-_]tun)?[0-9]*$|(?:^|[\s_.-])(?:(?<!meta[-_])u?tun|wintun|tap|ppp|wg|ipsec|wireguard|tailscale|sing[-_]?box|mihomo|clash|xray|v2rayn)[0-9]*(?:$|[\s_.-])'
$WatcherGroup = 'CPPEK-TunnelGuard-v1'

$LanDnsGroup = 'CPPEK-LanDnsGuard-v1'
$LanDnsOwner = 'Cross-platform privacy environment kit: physical-NIC LAN DNS port 53 guard v1'
$LanDnsKnownNames = @('IPv4-UDP53', 'IPv4-TCP53', 'IPv6-UDP53', 'IPv6-TCP53') | ForEach-Object { "$LanDnsGroup-$_" }

$KillSwitchGroup = 'CPPEK-KillSwitch-v1'
$KillSwitchOwner = 'Cross-platform privacy environment kit: managed uplink guard v1'
$KillSwitchKnownNames = @(
    'IPv4OtherAddresses', 'IPv6', 'UpstreamOtherTransport', 'UpstreamOtherPorts',
    'ExceptionProtoICMPv4', 'ExceptionProtoIGMP', 'ExceptionProtoIPv4Encap', 'ExceptionProtoIPv6Encap',
    'ExceptionProtoGRE', 'ExceptionProtoESP', 'ExceptionProtoAH', 'ExceptionProtoSCTP',
    'DhcpTcp', 'DhcpOtherRemotePorts', 'DhcpOtherLocalPorts'
) | ForEach-Object { "$KillSwitchGroup-$_" }

function Test-NonPublicIpHost {
    param([string]$HostName)
    $clean = $HostName.Trim('[', ']')
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($clean, [ref]$ip)) {
        return $false
    }
    if ([Net.IPAddress]::IsLoopback($ip)) { return $true }
    if ($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) {
        $b = $ip.GetAddressBytes()
        $val = ([uint32]$b[0] -shl 24) -bor ([uint32]$b[1] -shl 16) -bor ([uint32]$b[2] -shl 8) -bor [uint32]$b[3]
        return (
            (($val -band 0xFF000000L) -eq 0x00000000L) -or # 0.0.0.0/8
            (($val -band 0xFF000000L) -eq 0x0A000000L) -or # 10.0.0.0/8
            (($val -band 0xFFC00000L) -eq 0x64400000L) -or # 100.64.0.0/10
            (($val -band 0xFF000000L) -eq 0x7F000000L) -or # 127.0.0.0/8
            (($val -band 0xFFFF0000L) -eq 0xA9FE0000L) -or # 169.254.0.0/16
            (($val -band 0xFFF00000L) -eq 0xAC100000L) -or # 172.16.0.0/12
            (($val -band 0xFFFF0000L) -eq 0xC0A80000L) -or # 192.168.0.0/16
            (($val -band 0xFFFE0000L) -eq 0xC6120000L) -or # 198.18.0.0/15
            (($val -band 0xF0000000L) -eq 0xE0000000L) -or # 224.0.0.0/4
            (($val -band 0xF0000000L) -eq 0xF0000000L)     # 240.0.0.0/4
        )
    }
    if ($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) {
        return (
            $ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal -or $ip.IsIPv6Multicast -or
            (($ip.GetAddressBytes()[0] -band 0xFE) -eq 0xFC) -or
            $ip.Equals([Net.IPAddress]::IPv6None)
        )
    }
    $true
}

function Assert-PortalProbeUrl {
    param([string]$RawUrl)
    if ([string]::IsNullOrWhiteSpace($RawUrl) -or $RawUrl.Length -gt 2048 -or $RawUrl -match '["\s\\\x00-\x1F\x7F]') {
        throw 'Use plain http:// captive-portal probe URLs without private IP literals, credentials, queries, or fragments.'
    }
    $parsed = $null
    if (-not [uri]::TryCreate($RawUrl, [UriKind]::Absolute, [ref]$parsed)) {
        throw 'Use plain http:// captive-portal probe URLs without private IP literals, credentials, queries, or fragments.'
    }
    if (
        $parsed.Scheme -ne 'http' -or
        [string]::IsNullOrWhiteSpace($parsed.IdnHost) -or
        $parsed.UserInfo -or
        $parsed.Query -or
        $parsed.Fragment -or
        $parsed.IsLoopback -or
        (Test-NonPublicIpHost $parsed.IdnHost)
    ) {
        throw 'Use plain http:// captive-portal probe URLs without private IP literals, credentials, queries, or fragments.'
    }
    $parsed.AbsoluteUri
}

function Resolve-PortalProbeUrls {
    param([string]$Preset, [string[]]$CustomUrls)
    $result = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $presetUrls = switch ($Preset) {
        'global' {
            @('http://cp.cloudflare.com/generate_204', 'http://connectivitycheck.gstatic.com/generate_204')
        }
        'cn' {
            @('http://connect.rom.miui.com/generate_204', 'http://connectivitycheck.platform.hicloud.com/generate_204')
        }
        default { @() }
    }
    foreach ($candidate in @($presetUrls)) {
        if ($seen.Add($candidate)) { $result.Add($candidate) }
    }
    foreach ($raw in @($CustomUrls)) {
        $validated = Assert-PortalProbeUrl $raw
        if ($seen.Add($validated)) { $result.Add($validated) }
    }
    @($result.ToArray())
}

function Assert-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'SyncOnce and Watch must run from an elevated local PowerShell console.'
        }
        $identity.User
    } finally {
        $identity.Dispose()
    }
}

function Assert-UnlinkedLocalDirectory {
    param([string]$Path, [string]$Label)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.StartsWith('\\') -or $Path -notmatch '^[A-Za-z]:[\\/]') {
        throw "$Label must be an existing, absolute local Windows directory."
    }
    $full = [IO.Path]::GetFullPath($Path)
    if ($full.StartsWith('\\')) { throw "$Label must be a local directory." }
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -notin @([IO.DriveType]::Fixed, [IO.DriveType]::Removable, [IO.DriveType]::Ram)) {
        throw "$Label must be on a local drive."
    }
    if (-not [IO.Directory]::Exists($full)) {
        throw "$Label does not exist."
    }
    $ancestors = @()
    for ($dir = [IO.DirectoryInfo]::new($full); $null -ne $dir; $dir = $dir.Parent) {
        $ancestors = @($dir) + $ancestors
    }
    foreach ($dir in $ancestors) {
        $attr = [IO.File]::GetAttributes($dir.FullName)
        if (($attr -band [IO.FileAttributes]::ReparsePoint) -or -not ($attr -band [IO.FileAttributes]::Directory)) {
            throw "$Label must be a real directory without redirected parents."
        }
    }
    $full
}

function Get-SharedWriteGrant {
    # Which allow entries let a shared, unprivileged group change a file, or add, rename or delete
    # files in a directory? Read and execute rights pass (for example the Users entry on
    # C:\Program Files). Request rules in SID form to avoid localized account names.
    param([object[]]$Rule)
    $groupNames = @{
        'S-1-1-0'      = 'Everyone'
        'S-1-5-4'      = 'INTERACTIVE'
        'S-1-5-11'     = 'Authenticated Users'
        'S-1-5-32-545' = 'Users'
        'S-1-5-32-546' = 'Guests'
    }
    # WriteData, AppendData, WriteExtendedAttributes, DeleteSubdirectoriesAndFiles, WriteAttributes,
    # Delete, ChangePermissions and TakeOwnership (0x000D0156 = 852310), plus GENERIC_ALL and
    # GENERIC_WRITE. Write, Modify and FullControl all contain one of these bits.
    $changeRights = [long]0x000D0156 -bor [long]0x10000000 -bor [long]0x40000000
    @(foreach ($entry in @($Rule)) {
        if ($null -eq $entry) { continue }
        if ([string]$entry.AccessControlType -ne 'Allow') { continue }
        # Inherit-only entries apply to items created later inside a directory, not to the item itself.
        if (([int]$entry.PropagationFlags -band 2) -ne 0) { continue }
        $sid = [string]$entry.IdentityReference
        if (-not $groupNames.ContainsKey($sid)) { continue }
        $rights = ([long]$entry.FileSystemRights) -band 0xFFFFFFFFL
        if (($rights -band $changeRights) -ne 0) {
            [pscustomobject]@{ Group = $groupNames[$sid]; Sid = $sid; Rights = [string]$entry.FileSystemRights }
        }
    })
}

function Assert-SafeElevatedScriptPath {
    if (-not $PSCommandPath) { return }
    $scriptDir = Assert-UnlinkedLocalDirectory -Path (Split-Path -Parent $PSCommandPath) -Label 'Script directory'
    $attr = [IO.File]::GetAttributes($PSCommandPath)
    if (($attr -band [IO.FileAttributes]::ReparsePoint) -or ($attr -band [IO.FileAttributes]::Directory)) {
        throw 'Watch-WindowsTunnelGuard.ps1 must be a regular local file without links.'
    }
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($scriptDir))
    if ($drive.DriveFormat -notin @('NTFS', 'ReFS')) { return }

    foreach ($itemPath in @($scriptDir, $PSCommandPath)) {
        $acl = Get-Acl -LiteralPath $itemPath -ErrorAction Stop
        $entries = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        foreach ($grant in @(Get-SharedWriteGrant -Rule $entries)) {
            throw "$($grant.Group) can change '$itemPath'. Move the kit to a folder only administrators and your own account can change before running elevated."
        }
    }
}

function Set-PrivateFileAcl {
    param([string]$FilePath, [Security.Principal.SecurityIdentifier]$OperatorSid)
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($FilePath))
    if ($drive.DriveFormat -notin @('NTFS', 'ReFS')) { return }
    $acl = New-Object Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sidValue in @('S-1-5-18', 'S-1-5-32-544', $OperatorSid.Value)) {
        $sid = New-Object Security.Principal.SecurityIdentifier($sidValue)
        $rule = New-Object Security.AccessControl.FileSystemAccessRule(
            $sid, [Security.AccessControl.FileSystemRights]::FullControl, [Security.AccessControl.AccessControlType]::Allow
        )
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $FilePath -AclObject $acl -ErrorAction Stop
}

function Get-WatcherUtcNow {
    [DateTimeOffset]::UtcNow
}

function Get-GroupMutexName {
    param([string]$GroupName)
    "Global\$GroupName"
}

function Get-AdapterIndexSafe {
    param($Adapter)
    $prop = $Adapter.PSObject.Properties['InterfaceIndex']
    if ($null -eq $prop) { $prop = $Adapter.PSObject.Properties['ifIndex'] }
    if ($null -ne $prop) { return [int]$prop.Value }
    $null
}

function Read-NetCimQuery {
    # Distinguish genuine ObjectNotFound (e.g. no IPv6 addresses or empty route table)
    # from transient WMI/CIM failures such as WBEM_E_CALL_CANCELLED on sleep/resume.
    param([scriptblock]$Query)
    try {
        return @(& $Query)
    } catch {
        if ($_.CategoryInfo.Category -eq [System.Management.Automation.ErrorCategory]::ObjectNotFound) {
            return @()
        }
        throw
    }
}

function Get-GuardObservation {
    # One adapter and route inventory per check. Avoid joining a route from one
    # poll to an interface from another (e.g. while a driver is being rebuilt).
    $sample = [pscustomobject]@{
        HasUpstream = $null; NetworkSignature = $null; HasWlan = $null
        TunnelActive = $null; RouteKey = $null; Issue = ''
    }
    try {
        $adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
        if ($adapters.Count -eq 0) { throw 'Empty adapter inventory.' }
        $table = @(Read-NetCimQuery { Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop } | Where-Object {
            $state = $_.PSObject.Properties['State']
            $null -eq $state -or [string]$state.Value -ne 'Dead'
        })
        $tunnels = @($adapters | Where-Object {
            $desc = $_.PSObject.Properties['InterfaceDescription']
            $_.HardwareInterface -eq $false -and (
                [string]$_.Name -match $tunnelPattern -or
                ($null -ne $desc -and [string]$desc.Value -match $tunnelPattern) -or
                ($TunnelAlias -and [string]$_.Name -eq $TunnelAlias)
            )
        })
        $indexes = @($tunnels | ForEach-Object { Get-AdapterIndexSafe $_ })
        $uplink = Get-UpstreamNetworkState -Table $table -AllTunnelIndexes $indexes
        $sample.HasUpstream = $uplink.HasUpstream
        $sample.NetworkSignature = $uplink.NetworkSignature
        $sample.HasWlan = $uplink.HasWlan
        foreach ($adapter in $tunnels) {
            if ([string]$adapter.Status -ne 'Up') { continue }
            if ($TunnelAlias -and [string]$adapter.Name -ne $TunnelAlias) { continue }
            $index = Get-AdapterIndexSafe $adapter
            if ($null -eq $index -or $index -le 0) { throw 'Missing interface index.' }
            # A pair of /1 routes is only a default when both belong to this adapter.
            $prefixes = @($table | Where-Object {
                $routeAlias = $_.PSObject.Properties['InterfaceAlias']
                [int]$_.InterfaceIndex -eq $index -and
                ($null -eq $routeAlias -or -not $routeAlias.Value -or [string]$routeAlias.Value -eq [string]$adapter.Name)
            } | ForEach-Object { [string]$_.DestinationPrefix })
            $v4 = $AddressFamily -ne 'ipv6' -and (
                '0.0.0.0/0' -in $prefixes -or ('0.0.0.0/1' -in $prefixes -and '128.0.0.0/1' -in $prefixes))
            $v6 = $AddressFamily -ne 'ipv4' -and (
                '::/0' -in $prefixes -or '2000::/3' -in $prefixes -or
                ('::/1' -in $prefixes -and '8000::/1' -in $prefixes))
            if (-not ($v4 -or $v6)) { continue }
            if ($null -ne $sample.RouteKey) {
                $sample.Issue = 'multiple-tunnel-routes'
                $sample.RouteKey = $null
                return $sample
            }
            # Internal only. The index may be reused for another adapter after a restart.
            $guid = $adapter.PSObject.Properties['InterfaceGuid']
            $identity = if ($null -ne $guid) { [string]$guid.Value } else { [string]$adapter.Name }
            $sample.RouteKey = '{0}/{1}/{2}/{3}' -f $index, $identity, $v4, $v6
        }
        $sample.TunnelActive = ($null -ne $sample.RouteKey)
    } catch {
        $sample.Issue = 'network-inventory-unavailable'
        $sample.RouteKey = $null
        $sample.TunnelActive = $null
    }
    $sample
}

function Invoke-WlanInterfaceQuery {
    $netsh = Join-Path ([Environment]::SystemDirectory) 'netsh.exe'
    if (-not [IO.File]::Exists($netsh)) { return @() }
    try {
        return @(& $netsh wlan show interfaces 2>$null)
    } catch {
        return @()
    }
}

function Get-UpstreamNetworkState {
    param([object[]]$Table, [object[]]$AllTunnelIndexes)
    $routes = @(
        $Table | Where-Object {
            $aliasProp = $_.PSObject.Properties['InterfaceAlias']
            $alias = if ($null -ne $aliasProp) { [string]$aliasProp.Value } else { '' }
            $notTunnel = (([int]$_.InterfaceIndex) -notin $AllTunnelIndexes) -and ($alias -notmatch $tunnelPattern)
            $_.DestinationPrefix -in @('0.0.0.0/0', '::/0') -and $notTunnel
        } | Sort-Object InterfaceIndex, DestinationPrefix, NextHop
    )
    if ($routes.Count -eq 0) {
        return [pscustomobject]@{ HasUpstream = $false; NetworkSignature = $null; HasWlan = $false }
    }

    $v4Routes = @($routes | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' })
    $primaryIf = if ($v4Routes.Count -gt 0) { [int]$v4Routes[0].InterfaceIndex } else { [int]$routes[0].InterfaceIndex }

    $localIPs = @(
        Read-NetCimQuery { Get-NetIPAddress -InterfaceIndex $primaryIf -AddressFamily IPv4 -ErrorAction Stop } |
            Where-Object {
                $stProp = $_.PSObject.Properties['AddressState']
                $null -eq $stProp -or [string]$stProp.Value -eq 'Preferred'
            } |
            ForEach-Object { [string]$_.IPAddress } | Sort-Object
    )

    $global6 = @(
        Read-NetCimQuery { Get-NetIPAddress -AddressFamily IPv6 -ErrorAction Stop } |
            Where-Object {
                $stProp = $_.PSObject.Properties['AddressState']
                $stOk = ($null -eq $stProp -or [string]$stProp.Value -eq 'Preferred')
                $aliasProp = $_.PSObject.Properties['InterfaceAlias']
                $alias = if ($null -ne $aliasProp) { [string]$aliasProp.Value } else { '' }
                $idxProp = $_.PSObject.Properties['InterfaceIndex']
                $idx = if ($null -ne $idxProp) { [int]$idxProp.Value } else { -1 }
                $stOk -and [string]$_.IPAddress -match '^[23]' -and
                ($idx -notin $allTunnelIndexes) -and ($alias -notmatch $tunnelPattern)
            }
    ).Count -gt 0

    $ssid = ''
    $wlanConnected = $false
    $zhState = "$([char]0x72B6)$([char]0x6001)"
    $zhConnected = "$([char]0x5DF2)$([char]0x8FDE)$([char]0x63A5)"
    $twState = "$([char]0x72C0)$([char]0x614B)"
    $twConnected = "$([char]0x5DF2)$([char]0x9023)[$([char]0x7DDA)$([char]0x63A5)]"
    $stateRegex = "^\s*(?:State|$zhState|$twState)\s*[:\uFF1A]\s*(.+)$"
    $connectedRegex = "^(?:connected|$zhConnected|$twConnected)$"
    foreach ($line in @(Invoke-WlanInterfaceQuery)) {
        if ($line -match $stateRegex) {
            if ($Matches[1].Trim() -match $connectedRegex) { $wlanConnected = $true }
        } elseif ($line -match '^\s*SSID\s*[:\uFF1A]\s*(.+)$') {
            $ssid = $Matches[1].Trim()
        }
    }
    if (-not $wlanConnected) { $ssid = '' }

    $routePart = ($routes | ForEach-Object {
        $nhProp = $_.PSObject.Properties['NextHop']
        $nh = if ($null -ne $nhProp) { [string]$nhProp.Value } else { '' }
        '{0}/{1}/{2}' -f $_.InterfaceIndex, $_.DestinationPrefix, $nh
    }) -join ';'
    $rawSig = '{0};IP4={1};IP6={2};SSID={3}' -f $routePart, ($localIPs -join ','), $global6, $ssid
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($rawSig)
        $sigHash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').Substring(0, 16)
    } finally {
        $sha.Dispose()
    }
    [pscustomobject]@{
        HasUpstream      = $true
        NetworkSignature = $sigHash
        HasWlan          = $wlanConnected
    }
}

function Invoke-PortalHttpProbe {
    param([string]$Url)
    $curlPath = Join-Path ([Environment]::SystemDirectory) 'curl.exe'
    if (-not [IO.File]::Exists($curlPath)) { return '000' }

    $processInfo = New-Object Diagnostics.ProcessStartInfo
    $processInfo.FileName = $curlPath
    $processInfo.UseShellExecute = $false
    $processInfo.CreateNoWindow = $true
    $processInfo.RedirectStandardOutput = $true
    $processInfo.RedirectStandardError = $true

    foreach ($name in @($processInfo.EnvironmentVariables.Keys)) {
        if ($name -match '(?i)^(?:all|https?|ftp|no)_proxy$|^(?:SSLKEYLOGFILE|QLOGDIR)$') {
            $processInfo.EnvironmentVariables.Remove([string]$name)
        }
    }

    $processInfo.Arguments = (
        '-q --noproxy "*" --proto "=http" --globoff -s -o NUL ' +
        '--write-out "%{http_code}" --connect-timeout 3 --max-time 4 -- "' + $Url + '"'
    )

    $process = New-Object Diagnostics.Process
    $process.StartInfo = $processInfo
    $started = $false
    try {
        $started = $process.Start()
        if (-not $started) { return '000' }
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(7000)) {
            try { $process.Kill(); [void]$process.WaitForExit(1000) } catch [InvalidOperationException] {}
            return '000'
        }
        $streams = [Threading.Tasks.Task[]]@($stdout, $stderr)
        if (-not [Threading.Tasks.Task]::WaitAll($streams, 1000)) { return '000' }
        $code = $stdout.Result.Trim()
        if ($code -match '^\d{3}$') { return $code }
        '000'
    } catch {
        '000'
    } finally {
        if ($started -and -not $process.HasExited) {
            try { $process.Kill() } catch [InvalidOperationException] {}
        }
        $process.Dispose()
    }
}

function Test-CaptivePortal204 {
    # Open: a probe returned 204. Portal: a probe returned 200 or a redirect instead of 204, which is
    # positive evidence of an interception page. Unknown: every probe failed (000 means a timeout, a
    # refused or blocked connection, a DNS failure, or no curl.exe) or returned another code.
    # Unknown must never be read as a portal: while the kill switch is armed and the tunnel is not
    # up yet (Wi-Fi switch, wake, boot) every probe fails because the kill switch blocks it.
    param([string[]]$ProbeUrls)
    if (-not $ProbeUrls -or $ProbeUrls.Count -eq 0) { return 'Skipped' }
    $sawPortal = $false
    foreach ($url in $ProbeUrls) {
        $code = Invoke-PortalHttpProbe -Url $url
        if ($code -eq '204') { return 'Open' }
        if ($code -match '^(?:200|301|302|303|307|308)$') { $sawPortal = $true }
    }
    if ($sawPortal) { return 'Portal' }
    'Unknown'
}

function ConvertTo-WatcherTime {
    # PowerShell 7's ConvertFrom-Json turns ISO 8601 strings into DateTime; Windows PowerShell 5.1
    # leaves them as strings. Accept both and return a DateTimeOffset, or throw. A time without a
    # zone (no Z, no offset) is read as UTC on both: 5.1 parses the string with AssumeUniversal,
    # and on 7 the DateTime it gets has Kind Unspecified, which ToUniversalTime would read as local.
    param($Value)
    if ($Value -is [DateTimeOffset]) { return $Value }
    if ($Value -is [DateTime]) {
        if ($Value.Kind -eq [DateTimeKind]::Unspecified) {
            return [DateTimeOffset]::new([DateTime]::SpecifyKind($Value, [DateTimeKind]::Utc))
        }
        return [DateTimeOffset]::new($Value.ToUniversalTime())
    }
    $text = [string]$Value
    if ([string]::IsNullOrWhiteSpace($text)) { throw 'empty time' }
    [DateTimeOffset]::Parse($text, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)
}

function Assert-SafePauseMarkerPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.StartsWith('\\') -or $Path -notmatch '^[A-Za-z]:[\\/]') {
        throw 'PauseFilePath must be an absolute local file path.'
    }
    $full = [IO.Path]::GetFullPath($Path)
    if ($full.StartsWith('\\')) { throw 'PauseFilePath must be an absolute local file path.' }
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -notin @([IO.DriveType]::Fixed, [IO.DriveType]::Removable, [IO.DriveType]::Ram)) {
        throw 'PauseFilePath must be on a local drive.'
    }
    $ancestors = @()
    for ($dir = [IO.DirectoryInfo]::new([IO.Path]::GetDirectoryName($full)); $null -ne $dir; $dir = $dir.Parent) {
        $ancestors = @($dir) + $ancestors
    }
    foreach ($dir in $ancestors) {
        if ([IO.Directory]::Exists($dir.FullName)) {
            $attr = [IO.File]::GetAttributes($dir.FullName)
            if (($attr -band [IO.FileAttributes]::ReparsePoint) -or -not ($attr -band [IO.FileAttributes]::Directory)) {
                throw 'PauseFilePath must not traverse redirected directories.'
            }
        }
    }
    if ([IO.Directory]::Exists($full)) {
        throw 'PauseFilePath must point to a file, not a directory.'
    }
    if ([IO.File]::Exists($full)) {
        $attr = [IO.File]::GetAttributes($full)
        if ($attr -band [IO.FileAttributes]::ReparsePoint) {
            throw 'PauseFilePath must be a regular local file without links.'
        }
    }
    $full
}

function Test-PauseMarkerActive {
    # A pause marker is a small JSON object with an expiresAt time. Anything else (larger than 64 KB,
    # not JSON, no expiresAt, a time that does not parse) counts as expired: the guards stay armed
    # and a warning goes to stderr, so a corrupt or hand-made marker cannot pause them indefinitely.
    # Only a valid marker whose expiresAt has passed is deleted (never in read-only mode, Evaluate).
    # Any other file at -PauseFilePath is left in place: it may be a user file passed by mistake,
    # and deleting it from an elevated process could not be undone.
    # While a marker is active, $script:PauseExpiresAt holds its expiry.
    param([string]$Path, [switch]$ReadOnly)
    $script:PauseExpiresAt = $null
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $full = Assert-SafePauseMarkerPath $Path
    if (-not [IO.File]::Exists($full)) { return $false }
    $problem = $null
    $expiredMarker = $false
    try {
        $info = [IO.FileInfo]::new($full)
        if ($info.Length -gt 65536) {
            $problem = 'it is larger than 64 KB'
        } else {
            $raw = [IO.File]::ReadAllText($full, [Text.UTF8Encoding]::new($false, $true)).Trim()
            $obj = $null
            if ($raw.StartsWith('{')) {
                $obj = $raw | ConvertFrom-Json -ErrorAction Stop
            }
            $expProp = if ($null -ne $obj) { $obj.PSObject.Properties['expiresAt'] } else { $null }
            if ($null -eq $expProp -or $null -eq $expProp.Value -or [string]::IsNullOrWhiteSpace([string]$expProp.Value)) {
                $problem = 'it is not a JSON object with an expiresAt time'
            } else {
                $exp = ConvertTo-WatcherTime $expProp.Value
                if ((Get-WatcherUtcNow) -lt $exp) {
                    $script:PauseExpiresAt = $exp
                    return $true
                }
                $expiredMarker = $true
            }
        }
    } catch {
        $problem = 'it could not be read or its expiresAt time could not be parsed'
    }
    if ($null -ne $problem) {
        [Console]::Error.WriteLine("WARNING: The pause marker is ignored because $problem. It is treated as expired, so the guards stay armed, and the file is left in place. To pause, write {""expiresAt"":""<UTC time, for example 2026-12-02T12:05:00Z>""} to it.")
    }
    if ($expiredMarker -and -not $ReadOnly) {
        Remove-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
    }
    $false
}

function Get-NcsiActiveProbingState {
    $enableActiveProbing = $null
    $policyNoActiveProbe = $null
    $status = 'observed'
    try {
        $nlaKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet'
        if (Test-Path -LiteralPath $nlaKey) {
            $props = Get-ItemProperty -LiteralPath $nlaKey -Name 'EnableActiveProbing' -ErrorAction SilentlyContinue
            if ($null -ne $props -and $null -ne $props.PSObject.Properties['EnableActiveProbing']) {
                $enableActiveProbing = [int]$props.EnableActiveProbing
            }
        }
        $polKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkConnectivityStatusIndicator'
        if (Test-Path -LiteralPath $polKey) {
            $polProps = Get-ItemProperty -LiteralPath $polKey -Name 'NoActiveProbe' -ErrorAction SilentlyContinue
            if ($null -ne $polProps -and $null -ne $polProps.PSObject.Properties['NoActiveProbe']) {
                $policyNoActiveProbe = [int]$polProps.NoActiveProbe
            }
        }
    } catch {
        $status = 'unavailable'
    }
    $likelyEnabled = if ($status -ne 'observed') {
        $null
    } elseif (($null -ne $enableActiveProbing -and $enableActiveProbing -eq 0) -or ($null -ne $policyNoActiveProbe -and $policyNoActiveProbe -eq 1)) {
        $false
    } else {
        $true
    }
    [pscustomobject][ordered]@{
        Status                               = $status
        EnableActiveProbing                  = $enableActiveProbing
        PolicyNoActiveProbe                  = $policyNoActiveProbe
        CaptivePortalDetectionLikelyEnabled  = $likelyEnabled
    }
}

function Resolve-GuardDecision {
    param(
        [bool]$PauseActive,
        [bool]$HasUpstream,
        [string]$PortalStatus,
        [bool]$TunnelActive,
        [double]$SecondsSinceSettle,
        [int]$GraceSeconds,
        [bool]$ManageKillSwitch,
        [string]$ObservationIssue = ''
    )
    if ($PauseActive) {
        return [pscustomobject][ordered]@{
            State                 = 'Paused'
            DesiredLanDnsGuard    = 'Suspended'
            DesiredKillSwitch     = if ($ManageKillSwitch) { 'Suspended' } else { 'Unchanged' }
            Reason                = 'pause-marker-active'
            GraceSecondsRemaining = 0
        }
    }
    if ($ObservationIssue) {
        return [pscustomobject][ordered]@{
            State                 = 'ObservationUnknown'
            DesiredLanDnsGuard    = 'Unchanged'
            DesiredKillSwitch     = if ($ManageKillSwitch) { 'Armed' } else { 'Unchanged' }
            Reason                = $ObservationIssue
            GraceSecondsRemaining = 0
        }
    }
    if (-not $HasUpstream) {
        return [pscustomobject][ordered]@{
            State                 = 'WaitingForNetwork'
            DesiredLanDnsGuard    = 'Suspended'
            DesiredKillSwitch     = 'Unchanged'
            Reason                = 'no-upstream-route'
            GraceSecondsRemaining = 0
        }
    }
    # Only positive portal evidence suspends. Unknown (every probe failed) falls through to the
    # tunnel checks below, so an armed kill switch stays armed while the tunnel is down.
    if ($PortalStatus -eq 'Portal') {
        return [pscustomobject][ordered]@{
            State                 = 'CaptivePortal'
            DesiredLanDnsGuard    = 'Suspended'
            DesiredKillSwitch     = if ($ManageKillSwitch) { 'Suspended' } else { 'Unchanged' }
            Reason                = "captive-portal-$($PortalStatus.ToLowerInvariant())"
            GraceSecondsRemaining = 0
        }
    }
    if (-not $TunnelActive) {
        return [pscustomobject][ordered]@{
            State                 = 'TunnelInactive'
            DesiredLanDnsGuard    = 'Suspended'
            DesiredKillSwitch     = if ($ManageKillSwitch) { 'Armed' } else { 'Unchanged' }
            Reason                = 'tunnel-route-absent'
            GraceSecondsRemaining = 0
        }
    }
    if ($SecondsSinceSettle -lt $GraceSeconds) {
        $remaining = [Math]::Max(1, [int][Math]::Ceiling($GraceSeconds - $SecondsSinceSettle))
        return [pscustomobject][ordered]@{
            State                 = 'Settling'
            DesiredLanDnsGuard    = 'Suspended'
            DesiredKillSwitch     = if ($ManageKillSwitch) { 'Armed' } else { 'Unchanged' }
            Reason                = 'network-settling-grace-period'
            GraceSecondsRemaining = $remaining
        }
    }
    [pscustomobject][ordered]@{
        State                 = 'Armed'
        DesiredLanDnsGuard    = 'Armed'
        DesiredKillSwitch     = if ($ManageKillSwitch) { 'Armed' } else { 'Unchanged' }
        Reason                = 'tunnel-and-network-ready'
        GraceSecondsRemaining = 0
    }
}

function Test-OwnedGroupRule {
    param($Rule, [string]$TargetGroup, [string]$ExpectedOwner, [string[]]$KnownNames)
    $Rule.Name -cin $KnownNames -and $Rule.Group -ceq $TargetGroup -and $Rule.Description -ceq $ExpectedOwner
}

function Get-GroupObservedState {
    param([string]$TargetGroup, [string]$ExpectedOwner, [string[]]$KnownNames)
    try {
        $all = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object {
            $_.Name -cin $KnownNames -or $_.Name -like "$TargetGroup-*" -or $_.Group -eq $TargetGroup
        })
        $owned = @($all | Where-Object { Test-OwnedGroupRule $_ $TargetGroup $ExpectedOwner $KnownNames })
        $foreign = @($all | Where-Object { -not (Test-OwnedGroupRule $_ $TargetGroup $ExpectedOwner $KnownNames) } |
            ForEach-Object { [string]$_.Name } | Sort-Object -Unique)
        $armedCount = @($owned | Where-Object { [string]$_.Enabled -eq 'True' }).Count
        $suspendedCount = @($owned | Where-Object { [string]$_.Enabled -ne 'True' }).Count
        $guardState = if ($owned.Count -eq 0) {
            'not-installed'
        } elseif ($armedCount -eq $owned.Count) {
            'armed'
        } elseif ($armedCount -eq 0) {
            'suspended'
        } else {
            'partial'
        }
        [pscustomobject][ordered]@{
            Observed       = $true
            GuardState     = $guardState
            OwnedCount     = $owned.Count
            ArmedCount     = $armedCount
            SuspendedCount = $suspendedCount
            ForeignCount   = $foreign.Count
        }
    } catch {
        [pscustomobject][ordered]@{
            Observed       = $false
            GuardState     = 'unknown'
            OwnedCount     = $null
            ArmedCount     = $null
            SuspendedCount = $null
            ForeignCount   = $null
        }
    }
}

function Sync-OwnedGroupState {
    param(
        [string]$TargetGroup,
        [string]$ExpectedOwner,
        [string[]]$KnownNames,
        [ValidateSet('Armed', 'Suspended', 'Unchanged')][string]$DesiredState
    )
    if ($DesiredState -eq 'Unchanged') {
        return [pscustomobject][ordered]@{
            Group         = $TargetGroup
            DesiredState  = $DesiredState
            Result        = 'unchanged'
            ToggledCount  = 0
            OwnedCount    = $null
            ForeignRules  = @()
        }
    }

    $mutexName = Get-GroupMutexName $TargetGroup
    $mutex = [Threading.Mutex]::new($false, $mutexName)
    $owns = $false
    try {
        try {
            $owns = $mutex.WaitOne(5000)
        } catch [Threading.AbandonedMutexException] {
            $owns = $true
        }
        if (-not $owns) {
            throw "Timed out waiting for group lock: $TargetGroup"
        }
        $all = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object {
            $_.Name -cin $KnownNames -or $_.Name -like "$TargetGroup-*" -or $_.Group -eq $TargetGroup
        })
        $owned = @($all | Where-Object { Test-OwnedGroupRule $_ $TargetGroup $ExpectedOwner $KnownNames })
        $foreignNames = @($all | Where-Object { -not (Test-OwnedGroupRule $_ $TargetGroup $ExpectedOwner $KnownNames) } |
            ForEach-Object { [string]$_.Name } | Sort-Object -Unique)

        if ($DesiredState -eq 'Armed') {
            if ($foreignNames.Count -gt 0) {
                return [pscustomobject][ordered]@{
                    Group         = $TargetGroup
                    DesiredState  = $DesiredState
                    Result        = 'foreign-rules-skipped'
                    ToggledCount  = 0
                    OwnedCount    = $owned.Count
                    ForeignRules  = $foreignNames
                }
            }
            if ($owned.Count -eq 0) {
                return [pscustomobject][ordered]@{
                    Group         = $TargetGroup
                    DesiredState  = $DesiredState
                    Result        = 'not-installed'
                    ToggledCount  = 0
                    OwnedCount    = 0
                    ForeignRules  = @()
                }
            }
            $toEnable = @($owned | Where-Object { [string]$_.Enabled -ne 'True' } | ForEach-Object { $_.Name })
            if ($toEnable.Count -gt 0) {
                Enable-NetFirewallRule -PolicyStore PersistentStore -Name $toEnable -ErrorAction Stop | Out-Null
                return [pscustomobject][ordered]@{
                    Group         = $TargetGroup
                    DesiredState  = $DesiredState
                    Result        = 'armed'
                    ToggledCount  = $toEnable.Count
                    OwnedCount    = $owned.Count
                    ForeignRules  = @()
                }
            }
            return [pscustomobject][ordered]@{
                Group         = $TargetGroup
                DesiredState  = $DesiredState
                Result        = 'unchanged'
                ToggledCount  = 0
                OwnedCount    = $owned.Count
                ForeignRules  = @()
            }
        }

        # DesiredState -eq 'Suspended': always suspend owned rules even if foreign rules exist.
        if ($owned.Count -eq 0) {
            return [pscustomobject][ordered]@{
                Group         = $TargetGroup
                DesiredState  = $DesiredState
                Result        = 'not-installed'
                ToggledCount  = 0
                OwnedCount    = 0
                ForeignRules  = $foreignNames
            }
        }
        $toDisable = @($owned | Where-Object { [string]$_.Enabled -eq 'True' } | ForEach-Object { $_.Name })
        if ($toDisable.Count -gt 0) {
            Disable-NetFirewallRule -PolicyStore PersistentStore -Name $toDisable -ErrorAction Stop | Out-Null
            return [pscustomobject][ordered]@{
                Group         = $TargetGroup
                DesiredState  = $DesiredState
                Result        = if ($foreignNames.Count -gt 0) { 'foreign-rules-skipped' } else { 'suspended' }
                ToggledCount  = $toDisable.Count
                OwnedCount    = $owned.Count
                ForeignRules  = $foreignNames
            }
        }
        return [pscustomobject][ordered]@{
            Group         = $TargetGroup
            DesiredState  = $DesiredState
            Result        = if ($foreignNames.Count -gt 0) { 'foreign-rules-skipped' } else { 'unchanged' }
            ToggledCount  = 0
            OwnedCount    = $owned.Count
            ForeignRules  = $foreignNames
        }
    } finally {
        if ($owns) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

function Write-WatcherLog {
    param([object]$Writer, [string]$Event, $Data)
    if ($null -eq $Writer) { return }
    try {
        $Writer.WriteLine(([ordered]@{
            Utc    = [DateTime]::UtcNow.ToString('o')
            Event  = $Event
            Action = $Action
            Data   = $Data
        } | ConvertTo-Json -Depth 6 -Compress))
    } catch {
        Write-WatcherWarning "Could not write watcher log entry '$Event' ($($_.Exception.Message))."
    }
}

function Write-WatcherWarning {
    # Warnings go to stderr so that the JSON on stdout stays parseable.
    param([string]$Message)
    [Console]::Error.WriteLine("WARNING: $Message")
}

# While this watcher holds CPPEK-KillSwitch-v1 suspended it keeps a small record in the log
# directory. The owner, process id and process start time tell a later run whether the watcher
# that wrote it is still running; if it is not (killed, window closed, computer restarted) or the
# record has expired, the next SyncOnce or Watch run restores the suspension.
$KillSwitchRecordOwner = 'CPPEK-TunnelGuard-v1'
$KillSwitchRecordName = 'CPPEK-TunnelGuard-KillSwitchSuspended.json'
$script:PauseExpiresAt = $null

function Get-WatcherProcessIdentity {
    $process = [Diagnostics.Process]::GetCurrentProcess()
    try {
        [pscustomobject]@{ Id = $process.Id; StartUtc = $process.StartTime.ToUniversalTime().ToString('o') }
    } finally {
        $process.Dispose()
    }
}

function Test-RecordOwnerAlive {
    param([int]$OwnerId, [string]$OwnerStartUtc)
    try {
        $process = [Diagnostics.Process]::GetProcessById($OwnerId)
        try {
            return ($process.StartTime.ToUniversalTime().ToString('o') -eq $OwnerStartUtc)
        } finally {
            $process.Dispose()
        }
    } catch {
        return $false
    }
}

function Read-KillSwitchSuspensionRecord {
    # $null when there is no record. Otherwise Valid (parsed as JSON), Foreign, OwnerAlive, Expired,
    # OneShot, Reason and Stale (one of ours whose writer is gone, or expired, or unreadable).
    # A one-shot record (written by SyncOnce, which exits at once) is stale only once it expires.
    # A record that is a link is never read through; it counts as an unreadable record of ours.
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or -not [IO.File]::Exists($Path)) { return $null }
    $valid = $false
    $owner = ''
    $alive = $false
    $expired = $true
    $oneShot = $false
    $reason = 'unknown'
    try {
        $isLink = ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) -ne 0
        if (-not $isLink -and [IO.FileInfo]::new($Path).Length -le 65536) {
            $record = [IO.File]::ReadAllText($Path, [Text.UTF8Encoding]::new($false, $true)) | ConvertFrom-Json -ErrorAction Stop
            if ($null -ne $record) {
                $valid = $true
                $props = $record.PSObject.Properties
                if ($null -ne $props['owner']) { $owner = [string]$props['owner'].Value }
                if ($null -ne $props['reason']) { $reason = [string]$props['reason'].Value }
                if ($null -ne $props['oneShot']) { $oneShot = ($props['oneShot'].Value -eq $true) }
                if ($null -ne $props['pid'] -and $null -ne $props['processStartUtc']) {
                    $startValue = $props['processStartUtc'].Value
                    $startText = if ($startValue -is [DateTime]) { $startValue.ToUniversalTime().ToString('o') } else { [string]$startValue }
                    $alive = Test-RecordOwnerAlive -OwnerId ([int]$props['pid'].Value) -OwnerStartUtc $startText
                }
                if ($null -ne $props['expiresAt']) {
                    try { $expired = ((Get-WatcherUtcNow) -ge (ConvertTo-WatcherTime $props['expiresAt'].Value)) } catch { $expired = $true }
                }
            }
        }
    } catch {
        $valid = $false
    }
    # Only a record that names another owner is foreign. One that cannot be parsed or has no owner
    # is taken to be ours (it has our file name in our log directory) and counts as stale.
    $foreign = $valid -and -not [string]::IsNullOrEmpty($owner) -and $owner -cne $KillSwitchRecordOwner
    $stale = if ($foreign) { $false } elseif (-not $valid) { $true } elseif ($oneShot) { $expired } else { (-not $alive) -or $expired }
    [pscustomobject][ordered]@{
        Valid      = $valid
        Foreign    = $foreign
        OwnerAlive = $alive
        Expired    = $expired
        OneShot    = ($valid -and $oneShot)
        Reason     = $reason
        Stale      = $stale
    }
}

function Write-KillSwitchSuspensionRecord {
    param([hashtable]$State, [string]$Reason)
    # The log directory is writable without elevation, so the record path may have been replaced by
    # a link. The record is never written through an existing file: it is written to a new file
    # (CreateNew, so an existing name or link fails), the ACL is set while that file is still open,
    # and then the old record, or a link in its place, is deleted (File.Delete removes a link, not
    # its target) and the new file is moved in. Move fails if the name has reappeared meanwhile.
    $me = Get-WatcherProcessIdentity
    $now = Get-WatcherUtcNow
    $expires = if ($State.OneShot -and $null -ne $State.OneShotExpiresAt) { $State.OneShotExpiresAt } else { $now.AddSeconds($State.RecordTtlSeconds) }
    $json = [ordered]@{
        owner           = $KillSwitchRecordOwner
        pid             = $me.Id
        processStartUtc = $me.StartUtc
        suspendedAtUtc  = $now.ToString('o')
        expiresAt       = $expires.ToString('o')
        reason          = $Reason
        oneShot         = [bool]$State.OneShot
    } | ConvertTo-Json -Compress
    $dir = [IO.Path]::GetDirectoryName($State.RecordPath)
    $tmp = Join-Path $dir ('{0}.{1}.tmp' -f $KillSwitchRecordName, [Guid]::NewGuid().ToString('N'))
    try {
        $stream = [IO.File]::Open($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
        try {
            if ($null -ne $State.OperatorSid) {
                Set-PrivateFileAcl -FilePath $tmp -OperatorSid $State.OperatorSid
            }
            $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json)
            $stream.Write($bytes, 0, $bytes.Length)
        } finally {
            $stream.Dispose()
        }
        if ([IO.File]::Exists($State.RecordPath)) {
            [IO.File]::Delete($State.RecordPath)
        }
        [IO.File]::Move($tmp, $State.RecordPath)
    } catch {
        try { if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) } } catch {}
        throw
    }
    $State.RecordWritten = $true
    $State.RecordReason = $Reason
    $State.RecordExpiresAt = $expires
}

function Sync-WatcherKillSwitch {
    # Sync-OwnedGroupState for the kill switch, plus bookkeeping of whether this watcher is the one
    # holding it suspended. A suspension this watcher did not make (for example Manage-WindowsKillSwitch
    # -Action Suspend before the watcher started) is never claimed, so it is never re-armed on exit.
    # This only concerns the exit path: while it runs with -ManageKillSwitch, every check whose
    # decision is Armed enables all owned rules, whoever disabled them. Only the pause marker keeps
    # the kill switch suspended while such a watcher runs.
    param([string]$Desired, [string]$Reason, [hashtable]$State)
    $sync = Sync-OwnedGroupState $KillSwitchGroup $KillSwitchOwner $KillSwitchKnownNames $Desired
    if ($Desired -eq 'Suspended') {
        if ($sync.ToggledCount -gt 0 -and -not $State.Suspended) {
            $State.Suspended = $true
            $State.RecordWritten = $false
        }
        if ($State.Suspended) {
            $refresh = (-not $State.RecordWritten) -or ($State.RecordReason -ne $Reason) -or
                (($State.RecordExpiresAt - (Get-WatcherUtcNow)).TotalSeconds -lt ($State.RecordTtlSeconds / 2))
            if ($refresh) {
                try {
                    Write-KillSwitchSuspensionRecord -State $State -Reason $Reason
                } catch {
                    $State.RecordWritten = $true
                    $State.RecordReason = $Reason
                    $State.RecordExpiresAt = (Get-WatcherUtcNow).AddSeconds($State.RecordTtlSeconds)
                    Write-WatcherWarning "Could not write the kill-switch suspension record ($($_.Exception.Message)). If this watcher is killed before it re-arms the kill switch, re-arm it with Manage-WindowsKillSwitch.ps1 -Action Resume."
                }
            }
        }
    } elseif ($Desired -eq 'Armed' -and $State.Suspended -and $sync.Result -in @('armed', 'unchanged', 'not-installed')) {
        $State.Suspended = $false
        $State.RecordWritten = $false
        Remove-Item -LiteralPath $State.RecordPath -Force -ErrorAction SilentlyContinue
    }
    $sync
}

function Resolve-StaleKillSwitchSuspension {
    # Runs at the start of SyncOnce and Watch. A stale record means an earlier run suspended the
    # kill switch and never re-armed it. With -ManageKillSwitch this run takes the suspension over
    # (its own checks re-arm the kill switch as soon as they allow, and its exit restores it);
    # without it, the kill switch is re-armed right away.
    param([hashtable]$State, [bool]$Adopt, [object]$Writer)
    $record = Read-KillSwitchSuspensionRecord $State.RecordPath
    if ($null -eq $record) { return 'none' }
    if ($record.Foreign) {
        Write-WatcherWarning "$($State.RecordPath) was not written by this watcher; it and the kill switch are left alone."
        return 'foreign-record'
    }
    if (-not $record.Stale) {
        if ($record.OneShot) { return 'held-until-pause-expires' }
        return 'held-by-running-watcher'
    }
    $why = if ($record.OneShot) {
        "An earlier SyncOnce run suspended CPPEK-KillSwitch-v1 (reason: $($record.Reason)) until its pause marker expired, and that time has passed."
    } else {
        "An earlier watcher run suspended CPPEK-KillSwitch-v1 (reason: $($record.Reason)) and did not re-arm it: it was stopped before it could, or the computer restarted."
    }
    if ($Adopt) {
        $State.Suspended = $true
        $State.RecordWritten = $false
        Write-WatcherWarning "$why This run takes the suspension over and re-arms the kill switch as soon as its checks allow, or when it exits."
        Write-WatcherLog $Writer 'stale-kill-switch-suspension-adopted' @{ Reason = $record.Reason }
        return 'adopted'
    }
    $sync = Sync-OwnedGroupState $KillSwitchGroup $KillSwitchOwner $KillSwitchKnownNames 'Armed'
    if ($sync.Result -in @('armed', 'unchanged', 'not-installed')) {
        Remove-Item -LiteralPath $State.RecordPath -Force -ErrorAction SilentlyContinue
        Write-WatcherWarning "$why It has been re-armed now (result: $($sync.Result))."
    } else {
        Write-WatcherWarning "$why Re-arming it failed (result: $($sync.Result)); check Manage-WindowsKillSwitch.ps1 -Action Status and re-arm it with -Action Resume."
    }
    Write-WatcherLog $Writer 'stale-kill-switch-suspension-restored' @{ Reason = $record.Reason; Result = $sync.Result; ToggledCount = $sync.ToggledCount }
    "restored-$($sync.Result)"
}

# CPPEK-WATCHER-ENTRY
Import-Module NetSecurity -ErrorAction Stop

$probeUrls = @(Resolve-PortalProbeUrls -Preset $PortalPreset -CustomUrls $PortalProbeUrl)

if ($Action -eq 'Evaluate') {
    $pauseActive = Test-PauseMarkerActive -Path $PauseFilePath -ReadOnly
    $upstream = Get-GuardObservation
    $portalStatus = if ($upstream.HasUpstream -and -not $upstream.Issue -and $probeUrls.Count -gt 0 -and -not $pauseActive) {
        Test-CaptivePortal204 -ProbeUrls $probeUrls
    } else {
        'Skipped'
    }
    $tunnelActive = $upstream.TunnelActive
    $decision = Resolve-GuardDecision `
        -PauseActive $pauseActive `
        -ObservationIssue $upstream.Issue -HasUpstream ([bool]$upstream.HasUpstream) `
        -PortalStatus $portalStatus `
        -TunnelActive ([bool]$tunnelActive) `
        -SecondsSinceSettle $GraceSeconds `
        -GraceSeconds $GraceSeconds `
        -ManageKillSwitch $ManageKillSwitch.IsPresent

    $recordState = 'unknown'
    try {
        $record = Read-KillSwitchSuspensionRecord (Join-Path $LogDirectory $KillSwitchRecordName)
        $recordState = if ($null -eq $record) {
            'none'
        } elseif ($record.Foreign) {
            'foreign-record'
        } elseif ($record.Stale) {
            'stale'
        } elseif ($record.OneShot) {
            'held-until-pause-expires'
        } else {
            'held-by-running-watcher'
        }
    } catch {
        $recordState = 'unknown'
    }
    if ($recordState -eq 'stale') {
        Write-WatcherWarning 'An earlier watcher or SyncOnce run left CPPEK-KillSwitch-v1 suspended. The next SyncOnce or Watch run restores it; Manage-WindowsKillSwitch.ps1 -Action Resume re-arms it now.'
    }

    [pscustomobject][ordered]@{
        ObservedAtUtc        = [DateTime]::UtcNow.ToString('o')
        Action               = 'Evaluate'
        AddressFamily        = $AddressFamily
        PortalPreset         = $PortalPreset
        PortalProbeCount     = $probeUrls.Count
        PauseMarkerActive    = $pauseActive
        HasUpstream          = $upstream.HasUpstream
        NetworkSignature     = $upstream.NetworkSignature
        HasWlan              = $upstream.HasWlan
        PortalStatus         = $portalStatus
        TunnelActive         = $tunnelActive
        NcsiActiveProbing    = (Get-NcsiActiveProbingState)
        RecommendedDecision  = $decision
        LanDnsGuardState     = (Get-GroupObservedState $LanDnsGroup $LanDnsOwner $LanDnsKnownNames)
        KillSwitchState      = (Get-GroupObservedState $KillSwitchGroup $KillSwitchOwner $KillSwitchKnownNames)
        WatcherKillSwitchSuspension = $recordState
    } | ConvertTo-Json -Depth 6
    exit 0
}

$operatorSid = Assert-Elevated
Assert-SafeElevatedScriptPath
$safeLogDir = Assert-UnlinkedLocalDirectory -Path $LogDirectory -Label 'LogDirectory'
$stamp = '{0}-{1}' -f [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ'), [Guid]::NewGuid().ToString('N')
$logPath = Join-Path $safeLogDir "CPPEK-TunnelGuard-$stamp.jsonl"
$fileStream = [IO.File]::Open($logPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
$logWriter = $null
$watcherMutex = $null
$ownsWatcherMutex = $false
$exitEvent = $null
# Shared with the PowerShell.Exiting handler below, so it is a hashtable (a reference type).
$killSwitchState = @{
    Suspended        = $false
    Done             = $false
    RecordPath       = (Join-Path $safeLogDir $KillSwitchRecordName)
    RecordWritten    = $false
    RecordReason     = ''
    RecordExpiresAt  = [DateTimeOffset]::MinValue
    RecordTtlSeconds = [Math]::Max(300, 4 * $PollIntervalSeconds)
    OneShot          = $false
    OneShotExpiresAt = $null
    OperatorSid      = $operatorSid
    Group            = $KillSwitchGroup
    Owner            = $KillSwitchOwner
    Names            = $KillSwitchKnownNames
    Restore          = $null
}
try {
    Set-PrivateFileAcl -FilePath $logPath -OperatorSid $operatorSid
    $logWriter = [IO.StreamWriter]::new($fileStream, [Text.UTF8Encoding]::new($false))
    $logWriter.AutoFlush = $true
    Write-WatcherLog $logWriter 'started' @{
        GraceSeconds    = $GraceSeconds
        PortalPreset    = $PortalPreset
        PortalProbes    = $probeUrls.Count
        ManageKillSwitch = $ManageKillSwitch.IsPresent
        MaxIterations   = $MaxIterations
    }

    if ($Action -eq 'SyncOnce') {
        $staleResult = Resolve-StaleKillSwitchSuspension -State $killSwitchState -Adopt $ManageKillSwitch.IsPresent -Writer $logWriter
        $pauseActive = Test-PauseMarkerActive -Path $PauseFilePath
        $upstream = Get-GuardObservation
        $portalStatus = if ($upstream.HasUpstream -and -not $upstream.Issue -and $probeUrls.Count -gt 0 -and -not $pauseActive) {
            Test-CaptivePortal204 -ProbeUrls $probeUrls
        } else {
            'Skipped'
        }
        $tunnelActive = $upstream.TunnelActive
        $decision = Resolve-GuardDecision `
            -PauseActive $pauseActive `
            -ObservationIssue $upstream.Issue -HasUpstream ([bool]$upstream.HasUpstream) `
            -PortalStatus $portalStatus `
            -TunnelActive ([bool]$tunnelActive) `
            -SecondsSinceSettle $GraceSeconds `
            -GraceSeconds $GraceSeconds `
            -ManageKillSwitch $ManageKillSwitch.IsPresent

        # A one-shot run cannot end a portal suspension after -PortalSuspendMaxSeconds, so SyncOnce
        # never suspends the kill switch for a portal. A taken-over suspension that this decision
        # would not keep is re-armed before exiting, because a one-shot run cannot re-arm it later.
        # A suspension for an active pause marker is recorded as one-shot, expiring with the marker,
        # so later runs leave it alone until then and restore it afterwards.
        $ksDesired = $decision.DesiredKillSwitch
        if ($decision.State -eq 'CaptivePortal' -and $ksDesired -eq 'Suspended') {
            $ksDesired = 'Unchanged'
            Write-WatcherWarning 'SyncOnce does not suspend CPPEK-KillSwitch-v1 for a captive portal: a one-shot run cannot end the suspension after -PortalSuspendMaxSeconds. To log in, write a pause marker with an expiresAt time (-PauseFilePath), or use -Action Watch.'
        }
        if ($killSwitchState.Suspended -and $ksDesired -eq 'Unchanged') { $ksDesired = 'Armed' }
        if ($ksDesired -eq 'Suspended') {
            if ($staleResult -eq 'held-until-pause-expires') {
                # An earlier SyncOnce pause still holds it: take it over, so the record follows
                # the current marker's expiresAt (the marker may have been extended).
                $killSwitchState.Suspended = $true
                $killSwitchState.RecordWritten = $false
            }
            $killSwitchState.OneShot = $true
            $killSwitchState.OneShotExpiresAt = $script:PauseExpiresAt
        }
        $ksSync = Sync-WatcherKillSwitch $ksDesired $decision.Reason $killSwitchState
        $lanSync = Sync-OwnedGroupState $LanDnsGroup $LanDnsOwner $LanDnsKnownNames $decision.DesiredLanDnsGuard

        Write-WatcherLog $logWriter 'synced' @{
            State            = $decision.State
            NetworkSignature = $upstream.NetworkSignature
            PortalStatus     = $portalStatus
            TunnelActive     = $tunnelActive
            LanDnsResult     = $lanSync.Result
            KillSwitchResult = $ksSync.Result
        }
        [pscustomobject][ordered]@{
            ObservedAtUtc    = [DateTime]::UtcNow.ToString('o')
            Action           = 'SyncOnce'
            PauseMarkerActive = $pauseActive
            HasUpstream      = $upstream.HasUpstream
            NetworkSignature = $upstream.NetworkSignature
            PortalStatus     = $portalStatus
            TunnelActive     = $tunnelActive
            Decision         = $decision
            KillSwitchDesired = $ksDesired
            LanDnsGuardSync  = $lanSync
            KillSwitchSync   = $ksSync
            StaleKillSwitchSuspension = $staleResult
            LogPath          = $logPath
        } | ConvertTo-Json -Depth 6
        exit 0
    }

    # Action -eq 'Watch'
    $watcherMutex = [Threading.Mutex]::new($false, (Get-GroupMutexName $WatcherGroup))
    try {
        $ownsWatcherMutex = $watcherMutex.WaitOne(0)
    } catch [Threading.AbandonedMutexException] {
        $ownsWatcherMutex = $true
    }
    if (-not $ownsWatcherMutex) {
        throw 'Another Watch-WindowsTunnelGuard instance is already running.'
    }

    [void](Resolve-StaleKillSwitchSuspension -State $killSwitchState -Adopt $ManageKillSwitch.IsPresent -Writer $logWriter)

    # Second line of defence for exits that skip the finally block below (for example "exit" typed
    # into the session). It cannot help when the process is killed or the console window is closed;
    # then the record above lets the next run restore the kill switch. It re-arms only the rules
    # this kit owns that are disabled, without the foreign-rule check Sync-OwnedGroupState makes.
    $killSwitchState.Restore = {
        param($s)
        $names = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object {
            $_.Name -cin $s.Names -and $_.Group -ceq $s.Group -and $_.Description -ceq $s.Owner -and [string]$_.Enabled -ne 'True'
        } | ForEach-Object { [string]$_.Name })
        if ($names.Count -gt 0) {
            Enable-NetFirewallRule -PolicyStore PersistentStore -Name $names -ErrorAction Stop | Out-Null
        }
        Remove-Item -LiteralPath $s.RecordPath -Force -ErrorAction SilentlyContinue
    }
    try {
        $exitEvent = Register-EngineEvent -SourceIdentifier ([Management.Automation.PsEngineEvent]::Exiting) -MessageData $killSwitchState -Action {
            $s = $Event.MessageData
            if ($null -eq $s -or $s.Done -or -not $s.Suspended) { return }
            try {
                & $s.Restore $s
                $s.Suspended = $false
            } catch {
                [Console]::Error.WriteLine('WARNING: Could not re-arm CPPEK-KillSwitch-v1 on exit. Run Manage-WindowsKillSwitch.ps1 -Action Resume.')
            }
            $s.Done = $true
        }
    } catch {
        $exitEvent = $null
        Write-WatcherWarning "Could not register the exit handler ($($_.Exception.Message)); the kill switch is still re-armed by the normal exit path and by the next run."
    }

    $lastSignature = $null
    $networkSettledAt = Get-WatcherUtcNow
    $lastRouteKey = $null
    $lastObservationAt = $null
    $maxObservationGap = [Math]::Max(15, 3 * $PollIntervalSeconds)
    $portalHijackStreak = 0
    $lastPortalRecheckAt = [DateTimeOffset]::MinValue
    $inCaptivePortal = $false
    $portalEnteredAt = [DateTimeOffset]::MinValue
    $portalSuppressedSignature = $null
    $lastLoggedKey = ''
    $lastDecision = $null
    $lastLanSync = $null
    $lastKsSync = $null
    $iterations = 0
    $consecutiveFailures = 0
    $maxConsecutiveFailures = 5

    try {
        while ($MaxIterations -eq 0 -or $iterations -lt $MaxIterations) {
            $iterations += 1
            try {
                # A record left by another run (a SyncOnce pause that has now expired) is restored,
                # or taken over with -ManageKillSwitch, as at start.
                if (-not $killSwitchState.Suspended) {
                    $pendingRecord = Read-KillSwitchSuspensionRecord $killSwitchState.RecordPath
                    if ($null -ne $pendingRecord -and $pendingRecord.Stale) {
                        [void](Resolve-StaleKillSwitchSuspension -State $killSwitchState -Adopt $ManageKillSwitch.IsPresent -Writer $logWriter)
                    }
                }
                $pauseActive = Test-PauseMarkerActive -Path $PauseFilePath
                if ($pauseActive) {
                    $lastRouteKey = $null
                    $lastSignature = $null
                    $portalHijackStreak = 0
                    $inCaptivePortal = $false
                    $decision = Resolve-GuardDecision `
                        -PauseActive $true `
                        -HasUpstream $false `
                        -PortalStatus 'Skipped' `
                        -TunnelActive $false `
                        -SecondsSinceSettle 0 `
                        -GraceSeconds $GraceSeconds `
                        -ManageKillSwitch $ManageKillSwitch.IsPresent
                    $ksSync = Sync-WatcherKillSwitch $decision.DesiredKillSwitch $decision.Reason $killSwitchState
                    $lanSync = Sync-OwnedGroupState $LanDnsGroup $LanDnsOwner $LanDnsKnownNames $decision.DesiredLanDnsGuard
                    $sigForLog = 'none'
                    $portalForLog = 'Skipped'
                    $tunnelForLog = $false
                } else {
                    $upstream = Get-GuardObservation
                    if ($upstream.Issue -or -not $upstream.HasUpstream) {
                        if (-not $upstream.Issue) {
                            $lastRouteKey = $null
                            $lastSignature = $null
                        } elseif ($null -ne $lastDecision -and $lastDecision.State -eq 'Settling') {
                            # An unreadable sample cannot count as part of a stable grace period.
                            $lastRouteKey = $null
                        }
                        $portalHijackStreak = 0
                        $inCaptivePortal = $false
                        $portalForLog = 'Skipped'
                        $tunnelForLog = $upstream.TunnelActive
                        $sigForLog = 'none'
                        $decision = Resolve-GuardDecision `
                            -ObservationIssue $upstream.Issue `
                            -PauseActive $false `
                            -HasUpstream $false `
                            -PortalStatus 'Skipped' `
                            -TunnelActive $false `
                            -SecondsSinceSettle 0 `
                            -GraceSeconds $GraceSeconds `
                            -ManageKillSwitch $ManageKillSwitch.IsPresent
                        # The pause is over. Restore only a suspension held by this
                        # watcher before connectivity returns between polls.
                        if ($ManageKillSwitch -and $killSwitchState.Suspended -and $decision.DesiredKillSwitch -eq 'Unchanged') {
                            $decision.DesiredKillSwitch = 'Armed'
                        }
                        $ksSync = Sync-WatcherKillSwitch $decision.DesiredKillSwitch $decision.Reason $killSwitchState
                        $lanSync = Sync-OwnedGroupState $LanDnsGroup $LanDnsOwner $LanDnsKnownNames $decision.DesiredLanDnsGuard
                    } else {
                        $sigForLog = $upstream.NetworkSignature
                        $portalStatus = 'Skipped'
                        $portalForDecision = 'Skipped'
                        if ($lastSignature -ne $upstream.NetworkSignature) {
                            $isInitial = ($null -eq $lastSignature)
                            $lastSignature = $upstream.NetworkSignature
                            $networkSettledAt = Get-WatcherUtcNow
                            $portalHijackStreak = 0
                            $inCaptivePortal = $false
                            # Coming back to the network whose portal suspension expired (after a
                            # pause or a short loss of upstream) keeps it suppressed; only another
                            # network clears it.
                            if ($portalSuppressedSignature -ne $upstream.NetworkSignature) {
                                $portalSuppressedSignature = $null
                            }
                            if (-not $isInitial) {
                                [void](Sync-OwnedGroupState $LanDnsGroup $LanDnsOwner $LanDnsKnownNames 'Suspended')
                            }
                            if ($probeUrls.Count -gt 0 -and $null -eq $portalSuppressedSignature) {
                                $portalStatus = Test-CaptivePortal204 -ProbeUrls $probeUrls
                                $lastPortalRecheckAt = Get-WatcherUtcNow
                                if ($portalStatus -eq 'Portal') {
                                    $inCaptivePortal = $true
                                    $portalEnteredAt = Get-WatcherUtcNow
                                    $portalForDecision = 'Portal'
                                }
                            }
                        } elseif ($inCaptivePortal) {
                            if ($probeUrls.Count -gt 0) {
                                $portalStatus = Test-CaptivePortal204 -ProbeUrls $probeUrls
                                $lastPortalRecheckAt = Get-WatcherUtcNow
                                if ($portalStatus -eq 'Open') {
                                    $inCaptivePortal = $false
                                    $networkSettledAt = Get-WatcherUtcNow
                                    $portalHijackStreak = 0
                                } elseif ($portalStatus -ne 'Portal') {
                                    # The portal evidence is gone (every probe failed or answered
                                    # oddly): stop suspending and fall back to the tunnel checks.
                                    $inCaptivePortal = $false
                                    $portalHijackStreak = 0
                                } elseif (((Get-WatcherUtcNow) - $portalEnteredAt).TotalSeconds -ge $PortalSuspendMaxSeconds) {
                                    # A portal suspension never lasts longer than -PortalSuspendMaxSeconds.
                                    # Networks that answer every probe with 200 or a redirect would
                                    # otherwise keep the guards open; this network is not treated
                                    # as a portal again until the watcher sees another network.
                                    # The decision then follows the tunnel checks: with
                                    # -ManageKillSwitch the kill switch is re-armed; the LAN DNS
                                    # guard stays suspended until the tunnel is up and settled.
                                    $inCaptivePortal = $false
                                    $portalHijackStreak = 0
                                    $portalSuppressedSignature = $upstream.NetworkSignature
                                    Write-WatcherLog $logWriter 'portal-suspension-expired' @{
                                        Iteration = $iterations
                                        PortalSuspendMaxSeconds = $PortalSuspendMaxSeconds
                                    }
                                    Write-WatcherWarning "The captive-portal suspension reached -PortalSuspendMaxSeconds ($PortalSuspendMaxSeconds s); it is no longer treated as a portal, and this network is not treated as one again until the watcher sees another network. The kill switch is re-armed if -ManageKillSwitch is set; CPPEK-LanDnsGuard-v1 stays suspended until the tunnel is up. To log in to a portal that takes longer, use -PauseFilePath with an expiresAt time."
                                } else {
                                    $portalForDecision = 'Portal'
                                }
                            } else {
                                $inCaptivePortal = $false
                            }
                        } else {
                            $tunnelNow = $upstream.TunnelActive
                            if ($probeUrls.Count -gt 0 -and $tunnelNow -and
                                $portalSuppressedSignature -ne $upstream.NetworkSignature -and
                                (((Get-WatcherUtcNow) - $lastPortalRecheckAt).TotalSeconds -ge $PortalRecheckSeconds)) {
                                $lastPortalRecheckAt = Get-WatcherUtcNow
                                $midProbe = Test-CaptivePortal204 -ProbeUrls $probeUrls
                                $portalStatus = $midProbe
                                if ($midProbe -eq 'Portal') {
                                    $portalHijackStreak += 1
                                    if ($portalHijackStreak -ge 2) {
                                        $inCaptivePortal = $true
                                        $portalEnteredAt = Get-WatcherUtcNow
                                        $portalForDecision = 'Portal'
                                        $portalHijackStreak = 0
                                    }
                                } else {
                                    $portalHijackStreak = 0
                                }
                            }
                        }

                        $tunnelForLog = $upstream.TunnelActive
                        $portalForLog = $portalStatus
                        # A stable Wi-Fi route does not imply the TUN stayed up. Start
                        # the clock on its first complete sample, including after a
                        # long sampling gap (e.g. sleep) or a backwards clock jump.
                        $observedAt = Get-WatcherUtcNow
                        $gap = if ($null -eq $lastObservationAt) { 0 } else { ($observedAt - $lastObservationAt).TotalSeconds }
                        $routeKey = if ($inCaptivePortal) { $null } else { $upstream.RouteKey }
                        if ($routeKey -ne $lastRouteKey -or $gap -lt 0 -or $gap -gt $maxObservationGap) {
                            $networkSettledAt = $observedAt
                        }
                        $lastRouteKey = $routeKey
                        $lastObservationAt = $observedAt
                        $sinceSettle = ($observedAt - $networkSettledAt).TotalSeconds
                        $decision = Resolve-GuardDecision `
                            -PauseActive $false `
                            -HasUpstream $true `
                            -PortalStatus $portalForDecision `
                            -TunnelActive $tunnelForLog `
                            -SecondsSinceSettle $sinceSettle `
                            -GraceSeconds $GraceSeconds `
                            -ManageKillSwitch $ManageKillSwitch.IsPresent
                        $ksSync = Sync-WatcherKillSwitch $decision.DesiredKillSwitch $decision.Reason $killSwitchState
                        $lanSync = Sync-OwnedGroupState $LanDnsGroup $LanDnsOwner $LanDnsKnownNames $decision.DesiredLanDnsGuard
                    }
                }

                $lastDecision = $decision
                $lastLanSync = $lanSync
                $lastKsSync = $ksSync

                $transitionKey = "$($decision.State)|$sigForLog|$($lanSync.Result)|$($ksSync.Result)"
                if ($transitionKey -ne $lastLoggedKey -or $lanSync.ToggledCount -gt 0 -or $ksSync.ToggledCount -gt 0) {
                    Write-WatcherLog $logWriter 'state' @{
                        Iteration        = $iterations
                        State            = $decision.State
                        Reason           = $decision.Reason
                        NetworkSignature = $sigForLog
                        PortalStatus     = $portalForLog
                        TunnelActive     = $tunnelForLog
                        LanDnsResult     = $lanSync.Result
                        KillSwitchResult = $ksSync.Result
                    }
                    $lastLoggedKey = $transitionKey
                }
                $consecutiveFailures = 0
            } catch {
                # One failed check (a firewall cmdlet timing out, the group lock busy, a transient
                # WMI error) must not end the watcher. Several in a row end it with a clear message,
                # and the finally block below still restores what this watcher changed.
                $consecutiveFailures += 1
                $failureRecord = $_
                $failure = $failureRecord.Exception.Message
                try {
                    Write-WatcherLog $logWriter 'iteration-failed' @{
                        Iteration           = $iterations
                        ErrorType           = $failureRecord.Exception.GetType().Name
                        ConsecutiveFailures = $consecutiveFailures
                    }
                } catch {
                    # The warning below still reaches the console.
                }
                Write-WatcherWarning "Check $iterations failed ($consecutiveFailures of $maxConsecutiveFailures in a row): $failure"
                if ($consecutiveFailures -ge $maxConsecutiveFailures) {
                    Write-WatcherWarning "Stopping: $maxConsecutiveFailures failed checks in a row. Fix the error above and start the watcher again."
                    throw "Watch-WindowsTunnelGuard stopped after $maxConsecutiveFailures failed checks in a row. Last error: $failure"
                }
            }

            if ($MaxIterations -eq 0 -or $iterations -lt $MaxIterations) {
                Start-Sleep -Seconds $PollIntervalSeconds
            }
        }
    } finally {
        if ($killSwitchState.Suspended) {
            try {
                $exitKsSync = Sync-WatcherKillSwitch 'Armed' 'watcher-exit' $killSwitchState
                Write-WatcherLog $logWriter 'exit-rearmed-kill-switch' @{ Result = $exitKsSync.Result; ToggledCount = $exitKsSync.ToggledCount }
                if ($killSwitchState.Suspended) {
                    Write-WatcherWarning "Could not re-arm CPPEK-KillSwitch-v1, which this watcher had suspended (result: $($exitKsSync.Result)). Check Manage-WindowsKillSwitch.ps1 -Action Status and re-arm it with -Action Resume."
                } else {
                    [Console]::Error.WriteLine("Watch: re-armed CPPEK-KillSwitch-v1, which this watcher had suspended (result: $($exitKsSync.Result)).")
                }
            } catch {
                Write-WatcherWarning "Could not re-arm CPPEK-KillSwitch-v1, which this watcher had suspended ($($_.Exception.Message)). Re-arm it with Manage-WindowsKillSwitch.ps1 -Action Resume."
                try { Write-WatcherLog $logWriter 'exit-rearm-warning' @{ ErrorType = $_.Exception.GetType().Name } } catch {}
            }
        }
        $killSwitchState.Done = $true
        $exitLanSync = $null
        if (-not $KeepStateOnExit -and ($null -eq $lastDecision -or $lastDecision.State -ne 'ObservationUnknown')) {
            try {
                $exitLanSync = Sync-OwnedGroupState $LanDnsGroup $LanDnsOwner $LanDnsKnownNames 'Suspended'
                Write-WatcherLog $logWriter 'exit-suspended-lan-dns-guard' @{ Result = $exitLanSync.Result; ToggledCount = $exitLanSync.ToggledCount }
            } catch {
                Write-WatcherLog $logWriter 'exit-suspend-warning' @{ ErrorType = $_.Exception.GetType().Name }
            }
        }
    }

    if ($MaxIterations -gt 0) {
        [pscustomobject][ordered]@{
            ObservedAtUtc    = [DateTime]::UtcNow.ToString('o')
            Action           = 'Watch'
            Iterations       = $iterations
            KeepStateOnExit  = $KeepStateOnExit.IsPresent
            LastDecision     = $lastDecision
            LastLanDnsSync   = $lastLanSync
            LastKillSwitchSync = $lastKsSync
            FinalLanDnsState = (Get-GroupObservedState $LanDnsGroup $LanDnsOwner $LanDnsKnownNames)
            FinalKillSwitchState = (Get-GroupObservedState $KillSwitchGroup $KillSwitchOwner $KillSwitchKnownNames)
            LogPath          = $logPath
        } | ConvertTo-Json -Depth 6
    }
} finally {
    if ($null -ne $exitEvent) {
        try {
            Unregister-Event -SourceIdentifier ([Management.Automation.PsEngineEvent]::Exiting) -ErrorAction SilentlyContinue
            Remove-Job -Job $exitEvent -Force -ErrorAction SilentlyContinue
        } catch {
            # Nothing left to restore at this point.
        }
    }
    if ($ownsWatcherMutex) { $watcherMutex.ReleaseMutex() }
    if ($null -ne $watcherMutex) { $watcherMutex.Dispose() }
    if ($null -ne $logWriter) { $logWriter.Dispose() } elseif ($null -ne $fileStream) { $fileStream.Dispose() }
}

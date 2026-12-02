#Requires -Version 5.1
<#
.SYNOPSIS
Synchronize CPPEK Windows firewall guards with live upstream network, captive portal, and tunnel state.
.DESCRIPTION
Prevents static physical-NIC port-53 DNS blocks from locking out DNS resolution or triggering
WLAN AutoConfig 4003 driver resets when switching Wi-Fi networks, waking from sleep, logging into
captive-portal Wi-Fi, or running without an active tunnel route.
Evaluate runs without administrator privileges and emits redacted JSON.
SyncOnce and Watch require an elevated local Windows console, validate script and log directory
permissions, and toggle only rules owned by CPPEK-LanDnsGuard-v1 (plus CPPEK-KillSwitch-v1 when
-ManageKillSwitch is passed). Watch suspends CPPEK-LanDnsGuard-v1 on exit unless -KeepStateOnExit
is set, so stopping the watcher never leaves static port-53 physical-NIC blocks orphaned.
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

    [switch]$ManageKillSwitch,

    [string]$PauseFilePath,

    [ValidateRange(0, 100000)]
    [int]$MaxIterations = 0,

    [switch]$KeepStateOnExit,

    [string]$LogDirectory = $env:LOCALAPPDATA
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

$tunnelPattern = '(?i)^meta(?:[-_]tun)?[0-9]*$|(?:^|[\s_.-])(?:(?<!meta[-_])u?tun|wintun|tap|ppp|wg|ipsec|wireguard|tailscale|sing[-_]?box|mihomo|clash)[0-9]*(?:$|[\s_.-])'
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

function Get-TunnelAdapterIndexes {
    param([switch]$UpOnly)
    @(
        Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object {
            $descProp = $_.PSObject.Properties['InterfaceDescription']
            $desc = if ($null -ne $descProp) { [string]$descProp.Value } else { '' }
            $statusOk = if ($UpOnly) { [string]$_.Status -eq 'Up' } else { $true }
            $_.HardwareInterface -eq $false -and $statusOk -and
            ([string]$_.Name -match $tunnelPattern -or $desc -match $tunnelPattern)
        } | ForEach-Object {
            $idx = Get-AdapterIndexSafe $_
            if ($null -ne $idx) { $idx }
        }
    )
}

function Test-ActiveTunnelRoutePresent {
    param([string]$Family = 'auto')
    try {
        $tunnelIndexes = @(Get-TunnelAdapterIndexes -UpOnly)
        if ($tunnelIndexes.Count -eq 0) { return $false }
        $prefixes = switch ($Family) {
            'ipv4' { @('0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1') }
            'ipv6' { @('::/0', '::/1', '8000::/1', '2000::/3') }
            default { @('0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1', '::/0', '::/1', '8000::/1', '2000::/3') }
        }
        $routes = @(
            Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object {
                $stateProp = $_.PSObject.Properties['State']
                $stateOk = ($null -eq $stateProp -or [string]$stateProp.Value -ne 'Dead')
                $stateOk -and $_.DestinationPrefix -in $prefixes -and ([int]$_.InterfaceIndex) -in $tunnelIndexes
            }
        )
        return ($routes.Count -gt 0)
    } catch {
        return $false
    }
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
    try {
        $allTunnelIndexes = @(Get-TunnelAdapterIndexes)
    } catch {
        $allTunnelIndexes = @()
    }
    try {
        $routes = @(
            Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object {
                $stateProp = $_.PSObject.Properties['State']
                $stateOk = ($null -eq $stateProp -or [string]$stateProp.Value -ne 'Dead')
                $aliasProp = $_.PSObject.Properties['InterfaceAlias']
                $alias = if ($null -ne $aliasProp) { [string]$aliasProp.Value } else { '' }
                $notTunnel = (([int]$_.InterfaceIndex) -notin $allTunnelIndexes) -and ($alias -notmatch $tunnelPattern)
                $stateOk -and $_.DestinationPrefix -in @('0.0.0.0/0', '::/0') -and $notTunnel
            } | Sort-Object InterfaceIndex, DestinationPrefix, NextHop
        )
    } catch {
        return [pscustomobject]@{ HasUpstream = $false; NetworkSignature = $null; HasWlan = $false }
    }
    if ($routes.Count -eq 0) {
        return [pscustomobject]@{ HasUpstream = $false; NetworkSignature = $null; HasWlan = $false }
    }

    $v4Routes = @($routes | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' })
    $primaryIf = if ($v4Routes.Count -gt 0) { [int]$v4Routes[0].InterfaceIndex } else { [int]$routes[0].InterfaceIndex }

    $localIPs = @()
    try {
        $localIPs = @(
            Get-NetIPAddress -InterfaceIndex $primaryIf -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Where-Object {
                    $stProp = $_.PSObject.Properties['AddressState']
                    $null -eq $stProp -or [string]$stProp.Value -eq 'Preferred'
                } |
                ForEach-Object { [string]$_.IPAddress } | Sort-Object
        )
    } catch {
        $localIPs = @()
    }

    $global6 = $false
    try {
        $global6 = @(
            Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue |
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
    } catch {
        $global6 = $false
    }

    $ssid = ''
    $wlanConnected = $false
    $zhState = "$([char]0x72B6)$([char]0x6001)"
    $zhConnected = "$([char]0x5DF2)$([char]0x8FDE)$([char]0x63A5)"
    $stateRegex = "^\s*(?:State|$zhState)\s*:\s*(.+)$"
    $connectedRegex = "^(?:connected|$zhConnected)$"
    foreach ($line in @(Invoke-WlanInterfaceQuery)) {
        if ($line -match $stateRegex) {
            if ($Matches[1].Trim() -match $connectedRegex) { $wlanConnected = $true }
        } elseif ($line -match '^\s*SSID\s*:\s*(.+)$') {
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
    param([string[]]$ProbeUrls)
    if (-not $ProbeUrls -or $ProbeUrls.Count -eq 0) { return 'Skipped' }
    $sawPortal = $false
    foreach ($url in $ProbeUrls) {
        $code = Invoke-PortalHttpProbe -Url $url
        if ($code -eq '204') { return 'Open' }
        if ($code -match '^(?:200|301|302|303|307|308)$') { $sawPortal = $true }
    }
    if ($sawPortal) { return 'Portal' }
    'Blocked'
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
    param([string]$Path, [switch]$ReadOnly)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $full = Assert-SafePauseMarkerPath $Path
    if (-not [IO.File]::Exists($full)) { return $false }
    try {
        $info = [IO.FileInfo]::new($full)
        if ($info.Length -gt 65536) { return $true }
        $raw = [IO.File]::ReadAllText($full, [Text.UTF8Encoding]::new($false, $false)).Trim()
        if ($raw.StartsWith('{')) {
            $obj = $raw | ConvertFrom-Json -ErrorAction Stop
            $expProp = $obj.PSObject.Properties['expiresAt']
            if ($null -ne $expProp -and -not [string]::IsNullOrWhiteSpace([string]$expProp.Value)) {
                $exp = [DateTimeOffset]::Parse([string]$expProp.Value)
                if ((Get-WatcherUtcNow) -ge $exp) {
                    if (-not $ReadOnly) {
                        Remove-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
                    }
                    return $false
                }
            }
        }
    } catch {
        # Treat an unreadable/corrupt pause marker safely as active pause until resolved.
    }
    $true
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
        [bool]$ManageKillSwitch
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
    if (-not $HasUpstream) {
        return [pscustomobject][ordered]@{
            State                 = 'WaitingForNetwork'
            DesiredLanDnsGuard    = 'Suspended'
            DesiredKillSwitch     = 'Unchanged'
            Reason                = 'no-upstream-route'
            GraceSecondsRemaining = 0
        }
    }
    if ($PortalStatus -in @('Portal', 'Blocked')) {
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
    $Writer.WriteLine(([ordered]@{
        Utc    = [DateTime]::UtcNow.ToString('o')
        Event  = $Event
        Action = $Action
        Data   = $Data
    } | ConvertTo-Json -Depth 6 -Compress))
}

# CPPEK-WATCHER-ENTRY
Import-Module NetSecurity -ErrorAction Stop

$probeUrls = @(Resolve-PortalProbeUrls -Preset $PortalPreset -CustomUrls $PortalProbeUrl)

if ($Action -eq 'Evaluate') {
    $pauseActive = Test-PauseMarkerActive -Path $PauseFilePath -ReadOnly
    $upstream = Get-UpstreamNetworkState
    $portalStatus = if ($upstream.HasUpstream -and $probeUrls.Count -gt 0 -and -not $pauseActive) {
        Test-CaptivePortal204 -ProbeUrls $probeUrls
    } else {
        'Skipped'
    }
    $tunnelActive = Test-ActiveTunnelRoutePresent -Family $AddressFamily
    $decision = Resolve-GuardDecision `
        -PauseActive $pauseActive `
        -HasUpstream $upstream.HasUpstream `
        -PortalStatus $portalStatus `
        -TunnelActive $tunnelActive `
        -SecondsSinceSettle $GraceSeconds `
        -GraceSeconds $GraceSeconds `
        -ManageKillSwitch $ManageKillSwitch.IsPresent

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
        $pauseActive = Test-PauseMarkerActive -Path $PauseFilePath
        $upstream = Get-UpstreamNetworkState
        $portalStatus = if ($upstream.HasUpstream -and $probeUrls.Count -gt 0 -and -not $pauseActive) {
            Test-CaptivePortal204 -ProbeUrls $probeUrls
        } else {
            'Skipped'
        }
        $tunnelActive = Test-ActiveTunnelRoutePresent -Family $AddressFamily
        $decision = Resolve-GuardDecision `
            -PauseActive $pauseActive `
            -HasUpstream $upstream.HasUpstream `
            -PortalStatus $portalStatus `
            -TunnelActive $tunnelActive `
            -SecondsSinceSettle $GraceSeconds `
            -GraceSeconds $GraceSeconds `
            -ManageKillSwitch $ManageKillSwitch.IsPresent

        $ksSync = Sync-OwnedGroupState $KillSwitchGroup $KillSwitchOwner $KillSwitchKnownNames $decision.DesiredKillSwitch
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
            LanDnsGuardSync  = $lanSync
            KillSwitchSync   = $ksSync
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

    $lastSignature = $null
    $networkSettledAt = Get-WatcherUtcNow
    $portalHijackStreak = 0
    $lastPortalRecheckAt = [DateTimeOffset]::MinValue
    $inCaptivePortal = $false
    $lastLoggedKey = ''
    $lastDecision = $null
    $lastLanSync = $null
    $lastKsSync = $null
    $iterations = 0

    try {
        while ($MaxIterations -eq 0 -or $iterations -lt $MaxIterations) {
            $iterations += 1
            $pauseActive = Test-PauseMarkerActive -Path $PauseFilePath
            if ($pauseActive) {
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
                $ksSync = Sync-OwnedGroupState $KillSwitchGroup $KillSwitchOwner $KillSwitchKnownNames $decision.DesiredKillSwitch
                $lanSync = Sync-OwnedGroupState $LanDnsGroup $LanDnsOwner $LanDnsKnownNames $decision.DesiredLanDnsGuard
                $sigForLog = 'none'
                $portalForLog = 'Skipped'
                $tunnelForLog = $false
            } else {
                $upstream = Get-UpstreamNetworkState
                if (-not $upstream.HasUpstream) {
                    $lastSignature = $null
                    $portalHijackStreak = 0
                    $inCaptivePortal = $false
                    $portalForLog = 'Skipped'
                    $tunnelForLog = $false
                    $sigForLog = 'none'
                    $decision = Resolve-GuardDecision `
                        -PauseActive $false `
                        -HasUpstream $false `
                        -PortalStatus 'Skipped' `
                        -TunnelActive $false `
                        -SecondsSinceSettle 0 `
                        -GraceSeconds $GraceSeconds `
                        -ManageKillSwitch $ManageKillSwitch.IsPresent
                    $ksSync = Sync-OwnedGroupState $KillSwitchGroup $KillSwitchOwner $KillSwitchKnownNames $decision.DesiredKillSwitch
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
                        if (-not $isInitial) {
                            [void](Sync-OwnedGroupState $LanDnsGroup $LanDnsOwner $LanDnsKnownNames 'Suspended')
                        }
                        if ($probeUrls.Count -gt 0) {
                            $portalStatus = Test-CaptivePortal204 -ProbeUrls $probeUrls
                            $portalForDecision = $portalStatus
                            $lastPortalRecheckAt = Get-WatcherUtcNow
                            if ($portalStatus -in @('Portal', 'Blocked')) {
                                $inCaptivePortal = $true
                            }
                        }
                    } elseif ($inCaptivePortal) {
                        if ($probeUrls.Count -gt 0) {
                            $portalStatus = Test-CaptivePortal204 -ProbeUrls $probeUrls
                            $portalForDecision = $portalStatus
                            $lastPortalRecheckAt = Get-WatcherUtcNow
                            if ($portalStatus -eq 'Open') {
                                $inCaptivePortal = $false
                                $networkSettledAt = Get-WatcherUtcNow
                                $portalHijackStreak = 0
                            }
                        } else {
                            $inCaptivePortal = $false
                        }
                    } else {
                        $tunnelNow = Test-ActiveTunnelRoutePresent -Family $AddressFamily
                        if ($probeUrls.Count -gt 0 -and $tunnelNow -and
                            (((Get-WatcherUtcNow) - $lastPortalRecheckAt).TotalSeconds -ge $PortalRecheckSeconds)) {
                            $lastPortalRecheckAt = Get-WatcherUtcNow
                            $midProbe = Test-CaptivePortal204 -ProbeUrls $probeUrls
                            $portalStatus = $midProbe
                            if ($midProbe -eq 'Portal') {
                                $portalHijackStreak += 1
                                if ($portalHijackStreak -ge 2) {
                                    $inCaptivePortal = $true
                                    $portalForDecision = 'Portal'
                                    $portalHijackStreak = 0
                                }
                            } else {
                                $portalHijackStreak = 0
                            }
                        }
                    }

                    $tunnelForLog = if ($inCaptivePortal) { $false } else { Test-ActiveTunnelRoutePresent -Family $AddressFamily }
                    $portalForLog = $portalStatus
                    $sinceSettle = ((Get-WatcherUtcNow) - $networkSettledAt).TotalSeconds
                    $decision = Resolve-GuardDecision `
                        -PauseActive $false `
                        -HasUpstream $true `
                        -PortalStatus $portalForDecision `
                        -TunnelActive $tunnelForLog `
                        -SecondsSinceSettle $sinceSettle `
                        -GraceSeconds $GraceSeconds `
                        -ManageKillSwitch $ManageKillSwitch.IsPresent
                    $ksSync = Sync-OwnedGroupState $KillSwitchGroup $KillSwitchOwner $KillSwitchKnownNames $decision.DesiredKillSwitch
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

            if ($MaxIterations -eq 0 -or $iterations -lt $MaxIterations) {
                Start-Sleep -Seconds $PollIntervalSeconds
            }
        }
    } finally {
        $exitLanSync = $null
        if (-not $KeepStateOnExit) {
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
            LogPath          = $logPath
        } | ConvertTo-Json -Depth 6
    }
} finally {
    if ($ownsWatcherMutex) { $watcherMutex.ReleaseMutex() }
    if ($null -ne $watcherMutex) { $watcherMutex.Dispose() }
    if ($null -ne $logWriter) { $logWriter.Dispose() } elseif ($null -ne $fileStream) { $fileStream.Dispose() }
}

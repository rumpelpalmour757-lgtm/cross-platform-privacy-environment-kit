#Requires -Version 5.1
<#
.SYNOPSIS
Manage scoped outbound Windows Firewall rules blocking LAN/router port 53 DNS bypass on physical adapters.
.DESCRIPTION
Prevents processes from querying private/CGNAT/ULA/link-local router DNS (TCP/UDP 53) directly over
physical network interfaces when switching routers or hotspots, while leaving router admin (80/443),
DHCP (67/68), LAN sharing, loopback, and virtual TUN adapters unaffected.
Preview computes the rule plan natively in PowerShell without invoking external interpreters or
changing the host. Install, Suspend, Resume, and Remove require an elevated local Windows console,
verify that the script directory is not writable by shared unprivileged groups, export a firewall
policy backup before a new Install and record its SHA-256. Install stages and verifies all four
rules (optionally starting suspended via -StartSuspended or waiting for an active tunnel via
-RequireActiveTunnel). Suspend and Remove continue even if logging fails, leave unrelated rules
alone, and report any remaining rules.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Preview', 'Install', 'Status', 'Suspend', 'Resume', 'Remove')]
    [string]$Action,

    [string[]]$InterfaceAlias,
    [switch]$IncludeAllPhysicalAdapters,
    [switch]$AllowUncoveredPhysicalAdapters,
    [switch]$RequireActiveTunnel,
    [switch]$StartSuspended,
    [string]$LogDirectory = $env:LOCALAPPDATA
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Group = 'CPPEK-LanDnsGuard-v1'
$Owner = 'Cross-platform privacy environment kit: physical-NIC LAN DNS port 53 guard v1'
$LanIPv4Prefixes = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10')
$LanIPv6Prefixes = @('fc00::/7', 'fe80::/10')
$KnownNames = @('IPv4-UDP53', 'IPv4-TCP53', 'IPv6-UDP53', 'IPv6-TCP53') | ForEach-Object { "$Group-$_" }
$tunnelPattern = '(?i)^meta(?:[-_]tun)?[0-9]*$|(?:^|[\s_.-])(?:(?<!meta[-_])u?tun|wintun|tap|ppp|wg|ipsec|wireguard|tailscale|sing[-_]?box|mihomo|clash|xray|v2rayn)[0-9]*(?:$|[\s_.-])'

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'Run this script in Windows PowerShell 5.1 or newer on the target computer.'
}
try {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
} catch {
    # Output may not be attached to a console.
}

function ConvertTo-ValidatedInterfaceAliases {
    param([string[]]$Names)
    if (-not $Names) {
        throw 'Supply at least one physical interface alias.'
    }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($name in $Names) {
        if ($null -eq $name -or $name.Length -lt 1 -or $name.Length -gt 128 -or
            $name -cne $name.Trim() -or $name.StartsWith('-') -or
            $name.Equals('any', [StringComparison]::OrdinalIgnoreCase) -or
            $name -match '[\p{Cc}\*\?\[\]`"\\]') {
            throw 'Use literal interface aliases without wildcards or control characters.'
        }
        if (-not $seen.Add($name)) {
            throw 'Interface aliases must be unique.'
        }
    }
    $sorted = @($Names | Sort-Object { $_.ToLowerInvariant() })
    ,$sorted
}

function New-LanDnsGuardPlan {
    param([string[]]$Aliases)
    $validatedAliases = ConvertTo-ValidatedInterfaceAliases -Names $Aliases
    $rules = @(
        foreach ($name in $KnownNames) {
            [pscustomobject][ordered]@{
                Name            = $name
                RemoteAddresses = @(if ($name -like '*-IPv4-*') { $LanIPv4Prefixes } else { $LanIPv6Prefixes })
                Protocol        = if ($name -like '*-UDP53') { 'UDP' } else { 'TCP' }
                RemotePorts     = @('53')
                LocalPorts      = @()
            }
        }
    )
    [pscustomobject][ordered]@{
        SchemaVersion    = 1
        InterfaceAliases = @($validatedAliases)
        RuleCount        = $rules.Count
        Rules            = $rules
    }
}

function Assert-NoMachineTunnel {
    # The workbench installs its own whole-computer tunnel and refuses to do so next to these rules.
    # Refuse the other order too. Otherwise the rules can leave this computer offline after a restart.
    $programs = [Environment]::GetFolderPath('ProgramFiles')
    if ($programs -and [IO.File]::Exists([IO.Path]::Combine($programs, 'Claude Haven Network', 'sing-box.exe'))) {
        throw 'The whole-computer tunnel of the Claude Haven workbench is installed. These rules would block its direct traffic and could leave this computer offline. Nothing was changed. Undo that tunnel in the workbench first, or keep it and do not install these rules.'
    }
    $settings = if ($programs) { [IO.Path]::Combine($programs, 'Claude Haven Recovery', 'settings.json') }
    if ($settings -and [IO.File]::Exists($settings) -and [IO.File]::ReadAllText($settings) -match '"protect": "(?:normal|strict|gate)"') {
        throw 'The leak protection of the Claude Haven workbench is on and already covers this. Nothing was changed. Switch it off there first if you want these older rules instead.'
    }
}

function Assert-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Install and Remove must run from an elevated local PowerShell console.'
        }
        $identity.User
    } finally {
        $identity.Dispose()
    }
}

function Assert-UnlinkedLocalDirectory {
    param([string]$Path, [string]$Label)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.StartsWith('\\')) {
        throw "$Label must be a local directory."
    }
    $full = [IO.Path]::GetFullPath($Path)
    if ($full.StartsWith('\\')) { throw "$Label must be a local directory." }
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -notin @([IO.DriveType]::Fixed, [IO.DriveType]::Removable, [IO.DriveType]::Ram)) {
        throw "$Label must be on a local filesystem."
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
    # Install and Resume refuse to run elevated from a folder that other local users could change,
    # or that is redirected (a OneDrive folder, a junction). Remove and Suspend only warn and carry
    # on: they only switch off or delete rules this kit created, and if the script had been altered
    # this check would be gone too, so refusing them would protect nothing and only keep the network
    # blocked (for example with the kit unpacked to a new folder under C:\ or on a OneDrive desktop).
    param([switch]$WarnOnly)
    if (-not $PSCommandPath) { return }
    $problem = $null
    try {
        $scriptDir = Assert-UnlinkedLocalDirectory -Path (Split-Path -Parent $PSCommandPath) -Label 'Script directory'
        $attr = [IO.File]::GetAttributes($PSCommandPath)
        if (($attr -band [IO.FileAttributes]::ReparsePoint) -or ($attr -band [IO.FileAttributes]::Directory)) {
            throw 'Manage-WindowsLanDnsGuard.ps1 must be a regular local file without links.'
        }
        $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($scriptDir))
        if ($drive.DriveFormat -in @('NTFS', 'ReFS')) {
            foreach ($itemPath in @($scriptDir, $PSCommandPath)) {
                $acl = Get-Acl -LiteralPath $itemPath -ErrorAction Stop
                $entries = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
                foreach ($grant in @(Get-SharedWriteGrant -Rule $entries)) {
                    throw "$($grant.Group) can change '$itemPath'. Move the kit to a folder only administrators and your own account can change before running elevated."
                }
            }
        }
    } catch {
        $problem = $_.Exception.Message
    }
    if ($null -eq $problem) { return }
    if ($WarnOnly) {
        [Console]::Error.WriteLine("WARNING: $problem")
        [Console]::Error.WriteLine("WARNING: $Action continues anyway, because it only switches off or deletes rules this kit created. Move the kit to a private folder before the next Install or Resume.")
        return
    }
    $undo = "To switch the rules off without this script, run in an elevated PowerShell: Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { `$_.Group -ceq '$Group' -and `$_.Description -ceq '$Owner' } | ForEach-Object { Disable-NetFirewallRule -PolicyStore PersistentStore -Name `$_.Name } (or use -Action Suspend or -Action Remove, which only warn about the folder). See the manual undo section of WINDOWS-KILL-SWITCH.md."
    throw "$problem $undo"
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

function Get-PolicySet {
    param([string]$Store)
    @(Get-NetFirewallRule -PolicyStore $Store -TracePolicyStore:($Store -eq 'ActiveStore') -ErrorAction Stop | Where-Object {
        $_.Name -like "$Group-*" -or $_.Group -eq $Group
    })
}

function Test-OwnedRule {
    param($Rule, [switch]$Effective)
    if ($Effective) {
        $source = $Rule.PSObject.Properties['PolicyStoreSourceType']
        if ($null -eq $source -or [string]$source.Value -ne 'Local') { return $false }
    }
    $Rule.Name -cin $KnownNames -and $Rule.Group -ceq $Group -and $Rule.Description -ceq $Owner
}

function Get-ForeignNames {
    param($Persisted, $Active)
    @(
        $Persisted | Where-Object { $null -ne $_ -and -not (Test-OwnedRule $_) }
        $Active | Where-Object { $null -ne $_ -and -not (Test-OwnedRule $_ -Effective) }
    ) | ForEach-Object { [string]$_.Name } | Sort-Object -Unique
}

function Test-SameSet {
    param($Left, $Right)
    $l = @($Left | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() } | Where-Object { $_ } | Sort-Object -Unique)
    $r = @($Right | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() } | Where-Object { $_ } | Sort-Object -Unique)
    if ($l.Count -ne $r.Count) { return $false }
    for ($i = 0; $i -lt $l.Count; $i++) {
        if ($l[$i] -cne $r[$i]) { return $false }
    }
    $true
}

function Normalize-RemoteAddress {
    param([string]$Value)
    switch ($Value.Trim().ToLowerInvariant()) {
        '10.0.0.0/255.0.0.0'      { return '10.0.0.0/8' }
        '172.16.0.0/255.240.0.0'  { return '172.16.0.0/12' }
        '192.168.0.0/255.255.0.0' { return '192.168.0.0/16' }
        '100.64.0.0/255.192.0.0'  { return '100.64.0.0/10' }
        default                   { return $Value.Trim().ToLowerInvariant() }
    }
}

function Normalize-Protocol {
    param([string]$Value)
    switch ($Value.Trim().ToUpperInvariant()) {
        '6'   { 'TCP' }
        'TCP' { 'TCP' }
        '17'  { 'UDP' }
        'UDP' { 'UDP' }
        default { $Value.Trim() }
    }
}

function Test-Any {
    param($Value)
    @($Value | Where-Object { $_ -and [string]$_ -ne 'Any' }).Count -eq 0
}

function Test-RuleInForce {
    # Windows reports how a rule of the effective policy is applied as a list (EnforcementStatus).
    # For a rule that is in force the list holds Enforced, and also ProfileInactive when one of the
    # rule's profiles is not the active one: a rule for all three profiles reads
    # "ProfileInactive, Enforced" on a computer whose network uses one profile (seen on Windows
    # Server 2025, build 26100). Any other entry (an interface that could not be resolved, the
    # firewall switched off in the profile, local rules disallowed by policy, ...) means the rule
    # is not in force as written. Full and 1 are the name and number of Enforced in the CIM class,
    # InactiveProfile and 5 those of ProfileInactive.
    param($Rule)
    $property = $Rule.PSObject.Properties['EnforcementStatus']
    if ($null -eq $property) { return $false }
    $states = @($property.Value | ForEach-Object { [string]$_ } | Where-Object { $_ })
    $inForce = @('Enforced', 'Full', '1')
    $harmless = @('ProfileInactive', 'InactiveProfile', '5')
    if (@($states | Where-Object { $_ -in $inForce }).Count -eq 0) { return $false }
    @($states | Where-Object { $_ -notin $inForce -and $_ -notin $harmless }).Count -eq 0
}

function Test-RulesMatch {
    param($Actual, $Plan, [bool]$Enabled, [switch]$Effective)
    if (@($Actual).Count -ne @($Plan.Rules).Count) { return $false }
    foreach ($entry in $Plan.Rules) {
        $matched = @($Actual | Where-Object { $_.Name -ceq $entry.Name })
        if ($matched.Count -ne 1) { return $false }
        $rule = $matched[0]
        if (-not (Test-OwnedRule $rule -Effective:$Effective) -or [string]$rule.Direction -ne 'Outbound' -or
            [string]$rule.Action -ne 'Block' -or [string]$rule.Profile -ne 'Any' -or
            [string]$rule.Enabled -ne [string]$Enabled) {
            return $false
        }
        if ($Effective -and -not (Test-RuleInForce $rule)) { return $false }
        $addresses = $rule | Get-NetFirewallAddressFilter -ErrorAction Stop
        $ports = $rule | Get-NetFirewallPortFilter -ErrorAction Stop
        $interfaces = $rule | Get-NetFirewallInterfaceFilter -ErrorAction Stop
        $types = $rule | Get-NetFirewallInterfaceTypeFilter -ErrorAction Stop
        $application = $rule | Get-NetFirewallApplicationFilter -ErrorAction Stop
        $service = $rule | Get-NetFirewallServiceFilter -ErrorAction Stop
        $security = @($rule | Get-NetFirewallSecurityFilter -ErrorAction Stop)
        if ($security.Count -ne 1) { return $false }
        $security = $security[0]
        if (-not (Test-Any $rule.Owner) -or
            -not (Test-Any $security.LocalUser) -or -not (Test-Any $security.RemoteUser) -or
            -not (Test-Any $security.RemoteMachine) -or [string]$security.Authentication -ne 'NotRequired' -or
            [string]$security.Encryption -ne 'NotRequired' -or [string]$security.OverrideBlockRules -ne 'False') {
            return $false
        }
        $protocol = Normalize-Protocol ([string]$ports.Protocol)
        $actualAddresses = @($addresses.RemoteAddress | ForEach-Object { Normalize-RemoteAddress $_ })
        if ($protocol -cne $entry.Protocol -or
            -not (Test-Any $ports.LocalPort) -or
            -not (Test-SameSet $ports.RemotePort $entry.RemotePorts) -or
            -not (Test-SameSet $actualAddresses $entry.RemoteAddresses) -or
            -not (Test-SameSet $interfaces.InterfaceAlias $Plan.InterfaceAliases) -or
            -not (Test-Any $addresses.LocalAddress) -or -not (Test-Any $types.InterfaceType) -or
            -not (Test-Any $application.Program) -or -not (Test-Any $service.Service)) {
            return $false
        }
        $package = $application.PSObject.Properties['Package']
        if ($null -ne $package -and -not (Test-Any $package.Value)) { return $false }
    }
    $true
}

function Get-AdaptersWithoutIpInterface {
    # Names of the given adapters that are up but have no IP interface: a member of a NIC team or
    # of a network bridge, an adapter bound to a Hyper-V external switch, or the SR-IOV virtual
    # function behind a Hyper-V adapter (accelerated networking in a cloud virtual machine).
    # Windows Firewall cannot bind a rule to such an adapter (New-NetFirewallRule fails with
    # "The specified interface was not found on the system"), and its traffic leaves through the
    # team, bridge or virtual adapter that holds the IP addresses instead.
    # Adapters that are not up are never listed, and neither is anything when the IP interfaces
    # cannot be read: in both cases the adapter is handled as before.
    param([object[]]$Adapters)
    $known = @()
    try {
        $known = @(Get-NetIPInterface -ErrorAction Stop | ForEach-Object { [string]$_.InterfaceAlias } | Where-Object { $_ })
    } catch {
        return @()
    }
    if ($known.Count -eq 0) { return @() }
    @($Adapters | Where-Object { $null -ne $_ -and [string]$_.Status -eq 'Up' -and ([string]$_.Name) -notin $known } |
        ForEach-Object { [string]$_.Name })
}

$NoIpInterfaceHelp = 'It is up but has no IP interface (a NIC team or bridge member, an adapter bound to a Hyper-V switch, or an SR-IOV virtual function), so Windows Firewall cannot bind rules to it; its traffic leaves through the team, bridge or virtual adapter that holds the IP addresses.'

function Get-GuardPrerequisites {
    param($Plan)
    $windowsServices = @(Get-Service -Name BFE, MpsSvc -ErrorAction Stop)
    if ($windowsServices.Count -ne 2 -or @($windowsServices | Where-Object { $_.Status -ne 'Running' }).Count) {
        throw 'The Base Filtering Engine and Windows Firewall services must be running.'
    }
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    if (-not (Test-SameSet @($profiles.Name) @('Domain', 'Private', 'Public'))) {
        throw 'Could not verify the three effective firewall profiles.'
    }
    foreach ($firewallProfile in $profiles) {
        if ([string]$firewallProfile.Enabled -ne 'True' -or [string]$firewallProfile.AllowLocalFirewallRules -eq 'False') {
            throw 'All profiles must have Windows Firewall and local rule merging enabled.'
        }
        foreach ($disabled in @($firewallProfile.DisabledInterfaceAliases | Where-Object { $_ -and $_ -ne 'NotConfigured' })) {
            foreach ($alias in $Plan.InterfaceAliases) {
                if ($disabled -eq 'Any' -or $alias -like $disabled) {
                    throw "The $($firewallProfile.Name) firewall profile excludes a selected adapter."
                }
            }
        }
    }
    $allAdapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
    $physical = @($allAdapters | Where-Object { $_.HardwareInterface -eq $true })
    foreach ($alias in $Plan.InterfaceAliases) {
        if (@($physical | Where-Object { $_.Name -eq $alias }).Count -ne 1) {
            throw "The selected physical adapter could not be identified: $alias"
        }
    }
    $withoutIpInterface = @(Get-AdaptersWithoutIpInterface $physical)
    foreach ($alias in $Plan.InterfaceAliases) {
        if ($alias -in $withoutIpInterface) {
            throw "The selected adapter cannot be used: $alias. $NoIpInterfaceHelp Leave it out of -InterfaceAlias (-IncludeAllPhysicalAdapters skips it)."
        }
    }
    $otherActivePhysical = @($physical | Where-Object {
        $_.Status -eq 'Up' -and $_.Name -notin $Plan.InterfaceAliases -and $_.Name -notin $withoutIpInterface
    } | ForEach-Object { $_.Name })
    [pscustomobject]@{
        Profiles                    = @($profiles.Name)
        PhysicalAdapterCount        = @($Plan.InterfaceAliases).Count
        OtherActivePhysicalAdapters = $otherActivePhysical
        AllActivePhysicalCovered    = ($otherActivePhysical.Count -eq 0)
        PhysicalAdaptersWithoutIpInterface = $withoutIpInterface
    }
}

function Remove-OwnedRules {
    param([string[]]$Names)
    $removed = @()
    foreach ($rule in @(Get-PolicySet 'PersistentStore')) {
        if ($rule.Name -cin $Names -and (Test-OwnedRule $rule)) {
            Remove-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -ErrorAction Stop
            $removed += $rule.Name
        }
    }
    $removed
}

function Test-ActiveTunnelRoutePresent {
    try {
        $tunnelIndexes = @(
            Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object {
                $descProp = $_.PSObject.Properties['InterfaceDescription']
                $desc = if ($null -ne $descProp) { [string]$descProp.Value } else { '' }
                $_.HardwareInterface -eq $false -and $_.Status -eq 'Up' -and
                ($_.Name -match $tunnelPattern -or $desc -match $tunnelPattern)
            } | ForEach-Object {
                $ifIdxProp = $_.PSObject.Properties['InterfaceIndex']
                if ($null -eq $ifIdxProp) { $ifIdxProp = $_.PSObject.Properties['ifIndex'] }
                if ($null -ne $ifIdxProp) { [int]$ifIdxProp.Value }
            }
        )
        if ($tunnelIndexes.Count -eq 0) { return $false }
        $prefixes = @('0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1', '::/0', '::/1', '8000::/1', '2000::/3')
        $routes = @(
            Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object {
                [string]$_.State -ne 'Dead' -and
                $_.DestinationPrefix -in $prefixes -and
                ([int]$_.InterfaceIndex) -in $tunnelIndexes
            }
        )
        # Never combine split defaults from different tunnels or address families.
        foreach ($index in $tunnelIndexes) {
            $onInterface = @($routes | Where-Object { [int]$_.InterfaceIndex -eq $index } |
                ForEach-Object { [string]$_.DestinationPrefix })
            if ('0.0.0.0/0' -in $onInterface -or '::/0' -in $onInterface -or '2000::/3' -in $onInterface -or
                ('0.0.0.0/1' -in $onInterface -and '128.0.0.0/1' -in $onInterface) -or
                ('::/1' -in $onInterface -and '8000::/1' -in $onInterface)) {
                return $true
            }
        }
        return $false
    } catch {
        return $false
    }
}

# Protection state. This part is the same in Manage-WindowsKillSwitch.ps1,
# Manage-WindowsLanDnsGuard.ps1 and Watch-WindowsTunnelGuard.ps1, so all three give one answer.
# Chinese words are spelled as code points because the scripts are plain ASCII.
$ProtectionWords = @{
    'not-installed' = -join [char[]](0x672A, 0x5B89, 0x88C5)
    'suspended'     = -join [char[]](0x5DF2, 0x6682, 0x505C)
    'partial'       = -join [char[]](0x672A, 0x5B8C, 0x5168, 0x4FDD, 0x62A4)
    'armed'         = -join [char[]](0x5DF2, 0x542F, 0x7528)
    'unverified'    = -join [char[]](0x5F85, 0x6838, 0x5B9E)
}

function Get-MissingRuleNames {
    # Names of a full set that have no rule. The kill switch has its three DHCP rules only when it
    # was installed with -DhcpServer. When all three are absent, one of the protocol rules tells
    # whether they belong: it then lists the DHCP addresses as well as the upstream address.
    param([object[]]$Rules, [string[]]$Names)
    $present = @($Rules | ForEach-Object { [string]$_.Name })
    $missing = @($Names | Where-Object { $_ -cnotin $present })
    $dhcp = @($Names | Where-Object { $_ -like '*-Dhcp*' })
    if ($dhcp.Count -and @($dhcp | Where-Object { $_ -in $missing }).Count -eq $dhcp.Count) {
        $addresses = @()
        foreach ($rule in @($Rules | Where-Object { $_.Name -like '*-ExceptionProto*' } | Select-Object -First 1)) {
            $addresses = @(($rule | Get-NetFirewallAddressFilter -ErrorAction Stop).RemoteAddress)
        }
        if ($addresses.Count -le 1) { $missing = @($missing | Where-Object { $_ -notin $dhcp }) }
    }
    $missing
}

function Get-UncoveredAdapters {
    # Physical adapters in use that at least one of the rules is not bound to, for example a network
    # card or USB adapter that was added after Install.
    param([object[]]$Rules)
    $physical = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object { $_.HardwareInterface -eq $true })
    $without = @(Get-AdaptersWithoutIpInterface $physical)
    $inUse = @($physical | Where-Object { [string]$_.Status -eq 'Up' -and [string]$_.Name -notin $without } |
        ForEach-Object { [string]$_.Name })
    if ($inUse.Count -eq 0) { return @() }
    $uncovered = @(foreach ($rule in $Rules) {
        $bound = @(($rule | Get-NetFirewallInterfaceFilter -ErrorAction Stop).InterfaceAlias | ForEach-Object { [string]$_ })
        if ('Any' -notin $bound) { $inUse | Where-Object { $_ -notin $bound } }
    })
    @($uncovered | Sort-Object -Unique)
}

function Get-GuardProtection {
    # armed means: every rule of the set exists, is switched on and is bound to every physical
    # adapter in use. Anything less while rules are on is partial, never armed.
    param([object[]]$Rules, [string[]]$Names)
    $all = @($Rules | Where-Object { $null -ne $_ })
    $enabledCount = @($all | Where-Object { [string]$_.Enabled -eq 'True' }).Count
    $missing = @()
    $uncovered = @()
    $state = 'not-installed'
    if ($all.Count) {
        $state = if ($enabledCount -eq 0) { 'suspended' } elseif ($enabledCount -eq $all.Count) { 'unverified' } else { 'partial' }
        try {
            $missing = @(Get-MissingRuleNames $all $Names)
            if ($enabledCount) { $uncovered = @(Get-UncoveredAdapters $all) }
            if ($state -eq 'unverified') {
                $state = if ($missing.Count -or $uncovered.Count) { 'partial' } else { 'armed' }
            }
        } catch {
            # The rules were read but not their details or the adapters. Do not claim protection.
            if ($missing.Count -and $enabledCount) { $state = 'partial' }
        }
    }
    [pscustomobject]@{ State = $state; Text = $ProtectionWords[$state]; MissingRules = $missing; UncoveredAdapters = $uncovered }
}
# End of the shared protection state.

# Uninstall helpers. This part is the same in both Manage-*.ps1 scripts.
function Stop-KitWatcher {
    # Before the last rules go, ask a running Watch-WindowsTunnelGuard.ps1 to finish. It is asked
    # through a named event that only this kit's watcher creates and waits for: no process is looked
    # up or ended. While the kit's other rule group is installed the watcher is still needed.
    # A problem here never stops Remove.
    param([string]$OtherGroup)
    $name = 'Global\CPPEK-TunnelGuard-v1'
    $lock = $null
    $stop = $null
    try {
        if (-not [Threading.Mutex]::TryOpenExisting($name, [ref]$lock)) { return 'not-running' }
        $others = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object { $_.Group -eq $OtherGroup })
        if ($others.Count) { return 'still-running-for-other-rules' }
        if (-not [Threading.EventWaitHandle]::TryOpenExisting("$name-Stop", [ref]$stop)) {
            [Console]::Error.WriteLine('WARNING: An older Watch-WindowsTunnelGuard.ps1 is running that cannot be asked to stop. Close its window.')
            return 'close-its-window'
        }
        [void]$stop.Set()
        $free = $false
        try { $free = $lock.WaitOne(40000) } catch [Threading.AbandonedMutexException] { $free = $true }
        if ($free) {
            $lock.ReleaseMutex()
            return 'stopped'
        }
        [Console]::Error.WriteLine('WARNING: Watch-WindowsTunnelGuard.ps1 did not stop within 40 seconds. Remove continues; close the watcher window.')
        return 'close-its-window'
    } catch {
        [Console]::Error.WriteLine("WARNING: Could not check for a running Watch-WindowsTunnelGuard.ps1 ($($_.Exception.Message)). If one is open, close its window.")
        return 'unknown'
    } finally {
        if ($null -ne $stop) { $stop.Dispose() }
        if ($null -ne $lock) { $lock.Dispose() }
    }
}

function Get-KeptFiles {
    # Remove deletes rules, not files. Say where this kit's logs and firewall backups are.
    try {
        $files = @(Get-ChildItem -LiteralPath $LogDirectory -Filter 'CPPEK-*' -ErrorAction Stop | Where-Object { -not $_.PSIsContainer })
        [pscustomobject][ordered]@{
            Directory = $LogDirectory
            Logs      = @($files | Where-Object { $_.Extension -eq '.jsonl' }).Count
            Backups   = @($files | Where-Object { $_.Extension -eq '.wfw' }).Count
            Note      = 'Kept on purpose. They are named CPPEK-*.jsonl and CPPEK-*.wfw; delete them yourself if you no longer need them.'
        }
    } catch {
        $null
    }
}
# End of the shared uninstall helpers.

# What these rules are for, in Chinese: "DNS only, not a kill switch".
$ScopeText = (-join [char[]](0x53EA, 0x9632)) + ' DNS' + (-join [char[]](0xFF0C, 0x4E0D, 0x662F, 0x65AD, 0x7EBF, 0x4FDD, 0x62A4))

function Write-GuardLog {
    param([string]$Event, $Data)
    if ($null -eq $logWriter -or $null -eq $logPath) { return }
    try {
        $logWriter.WriteLine(([ordered]@{ Utc = [DateTime]::UtcNow.ToString('o'); Event = $Event; Action = $Action; Data = $Data } |
            ConvertTo-Json -Depth 6 -Compress))
    } catch {
        if ($Action -notin @('Remove', 'Suspend')) { throw }
        $script:logPath = $null
        [Console]::Error.WriteLine("WARNING: $Action continues with an incomplete log: $($_.Exception.Message)")
    }
}

function Write-Result {
    param([string]$Status, $Fields)
    # -Action accepts any letter case. The result always shows the documented spelling, the log what was typed.
    $result = [ordered]@{ Status = $Status; Action = [string](@('Install', 'Suspend', 'Resume') -eq $Action); Group = $Group }
    foreach ($key in $Fields.Keys) { $result[$key] = $Fields[$key] }
    [pscustomobject]$result | ConvertTo-Json -Depth 4
}

function Set-ReleaseMark {
    # Tell a running Watch-WindowsTunnelGuard.ps1 that these rules were switched off by hand, or that
    # this is over. The event exists only while a watcher runs; without one there is nothing to tell.
    param([bool]$Released)
    $mark = $null
    try {
        if ([Threading.EventWaitHandle]::TryOpenExisting("Global\$Group-Released", [ref]$mark)) {
            if ($Released) { [void]$mark.Set() } else { [void]$mark.Reset() }
        }
    } catch {
        [Console]::Error.WriteLine("WARNING: Could not tell the running watcher about this $Action ($($_.Exception.Message)). Close the watcher window if the rules do not stay as you set them.")
    } finally {
        if ($null -ne $mark) { $mark.Dispose() }
    }
}

function Close-GuardLog {
    param($Stream)
    if ($null -eq $Stream) { return }
    try {
        $Stream.Dispose()
    } catch {
        if ($Action -notin @('Remove', 'Suspend')) { throw }
        [Console]::Error.WriteLine("WARNING: Could not close the $Action log: $($_.Exception.Message)")
    }
}

function Export-GuardBackup {
    param([string]$BackupPath, $OperatorSid)
    $netsh = Join-Path ([Environment]::SystemDirectory) 'netsh.exe'
    & $netsh advfirewall export $backupPath | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not [IO.File]::Exists($backupPath)) {
        throw 'Failed to export Windows Firewall backup before Install.'
    }
    Set-PrivateFileAcl -FilePath $backupPath -OperatorSid $operatorSid
    (Get-FileHash -LiteralPath $BackupPath -Algorithm SHA256).Hash
}

function Resolve-TargetAliases {
    if ($IncludeAllPhysicalAdapters) {
        if ($InterfaceAlias) {
            throw 'Use either -InterfaceAlias or -IncludeAllPhysicalAdapters, not both.'
        }
        $physicalAdapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop |
            Where-Object { $_.HardwareInterface -eq $true })
        if ($physicalAdapters.Count -eq 0) {
            throw 'No physical network adapters were detected on this host.'
        }
        $skipped = @(Get-AdaptersWithoutIpInterface $physicalAdapters)
        $discovered = @($physicalAdapters | ForEach-Object { [string]$_.Name } | Where-Object { $_ -notin $skipped })
        if ($skipped.Count) {
            [Console]::Error.WriteLine("NOTE: -IncludeAllPhysicalAdapters leaves out $($skipped.Count) adapter(s): $($skipped -join ', '). Each is up but has no IP interface (a NIC team or bridge member, an adapter bound to a Hyper-V switch, or an SR-IOV virtual function), so Windows Firewall cannot bind rules to it. Its traffic leaves through the team, bridge or virtual adapter that holds the IP addresses; if that one is not a physical adapter, these rules do not cover it.")
            if ($discovered.Count -eq 0) {
                throw 'No physical adapter with an IP interface was found, so there is nothing these rules can be bound to.'
            }
        }
        return ,$discovered
    }
    ,$InterfaceAlias
}

$plan = $null
if ($Action -in @('Preview', 'Install') -or ($Action -eq 'Status' -and ($IncludeAllPhysicalAdapters -or $InterfaceAlias))) {
    $resolvedAliases = Resolve-TargetAliases
    $plan = New-LanDnsGuardPlan -Aliases $resolvedAliases
}

if ($Action -eq 'Preview') {
    $plan | ConvertTo-Json -Depth 6
    exit 0
}

if ($Action -eq 'Status') {
    $persisted = @(Get-PolicySet 'PersistentStore')
    $active = @(Get-PolicySet 'ActiveStore')
    $ownedPersisted = @($persisted | Where-Object { Test-OwnedRule $_ })
    $protection = Get-GuardProtection $ownedPersisted $KnownNames
    $armedCount = @($ownedPersisted | Where-Object { [string]$_.Enabled -eq 'True' }).Count
    $suspendedCount = @($ownedPersisted | Where-Object { [string]$_.Enabled -ne 'True' }).Count
    $matched = $null
    $prereq = $null
    $reason = $null
    if ($null -ne $plan) {
        try {
            $prereq = Get-GuardPrerequisites -Plan $plan
            $coverageOk = $AllowUncoveredPhysicalAdapters.IsPresent -or $prereq.AllActivePhysicalCovered
            $matched = $coverageOk -and (Test-RulesMatch $persisted $plan $true) -and (Test-RulesMatch $active $plan $true -Effective)
        } catch {
            $matched = $false
            $reason = $_.Exception.Message
        }
    }
    [pscustomobject][ordered]@{
        ObservedAtUtc            = [DateTime]::UtcNow.ToString('o')
        Group                    = $Group
        GuardState               = $protection.State
        ProtectionText           = $protection.Text
        Scope                    = $ScopeText
        MissingRules             = @($protection.MissingRules)
        UncoveredAdapters        = @($protection.UncoveredAdapters)
        ArmedCount               = $armedCount
        SuspendedCount           = $suspendedCount
        PersistedCount           = $persisted.Count
        ActiveCount              = $active.Count
        PersistedNames           = @($persisted | ForEach-Object { $_.Name } | Sort-Object)
        ActiveNames              = @($active | ForEach-Object { $_.Name } | Sort-Object)
        ForeignOrUnexpectedRules = @(Get-ForeignNames $persisted $active)
        CheckError               = $reason
        EffectiveBlockVerified   = $false
        MatchedPlan              = $matched
        AllActivePhysicalCovered = if ($null -ne $prereq) { $prereq.AllActivePhysicalCovered } else { $null }
        PhysicalAdaptersWithoutIpInterface = @(if ($null -ne $prereq) { $prereq.PhysicalAdaptersWithoutIpInterface })
    } | ConvertTo-Json -Depth 5
    # Like the kill switch: exit code 2 when a plan was given and the rules do not match it.
    if ($matched -eq $false) { exit 2 }
    exit 0
}

$operatorSid = Assert-Elevated
Assert-SafeElevatedScriptPath -WarnOnly:($Action -in @('Remove', 'Suspend'))

if ($Action -eq 'Install') { Assert-NoMachineTunnel }
$watcherResult = if ($Action -eq 'Remove') { Stop-KitWatcher 'CPPEK-KillSwitch-v1' } else { $null }

# Install and Resume need private logs. Remove and Suspend carry on without one, so a broken
# log location cannot keep the rules locked in place.
$logPath = $null
$fileStream = $null
$logWriter = $null
$safeLogDir = $null
$stamp = '{0}-{1}' -f [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ'), [Guid]::NewGuid().ToString('N')
$mutex = $null
$ownsMutex = $false
$created = @()
$creating = $null
$exitCode = 0
try {
    $mutex = [Threading.Mutex]::new($false, "Global\$Group")
    try {
        # A running Watch-WindowsTunnelGuard.ps1 takes this lock for a second or so on every check.
        # Resume must wait too. Otherwise a routine poll can leave the group suspended.
        # Install still fails immediately on contention. Recheck the rules only after acquisition.
        $ownsMutex = $mutex.WaitOne($(if ($Action -in @('Suspend', 'Remove', 'Resume')) { 15000 } else { 0 }))
    } catch [Threading.AbandonedMutexException] {
        $ownsMutex = $true
    }
    if (-not $ownsMutex) { throw 'Another operation is already managing these rules.' }
    Set-ReleaseMark ($Action -eq 'Suspend')

    $alreadyInstalled = $false
    $alreadyInstalledSuspended = $false
    $deferEnable = $false
    if ($Action -eq 'Install') {
        $deferEnable = $StartSuspended.IsPresent -or ($RequireActiveTunnel.IsPresent -and -not (Test-ActiveTunnelRoutePresent))
        $prereq = Get-GuardPrerequisites -Plan $plan
        if (-not $prereq.AllActivePhysicalCovered -and -not $AllowUncoveredPhysicalAdapters) {
            throw "At least one active physical adapter is not covered ($($prereq.OtherActivePhysicalAdapters -join ', ')). Pass -IncludeAllPhysicalAdapters or -AllowUncoveredPhysicalAdapters."
        }
        $persisted = @(Get-PolicySet 'PersistentStore')
        $active = @(Get-PolicySet 'ActiveStore')
        $foreign = @(Get-ForeignNames $persisted $active)
        if ($foreign.Count) {
            throw "Nothing was changed: these firewall rules share this rule group or these rule names but were not created by this script: $($foreign -join ', '). Inspect them (see WINDOWS-KILL-SWITCH.md) before installing."
        }
        if ($persisted.Count -or $active.Count) {
            # Rules from an earlier Install: never deleted here, so a failed Install cannot leave the
            # host with fewer rules than before.
            if ($deferEnable) {
                if (Test-RulesMatch $persisted $plan $false) {
                    $alreadyInstalledSuspended = $true
                } elseif ((Test-RulesMatch $persisted $plan $true) -and (Test-RulesMatch $active $plan $true -Effective)) {
                    throw 'Nothing was changed: LAN DNS Guard rules are already installed and armed. Run -Action Suspend to disarm them, or -Action Remove first to change adapters.'
                } else {
                    throw 'Nothing was changed: LAN DNS Guard rules are already installed but differ from this plan (other adapters, partially enabled, or edited). To change the adapters, run -Action Remove first, then -Action Install with the new parameters.'
                }
            } else {
                if ((Test-RulesMatch $persisted $plan $true) -and (Test-RulesMatch $active $plan $true -Effective)) {
                    $alreadyInstalled = $true
                } elseif (Test-RulesMatch $persisted $plan $false) {
                    throw 'Nothing was changed: LAN DNS Guard rules are already installed in a suspended state matching this plan. Run -Action Resume to arm them, or -Action Remove first to change adapters.'
                } else {
                    throw 'Nothing was changed: LAN DNS Guard rules are already installed but differ from this plan (other adapters, disabled, or edited). To change the adapters, run -Action Remove first, then -Action Install with the new parameters.'
                }
            }
        }
    }

    try {
        $safeLogDir = Assert-UnlinkedLocalDirectory -Path $LogDirectory -Label 'LogDirectory'
        $logPath = Join-Path $safeLogDir "CPPEK-LanDnsGuard-$stamp.jsonl"
        $fileStream = [IO.File]::Open($logPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
        Set-PrivateFileAcl -FilePath $logPath -OperatorSid $operatorSid
        $logWriter = [IO.StreamWriter]::new($fileStream, [Text.UTF8Encoding]::new($false))
        $logWriter.AutoFlush = $true
    } catch {
        $logProblem = $_.Exception.Message
        if ($null -ne $fileStream) {
            Close-GuardLog $fileStream
            # CreateNew succeeded, but no record has been written to this attempt's log.
            try { [IO.File]::Delete($logPath) } catch {
                [Console]::Error.WriteLine("WARNING: Could not clean up the empty log: $($_.Exception.Message)")
            }
        }
        $fileStream = $null
        $logWriter = $null
        if ($Action -notin @('Remove', 'Suspend')) { throw }
        [Console]::Error.WriteLine("WARNING: No log is written for this ${Action}: $logProblem")
        $logPath = $null
    }
    Write-GuardLog 'started' @{ PolicyGroup = $Group }

    if ($Action -eq 'Remove') {
        $removed = @(Remove-OwnedRules -Names $KnownNames)
        $persisted = @(Get-PolicySet 'PersistentStore')
        $active = @(Get-PolicySet 'ActiveStore')
        $ownedLeft = @(
            $persisted | Where-Object { Test-OwnedRule $_ }
            $active | Where-Object { Test-OwnedRule $_ -Effective }
        )
        if ($ownedLeft.Count) {
            throw "Some rules created by this kit remain visible after Remove: $($ownedLeft.Name -join ', '). Run Status and retry Remove locally."
        }
        # Rules left in the group, or with these names, that this script did not create exactly as
        # listed (for example a description edited in wf.msc). They are left alone and reported.
        $remaining = @(@($persisted) + @($active) | ForEach-Object { [string]$_.Name } | Sort-Object -Unique)
        $result = [ordered]@{
            Status         = if ($remaining.Count) { 'removed-other-rules-remain' } else { 'removed' }
            Action         = 'Remove'
            Group          = $Group
            RemovedCount   = $removed.Count
            RemovedNames   = $removed
            RemainingRules = $remaining
        }
        if ($remaining.Count) {
            $result.NextStep = 'Inspect the remaining rules and their policy sources with Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore. They may still block DNS.'
            $exitCode = 2
        }
        Write-GuardLog $result.Status @{ RemovedCount = $removed.Count; RemainingCount = $remaining.Count }
        $result.Watcher = $watcherResult
        $result.KeptFiles = Get-KeptFiles
        $result.LogPath = $logPath
        [pscustomobject]$result | ConvertTo-Json -Depth 4
    } elseif ($Action -eq 'Suspend') {
        $persisted = @(Get-PolicySet 'PersistentStore')
        $ownedPersisted = @($persisted | Where-Object { Test-OwnedRule $_ })
        $suspended = @()
        foreach ($rule in $ownedPersisted) {
            if ([string]$rule.Enabled -eq 'True') {
                Disable-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -ErrorAction Stop | Out-Null
                $suspended += $rule.Name
            }
        }
        $persistedAfter = @(Get-PolicySet 'PersistentStore')
        $activeAfter = @(Get-PolicySet 'ActiveStore')
        $stillEnabledOwned = @(
            $persistedAfter | Where-Object { (Test-OwnedRule $_) -and [string]$_.Enabled -eq 'True' }
            $activeAfter | Where-Object { (Test-OwnedRule $_ -Effective) -and [string]$_.Enabled -eq 'True' }
        )
        if ($stillEnabledOwned.Count) {
            throw "Some managed LAN DNS Guard rules remain enabled after Suspend: $($stillEnabledOwned.Name -join ', '). Inspect Status and retry locally."
        }
        $ownedAfter = @($persistedAfter | Where-Object { Test-OwnedRule $_ })
        $guardState = (Get-GuardProtection $ownedAfter $KnownNames).State
        $remainingEnabled = @(
            @(
                $persistedAfter | Where-Object { -not (Test-OwnedRule $_) -and [string]$_.Enabled -eq 'True' }
                $activeAfter | Where-Object { -not (Test-OwnedRule $_ -Effective) -and [string]$_.Enabled -eq 'True' }
            ) | ForEach-Object { [string]$_.Name } | Sort-Object -Unique
        )
        if ($remainingEnabled.Count) {
            Write-GuardLog 'suspended-other-rules-remain' @{ SuspendedCount = $suspended.Count; RemainingEnabledCount = $remainingEnabled.Count }
            Write-Result 'suspended-other-rules-remain' ([ordered]@{
                GuardState            = $guardState
                SuspendedCount        = $suspended.Count
                SuspendedNames        = $suspended
                RemainingEnabledRules = $remainingEnabled
                NextStep              = 'Inspect the remaining enabled rules and their policy sources with Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore. They may still block DNS.'
                LogPath               = $logPath
            })
            $exitCode = 2
        } elseif ($ownedAfter.Count -eq 0) {
            Write-GuardLog 'suspend-not-installed' @{}
            Write-Result 'not-installed' ([ordered]@{
                GuardState     = 'not-installed'
                SuspendedCount = 0
                SuspendedNames = @()
                LogPath        = $logPath
            })
        } else {
            $statusName = if ($suspended.Count) { 'suspended' } else { 'already-suspended' }
            Write-GuardLog $statusName @{ SuspendedCount = $suspended.Count; OwnedCount = $ownedAfter.Count }
            Write-Result $statusName ([ordered]@{
                GuardState     = $guardState
                SuspendedCount = $suspended.Count
                SuspendedNames = $suspended
                OwnedCount     = $ownedAfter.Count
                LogPath        = $logPath
            })
        }
    } elseif ($Action -eq 'Resume') {
        $persisted = @(Get-PolicySet 'PersistentStore')
        $active = @(Get-PolicySet 'ActiveStore')
        $foreign = @(Get-ForeignNames $persisted $active)
        if ($foreign.Count) {
            throw "Cannot Resume: these firewall rules share this rule group or these rule names but were not created by this script: $($foreign -join ', '). Inspect them before resuming."
        }
        $ownedPersisted = @($persisted | Where-Object { Test-OwnedRule $_ })
        if ($ownedPersisted.Count -eq 0) {
            Write-GuardLog 'not-installed' @{}
            Write-Result 'not-installed' ([ordered]@{
                GuardState = 'not-installed'
                Armed      = $false
                LogPath    = $logPath
            })
            $exitCode = 2
        } elseif ($ownedPersisted.Count -ne $KnownNames.Count) {
            throw 'LAN DNS Guard installation is incomplete. Run -Action Remove and reinstall.'
        } elseif ($RequireActiveTunnel -and -not (Test-ActiveTunnelRoutePresent)) {
            Write-GuardLog 'resume-deferred-no-tunnel' @{ OwnedCount = $ownedPersisted.Count }
            Write-Result 'deferred-no-tunnel' ([ordered]@{
                GuardState = (Get-GuardProtection $ownedPersisted $KnownNames).State
                Armed      = $false
                LogPath    = $logPath
            })
            $exitCode = 2
        } else {
            $toEnable = @($ownedPersisted | Where-Object { [string]$_.Enabled -ne 'True' } | ForEach-Object { $_.Name })
            if ($toEnable.Count) {
                Enable-NetFirewallRule -PolicyStore PersistentStore -Name $toEnable -ErrorAction Stop | Out-Null
            }
            $persistedAfter = @(Get-PolicySet 'PersistentStore')
            $activeAfter = @(Get-PolicySet 'ActiveStore')
            $ownedPersistedAfter = @($persistedAfter | Where-Object { Test-OwnedRule $_ })
            $ownedActiveAfter = @($activeAfter | Where-Object { Test-OwnedRule $_ -Effective })
            if ($ownedPersistedAfter.Count -ne $KnownNames.Count -or $ownedActiveAfter.Count -ne $KnownNames.Count) {
                throw 'Verification after resuming the rules failed.'
            }
            foreach ($rule in $ownedPersistedAfter) {
                if ([string]$rule.Enabled -ne 'True') {
                    throw 'Verification after resuming the rules failed.'
                }
            }
            foreach ($rule in $ownedActiveAfter) {
                if ([string]$rule.Enabled -ne 'True' -or -not (Test-RuleInForce $rule)) {
                    throw 'Verification after resuming the rules failed.'
                }
            }
            $statusName = if ($toEnable.Count) { 'resumed' } else { 'already-armed' }
            $protection = Get-GuardProtection $ownedPersistedAfter $KnownNames
            Write-GuardLog $statusName @{ ResumedCount = $toEnable.Count; OwnedCount = $ownedPersistedAfter.Count; GuardState = $protection.State }
            Write-Result $statusName ([ordered]@{
                GuardState             = $protection.State
                ProtectionText         = $protection.Text
                Scope                  = $ScopeText
                UncoveredAdapters      = @($protection.UncoveredAdapters)
                ResumedNames           = $toEnable
                Armed                  = ($protection.State -eq 'armed')
                Verified               = $true
                EffectiveBlockVerified = $false
                LogPath                = $logPath
            })
            if ($protection.State -ne 'armed') { $exitCode = 2 }
        }
    } elseif ($alreadyInstalled) {
        $protection = Get-GuardProtection $persisted $KnownNames
        Write-GuardLog 'already-installed' @{ InterfaceCount = @($plan.InterfaceAliases).Count; RuleCount = @($plan.Rules).Count }
        Write-Result 'already-installed' ([ordered]@{
            GuardState     = $protection.State
            ProtectionText = $protection.Text
            Scope          = $ScopeText
            UncoveredAdapters = @($protection.UncoveredAdapters)
            InterfaceCount = @($plan.InterfaceAliases).Count
            RuleCount      = @($plan.Rules).Count
            LogPath        = $logPath
            Verified       = $true
            EffectiveBlockVerified = $false
        })
    } elseif ($alreadyInstalledSuspended) {
        Write-GuardLog 'already-installed-suspended' @{ InterfaceCount = @($plan.InterfaceAliases).Count; RuleCount = @($plan.Rules).Count }
        Write-Result 'already-installed-suspended' ([ordered]@{
            GuardState     = 'suspended'
            InterfaceCount = @($plan.InterfaceAliases).Count
            RuleCount      = @($plan.Rules).Count
            LogPath        = $logPath
            Verified       = $true
            EffectiveBlockVerified = $false
        })
    } else {
        $backupPath = Join-Path $safeLogDir "CPPEK-LanDnsGuard-before-$stamp.wfw"
        $backupHash = Export-GuardBackup $backupPath $operatorSid
        Write-GuardLog 'backup' @{ BackupSha256 = $backupHash }

        # Stage all four rules disabled, check them, then enable them together (unless deferred).
        foreach ($entry in $plan.Rules) {
            $creating = $entry.Name
            New-NetFirewallRule -PolicyStore PersistentStore `
                -Name $entry.Name `
                -DisplayName $entry.Name `
                -Group $Group `
                -Description $Owner `
                -Direction Outbound `
                -Action Block `
                -Enabled False `
                -Profile Any `
                -InterfaceAlias $plan.InterfaceAliases `
                -Protocol $entry.Protocol `
                -RemotePort $entry.RemotePorts `
                -RemoteAddress $entry.RemoteAddresses `
                -ErrorAction Stop | Out-Null
            $created += $entry.Name
            $creating = $null
        }
        if (-not (Test-RulesMatch @(Get-PolicySet 'PersistentStore') $plan $false)) {
            throw 'The staged firewall rules differ from the plan.'
        }
        Write-GuardLog 'staged' @{ RuleNames = $created; Enabled = $false }
        if ($deferEnable) {
            $deferredReason = if ($StartSuspended.IsPresent) { 'start-suspended' } else { 'no-active-tunnel' }
            Write-GuardLog 'installed-suspended' @{
                InterfaceCount = @($plan.InterfaceAliases).Count
                RuleCount      = @($plan.Rules).Count
                BackupSha256   = $backupHash
                DeferredReason = $deferredReason
            }
            Write-Result 'installed-suspended' ([ordered]@{
                GuardState             = 'suspended'
                DeferredReason         = $deferredReason
                InterfaceCount         = @($plan.InterfaceAliases).Count
                RuleCount              = @($plan.Rules).Count
                BackupPath             = $backupPath
                BackupSha256           = $backupHash
                LogPath                = $logPath
                Verified               = $true
                EffectiveBlockVerified = $false
            })
        } else {
            Enable-NetFirewallRule -PolicyStore PersistentStore -Name $created -ErrorAction Stop | Out-Null

            $prereq = Get-GuardPrerequisites -Plan $plan
            if (-not $prereq.AllActivePhysicalCovered -and -not $AllowUncoveredPhysicalAdapters) {
                throw 'An active physical adapter is no longer covered.'
            }
            $persisted = @(Get-PolicySet 'PersistentStore')
            $active = @(Get-PolicySet 'ActiveStore')
            if (-not (Test-RulesMatch $persisted $plan $true) -or -not (Test-RulesMatch $active $plan $true -Effective)) {
                throw 'Verification after enabling the rules failed.'
            }
            $protection = Get-GuardProtection $persisted $KnownNames
            Write-GuardLog 'installed' @{
                InterfaceCount = @($plan.InterfaceAliases).Count
                RuleCount      = @($plan.Rules).Count
                BackupSha256   = $backupHash
            }
            Write-Result 'installed' ([ordered]@{
                GuardState     = $protection.State
                ProtectionText = $protection.Text
                Scope          = $ScopeText
                UncoveredAdapters = @($protection.UncoveredAdapters)
                InterfaceCount = @($plan.InterfaceAliases).Count
                RuleCount      = @($plan.Rules).Count
                BackupPath     = $backupPath
                BackupSha256   = $backupHash
                LogPath        = $logPath
                Verified       = $true
                EffectiveBlockVerified = $false
            })
        }
    }
} catch {
    $original = $_
    $rollback = $null
    if ($created.Count) {
        # Take away what this attempt added before reporting the error.
        try {
            [void](Remove-OwnedRules -Names $created)
            $left = @(
                Get-PolicySet 'PersistentStore' | Where-Object { $_.Name -cin $created -and (Test-OwnedRule $_) }
                Get-PolicySet 'ActiveStore' | Where-Object { $_.Name -cin $created -and (Test-OwnedRule $_ -Effective) }
            )
            if ($left.Count) { throw 'Some rules created by this attempt remain visible.' }
            $rollback = 'completed'
        } catch {
            $rollback = 'incomplete-run-Remove-locally'
        }
    }
    try {
        Write-GuardLog 'failed' @{ Rollback = $rollback; UnconfirmedRuleName = $creating; ErrorType = $original.Exception.GetType().Name }
    } catch {
        # Report the log path and rollback finding even if the log disk failed.
    }
    $logText = if ($logPath) { $logPath } else { 'none' }
    $uncertain = ''
    if ($null -ne $creating) {
        # A failed New call may have created a rule, or another writer may have taken the name.
        # Ownership cannot be attributed to this attempt by its static description alone.
        $uncertain = " Creation of '$creating' was not confirmed. That name was left alone. Inspect Status."
    }
    if ($null -ne $rollback) {
        throw "$($original.Exception.Message) Rollback of the rules added by this attempt: $rollback (Install only adds rules when none exist, so no earlier rules were removed).$uncertain Log: $logText"
    }
    throw "$($original.Exception.Message)$uncertain Log: $logText"
} finally {
    if ($ownsMutex) { $mutex.ReleaseMutex() }
    if ($null -ne $mutex) { $mutex.Dispose() }
    if ($null -ne $logWriter) { Close-GuardLog $logWriter } else { Close-GuardLog $fileStream }
}
exit $exitCode

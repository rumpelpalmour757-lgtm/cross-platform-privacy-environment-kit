#requires -Version 5.1
<#
.SYNOPSIS
Summarizes effective Windows Firewall policy without changing it.

.DESCRIPTION
Returns JSON. Uses local queries only and omits network names, addresses,
rule names, application paths, and logs. Observed settings and rule counts
alone cannot prove that traffic is blocked when a tunnel goes down.

.EXAMPLE
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Inspect-WindowsFirewall.ps1
#>

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
    throw 'Run this inventory on the target Windows computer.'
}

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = $utf8NoBom
try {
    [Console]::OutputEncoding = $utf8NoBom
} catch {
    # Ignore if stdout is not attached to a console handle.
}

$warnings = New-Object 'System.Collections.Generic.List[string]'
$tunnelPattern = '(?i)^meta(?:[-_]tun)?[0-9]*$|(?:^|[\s_.-])(?:(?<!meta[-_])u?tun|wintun|tap|ppp|wg|ipsec|wireguard|tailscale|sing[-_]?box|mihomo|clash|xray|v2rayn)[0-9]*(?:$|[\s_.-])'

function Invoke-LocalFirewallProbe {
    param([string]$Label, [scriptblock]$Body, [switch]$AsCollection)

    try {
        & $Body
    } catch {
        $message = "$Label unavailable"
        if (-not $warnings.Contains($message)) {
            $warnings.Add($message)
        }
        # In Windows PowerShell 5.1 a command with no output can serialize as {}.
        # Return an explicit null for failed scalar probes, but no row for lists.
        if (-not $AsCollection) { return $null }
    }
}

$profiles = @(Invoke-LocalFirewallProbe -AsCollection 'ActiveStore firewall profiles' {
    Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop |
        Sort-Object -Property Name |
        ForEach-Object {
            [pscustomobject]@{
                Profile               = [string]$_.Name
                Enabled               = [string]$_.Enabled
                DefaultInboundAction  = [string]$_.DefaultInboundAction
                DefaultOutboundAction = [string]$_.DefaultOutboundAction
                AllowLocalRules       = [string]$_.AllowLocalFirewallRules
                LogBlocked            = [string]$_.LogBlocked
            }
        }
})

$services = @(
    foreach ($serviceName in @('BFE', 'MpsSvc')) {
        $service = Invoke-LocalFirewallProbe "Service $serviceName" {
            Get-Service -Name $serviceName -ErrorAction Stop
        }
        [pscustomobject]@{
            Service = $serviceName
            Status  = if ($null -eq $service) { 'Unavailable' } else { [string]$service.Status }
        }
    }
)

$networkCategories = @(Invoke-LocalFirewallProbe -AsCollection 'Network connection categories' {
    try {
        Get-NetConnectionProfile -ErrorAction Stop |
            Group-Object -Property NetworkCategory -NoElement |
            Sort-Object -Property Name |
            ForEach-Object {
                [pscustomobject]@{ Category = $_.Name; Connections = $_.Count }
            }
    } catch {
        if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound -or
            $_.FullyQualifiedErrorId -notin @('CmdletizationQuery_NotFound,Get-NetConnectionProfile')) {
            throw
        }
    }
})

function Add-AllowProgramCheck {
    param($Rule, $Checks)

    try {
        $filters = @($Rule | Get-NetFirewallApplicationFilter -ErrorAction Stop -WarningAction SilentlyContinue)
        $incomplete = $filters.Count -eq 0
        $files = foreach ($filter in $filters) {
            $program = $filter.PSObject.Properties['Program']
            if ($null -eq $program -or $program.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($program.Value)) {
                $incomplete = $true
                continue
            }
            $path = $program.Value.Trim() -replace '^"([^"]+)"$', '$1'
            ($path -split '[\\/]')[-1]
        }
        # Count rules, not filter objects. Never resolve a path or return it to the caller.
        if ($files -contains 'Claude.exe') { $Checks.ClaudeExe += 1 }
        if ($files -contains 'cowork-svc.exe') { $Checks.CoworkSvcExe += 1 }
        if ($incomplete) { $Checks.Unavailable += 1 }
    } catch {
        $Checks.Unavailable += 1
    }
}

function Get-EnabledOutboundRuleSummary {
    $counts = [ordered]@{ Allow = 0; Block = 0; Other = 0 }
    $allowBreakdown = [ordered]@{ BuiltInOrMicrosoft = 0; OtherThirdPartyOrCustom = 0 }
    $port53BlockCount = 0
    $msixClaudeAllowCount = 0
    $msixClaudeAllCapabilitiesAllowCount = 0
    $programChecks = [pscustomobject]@{ ClaudeExe = 0; CoworkSvcExe = 0; Unavailable = 0 }
    try {
        Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Enabled True -ErrorAction Stop |
            Where-Object { [string]$_.Direction -eq 'Outbound' -and [string]$_.Enabled -eq 'True' } |
            ForEach-Object {
                $rule = $_
                switch ([string]$rule.Action) {
                    'Allow' {
                        $counts.Allow += 1
                        $nameText = "$($rule.Name) $($rule.DisplayName) $($rule.Group)"
                        if ($nameText -match '(?i)(?:Microsoft\.|Windows|@\{Microsoft\.|@FirewallAPI\.dll|Core Networking|mDNS|Cortana|Edge|Office|OneDrive|Defender)') {
                            $allowBreakdown.BuiltInOrMicrosoft += 1
                        } else {
                            $allowBreakdown.OtherThirdPartyOrCustom += 1
                        }
                        $isThirdPartyCageRule = ($nameText -match '(?i)\bClaude[-_ ]?Cage\b')
                        $isClaudeOrCoworkRule = (-not $isThirdPartyCageRule) -and (
                            $nameText -match '(?i)(?:^|[\s._\\/\-])(?:AnthropicPBC\.Claude(?:_|$|[\s.\-])|Claude(?:$|[\s._\-])|Cowork(?:$|[\s._\-]|VMService))'
                        )
                        if ($isClaudeOrCoworkRule) {
                            $msixClaudeAllowCount += 1
                            if ([string]$rule.Name -match '(?i)(?:^|\.)Claude_.*-Out-Allow-AllCapabilities$' -or
                                $nameText -match '(?i)\bAllCapabilities\b') {
                                $msixClaudeAllCapabilitiesAllowCount += 1
                            }
                        }
                        Add-AllowProgramCheck $rule $programChecks
                    }
                    'Block' {
                        $counts.Block += 1
                        try {
                            $portFilter = $rule | Get-NetFirewallPortFilter -ErrorAction Stop
                            if (@($portFilter.RemotePort) -contains '53') {
                                $port53BlockCount += 1
                            }
                        } catch {
                            # Ignore port filter lookup failures on individual rules.
                        }
                    }
                    default { $counts.Other += 1 }
                }
            }
    } catch {
        if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound -or
            $_.FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound*,Get-NetFirewallRule') {
            throw
        }
    }
    [pscustomobject]@{
        Counts                              = [pscustomobject]$counts
        AllowBreakdown                      = [pscustomobject]$allowBreakdown
        Port53OutboundBlockCount            = $port53BlockCount
        MsixClaudeAllowCount                = $msixClaudeAllowCount
        MsixClaudeAllCapabilitiesAllowCount = $msixClaudeAllCapabilitiesAllowCount
        ProgramChecks                       = $programChecks
    }
}

$outboundRules = Invoke-LocalFirewallProbe 'ActiveStore outbound rules' { Get-EnabledOutboundRuleSummary }
if ($null -ne $outboundRules) {
    if ($outboundRules.MsixClaudeAllowCount -gt 0 -or $outboundRules.ProgramChecks.ClaudeExe -gt 0 -or
        $outboundRules.ProgramChecks.CoworkSvcExe -gt 0) {
        $warnings.Add('Review enabled outbound Allow rules matching Claude/Cowork by name or executable. Check their conditions and any explicit Block rules locally.')
    }
    if ($outboundRules.MsixClaudeAllCapabilitiesAllowCount -gt 0) {
        $warnings.Add('Detected enabled outbound Allow AllCapabilities rule(s) for Claude MSIX (broad AppContainer outbound allowance across programs/protocols). Review explicit Block rules and Kill Switch precedence locally.')
    }
    if ($outboundRules.ProgramChecks.Unavailable -gt 0) {
        $warnings.Add('Some outbound Allow application filters could not be read. Program counts are lower bounds.')
    }
}

$activeTunnelCount = Invoke-LocalFirewallProbe 'Active tunnel adapters' {
    @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object {
        $descProp = $_.PSObject.Properties['InterfaceDescription']
        $desc = if ($null -ne $descProp) { [string]$descProp.Value } else { '' }
        $_.HardwareInterface -eq $false -and [string]$_.Status -eq 'Up' -and
        ([string]$_.Name -match $tunnelPattern -or $desc -match $tunnelPattern)
    }).Count
}

$managedGuardRules = Invoke-LocalFirewallProbe 'PersistentStore managed guard rules' {
    $lanEnabled = 0
    $lanDisabled = 0
    $ksEnabled = 0
    $ksDisabled = 0
    try {
        Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop |
            Where-Object { $_.Group -in @('CPPEK-LanDnsGuard-v1', 'CPPEK-KillSwitch-v1') } |
            ForEach-Object {
                $isOn = ([string]$_.Enabled -eq 'True')
                if ($_.Group -eq 'CPPEK-LanDnsGuard-v1') {
                    if ($isOn) { $lanEnabled += 1 } else { $lanDisabled += 1 }
                } else {
                    if ($isOn) { $ksEnabled += 1 } else { $ksDisabled += 1 }
                }
            }
    } catch {
        if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound -or
            $_.FullyQualifiedErrorId -notin @('CmdletizationQuery_NotFound,Get-NetFirewallRule')) {
            throw
        }
    }
    [pscustomobject]@{
        LanDnsGuardEnabled  = $lanEnabled
        LanDnsGuardDisabled = $lanDisabled
        KillSwitchEnabled   = $ksEnabled
        KillSwitchDisabled  = $ksDisabled
    }
}

$ncsiState = Invoke-LocalFirewallProbe 'NCSI active probing configuration' {
    $enableActiveProbing = $null
    $policyNoActiveProbe = $null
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
    $likelyEnabled = -not (($null -ne $enableActiveProbing -and $enableActiveProbing -eq 0) -or ($null -ne $policyNoActiveProbe -and $policyNoActiveProbe -eq 1))
    [pscustomobject]@{
        Status                              = 'observed'
        EnableActiveProbing                 = $enableActiveProbing
        PolicyNoActiveProbe                 = $policyNoActiveProbe
        CaptivePortalDetectionLikelyEnabled = $likelyEnabled
    }
}

$wlan4003 = & {
    $since = [datetime]::UtcNow.AddHours(-24)
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-WLAN-AutoConfig/Operational'; Id = 4003; StartTime = $since } -MaxEvents 201 -ErrorAction Stop)
        [pscustomobject]@{
            Status        = 'observed'
            LookbackHours = 24
            Last24hCount  = $events.Count
            Truncated     = ($events.Count -gt 200)
        }
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
            [pscustomobject]@{
                Status        = 'observed'
                LookbackHours = 24
                Last24hCount  = 0
                Truncated     = $false
            }
        } else {
            [pscustomobject]@{
                Status        = 'unavailable'
                LookbackHours = 24
                Last24hCount  = $null
                Truncated     = $null
            }
        }
    }
}

if ($null -ne $outboundRules -and $outboundRules.Port53OutboundBlockCount -gt 0 -and $null -ne $activeTunnelCount -and $activeTunnelCount -eq 0) {
    $warnings.Add('Detected active outbound port-53 block rules without any Up tunnel adapter; physical-NIC DNS queries (including captive-portal login) may be locked out. Use Manage-WindowsLanDnsGuard.ps1 -Action Suspend or Watch-WindowsTunnelGuard.ps1.')
}
if ($null -ne $ncsiState -and $ncsiState.CaptivePortalDetectionLikelyEnabled -eq $false) {
    $warnings.Add('Windows NCSI active probing is disabled (EnableActiveProbing=0 or policy NoActiveProbe=1); captive-portal detection on public Wi-Fi may fail. Prefer Watch-WindowsTunnelGuard.ps1 grace periods over disabling NCSI.')
}
if ($null -ne $wlan4003 -and $wlan4003.Status -eq 'observed' -and $wlan4003.Last24hCount -gt 0) {
    $warnings.Add("Observed $($wlan4003.Last24hCount) WLAN AutoConfig Event 4003 driver reset(s) in the last 24h; static physical-NIC DNS/firewall blocks during Wi-Fi switch or wake can trigger resets. Consider Watch-WindowsTunnelGuard.ps1.")
}

[pscustomobject]@{
    ObservedAtUtc                   = [datetime]::UtcNow.ToString('o')
    ActiveStoreProfiles             = $profiles
    FirewallServices                = $services
    CurrentNetworkCategories        = $networkCategories
    EnabledOutboundRuleCounts       = if ($null -ne $outboundRules) { $outboundRules.Counts } else { $null }
    EnabledOutboundAllowBreakdown   = if ($null -ne $outboundRules) { $outboundRules.AllowBreakdown } else { $null }
    LanDnsPort53OutboundBlockCount        = if ($null -ne $outboundRules) { $outboundRules.Port53OutboundBlockCount } else { $null }
    MsixClaudeOutboundAllowCount          = if ($null -ne $outboundRules) { $outboundRules.MsixClaudeAllowCount } else { $null }
    MsixClaudeAllCapabilitiesAllowCount   = if ($null -ne $outboundRules) { $outboundRules.MsixClaudeAllCapabilitiesAllowCount } else { $null }
    OutboundAllowProgramChecks            = if ($null -ne $outboundRules) { $outboundRules.ProgramChecks } else { $null }
    ActiveTunnelAdapterCount        = $activeTunnelCount
    ManagedGuardRules               = $managedGuardRules
    NcsiActiveProbing               = $ncsiState
    WlanAutoConfig4003              = $wlan4003
    Warnings                        = @($warnings.ToArray())
    EvidenceLimits                  = @(
        'Counts cover enabled outbound rules in ActiveStore across all profiles. Individual rules can have additional conditions.'
        'An unset or NotConfigured action is not a verified allow or block result.'
        'Allow breakdown classifies rules heuristically by name/group without exposing paths or rule names; review third-party allow rules locally.'
        'MsixClaudeOutboundAllowCount uses names and groups only while excluding third-party ClaudeCage rules. MsixClaudeAllCapabilitiesAllowCount counts broad AllCapabilities AppContainer outbound Allow rules matching Claude MSIX. OutboundAllowProgramChecks counts enabled outbound Allow rules with an exact Claude.exe or cowork-svc.exe filename, at most once per program per rule.'
        'Unavailable counts rules with incomplete application filters. Neither names nor executable matches establish MSIX origin or actual traffic.'
        'This inventory sends no traffic and cannot verify whether tunnel failure blocks subsequent connections.'
    )
} | ConvertTo-Json -Depth 5

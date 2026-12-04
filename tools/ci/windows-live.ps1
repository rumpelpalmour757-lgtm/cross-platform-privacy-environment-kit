#Requires -Version 5.1
<#
.SYNOPSIS
Run the Windows kill switch, the LAN DNS guard and the tunnel watcher against the real firewall
of a throwaway GitHub-hosted Windows runner, and record what happened.
.DESCRIPTION
Used only by .github/workflows/windows-live.yml. Do not run it on a computer you care about: it
installs the kill switch with a public test address as "upstream", which cuts the network.

Each kit script runs the documented way, as a child process:
    <host> -NoProfile -ExecutionPolicy Bypass -File <script> <arguments>
where <host> is Windows PowerShell 5.1 (powershell.exe) or PowerShell 7 (pwsh.exe).

The runner has no tunnel adapter and no Wi-Fi, so "tunnel absent" is the only tunnel state seen
here. While the kill switch is armed the runner cannot reach GitHub either; every armed stretch is
kept short, a separate watchdog process deletes the rules if this script hangs, and the finally
block always runs Remove plus a direct delete by rule group.

This file is ASCII only: Windows PowerShell 5.1 reads a script without a byte order mark in the
ANSI code page.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('powershell', 'pwsh')]
    [string]$HostName
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$KillSwitchGroup = 'CPPEK-KillSwitch-v1'
$LanDnsGroup = 'CPPEK-LanDnsGuard-v1'
$KitScripts = @(
    'Manage-WindowsKillSwitch.ps1', 'Manage-WindowsLanDnsGuard.ps1', 'Watch-WindowsTunnelGuard.ps1',
    'Get-WindowsKillSwitchEvidence.ps1', 'Test-ProxyState.ps1', 'Inspect-WindowsFirewall.ps1'
)
$AuditSubcategory = '{0CCE9226-69AE-11D9-BED3-505054503030}'

$script:Results = New-Object 'System.Collections.Generic.List[object]'
$script:Notes = New-Object 'System.Collections.Generic.List[string]'
$script:ArmedStretches = New-Object 'System.Collections.Generic.List[double]'
$script:ArmedSince = $null
$script:Watchdog = $null
$script:Facts = [ordered]@{}

function Write-Section {
    param([string]$Title)
    Write-Host ''
    Write-Host "=============== $Title ==============="
}

function Add-Check {
    # Outcome: pass, fail, or env (the runner cannot show this; it is reported, never counted as a pass).
    param([string]$Name, [bool]$Passed, [string]$Detail = '', [switch]$EnvironmentLimit)
    $outcome = if ($Passed) { 'pass' } elseif ($EnvironmentLimit) { 'env' } else { 'fail' }
    $script:Results.Add([pscustomobject]@{ Name = $Name; Outcome = $outcome; Detail = $Detail })
    Write-Host ("[{0}] {1}{2}" -f $outcome.ToUpperInvariant(), $Name, $(if ($Detail) { " -- $Detail" } else { '' }))
}

function Add-Note {
    param([string]$Text)
    $script:Notes.Add($Text)
    Write-Host "[NOT VERIFIED] $Text"
}

function Invoke-Kit {
    # Run one kit script as a child process and capture exit code, stdout and stderr.
    param(
        [string]$Script,
        [string[]]$Arguments = @(),
        [string]$Directory = $script:KitDir,
        [int]$TimeoutSeconds = 150,
        [switch]$Quiet
    )
    $all = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $Directory $Script)) + $Arguments
    $quoted = @($all | ForEach-Object {
        if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
    })
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $script:HostExe
    $info.Arguments = $quoted -join ' '
    $info.WorkingDirectory = $Directory
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = [Text.UTF8Encoding]::new($false)
    $info.StandardErrorEncoding = [Text.UTF8Encoding]::new($false)
    $started = [DateTime]::UtcNow
    $process = [Diagnostics.Process]::Start($info)
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $timedOut = $false
    if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
        $timedOut = $true
        try { $process.Kill() } catch {}
    }
    $process.WaitForExit()
    $stdout = $stdoutTask.Result
    $stderr = $stderrTask.Result
    $exitCode = if ($timedOut) { -999 } else { $process.ExitCode }
    $process.Dispose()
    $seconds = [Math]::Round(([DateTime]::UtcNow - $started).TotalSeconds, 1)
    $json = $null
    $text = $stdout.Trim()
    if ($text.StartsWith('{') -or $text.StartsWith('[')) {
        try { $json = $text | ConvertFrom-Json } catch { $json = $null }
    }
    Write-Host ''
    Write-Host ("--- {0} {1}  (folder: {2})" -f $Script, ($Arguments -join ' '), $Directory)
    Write-Host ("    exit code {0}, {1} s{2}" -f $exitCode, $seconds, $(if ($timedOut) { ', TIMED OUT' } else { '' }))
    if (-not $Quiet) {
        if ($text) { Write-Host '    stdout:'; Write-Host $text }
    }
    if ($stderr.Trim()) { Write-Host '    stderr:'; Write-Host $stderr.Trim() }
    [pscustomobject]@{ ExitCode = $exitCode; StdOut = $stdout; StdErr = $stderr; Json = $json; Seconds = $seconds }
}

function Get-JsonValue {
    # Read a nested property without tripping strict mode when the JSON is missing or different.
    param($Object, [string[]]$Path)
    $current = $Object
    foreach ($name in $Path) {
        if ($null -eq $current) { return $null }
        $property = $current.PSObject.Properties[$name]
        if ($null -eq $property) { return $null }
        $current = $property.Value
    }
    $current
}

function Test-Tcp {
    param([string]$Address, [int]$Port, [int]$TimeoutMs = 4000)
    $client = New-Object Net.Sockets.TcpClient ([Net.Sockets.AddressFamily]::InterNetwork)
    try {
        $task = $client.ConnectAsync([Net.IPAddress]::Parse($Address), $Port)
        if (-not $task.Wait($TimeoutMs)) { return 'timeout' }
        if ($client.Connected) { return 'connected' }
        return 'not-connected'
    } catch {
        $inner = $_.Exception
        while ($null -ne $inner.InnerException) { $inner = $inner.InnerException }
        if ($inner -is [Net.Sockets.SocketException]) { return "socket-error:$($inner.SocketErrorCode)" }
        return "error:$($inner.GetType().Name)"
    } finally {
        $client.Close()
    }
}

function Test-TcpUntil {
    # After the rules are switched off, give the stack a few seconds before calling it a failure.
    param([string]$Address, [int]$Port, [int]$Seconds = 20)
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    do {
        $result = Test-Tcp $Address $Port
        if ($result -eq 'connected') { return $result }
        Start-Sleep -Milliseconds 700
    } while ([DateTime]::UtcNow -lt $deadline)
    $result
}

function Get-GroupRules {
    # Read the rules back with the system cmdlets, independent of the kit's own Status.
    param([string]$Group, [string]$Store = 'PersistentStore')
    @(Get-NetFirewallRule -PolicyStore $Store -ErrorAction Stop | Where-Object {
        $_.Group -eq $Group -or $_.Name -like "$Group-*"
    })
}

function Write-ActiveRuleStatus {
    # How the firewall itself reports the group's rules in the effective (active) policy.
    param([string]$Group)
    Write-Host "Effective policy (ActiveStore, traced) for ${Group}:"
    $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore -ErrorAction Stop | Where-Object { $_.Group -eq $Group -or $_.Name -like "$Group-*" } | Sort-Object Name)
    foreach ($rule in $rules) {
        $raw = $rule.PSObject.Properties['EnforcementStatus'].Value
        $rawType = if ($null -ne $raw) { $raw.GetType().FullName } else { 'null' }
        Write-Host ("  {0}: enabled={1} EnforcementStatus=[{2}] ({3}) PrimaryStatus={4} Status={5} PolicyStoreSourceType={6} PolicyStoreSource={7}" -f $rule.Name, $rule.Enabled, (@($raw) -join ', '), $rawType, $rule.PrimaryStatus, $rule.Status, $rule.PolicyStoreSourceType, $rule.PolicyStoreSource)
    }
    (@($rules | ForEach-Object { @($_.PSObject.Properties['EnforcementStatus'].Value) -join ' + ' } | Sort-Object -Unique) -join ' / ')
}

function Get-GroupState {
    param([string]$Group)
    $rules = @(Get-GroupRules $Group)
    $enabled = @($rules | Where-Object { [string]$_.Enabled -eq 'True' }).Count
    $state = if ($rules.Count -eq 0) { 'not-installed' } elseif ($enabled -eq $rules.Count) { 'armed' } elseif ($enabled -eq 0) { 'suspended' } else { 'partial' }
    [pscustomobject]@{ State = $state; Total = $rules.Count; Enabled = $enabled }
}

function Start-Watchdog {
    # A separate process that deletes every rule of the kit if this script hangs while the network is cut.
    param([int]$Seconds = 300)
    Stop-Watchdog
    $command = "Start-Sleep -Seconds $Seconds; Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { `$_.Group -like 'CPPEK-*' } | Remove-NetFirewallRule"
    $script:Watchdog = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -ArgumentList @('-NoProfile', '-Command', "`"$command`"") -WindowStyle Hidden -PassThru
}

function Stop-Watchdog {
    if ($null -eq $script:Watchdog) { return }
    $fired = $script:Watchdog.HasExited
    if (-not $fired) {
        try { Stop-Process -Id $script:Watchdog.Id -Force -ErrorAction Stop } catch {}
    }
    $script:Watchdog = $null
    if ($fired) { Add-Check 'Watchdog did not have to step in' $false 'the watchdog deleted the rules because an armed stretch took too long' }
}

function Enter-Armed {
    if ($null -eq $script:ArmedSince) { $script:ArmedSince = [DateTime]::UtcNow }
}

function Exit-Armed {
    if ($null -ne $script:ArmedSince) {
        $seconds = [Math]::Round(([DateTime]::UtcNow - $script:ArmedSince).TotalSeconds, 1)
        $script:ArmedStretches.Add($seconds)
        Write-Host "(the kill switch was armed for $seconds s; the runner could not reach GitHub meanwhile)"
        $script:ArmedSince = $null
    }
}

function Remove-EverythingDirectly {
    # Last resort, by rule group, without any kit script.
    foreach ($group in @($KillSwitchGroup, $LanDnsGroup)) {
        try {
            foreach ($rule in @(Get-GroupRules $group)) {
                Remove-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -ErrorAction Stop
            }
        } catch {
            Write-Host "WARNING: direct removal of $group failed: $($_.Exception.Message)"
        }
    }
}

function Write-Summary {
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $failed = @($script:Results | Where-Object { $_.Outcome -eq 'fail' }).Count
    $passed = @($script:Results | Where-Object { $_.Outcome -eq 'pass' }).Count
    $envLimited = @($script:Results | Where-Object { $_.Outcome -eq 'env' }).Count
    $lines.Add("## Live firewall run: $HostName")
    $lines.Add('')
    foreach ($key in $script:Facts.Keys) { $lines.Add("- **$key**: $($script:Facts[$key])") }
    $lines.Add("- **Armed stretches (s)**: $(@($script:ArmedStretches) -join ', ')")
    $lines.Add("- **Checks**: $passed passed, $failed failed, $envLimited not shown by this runner")
    $lines.Add('')
    $lines.Add('| Result | Check | Detail |')
    $lines.Add('| --- | --- | --- |')
    foreach ($item in $script:Results) {
        $detail = ([string]$item.Detail) -replace '\|', '/' -replace '[\r\n]+', ' '
        $lines.Add("| $($item.Outcome) | $($item.Name) | $detail |")
    }
    $lines.Add('')
    $lines.Add('### Not verified on this runner')
    $lines.Add('')
    foreach ($note in $script:Notes) { $lines.Add("- $note") }
    $lines.Add('')
    $text = $lines -join "`n"
    Write-Section 'SUMMARY'
    Write-Host $text
    if ($env:GITHUB_STEP_SUMMARY) {
        [IO.File]::AppendAllText($env:GITHUB_STEP_SUMMARY, $text + "`n", [Text.UTF8Encoding]::new($false))
    }
    $failed
}

# ---------------------------------------------------------------------------------------------
$script:HostExe = if ($HostName -eq 'powershell') {
    "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
} else {
    (Get-Command pwsh.exe -ErrorAction Stop).Source
}
$script:KitDir = Join-Path $env:ProgramFiles 'CPPEK-live'
$OpenDir = Join-Path $env:SystemDrive 'cppek-open-folder'
$LogDir = Join-Path $env:LOCALAPPDATA 'cppek-live-logs'
$PauseFile = Join-Path $LogDir 'pause-marker.json'
$RecordFile = Join-Path $LogDir 'CPPEK-TunnelGuard-KillSwitchSuspended.json'
$auditWasEnabled = $null
$profilesChanged = @()
$watchProcess = $null
$upstream = $null
$blocked = $null

try {
    Write-Section 'Environment'
    $os = Get-CimInstance Win32_OperatingSystem
    $ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
    $script:Facts['Windows'] = "$($os.Caption), version $($os.Version), build $($os.BuildNumber).$ubr"
    $script:Facts['Script host'] = "$HostName ($script:HostExe)"
    $hostVersion = & $script:HostExe -NoProfile -Command '$PSVersionTable.PSVersion.ToString()'
    $script:Facts['Script host version'] = [string]$hostVersion
    $script:Facts.GetEnumerator() | ForEach-Object { Write-Host "$($_.Key): $($_.Value)" }

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Add-Check 'The step runs elevated' $isAdmin

    Write-Host 'Adapters (all):'
    Get-NetAdapter -IncludeHidden | Sort-Object Name |
        Format-Table Name, InterfaceDescription, Status, HardwareInterface, Virtual, ifIndex -AutoSize | Out-String -Width 220 | Write-Host
    $physical = @(Get-NetAdapter -Physical -IncludeHidden)
    $physicalUp = @($physical | Where-Object { $_.Status -eq 'Up' })
    $script:Facts['Physical adapters (Get-NetAdapter -Physical)'] = "$($physical.Count) total, $($physicalUp.Count) up: $(@($physical | ForEach-Object { "$($_.Name) [$($_.InterfaceDescription)]" }) -join '; ')"
    Write-Host 'Default routes:'
    Get-NetRoute -PolicyStore ActiveStore | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0', '::/0') } |
        Format-Table DestinationPrefix, NextHop, InterfaceAlias, RouteMetric -AutoSize | Out-String -Width 220 | Write-Host
    Write-Host 'Firewall profiles (ActiveStore):'
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    $profiles | Format-Table Name, Enabled, DefaultOutboundAction, AllowLocalFirewallRules -AutoSize | Out-String | Write-Host
    $script:Facts['Firewall profiles as found'] = (@($profiles | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ', ')
    Write-Host 'DHCP:'
    $dhcpConfig = @(Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object { $_.DHCPEnabled -and $_.IPEnabled })
    $dhcpConfig | Format-Table Description, DHCPServer -AutoSize | Out-String | Write-Host
    $wifi = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.PhysicalMediaType -match '802\.11' -or $_.Name -match 'Wi-?Fi|WLAN' })
    $script:Facts['Wi-Fi adapters'] = $wifi.Count

    Add-Check 'The runner has a physical adapter that is up' ($physicalUp.Count -ge 1) "$($physicalUp.Count) up"

    # Which physical adapters does Windows Firewall accept in a rule? Ask it directly, one disabled
    # throwaway rule per adapter, and compare with the adapters that have no IP interface.
    Write-Host 'IP interfaces:'
    $ipInterfaces = @(Get-NetIPInterface)
    $ipInterfaces | Sort-Object InterfaceAlias, AddressFamily |
        Format-Table InterfaceAlias, ifIndex, AddressFamily, Dhcp, ConnectionState -AutoSize | Out-String -Width 220 | Write-Host
    $ipAliases = @($ipInterfaces | ForEach-Object { [string]$_.InterfaceAlias } | Sort-Object -Unique)
    $withoutIp = @($physicalUp | Where-Object { [string]$_.Name -notin $ipAliases } | ForEach-Object { [string]$_.Name })
    $rejected = @()
    $probeIndex = 0
    foreach ($adapter in $physical) {
        $probeIndex += 1
        $probeName = "CPPEK-live-probe-$probeIndex"
        try {
            New-NetFirewallRule -PolicyStore PersistentStore -Name $probeName -DisplayName $probeName -Enabled False `
                -Direction Outbound -Action Block -InterfaceAlias ([string]$adapter.Name) -RemoteAddress '192.0.2.1' -ErrorAction Stop | Out-Null
            Write-Host "Windows Firewall accepts a rule bound to '$($adapter.Name)'."
        } catch {
            $rejected += [string]$adapter.Name
            Write-Host "Windows Firewall rejects a rule bound to '$($adapter.Name)': $($_.Exception.Message)"
        } finally {
            Remove-NetFirewallRule -PolicyStore PersistentStore -Name $probeName -ErrorAction SilentlyContinue
        }
    }
    $script:Facts['Physical adapters that are up without an IP interface'] = "$($withoutIp.Count): $($withoutIp -join '; ')"
    $script:Facts['Physical adapters Windows Firewall refuses to bind a rule to'] = "$($rejected.Count): $($rejected -join '; ')"
    Add-Check 'Windows Firewall refuses exactly the physical adapters that are up without an IP interface' ((@($rejected | Sort-Object) -join '|') -eq (@($withoutIp | Sort-Object) -join '|')) "refused: $($rejected -join ', '); up without IP interface: $($withoutIp -join ', ')"
    $usablePhysical = @($physical | Where-Object { [string]$_.Name -notin $withoutIp })
    if ($physicalUp.Count -lt 1) { throw 'No physical adapter: nothing below can run on this runner.' }

    # A user's Windows has the firewall on in all three profiles; the kit requires that. If the
    # runner image has one switched off, switch it on for the run and put it back afterwards.
    foreach ($fwProfile in $profiles) {
        if ([string]$fwProfile.Enabled -ne 'True') {
            Set-NetFirewallProfile -Name $fwProfile.Name -Enabled True
            $profilesChanged += [string]$fwProfile.Name
        }
    }
    if ($profilesChanged.Count) {
        $script:Facts['Firewall profiles switched on for this run'] = ($profilesChanged -join ', ')
    }

    # Copy the kit to a folder only administrators can change, as the manual asks.
    foreach ($dir in @($script:KitDir, $OpenDir, $LogDir)) {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
        New-Item -ItemType Directory -Path $dir | Out-Null
    }
    foreach ($name in $KitScripts) {
        Copy-Item -LiteralPath (Join-Path $RepoRoot $name) -Destination $script:KitDir
        Copy-Item -LiteralPath (Join-Path $RepoRoot $name) -Destination $OpenDir
    }
    # The second copy sits in a folder every signed-in user may change (Authenticated Users: Modify).
    & icacls.exe $OpenDir /grant '*S-1-5-11:(OI)(CI)M' | Out-Null
    Write-Host "Kit folder: $script:KitDir"
    Write-Host "Folder other users can change: $OpenDir"
    Write-Host "Log folder: $LogDir"

    Write-Section 'Baseline connectivity (nothing installed)'
    foreach ($candidate in @('1.1.1.1', '1.0.0.1')) {
        if ((Test-Tcp $candidate 443) -eq 'connected' -and (Test-Tcp $candidate 80) -eq 'connected') { $upstream = $candidate; break }
    }
    foreach ($candidate in @('8.8.8.8', '9.9.9.9', '1.0.0.1', '208.67.222.222')) {
        if ($candidate -ne $upstream -and (Test-Tcp $candidate 443) -eq 'connected') { $blocked = $candidate; break }
    }
    Add-Check 'Baseline: two public test addresses answer on TCP 443 before anything is installed' ($null -ne $upstream -and $null -ne $blocked) "upstream stand-in $upstream, other address $blocked"
    if ($null -eq $upstream -or $null -eq $blocked) { throw 'No baseline connectivity: the blocking checks would prove nothing.' }
    $dnsBaseline = $false
    try { Clear-DnsClientCache; $dnsBaseline = @(Resolve-DnsName -Name 'example.com' -Type A -DnsOnly -ErrorAction Stop).Count -gt 0 } catch { $dnsBaseline = $false }
    Write-Host "Baseline DNS lookup of example.com: $dnsBaseline"

    $before = Get-GroupState $KillSwitchGroup
    Add-Check 'No kill switch rules exist before the run' ($before.Total -eq 0) "$($before.Total) rules"

    # ---------------------------------------------------------------------------------------------
    Write-Section 'LAN DNS guard (does not cut the runner off: it only blocks port 53 to private ranges)'
    $r = Invoke-Kit 'Manage-WindowsLanDnsGuard.ps1' @('-Action', 'Preview', '-IncludeAllPhysicalAdapters')
    Add-Check 'LAN DNS guard: Preview prints a plan' ($r.ExitCode -eq 0 -and $null -ne $r.Json)
    $r = Invoke-Kit 'Manage-WindowsLanDnsGuard.ps1' @('-Action', 'Install', '-IncludeAllPhysicalAdapters', '-StartSuspended', '-LogDirectory', $LogDir)
    $lan = Get-GroupState $LanDnsGroup
    Add-Check 'LAN DNS guard: Install -StartSuspended creates 4 disabled rules' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('Status')) -eq 'installed-suspended' -and $lan.Total -eq 4 -and $lan.Enabled -eq 0) "status $(Get-JsonValue $r.Json @('Status')); read back $($lan.Enabled)/$($lan.Total) enabled"
    if ($withoutIp.Count) {
        Add-Check 'LAN DNS guard: -IncludeAllPhysicalAdapters leaves out the adapter without an IP interface and says so' ($r.StdErr -match 'leaves out' -and @($withoutIp | Where-Object { $r.StdErr -notmatch [regex]::Escape($_) }).Count -eq 0) "left out: $($withoutIp -join ', ')"
    }
    $backups = @(Get-ChildItem -LiteralPath $LogDir -Filter 'CPPEK-LanDnsGuard-before-*.wfw' -ErrorAction SilentlyContinue)
    Add-Check 'LAN DNS guard: Install exported a .wfw backup' ($backups.Count -ge 1) "$($backups.Count) file(s)"
    $r = Invoke-Kit 'Manage-WindowsLanDnsGuard.ps1' @('-Action', 'Resume', '-RequireActiveTunnel', '-LogDirectory', $LogDir)
    $lan = Get-GroupState $LanDnsGroup
    Add-Check 'LAN DNS guard: Resume -RequireActiveTunnel is deferred when no tunnel exists' ((Get-JsonValue $r.Json @('Status')) -eq 'deferred-no-tunnel' -and $lan.Enabled -eq 0) "status $(Get-JsonValue $r.Json @('Status')), exit $($r.ExitCode); read back $($lan.Enabled)/$($lan.Total) enabled"
    $r = Invoke-Kit 'Manage-WindowsLanDnsGuard.ps1' @('-Action', 'Resume', '-LogDirectory', $LogDir)
    $lan = Get-GroupState $LanDnsGroup
    Add-Check 'LAN DNS guard: Resume arms the 4 rules' ($r.ExitCode -eq 0 -and $lan.State -eq 'armed' -and $lan.Total -eq 4) "status $(Get-JsonValue $r.Json @('Status')); read back $($lan.Enabled)/$($lan.Total) enabled"
    $script:Facts['EnforcementStatus of the armed LAN DNS guard rules'] = [string](Write-ActiveRuleStatus $LanDnsGroup)
    $r = Invoke-Kit 'Manage-WindowsLanDnsGuard.ps1' @('-Action', 'Status', '-IncludeAllPhysicalAdapters')
    Add-Check 'LAN DNS guard: Status matches the plan while armed' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('MatchedPlan')) -eq $true) "MatchedPlan $(Get-JsonValue $r.Json @('MatchedPlan')), GuardState $(Get-JsonValue $r.Json @('GuardState'))"
    Write-Host 'LAN DNS guard rules as read back from the firewall:'
    foreach ($rule in @(Get-GroupRules $LanDnsGroup)) {
        $address = $rule | Get-NetFirewallAddressFilter
        $port = $rule | Get-NetFirewallPortFilter
        Write-Host ("  {0}: enabled={1} action={2} protocol={3} remote port={4} remote={5}" -f $rule.Name, $rule.Enabled, $rule.Action, $port.Protocol, ($port.RemotePort -join ','), ($address.RemoteAddress -join ','))
    }
    $r = Invoke-Kit 'Watch-WindowsTunnelGuard.ps1' @('-Action', 'SyncOnce', '-LogDirectory', $LogDir)
    $lan = Get-GroupState $LanDnsGroup
    Add-Check 'Watcher SyncOnce: with no tunnel it suspends the LAN DNS guard (so DNS is not locked out)' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('Decision', 'State')) -eq 'TunnelInactive' -and $lan.State -eq 'suspended') "decision $(Get-JsonValue $r.Json @('Decision', 'State')); read back $($lan.Enabled)/$($lan.Total) enabled"
    $r = Invoke-Kit 'Manage-WindowsLanDnsGuard.ps1' @('-Action', 'Remove', '-LogDirectory', $LogDir) -Directory $OpenDir
    $lan = Get-GroupState $LanDnsGroup
    Add-Check 'LAN DNS guard: Remove works from a folder other users can change (warning only) and leaves no rule' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('Status')) -eq 'removed' -and $lan.Total -eq 0 -and $r.StdErr -match 'WARNING') "status $(Get-JsonValue $r.Json @('Status')); $($lan.Total) rules left"

    # The plain Install arms the rules in one go and checks the effective policy before reporting success.
    $r = Invoke-Kit 'Manage-WindowsLanDnsGuard.ps1' @('-Action', 'Install', '-IncludeAllPhysicalAdapters', '-LogDirectory', $LogDir)
    $lan = Get-GroupState $LanDnsGroup
    Add-Check 'LAN DNS guard: plain Install (armed at once) succeeds and verifies' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('Status')) -eq 'installed' -and (Get-JsonValue $r.Json @('Verified')) -eq $true -and $lan.State -eq 'armed' -and $lan.Total -eq 4) "status $(Get-JsonValue $r.Json @('Status')), exit $($r.ExitCode); read back $($lan.Enabled)/$($lan.Total) enabled"
    $r = Invoke-Kit 'Manage-WindowsLanDnsGuard.ps1' @('-Action', 'Suspend', '-LogDirectory', $LogDir)
    $lan = Get-GroupState $LanDnsGroup
    Add-Check 'LAN DNS guard: Suspend disables the 4 rules' ($r.ExitCode -eq 0 -and $lan.State -eq 'suspended') "status $(Get-JsonValue $r.Json @('Status')); read back $($lan.Enabled)/$($lan.Total) enabled"
    $r = Invoke-Kit 'Manage-WindowsLanDnsGuard.ps1' @('-Action', 'Remove', '-LogDirectory', $LogDir)
    $lan = Get-GroupState $LanDnsGroup
    Add-Check 'LAN DNS guard: Remove leaves no rule' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('Status')) -eq 'removed' -and $lan.Total -eq 0) "status $(Get-JsonValue $r.Json @('Status')); $($lan.Total) rules left"

    # ---------------------------------------------------------------------------------------------
    Write-Section 'Kill switch: Preview and refusals (network untouched)'
    $dhcpEnabled = @(Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -in @($physical | ForEach-Object { $_.Name }) -and [string]$_.Dhcp -eq 'Enabled' }).Count -gt 0
    $realDhcp = @($dhcpConfig | ForEach-Object { [string]$_.DHCPServer } | Where-Object { $_ }) | Select-Object -First 1
    $dhcpArgument = $null
    if ($dhcpEnabled) {
        if ($realDhcp -and $realDhcp -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)') {
            $dhcpArgument = $realDhcp
        } else {
            # The cloud network's DHCP server has a public address, which -DhcpServer does not accept
            # (documented as not supported). A private placeholder satisfies the DHCP check for this
            # short run; the real lease renewal stays blocked while the kill switch is armed.
            $dhcpArgument = '10.255.255.254'
            Add-Note "DHCP exception with the real DHCP server: the runner's DHCP server ($realDhcp) is not an RFC 1918 address, which -DhcpServer rejects by design. The run used the placeholder 10.255.255.254, so lease renewal through the exception was not exercised."
        }
    }
    $script:Facts['DHCP on the adapter'] = "$dhcpEnabled (server $realDhcp; -DhcpServer used: $dhcpArgument)"
    $plan = @('-IncludeAllPhysicalAdapters', '-UpstreamAddress', $upstream, '-UpstreamPort', '443', '-UpstreamProtocol', 'TCP')
    $planWithDhcp = if ($dhcpArgument) { $plan + @('-DhcpServer', $dhcpArgument) } else { $plan }
    $expectedRules = if ($dhcpArgument) { 15 } else { 12 }

    $r = Invoke-Kit 'Manage-WindowsKillSwitch.ps1' (@('-Action', 'Preview') + $planWithDhcp) -Quiet
    $previewRules = @(Get-JsonValue $r.Json @('Rules'))
    $previewV6 = @($previewRules | Where-Object { $_.Name -eq "$KillSwitchGroup-IPv6" } | ForEach-Object { $_.RemoteAddresses })
    Add-Check 'Kill switch: Preview prints the plan' ($r.ExitCode -eq 0 -and $previewRules.Count -eq $expectedRules) "$($previewRules.Count) rules; IPv6 rule: $($previewV6 -join ', ')"

    if ($dhcpEnabled) {
        $r = Invoke-Kit 'Manage-WindowsKillSwitch.ps1' (@('-Action', 'Install') + $plan + @('-LogDirectory', $LogDir))
        $state = Get-GroupState $KillSwitchGroup
        Add-Check 'Kill switch: Install without -DhcpServer is refused on a DHCP adapter and leaves no rule' ($r.ExitCode -ne 0 -and $r.StdErr -match 'DHCP is enabled' -and $state.Total -eq 0) "exit $($r.ExitCode); $($state.Total) rules"
    }
    $r = Invoke-Kit 'Manage-WindowsKillSwitch.ps1' (@('-Action', 'Install') + $planWithDhcp + @('-LogDirectory', $LogDir)) -Directory $OpenDir
    $state = Get-GroupState $KillSwitchGroup
    Add-Check 'Kill switch: Install is refused from a folder other users can change, and leaves no rule' ($r.ExitCode -ne 0 -and $r.StdErr -match 'can change' -and $state.Total -eq 0) "exit $($r.ExitCode); $($state.Total) rules"
    $r = Invoke-Kit 'Watch-WindowsTunnelGuard.ps1' @('-Action', 'Evaluate', '-ManageKillSwitch', '-LogDirectory', $LogDir)
    Add-Check 'Watcher Evaluate works with nothing installed' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('TunnelActive')) -eq $false -and (Get-JsonValue $r.Json @('HasUpstream')) -eq $true) "HasUpstream $(Get-JsonValue $r.Json @('HasUpstream')), TunnelActive $(Get-JsonValue $r.Json @('TunnelActive')), HasWlan $(Get-JsonValue $r.Json @('HasWlan'))"

    # Connection-failure auditing for the 5157 evidence step of the manual.
    $auditText = (& auditpol.exe /get "/subcategory:$AuditSubcategory" /r | Out-String)
    $auditWasEnabled = $auditText -match 'Failure'
    & auditpol.exe /set "/subcategory:$AuditSubcategory" /failure:enable | Out-Null
    Write-Host "Filtering Platform Connection failure auditing was already on: $auditWasEnabled"

    # ---------------------------------------------------------------------------------------------
    Write-Section 'Kill switch: Install, Status, blocked traffic, Suspend (THE NETWORK IS CUT HERE)'
    Start-Watchdog
    $r = Invoke-Kit 'Manage-WindowsKillSwitch.ps1' (@('-Action', 'Install') + $planWithDhcp + @('-LogDirectory', $LogDir)) -Quiet
    $state = Get-GroupState $KillSwitchGroup
    if ($state.Enabled -gt 0) { Enter-Armed }
    Write-Host ("    Status {0}; GuardState {1}; ConfigurationMatched {2}" -f (Get-JsonValue $r.Json @('Status')), (Get-JsonValue $r.Json @('Policy', 'GuardState')), (Get-JsonValue $r.Json @('Policy', 'ConfigurationMatched')))
    Add-Check 'Kill switch: Install succeeds and arms every rule' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('Status')) -eq 'installed' -and $state.State -eq 'armed' -and $state.Total -eq $expectedRules) "status $(Get-JsonValue $r.Json @('Status')), exit $($r.ExitCode); read back $($state.Enabled)/$($state.Total) enabled; took $($r.Seconds) s"
    if ($state.State -ne 'armed') { throw 'Install did not arm the kill switch; the remaining kill switch checks cannot run.' }

    $r = Invoke-Kit 'Manage-WindowsKillSwitch.ps1' (@('-Action', 'Status') + $planWithDhcp) -Quiet
    Write-Host ("    GuardState {0}; ConfigurationMatched {1}; AllActivePhysicalCovered {2}; ActiveVirtualNonTunnelAdapters {3}; ForeignOrUnexpectedRules {4}" -f `
        (Get-JsonValue $r.Json @('GuardState')), (Get-JsonValue $r.Json @('ConfigurationMatched')), (Get-JsonValue $r.Json @('Prerequisites', 'AllActivePhysicalCovered')), `
        (@(Get-JsonValue $r.Json @('Prerequisites', 'ActiveVirtualNonTunnelAdapters')) -join ','), (@(Get-JsonValue $r.Json @('ForeignOrUnexpectedRules')) -join ','))
    $statusWithoutIp = @(Get-JsonValue $r.Json @('Prerequisites', 'PhysicalAdaptersWithoutIpInterface') | Where-Object { $_ })
    $statusBound = @(Get-JsonValue $r.Json @('Prerequisites', 'PhysicalAdapters') | ForEach-Object { Get-JsonValue $_ @('Name') } | Where-Object { $_ })
    Add-Check 'Kill switch: the rules are bound to every physical adapter that has an IP interface, and Status lists the ones left out' ((@($statusBound | Sort-Object) -join '|') -eq (@($usablePhysical | ForEach-Object { [string]$_.Name } | Sort-Object) -join '|') -and (@($statusWithoutIp | Sort-Object) -join '|') -eq (@($withoutIp | Sort-Object) -join '|') -and (Get-JsonValue $r.Json @('Prerequisites', 'AllActivePhysicalCovered')) -eq $true) "bound: $($statusBound -join ', '); left out: $($statusWithoutIp -join ', ')"
    Add-Check 'Kill switch: Status reports armed and matching the plan (exit code 0)' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('GuardState')) -eq 'armed' -and (Get-JsonValue $r.Json @('ConfigurationMatched')) -eq $true) "GuardState $(Get-JsonValue $r.Json @('GuardState')), ConfigurationMatched $(Get-JsonValue $r.Json @('ConfigurationMatched'))"

    # Read the IPv6 rule back from both stores with the system cmdlets.
    foreach ($store in @('PersistentStore', 'ActiveStore')) {
        $v6Rule = @(Get-NetFirewallRule -PolicyStore $store -Name "$KillSwitchGroup-IPv6" -ErrorAction SilentlyContinue)
        $v6Addresses = @()
        $v6Text = 'rule not found'
        if ($v6Rule.Count -eq 1) {
            $v6Addresses = @(($v6Rule[0] | Get-NetFirewallAddressFilter).RemoteAddress | ForEach-Object { ([string]$_).ToLowerInvariant() })
            $v6Text = "enabled=$($v6Rule[0].Enabled) action=$($v6Rule[0].Action) direction=$($v6Rule[0].Direction) RemoteAddress=$($v6Addresses -join ' , ')"
        }
        $lowHalf = @($v6Addresses | Where-Object { $_ -match '^(::/1|0:0:0:0:0:0:0:0/1|::-7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff)$' }).Count -eq 1
        $highHalf = @($v6Addresses | Where-Object { $_ -match '^(8000::/1|8000:0:0:0:0:0:0:0/1|8000::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff)$' }).Count -eq 1
        Add-Check "Kill switch: the IPv6 rule exists in $store with ::/1 and 8000::/1" ($v6Rule.Count -eq 1 -and $v6Addresses.Count -eq 2 -and $lowHalf -and $highHalf -and [string]$v6Rule[0].Enabled -eq 'True' -and [string]$v6Rule[0].Action -eq 'Block') $v6Text
    }
    $script:Facts['EnforcementStatus of the armed kill switch rules'] = [string](Write-ActiveRuleStatus $KillSwitchGroup)
    Write-Host 'Kill switch rules as read back from the firewall (PersistentStore):'
    foreach ($rule in @(Get-GroupRules $KillSwitchGroup | Sort-Object Name)) {
        $address = $rule | Get-NetFirewallAddressFilter
        $port = $rule | Get-NetFirewallPortFilter
        $interface = $rule | Get-NetFirewallInterfaceFilter
        Write-Host ("  {0}: enabled={1} action={2} protocol={3} local port={4} remote port={5} interface={6} remote={7}" -f $rule.Name, $rule.Enabled, $rule.Action, $port.Protocol, (@($port.LocalPort) -join ','), (@($port.RemotePort) -join ','), (@($interface.InterfaceAlias) -join ','), (@($address.RemoteAddress) -join ','))
    }

    # Tunnel absent: everything except the upstream port must be blocked.
    $toOther = Test-Tcp $blocked 443
    $toUpstream = Test-Tcp $upstream 443
    $toUpstreamOtherPort = Test-Tcp $upstream 80
    Add-Check 'Armed, no tunnel: TCP 443 to another public address is blocked' ($toOther -ne 'connected') "${blocked}:443 -> $toOther"
    Add-Check 'Armed, no tunnel: TCP 443 to the upstream address still connects' ($toUpstream -eq 'connected') "${upstream}:443 -> $toUpstream"
    Add-Check 'Armed, no tunnel: another port on the upstream address is blocked' ($toUpstreamOtherPort -ne 'connected') "${upstream}:80 -> $toUpstreamOtherPort"
    $dnsArmed = 'no answer'
    try {
        Clear-DnsClientCache
        if (@(Resolve-DnsName -Name 'example.org' -Type A -DnsOnly -QuickTimeout -ErrorAction Stop).Count -gt 0) { $dnsArmed = 'answered' }
    } catch { $dnsArmed = "failed ($($_.Exception.GetType().Name))" }
    if ($dnsBaseline) {
        Add-Check 'Armed, no tunnel: DNS lookups through the adapter fail' ($dnsArmed -ne 'answered') "example.org -> $dnsArmed"
    }

    # The manual's 5157 evidence step: one curl probe from a fixed source port, then correlate.
    $sourcePort = 49231
    $since = Get-Date
    & "$env:SystemRoot\System32\curl.exe" -q --noproxy '*' --ipv4 --head --silent --connect-timeout 5 --max-time 8 --local-port $sourcePort "https://$blocked/" 2>$null | Out-Null
    $curlExit = $LASTEXITCODE
    Start-Sleep -Seconds 2
    $until = Get-Date
    Add-Check 'Armed, no tunnel: curl.exe to another public address fails' ($curlExit -ne 0) "curl exit code $curlExit"
    $r = Invoke-Kit 'Get-WindowsKillSwitchEvidence.ps1' @('-Since', $since.ToString('o'), '-Until', $until.ToString('o'), '-DestinationAddress', $blocked, '-DestinationPort', '443', '-Protocol', 'TCP', '-ApplicationName', 'curl.exe', '-SourcePort', "$sourcePort")
    $evidence = Get-JsonValue $r.Json @('EvidenceStatus')
    $evidenceRule = @(Get-JsonValue $r.Json @('Matches') | ForEach-Object { Get-JsonValue $_ @('RuleName') } | Where-Object { $_ }) -join ','
    Add-Check 'Security event 5157 attributes the blocked curl probe to a kill switch rule' ($evidence -eq 'attributed-block-observed') "EvidenceStatus $evidence; SecurityLogStatus $(Get-JsonValue $r.Json @('SecurityLogStatus')); rule $evidenceRule"

    # ---------------------------------------------------------------------------------------------
    Write-Section 'Watcher with -ManageKillSwitch while the kill switch is armed and no tunnel exists'
    $r = Invoke-Kit 'Watch-WindowsTunnelGuard.ps1' @('-Action', 'Evaluate', '-ManageKillSwitch', '-PortalPreset', 'global', '-LogDirectory', $LogDir)
    Add-Check 'Watcher Evaluate: every portal probe fails behind the armed kill switch and the status is Unknown' ((Get-JsonValue $r.Json @('PortalStatus')) -eq 'Unknown') "PortalStatus $(Get-JsonValue $r.Json @('PortalStatus'))"
    Add-Check 'Watcher Evaluate: the recommendation keeps the kill switch armed (it is not treated as a portal)' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('RecommendedDecision', 'DesiredKillSwitch')) -eq 'Armed' -and (Get-JsonValue $r.Json @('RecommendedDecision', 'State')) -eq 'TunnelInactive') "state $(Get-JsonValue $r.Json @('RecommendedDecision', 'State')), DesiredKillSwitch $(Get-JsonValue $r.Json @('RecommendedDecision', 'DesiredKillSwitch'))"
    $r = Invoke-Kit 'Watch-WindowsTunnelGuard.ps1' @('-Action', 'SyncOnce', '-ManageKillSwitch', '-PortalPreset', 'global', '-LogDirectory', $LogDir)
    $state = Get-GroupState $KillSwitchGroup
    $toOther = Test-Tcp $blocked 443
    Add-Check 'Watcher SyncOnce -ManageKillSwitch: the armed kill switch is NOT suspended when the probes fail' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('PortalStatus')) -eq 'Unknown' -and (Get-JsonValue $r.Json @('KillSwitchDesired')) -eq 'Armed' -and $state.State -eq 'armed' -and $toOther -ne 'connected') "PortalStatus $(Get-JsonValue $r.Json @('PortalStatus')), KillSwitchDesired $(Get-JsonValue $r.Json @('KillSwitchDesired')), sync result $(Get-JsonValue $r.Json @('KillSwitchSync', 'Result')); read back $($state.Enabled)/$($state.Total) enabled; ${blocked}:443 -> $toOther"

    # Damaged pause markers count as expired.
    $damaged = [ordered]@{
        'not JSON'               = 'this is not json {{{'
        'JSON without expiresAt' = '{"paused":true}'
        'unparseable expiresAt'  = '{"expiresAt":"next tuesday-ish"}'
        'empty file'             = ''
    }
    foreach ($kind in $damaged.Keys) {
        [IO.File]::WriteAllText($PauseFile, $damaged[$kind], [Text.UTF8Encoding]::new($false))
        $action = if ($kind -eq 'not JSON') { 'SyncOnce' } else { 'Evaluate' }
        $r = Invoke-Kit 'Watch-WindowsTunnelGuard.ps1' @('-Action', $action, '-ManageKillSwitch', '-PauseFilePath', $PauseFile, '-LogDirectory', $LogDir) -Quiet
        $state = Get-GroupState $KillSwitchGroup
        $desired = if ($action -eq 'SyncOnce') { Get-JsonValue $r.Json @('KillSwitchDesired') } else { Get-JsonValue $r.Json @('RecommendedDecision', 'DesiredKillSwitch') }
        Add-Check "Damaged pause marker ($kind, $action): treated as expired, kill switch stays armed, file kept" ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('PauseMarkerActive')) -eq $false -and $desired -eq 'Armed' -and $state.State -eq 'armed' -and $r.StdErr -match 'pause marker is ignored' -and (Test-Path -LiteralPath $PauseFile)) "PauseMarkerActive $(Get-JsonValue $r.Json @('PauseMarkerActive')), kill switch wanted $desired; read back $($state.Enabled)/$($state.Total) enabled; file still there: $(Test-Path -LiteralPath $PauseFile)"
    }
    Remove-Item -LiteralPath $PauseFile -Force

    # A valid pause marker suspends the kill switch until it expires.
    $pauseSeconds = 40
    $expires = [DateTime]::UtcNow.AddSeconds($pauseSeconds)
    [IO.File]::WriteAllText($PauseFile, ('{"expiresAt":"' + $expires.ToString('yyyy-MM-ddTHH:mm:ssZ') + '"}'), [Text.UTF8Encoding]::new($false))
    $r = Invoke-Kit 'Watch-WindowsTunnelGuard.ps1' @('-Action', 'SyncOnce', '-ManageKillSwitch', '-PauseFilePath', $PauseFile, '-LogDirectory', $LogDir) -Quiet
    $state = Get-GroupState $KillSwitchGroup
    if ($state.Enabled -eq 0) { Exit-Armed; Stop-Watchdog }
    $toOther = Test-TcpUntil $blocked 443
    Add-Check 'Valid pause marker (SyncOnce -ManageKillSwitch): kill switch suspended, connectivity back, record written' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('Decision', 'State')) -eq 'Paused' -and $state.State -eq 'suspended' -and $toOther -eq 'connected' -and (Test-Path -LiteralPath $RecordFile)) "decision $(Get-JsonValue $r.Json @('Decision', 'State')); read back $($state.Enabled)/$($state.Total) enabled; ${blocked}:443 -> $toOther; record file: $(Test-Path -LiteralPath $RecordFile)"
    $r = Invoke-Kit 'Watch-WindowsTunnelGuard.ps1' @('-Action', 'SyncOnce', '-PauseFilePath', $PauseFile, '-LogDirectory', $LogDir) -Quiet
    $state = Get-GroupState $KillSwitchGroup
    Add-Check 'While the marker is valid, a later SyncOnce leaves the suspension alone' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('StaleKillSwitchSuspension')) -eq 'held-until-pause-expires' -and $state.State -eq 'suspended') "StaleKillSwitchSuspension $(Get-JsonValue $r.Json @('StaleKillSwitchSuspension')); read back $($state.Enabled)/$($state.Total) enabled"
    $wait = [int][Math]::Ceiling(($expires - [DateTime]::UtcNow).TotalSeconds) + 2
    if ($wait -gt 0) { Write-Host "Waiting $wait s for the pause marker to expire..."; Start-Sleep -Seconds $wait }
    Start-Watchdog
    $r = Invoke-Kit 'Watch-WindowsTunnelGuard.ps1' @('-Action', 'SyncOnce', '-PauseFilePath', $PauseFile, '-LogDirectory', $LogDir) -Quiet
    $state = Get-GroupState $KillSwitchGroup
    if ($state.Enabled -gt 0) { Enter-Armed }
    $toOther = Test-Tcp $blocked 443
    Add-Check 'After the marker expires, the next SyncOnce (without -ManageKillSwitch) re-arms the kill switch and deletes marker and record' ($r.ExitCode -eq 0 -and $state.State -eq 'armed' -and $toOther -ne 'connected' -and -not (Test-Path -LiteralPath $PauseFile) -and -not (Test-Path -LiteralPath $RecordFile)) "StaleKillSwitchSuspension $(Get-JsonValue $r.Json @('StaleKillSwitchSuspension')); read back $($state.Enabled)/$($state.Total) enabled; ${blocked}:443 -> $toOther; marker left: $(Test-Path -LiteralPath $PauseFile); record left: $(Test-Path -LiteralPath $RecordFile)"

    # ---------------------------------------------------------------------------------------------
    Write-Section 'Watcher: Watch loop, exit recovery, and recovery after the watcher is killed'
    $r = Invoke-Kit 'Watch-WindowsTunnelGuard.ps1' @('-Action', 'Watch', '-ManageKillSwitch', '-PortalPreset', 'global', '-GraceSeconds', '0', '-PollIntervalSeconds', '2', '-MaxIterations', '2', '-LogDirectory', $LogDir) -Quiet
    $state = Get-GroupState $KillSwitchGroup
    Add-Check 'Watch -ManageKillSwitch (2 checks, armed, no tunnel): the kill switch stays armed throughout' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('LastDecision', 'State')) -eq 'TunnelInactive' -and (Get-JsonValue $r.Json @('LastKillSwitchSync', 'ToggledCount')) -eq 0 -and $state.State -eq 'armed') "last decision $(Get-JsonValue $r.Json @('LastDecision', 'State')), last sync $(Get-JsonValue $r.Json @('LastKillSwitchSync', 'Result')); read back $($state.Enabled)/$($state.Total) enabled"

    # Watch suspends for a valid pause marker, and re-arms what it suspended when it exits normally.
    [IO.File]::WriteAllText($PauseFile, ('{"expiresAt":"' + [DateTime]::UtcNow.AddMinutes(10).ToString('yyyy-MM-ddTHH:mm:ssZ') + '"}'), [Text.UTF8Encoding]::new($false))
    $r = Invoke-Kit 'Watch-WindowsTunnelGuard.ps1' @('-Action', 'Watch', '-ManageKillSwitch', '-PauseFilePath', $PauseFile, '-PollIntervalSeconds', '2', '-MaxIterations', '2', '-LogDirectory', $LogDir) -Quiet
    $state = Get-GroupState $KillSwitchGroup
    Add-Check 'Watch exit recovery: a watcher that suspended the kill switch (pause marker) re-arms it when it exits' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('LastDecision', 'State')) -eq 'Paused' -and $r.StdErr -match 're-armed CPPEK-KillSwitch-v1' -and $state.State -eq 'armed' -and -not (Test-Path -LiteralPath $RecordFile)) "last decision $(Get-JsonValue $r.Json @('LastDecision', 'State')), last sync $(Get-JsonValue $r.Json @('LastKillSwitchSync', 'Result')); read back after exit $($state.Enabled)/$($state.Total) enabled; record left: $(Test-Path -LiteralPath $RecordFile)"

    # Kill a watcher that holds the kill switch suspended; the next run must restore it.
    $watchOut = Join-Path $LogDir 'watch-killed.out.txt'
    $watchErr = Join-Path $LogDir 'watch-killed.err.txt'
    $watchArguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$(Join-Path $script:KitDir 'Watch-WindowsTunnelGuard.ps1')`"", '-Action', 'Watch', '-ManageKillSwitch', '-PauseFilePath', "`"$PauseFile`"", '-PollIntervalSeconds', '2', '-LogDirectory', "`"$LogDir`"")
    $watchProcess = Start-Process -FilePath $script:HostExe -ArgumentList $watchArguments -WindowStyle Hidden -PassThru -RedirectStandardOutput $watchOut -RedirectStandardError $watchErr
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    do {
        Start-Sleep -Seconds 1
        $state = Get-GroupState $KillSwitchGroup
    } while ($state.State -ne 'suspended' -and -not $watchProcess.HasExited -and [DateTime]::UtcNow -lt $deadline)
    $suspendedByWatcher = ($state.State -eq 'suspended' -and -not $watchProcess.HasExited)
    $recordWhileHeld = Test-Path -LiteralPath $RecordFile
    if ($suspendedByWatcher) { Exit-Armed }
    try { Stop-Process -Id $watchProcess.Id -Force -ErrorAction Stop } catch {}
    try { $watchProcess.WaitForExit(10000) | Out-Null } catch {}
    Start-Sleep -Seconds 1
    $stateAfterKill = Get-GroupState $KillSwitchGroup
    Write-Host "Killed the watcher process. Kill switch after the kill: $($stateAfterKill.State) ($($stateAfterKill.Enabled)/$($stateAfterKill.Total)); record file present: $(Test-Path -LiteralPath $RecordFile)"
    foreach ($file in @($watchOut, $watchErr)) { if ((Test-Path -LiteralPath $file) -and (Get-Item -LiteralPath $file).Length -gt 0) { Write-Host "    $([IO.Path]::GetFileName($file)):"; Get-Content -LiteralPath $file | Write-Host } }
    Add-Check 'Running watcher suspends the kill switch for a valid pause marker and writes its record' ($suspendedByWatcher -and $recordWhileHeld) "suspended by the watcher: $suspendedByWatcher; record file: $recordWhileHeld"
    Add-Check 'Killing the watcher process leaves the kill switch suspended (nothing can run at kill time)' ($stateAfterKill.State -eq 'suspended') "$($stateAfterKill.Enabled)/$($stateAfterKill.Total) enabled" -EnvironmentLimit:($stateAfterKill.State -eq 'armed')
    Remove-Item -LiteralPath $PauseFile -Force -ErrorAction SilentlyContinue
    $r = Invoke-Kit 'Watch-WindowsTunnelGuard.ps1' @('-Action', 'Evaluate', '-LogDirectory', $LogDir) -Quiet
    Add-Check 'Evaluate reports the suspension left by the killed watcher as stale' ((Get-JsonValue $r.Json @('WatcherKillSwitchSuspension')) -eq 'stale') "WatcherKillSwitchSuspension $(Get-JsonValue $r.Json @('WatcherKillSwitchSuspension'))"
    Start-Watchdog
    $r = Invoke-Kit 'Watch-WindowsTunnelGuard.ps1' @('-Action', 'SyncOnce', '-LogDirectory', $LogDir) -Quiet
    $state = Get-GroupState $KillSwitchGroup
    if ($state.Enabled -gt 0) { Enter-Armed }
    Add-Check 'Next SyncOnce after the kill restores the kill switch and removes the record' ($r.ExitCode -eq 0 -and "$(Get-JsonValue $r.Json @('StaleKillSwitchSuspension'))" -like 'restored-*' -and $state.State -eq 'armed' -and -not (Test-Path -LiteralPath $RecordFile)) "StaleKillSwitchSuspension $(Get-JsonValue $r.Json @('StaleKillSwitchSuspension')); read back $($state.Enabled)/$($state.Total) enabled; record left: $(Test-Path -LiteralPath $RecordFile)"

    # ---------------------------------------------------------------------------------------------
    Write-Section 'Kill switch: Suspend, Resume, Remove'
    $r = Invoke-Kit 'Manage-WindowsKillSwitch.ps1' @('-Action', 'Suspend', '-LogDirectory', $LogDir) -Directory $OpenDir
    $state = Get-GroupState $KillSwitchGroup
    if ($state.Enabled -eq 0) { Exit-Armed; Stop-Watchdog }
    $toOther = Test-TcpUntil $blocked 443
    Add-Check 'Kill switch: Suspend works from a folder other users can change (warning only)' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('Status')) -eq 'suspended' -and $r.StdErr -match 'WARNING' -and $state.State -eq 'suspended' -and $state.Total -eq $expectedRules) "status $(Get-JsonValue $r.Json @('Status')); read back $($state.Enabled)/$($state.Total) enabled"
    Add-Check 'Suspended: connectivity to the other public address is back' ($toOther -eq 'connected') "${blocked}:443 -> $toOther"
    $r = Invoke-Kit 'Manage-WindowsKillSwitch.ps1' (@('-Action', 'Status') + $planWithDhcp) -Quiet
    Add-Check 'Kill switch: Status reports suspended and exits with code 2' ($r.ExitCode -eq 2 -and (Get-JsonValue $r.Json @('GuardState')) -eq 'suspended') "GuardState $(Get-JsonValue $r.Json @('GuardState')), exit $($r.ExitCode)"
    $r = Invoke-Kit 'Manage-WindowsKillSwitch.ps1' @('-Action', 'Resume', '-RequireActiveTunnel', '-LogDirectory', $LogDir)
    $state = Get-GroupState $KillSwitchGroup
    Add-Check 'Kill switch: Resume -RequireActiveTunnel is deferred when no tunnel exists (exit code 2)' ($r.ExitCode -eq 2 -and (Get-JsonValue $r.Json @('Status')) -eq 'deferred-no-tunnel' -and $state.State -eq 'suspended') "status $(Get-JsonValue $r.Json @('Status')), exit $($r.ExitCode); read back $($state.Enabled)/$($state.Total) enabled"
    $r = Invoke-Kit 'Manage-WindowsKillSwitch.ps1' @('-Action', 'Resume', '-LogDirectory', $LogDir) -Directory $OpenDir
    $state = Get-GroupState $KillSwitchGroup
    Add-Check 'Kill switch: Resume is refused from a folder other users can change' ($r.ExitCode -ne 0 -and $r.StdErr -match 'can change' -and $state.State -eq 'suspended') "exit $($r.ExitCode); read back $($state.Enabled)/$($state.Total) enabled"

    Start-Watchdog
    $r = Invoke-Kit 'Manage-WindowsKillSwitch.ps1' @('-Action', 'Resume', '-LogDirectory', $LogDir)
    $state = Get-GroupState $KillSwitchGroup
    if ($state.Enabled -gt 0) { Enter-Armed }
    $toOther = Test-Tcp $blocked 443
    $toUpstream = Test-Tcp $upstream 443
    Add-Check 'Kill switch: Resume re-arms every rule and blocking is back' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('Status')) -eq 'resumed' -and $state.State -eq 'armed' -and $toOther -ne 'connected' -and $toUpstream -eq 'connected') "status $(Get-JsonValue $r.Json @('Status')); read back $($state.Enabled)/$($state.Total) enabled; ${blocked}:443 -> $toOther; ${upstream}:443 -> $toUpstream"

    $r = Invoke-Kit 'Manage-WindowsKillSwitch.ps1' @('-Action', 'Remove', '-LogDirectory', $LogDir) -Directory $OpenDir
    $state = Get-GroupState $KillSwitchGroup
    $activeLeft = @(Get-GroupRules $KillSwitchGroup 'ActiveStore').Count
    if ($state.Total -eq 0) { Exit-Armed; Stop-Watchdog }
    $toOther = Test-TcpUntil $blocked 443
    Add-Check 'Kill switch: Remove (from a folder other users can change, warning only) deletes every rule' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('Status')) -eq 'removed' -and @(Get-JsonValue $r.Json @('RemovedRules')).Count -eq $expectedRules -and $state.Total -eq 0 -and $activeLeft -eq 0) "status $(Get-JsonValue $r.Json @('Status')), removed $(@(Get-JsonValue $r.Json @('RemovedRules')).Count); left: $($state.Total) persistent, $activeLeft active"
    Add-Check 'Removed: connectivity to the other public address is back' ($toOther -eq 'connected') "${blocked}:443 -> $toOther"
    $dnsAfter = $false
    try { Clear-DnsClientCache; $dnsAfter = @(Resolve-DnsName -Name 'example.net' -Type A -DnsOnly -ErrorAction Stop).Count -gt 0 } catch { $dnsAfter = $false }
    if ($dnsBaseline) { Add-Check 'Removed: DNS lookups work again' $dnsAfter "example.net answered: $dnsAfter" }
    $r = Invoke-Kit 'Manage-WindowsKillSwitch.ps1' @('-Action', 'Status') -Quiet
    Add-Check 'Kill switch: Status after Remove reports not-installed with no leftover rules' ($r.ExitCode -eq 0 -and (Get-JsonValue $r.Json @('GuardState')) -eq 'not-installed' -and @(Get-JsonValue $r.Json @('ForeignOrUnexpectedRules')).Count -eq 0) "GuardState $(Get-JsonValue $r.Json @('GuardState'))"

    # ---------------------------------------------------------------------------------------------
    Write-Section 'Things this runner cannot show'
    $r = Invoke-Kit 'Test-ProxyState.ps1' @('-Stage', 'tun-down', '-AsJson') -Quiet
    Add-Note "Test-ProxyState.ps1 drill (stages normal, upstream-unreachable, tun-down, client-down): the script must run as an ordinary user and the runner account is an elevated administrator (it exited with code $($r.ExitCode) here). The blocked-traffic checks above used direct TCP connections and curl.exe instead."
    Add-Note 'Tunnel present: the runner has no TUN adapter, so Resume -RequireActiveTunnel arming, the watcher states Settling and Armed, and traffic leaving through a tunnel while the kill switch is armed were not seen.'
    Add-Note "Wi-Fi: the runner has $($wifi.Count) Wi-Fi adapters. Switching networks, the grace period, WLAN AutoConfig 4003 resets and a real captive portal (PortalStatus Portal, -PortalSuspendMaxSeconds) were not seen."
    Add-Note 'Sleep and wake, restart with the rules installed, closing the console window, and Ctrl+C of a running watcher were not exercised (the exit paths seen: normal end of -MaxIterations, and a killed process followed by the next run).'
    Add-Note 'IPv6 traffic: the two-range IPv6 rule was read back from the firewall, but the runner has no IPv6 route, so no IPv6 packet was seen being blocked.'
    Add-Note 'ICMP and the other non-TCP/UDP protocol rules: only their presence was read back; no such packet was sent.'
    Add-Note 'Windows client editions (Windows 10 and 11): this runner is Windows Server. Hyper-V external switches, WSL2 and hotspot sharing were not exercised either.'
} catch {
    Add-Check 'The run completed without an unexpected error' $false "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    Write-Host $_.ScriptStackTrace
} finally {
    Write-Section 'Cleanup (always runs)'
    try { if ($null -ne $watchProcess -and -not $watchProcess.HasExited) { Stop-Process -Id $watchProcess.Id -Force } } catch {}
    try {
        $cleanup = Invoke-Kit 'Manage-WindowsKillSwitch.ps1' @('-Action', 'Remove') -Quiet
        Write-Host "Cleanup Remove (kill switch): exit $($cleanup.ExitCode)"
    } catch { Write-Host "Cleanup Remove (kill switch) failed: $($_.Exception.Message)" }
    try {
        $cleanup = Invoke-Kit 'Manage-WindowsLanDnsGuard.ps1' @('-Action', 'Remove') -Quiet
        Write-Host "Cleanup Remove (LAN DNS guard): exit $($cleanup.ExitCode)"
    } catch { Write-Host "Cleanup Remove (LAN DNS guard) failed: $($_.Exception.Message)" }
    Remove-EverythingDirectly
    Exit-Armed
    try { Stop-Watchdog } catch {}
    try {
        if ($auditWasEnabled -eq $false) { & auditpol.exe /set "/subcategory:$AuditSubcategory" /failure:disable | Out-Null }
    } catch {}
    foreach ($name in $profilesChanged) {
        try { Set-NetFirewallProfile -Name $name -Enabled False } catch {}
    }
    try {
        $leftKs = @(Get-GroupRules $KillSwitchGroup).Count + @(Get-GroupRules $KillSwitchGroup 'ActiveStore').Count
        $leftLan = @(Get-GroupRules $LanDnsGroup).Count + @(Get-GroupRules $LanDnsGroup 'ActiveStore').Count
        Add-Check 'Cleanup: no rule of either group is left in the persistent or the active store' ($leftKs -eq 0 -and $leftLan -eq 0) "kill switch $leftKs, LAN DNS guard $leftLan"
        if ($null -ne $blocked) {
            $final = Test-TcpUntil $blocked 443 30
            Add-Check 'Cleanup: the runner has its connectivity back' ($final -eq 'connected') "${blocked}:443 -> $final"
        }
    } catch {
        Add-Check 'Cleanup checks ran' $false $_.Exception.Message
    }
    try {
        Write-Section 'Redacted operation logs written by the kit'
        foreach ($log in @(Get-ChildItem -LiteralPath $LogDir -Filter '*.jsonl' -ErrorAction SilentlyContinue | Sort-Object Name)) {
            Write-Host "--- $($log.Name)"
            Get-Content -LiteralPath $log.FullName | Write-Host
        }
    } catch {}
}

$failures = Write-Summary
if ($failures -gt 0) {
    Write-Host "::error::$failures live check(s) failed on $HostName."
    exit 1
}
exit 0

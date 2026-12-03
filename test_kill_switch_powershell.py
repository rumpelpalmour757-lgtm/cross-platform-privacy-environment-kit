"""Parse and cross-verify PowerShell security scripts on Windows."""

import json
import os
from pathlib import Path
import subprocess
import unittest

import build_kill_switch as kill_switch
import build_lan_dns_guard as lan_dns_guard


SCRIPTS = Path(__file__).resolve().parent


@unittest.skipUnless(os.name == "nt", "Requires Windows PowerShell")
class KillSwitchPowerShellTests(unittest.TestCase):
    def setUp(self):
        system_root = Path(os.environ["SystemRoot"])
        self.powershell = system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"

    def test_windows_powershell_parses_all_bundled_scripts(self):
        command = """
$ErrorActionPreference = 'Stop'
$scripts = @(
    'Manage-WindowsKillSwitch.ps1',
    'Manage-WindowsLanDnsGuard.ps1',
    'Get-WindowsKillSwitchEvidence.ps1',
    'Test-ProxyState.ps1',
    'Inspect-WindowsProxy.ps1',
    'Inspect-WindowsFirewall.ps1',
    'Collect-WindowsEvidence.ps1',
    'Watch-WindowsTunnelGuard.ps1'
)
foreach ($path in $scripts) {
    $parseTokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile(
        (Join-Path (Get-Location).Path $path), [ref]$parseTokens, [ref]$parseErrors
    )
    if ($parseErrors.Count -gt 0) {
        $parseErrors | ForEach-Object { [Console]::Error.WriteLine($_.ToString()) }
        exit 1
    }
}
"""
        result = subprocess.run(
            [str(self.powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command],
            cwd=SCRIPTS, capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_powershell_planner_matches_python_without_external_py_exe(self):
        # Empty PATH proves Manage-WindowsKillSwitch.ps1 no longer resolves py.exe from PATH.
        isolated_env = dict(os.environ, PATH=r"C:\nonexistent-empty-path")
        command = (
            "& .\\Manage-WindowsKillSwitch.ps1 -Action Preview "
            "-InterfaceAlias @('Wi-Fi', 'Ethernet') "
            "-UpstreamAddress '8.8.8.8' -UpstreamPort 443 -UpstreamProtocol 'TCP' "
            "-DhcpServer @('192.168.1.1', '10.1.1.2')"
        )
        result = subprocess.run(
            [str(self.powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
            cwd=SCRIPTS, env=isolated_env, capture_output=True, text=True, encoding="utf-8", timeout=20, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        ps_plan = json.loads(result.stdout)
        py_plan = kill_switch.build_plan(
            ["Wi-Fi", "Ethernet"], "8.8.8.8", 443, "TCP", ["192.168.1.1", "10.1.1.2"]
        )
        self.assertEqual(ps_plan, py_plan)

    def test_native_powershell_planner_without_dhcp_server_matches_python(self):
        isolated_env = dict(os.environ, PATH=r"C:\nonexistent-empty-path")
        command = (
            "& .\\Manage-WindowsKillSwitch.ps1 -Action Preview "
            "-InterfaceAlias @('CPPEK-Test-Missing-Adapter') "
            "-UpstreamAddress '8.8.8.8' -UpstreamPort 443 -UpstreamProtocol 'UDP'"
        )
        result = subprocess.run(
            [str(self.powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
            cwd=SCRIPTS, env=isolated_env, capture_output=True, text=True, encoding="utf-8", timeout=20, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        ps_plan = json.loads(result.stdout)
        py_plan = kill_switch.build_plan(["CPPEK-Test-Missing-Adapter"], "8.8.8.8", 443, "UDP")
        self.assertEqual(ps_plan, py_plan)
        self.assertEqual(ps_plan["DhcpServers"], [])

    def test_native_lan_dns_guard_planner_matches_python_without_external_py_exe(self):
        isolated_env = dict(os.environ, PATH=r"C:\nonexistent-empty-path")
        command = (
            "& .\\Manage-WindowsLanDnsGuard.ps1 -Action Preview "
            "-InterfaceAlias @('Wi-Fi', 'Ethernet')"
        )
        result = subprocess.run(
            [str(self.powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
            cwd=SCRIPTS, env=isolated_env, capture_output=True, text=True, encoding="utf-8", timeout=20, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        ps_plan = json.loads(result.stdout)
        py_plan = lan_dns_guard.build_plan(["Wi-Fi", "Ethernet"])
        self.assertEqual(ps_plan, py_plan)

    def test_evidence_collector_requires_source_port_by_default(self):
        command = (
            "& .\\Get-WindowsKillSwitchEvidence.ps1 "
            "-Since (Get-Date).AddMinutes(-5) -Until (Get-Date) "
            "-DestinationAddress '93.184.216.34' -DestinationPort 443 -ApplicationName 'curl.exe'"
        )
        result = subprocess.run(
            [str(self.powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
            cwd=SCRIPTS, capture_output=True, text=True, encoding="utf-8", timeout=20, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SourcePort", result.stderr)

    def _run_mocked_kill_switch(self, args, extra_setup="", env_overrides=None, setup=None, after=None):
        import tempfile

        mocks = r"""
function Assert-Elevated { 'test-operator' }
function Assert-SafeElevatedScriptPath {}
function Assert-UnlinkedLocalDirectory { param($Path, $Label) $Path }
function Set-PrivateFileAcl { param($FilePath, $OperatorSid) }
function Get-Service {
    @([pscustomobject]@{ Status = 'Running' }, [pscustomobject]@{ Status = 'Running' })
}
$script:tunnelActive = ($env:KS_TUNNEL -eq 'up')
function Get-NetAdapter {
    param([switch]$IncludeHidden)
    $list = @([pscustomobject]@{ Name = 'Wi-Fi'; InterfaceIndex = 12; Status = 'Up'; HardwareInterface = $true; InterfaceDescription = 'Intel Wi-Fi' })
    if ($script:tunnelActive) {
        $list += [pscustomobject]@{ Name = 'xray_tun'; InterfaceIndex = 77; Status = 'Up'; HardwareInterface = $false; InterfaceDescription = 'Wintun Userspace Tunnel' }
    }
    $list
}
function Get-NetRoute {
    param($PolicyStore)
    if ($script:tunnelActive) {
        @([pscustomobject]@{ InterfaceIndex = 77; DestinationPrefix = '0.0.0.0/0'; State = 'Alive' })
    } else {
        @()
    }
}
function Get-NetIPInterface {
    # Without -InterfaceAlias it lists every IP interface, like the real cmdlet.
    param($InterfaceAlias, $AddressFamily, $ErrorAction)
    if ($InterfaceAlias) {
        @([pscustomobject]@{ InterfaceAlias = $InterfaceAlias; Dhcp = 'Enabled' })
    } else {
        if ($env:KS_IP_INTERFACES -eq 'unreadable') { throw 'Simulated CIM failure' }
        foreach ($name in 'Wi-Fi', 'Loopback Pseudo-Interface 1', 'xray_tun') {
            [pscustomobject]@{ InterfaceAlias = $name; Dhcp = 'Enabled' }
        }
    }
}
function Get-NetFirewallProfile {
    param($PolicyStore)
    foreach ($n in 'Domain', 'Private', 'Public') {
        [pscustomobject]@{ Name = $n; Enabled = 'True'; AllowLocalFirewallRules = 'True'; DisabledInterfaceAliases = 'NotConfigured' }
    }
}
$script:rules = @{}
$script:activeExtras = @()
function New-MockKsRule {
    param($Name, $Group, $Description, $Enabled, $InterfaceAlias, $Protocol, $RemoteAddress, $RemotePort, $LocalPort)
    [pscustomobject]@{
        Name = $Name; DisplayName = $Name; Group = $Group; Description = $Description
        Enabled = $Enabled; Direction = 'Outbound'; Action = 'Block'; Profile = 'Any'
        InterfaceAlias = @($InterfaceAlias); Protocol = if ($Protocol) { $Protocol } else { 'Any' }
        RemoteAddress = @($RemoteAddress)
        RemotePort = if ($RemotePort) { @($RemotePort) } else { @('Any') }
        LocalPort = if ($LocalPort) { @($LocalPort) } else { @('Any') }
    }
}
function Get-NetFirewallRule {
    param($PolicyStore)
    foreach ($r in $script:rules.Values) { $r.PSObject.Copy() }
    if ($PolicyStore -eq 'ActiveStore') {
        foreach ($extra in $script:activeExtras) { $extra.PSObject.Copy() }
    }
}
function New-NetFirewallRule {
    param($PolicyStore, $Name, $DisplayName, $Group, $Description, $Enabled, $Direction, $Action, $Profile,
          $InterfaceAlias, $RemoteAddress, $Protocol, $RemotePort, $LocalPort)
    if (@($RemoteAddress) -contains '::/0') {
        throw 'Invalid address prefix ::/0 rejected on Windows 11.'
    }
    if ($Enabled -ne 'False') {
        throw 'Expected staged rule to be created disabled first.'
    }
    if (@($InterfaceAlias) -contains 'Ethernet 5') {
        # What Windows Firewall answers for an adapter without an IP interface (seen on a hosted runner).
        throw 'The specified interface was not found on the system.'
    }
    $script:rules[$Name] = New-MockKsRule $Name $Group $Description 'False' $InterfaceAlias $Protocol $RemoteAddress $RemotePort $LocalPort
}
function Enable-NetFirewallRule {
    param($PolicyStore, $Name)
    foreach ($n in @($Name)) { $script:rules[$n].Enabled = 'True' }
}
function Disable-NetFirewallRule {
    param($PolicyStore, $Name)
    if ($PolicyStore -ne 'PersistentStore') { throw 'Unexpected store in Disable-NetFirewallRule.' }
    foreach ($n in @($Name)) { $script:rules[$n].Enabled = 'False' }
}
function Remove-NetFirewallRule {
    param($PolicyStore, $Name)
    if ($PolicyStore -ne 'PersistentStore') { throw 'Unexpected store in Remove-NetFirewallRule.' }
    [void]$script:rules.Remove($Name)
}
function Get-NetFirewallAddressFilter { process { [pscustomobject]@{ RemoteAddress = $_.RemoteAddress; LocalAddress = 'Any' } } }
function Get-NetFirewallPortFilter { process { [pscustomobject]@{ Protocol = $_.Protocol; RemotePort = $_.RemotePort; LocalPort = $_.LocalPort } } }
function Get-NetFirewallInterfaceFilter { process { [pscustomobject]@{ InterfaceAlias = $_.InterfaceAlias } } }
function Get-NetFirewallInterfaceTypeFilter { process { [pscustomobject]@{ InterfaceType = 'Any' } } }
function Get-NetFirewallApplicationFilter { process { [pscustomobject]@{ Program = 'Any'; Package = 'Any' } } }
function Get-NetFirewallServiceFilter { process { [pscustomobject]@{ Service = 'Any' } } }
""" + "\n" + extra_setup
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if setup is not None:
                setup(root)
            source = (SCRIPTS / "Manage-WindowsKillSwitch.ps1").read_text(encoding="utf-8")
            patched = source.replace("Import-Module NetSecurity -ErrorAction Stop", mocks, 1)
            patched = patched.replace('"Global\\$Group"', f'"Global\\KsFixture-{root.name}"', 1)
            script_path = root / "Manage-WindowsKillSwitch.ps1"
            script_path.write_text(patched, encoding="utf-8")
            cmd = f"$global:LASTEXITCODE = 0; & .\\Manage-WindowsKillSwitch.ps1 {args} -LogDirectory '{root}'; if ($LASTEXITCODE) {{ exit $LASTEXITCODE }}"
            proc_env = dict(os.environ, **(env_overrides or {}))
            proc = subprocess.run(
                [str(self.powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", cmd],
                cwd=root, env=proc_env, capture_output=True, text=True, encoding="utf-8", timeout=25, check=False,
            )
            self.after_result = after(root) if after is not None else None
            return proc

    def test_mocked_install_uses_split_ipv6_prefixes_and_rejects_slash_zero(self):
        proc = self._run_mocked_kill_switch(
            "-Action Install -IncludeAllPhysicalAdapters -UpstreamAddress '8.8.8.8' "
            "-UpstreamPort 443 -UpstreamProtocol 'TCP' -DhcpServer @('192.168.1.1')"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["Status"], "installed")
        self.assertEqual(payload["Policy"]["GuardState"], "armed")
        self.assertTrue(payload["Policy"]["ConfigurationMatched"])
        self.assertEqual(len(payload["Policy"]["ActiveRules"]), 15)

    def test_mocked_remove_reports_remaining_foreign_rules_with_exit_code_2(self):
        clean_setup = r"""
$script:rules["$Group-IPv6"] = New-MockKsRule "$Group-IPv6" $Group $Owner 'True' @('Wi-Fi') 'Any' @('::/1', '8000::/1') $null $null
"""
        clean = self._run_mocked_kill_switch("-Action Remove", extra_setup=clean_setup)
        self.assertEqual(clean.returncode, 0, clean.stderr)
        clean_payload = json.loads(clean.stdout)
        self.assertEqual(clean_payload["Status"], "removed")
        self.assertEqual(clean_payload["RemovedRules"], ["CPPEK-KillSwitch-v1-IPv6"])

        foreign_setup = r"""
$script:rules["$Group-IPv6"] = New-MockKsRule "$Group-IPv6" $Group $Owner 'True' @('Wi-Fi') 'Any' @('::/1', '8000::/1') $null $null
$script:rules["$Group-CustomEdited"] = New-MockKsRule "$Group-CustomEdited" $Group 'Edited in wf.msc' 'True' @('Wi-Fi') 'Any' @('::/1') $null $null
"""
        foreign = self._run_mocked_kill_switch("-Action Remove", extra_setup=foreign_setup)
        self.assertEqual(foreign.returncode, 2, foreign.stderr)
        foreign_payload = json.loads(foreign.stdout)
        self.assertEqual(foreign_payload["Status"], "removed-other-rules-remain")
        self.assertEqual(foreign_payload["RemovedRules"], ["CPPEK-KillSwitch-v1-IPv6"])
        self.assertEqual(foreign_payload["RemainingRules"], ["CPPEK-KillSwitch-v1-CustomEdited"])

    def test_mocked_suspend_and_resume_preserve_rules_and_respect_require_active_tunnel(self):
        armed_setup = r"""
$script:rules["$Group-IPv6"] = New-MockKsRule "$Group-IPv6" $Group $Owner 'True' @('Wi-Fi') 'Any' @('::/1', '8000::/1') $null $null
"""
        suspended = self._run_mocked_kill_switch("-Action Suspend", extra_setup=armed_setup)
        self.assertEqual(suspended.returncode, 0, suspended.stderr)
        sus_payload = json.loads(suspended.stdout)
        self.assertEqual(sus_payload["Status"], "suspended")
        self.assertEqual(sus_payload["GuardState"], "suspended")
        self.assertEqual(sus_payload["SuspendedRules"], ["CPPEK-KillSwitch-v1-IPv6"])

        suspended_setup = r"""
$script:rules["$Group-IPv6"] = New-MockKsRule "$Group-IPv6" $Group $Owner 'False' @('Wi-Fi') 'Any' @('::/1', '8000::/1') $null $null
"""
        already_sus = self._run_mocked_kill_switch("-Action Suspend", extra_setup=suspended_setup)
        self.assertEqual(already_sus.returncode, 0, already_sus.stderr)
        self.assertEqual(json.loads(already_sus.stdout)["Status"], "already-suspended")

        not_installed = self._run_mocked_kill_switch("-Action Suspend")
        self.assertEqual(not_installed.returncode, 0, not_installed.stderr)
        self.assertEqual(json.loads(not_installed.stdout)["Status"], "not-installed")

        foreign_setup = armed_setup + r"""
$script:rules["$Group-CustomEdited"] = New-MockKsRule "$Group-CustomEdited" $Group 'Edited in wf.msc' 'True' @('Wi-Fi') 'Any' @('::/1') $null $null
"""
        foreign_sus = self._run_mocked_kill_switch("-Action Suspend", extra_setup=foreign_setup)
        self.assertEqual(foreign_sus.returncode, 2, foreign_sus.stderr)
        foreign_payload = json.loads(foreign_sus.stdout)
        self.assertEqual(foreign_payload["Status"], "suspended-other-rules-remain")
        self.assertEqual(foreign_payload["SuspendedRules"], ["CPPEK-KillSwitch-v1-IPv6"])
        self.assertEqual(foreign_payload["RemainingEnabledRules"], ["CPPEK-KillSwitch-v1-CustomEdited"])

        deferred = self._run_mocked_kill_switch(
            "-Action Resume -RequireActiveTunnel",
            extra_setup=suspended_setup,
            env_overrides={"KS_TUNNEL": "down"},
        )
        self.assertEqual(deferred.returncode, 2, deferred.stderr)
        def_payload = json.loads(deferred.stdout)
        self.assertEqual(def_payload["Status"], "deferred-no-tunnel")
        self.assertFalse(def_payload["Armed"])

        resumed = self._run_mocked_kill_switch(
            "-Action Resume -RequireActiveTunnel",
            extra_setup=suspended_setup,
            env_overrides={"KS_TUNNEL": "up"},
        )
        self.assertEqual(resumed.returncode, 0, resumed.stderr)
        res_payload = json.loads(resumed.stdout)
        self.assertEqual(res_payload["Status"], "resumed")
        self.assertEqual(res_payload["GuardState"], "armed")
        self.assertTrue(res_payload["Armed"])
        self.assertEqual(res_payload["ResumedRules"], ["CPPEK-KillSwitch-v1-IPv6"])

        already_armed = self._run_mocked_kill_switch(
            "-Action Resume -RequireActiveTunnel",
            extra_setup=armed_setup,
            env_overrides={"KS_TUNNEL": "up"},
        )
        self.assertEqual(already_armed.returncode, 0, already_armed.stderr)
        self.assertEqual(json.loads(already_armed.stdout)["Status"], "already-armed")

    def test_mocked_suspend_and_resume_clear_the_watcher_suspension_record(self):
        # A deliberate Suspend or Resume supersedes the watcher's record, so a later watcher run
        # cannot undo it.
        record = "CPPEK-TunnelGuard-KillSwitchSuspended.json"
        for action, enabled in (("Suspend", "True"), ("Resume", "False")):
            with self.subTest(action=action):
                setup_rules = (
                    "$script:rules[\"$Group-IPv6\"] = New-MockKsRule \"$Group-IPv6\" $Group $Owner "
                    f"'{enabled}' @('Wi-Fi') 'Any' @('::/1', '8000::/1') $null $null\n"
                )
                proc = self._run_mocked_kill_switch(
                    f"-Action {action}",
                    extra_setup=setup_rules,
                    env_overrides={"KS_TUNNEL": "up"},
                    setup=lambda root: (root / record).write_text('{"owner":"CPPEK-TunnelGuard-v1"}', encoding="utf-8"),
                    after=lambda root: (root / record).exists(),
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertFalse(self.after_result)
                self.assertIn("suspension record", proc.stderr)

    def test_mocked_remove_and_suspend_succeed_when_log_directory_fails(self):
        broken_log_setup = r"""
function Assert-UnlinkedLocalDirectory { param($Path, $Label) throw 'Simulated redirected log directory' }
$script:rules["$Group-IPv6"] = New-MockKsRule "$Group-IPv6" $Group $Owner 'True' @('Wi-Fi') 'Any' @('::/1', '8000::/1') $null $null
"""
        rem = self._run_mocked_kill_switch("-Action Remove", extra_setup=broken_log_setup)
        self.assertEqual(rem.returncode, 0, rem.stderr)
        self.assertIn("WARNING: No log is written for this Remove", rem.stderr)
        rem_payload = json.loads(rem.stdout)
        self.assertEqual(rem_payload["Status"], "removed")
        self.assertIsNone(rem_payload["LogPath"])

        sus = self._run_mocked_kill_switch("-Action Suspend", extra_setup=broken_log_setup)
        self.assertEqual(sus.returncode, 0, sus.stderr)
        self.assertIn("WARNING: No log is written for this Suspend", sus.stderr)
        sus_payload = json.loads(sus.stdout)
        self.assertEqual(sus_payload["Status"], "suspended")
        self.assertIsNone(sus_payload["LogPath"])

        inst = self._run_mocked_kill_switch(
            "-Action Install -IncludeAllPhysicalAdapters -UpstreamAddress '8.8.8.8' "
            "-UpstreamPort 443 -UpstreamProtocol 'TCP' -DhcpServer @('192.168.1.1')",
            extra_setup=broken_log_setup,
        )
        self.assertNotEqual(inst.returncode, 0)

    # A cloud VM with accelerated networking lists two physical adapters that are up: the Hyper-V
    # adapter that holds the IP addresses, and the SR-IOV virtual function behind it, which has no
    # IP interface. A spare adapter that is switched off has none either, but it is not up.
    ADAPTER_WITHOUT_IP_INTERFACE = r"""
function Get-NetAdapter {
    param([switch]$IncludeHidden, [switch]$Physical)
    @(
        [pscustomobject]@{ Name = 'Wi-Fi'; InterfaceIndex = 12; Status = 'Up'; HardwareInterface = $true; InterfaceDescription = 'Intel Wi-Fi' }
        [pscustomobject]@{ Name = 'Ethernet 5'; InterfaceIndex = 10; Status = 'Up'; HardwareInterface = $true; InterfaceDescription = 'Mellanox ConnectX-4 Lx Virtual Ethernet Adapter' }
        [pscustomobject]@{ Name = 'Ethernet 9'; InterfaceIndex = 19; Status = 'Disabled'; HardwareInterface = $true; InterfaceDescription = 'Spare adapter, switched off' }
    )
}
"""
    INSTALL_ALL = (
        "-Action Install -IncludeAllPhysicalAdapters -UpstreamAddress '8.8.8.8' "
        "-UpstreamPort 443 -UpstreamProtocol 'TCP' -DhcpServer @('192.168.1.1')"
    )

    def test_mocked_install_skips_an_up_physical_adapter_without_ip_interface(self):
        proc = self._run_mocked_kill_switch(self.INSTALL_ALL, extra_setup=self.ADAPTER_WITHOUT_IP_INTERFACE)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["Status"], "installed")
        policy = payload["Policy"]
        self.assertTrue(policy["ConfigurationMatched"])
        self.assertEqual(len(policy["ActiveRules"]), 15)
        prerequisites = policy["Prerequisites"]
        # The adapter that is switched off is still bound, as before; only the up one without an
        # IP interface is left out, and it does not count as an uncovered adapter.
        self.assertEqual([item["Name"] for item in prerequisites["PhysicalAdapters"]], ["Wi-Fi", "Ethernet 9"])
        self.assertEqual(prerequisites["PhysicalAdaptersWithoutIpInterface"], ["Ethernet 5"])
        self.assertTrue(prerequisites["AllActivePhysicalCovered"])
        self.assertEqual(prerequisites["OtherActivePhysicalAdapters"], [])
        self.assertIn("NOTE: -IncludeAllPhysicalAdapters leaves out 1 adapter(s): Ethernet 5", proc.stderr)

    def test_mocked_install_refuses_a_named_adapter_without_ip_interface(self):
        proc = self._run_mocked_kill_switch(
            "-Action Install -InterfaceAlias @('Wi-Fi', 'Ethernet 5') -UpstreamAddress '8.8.8.8' "
            "-UpstreamPort 443 -UpstreamProtocol 'TCP' -DhcpServer @('192.168.1.1')",
            extra_setup=self.ADAPTER_WITHOUT_IP_INTERFACE,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("The selected adapter cannot be used: Ethernet 5", proc.stderr)
        self.assertIn("Rollback: not-required", proc.stderr)

    def test_mocked_install_names_only_the_usable_adapter_and_status_matches(self):
        proc = self._run_mocked_kill_switch(
            "-Action Install -InterfaceAlias 'Wi-Fi' -UpstreamAddress '8.8.8.8' "
            "-UpstreamPort 443 -UpstreamProtocol 'TCP' -DhcpServer @('192.168.1.1')",
            extra_setup=self.ADAPTER_WITHOUT_IP_INTERFACE,
        )
        # The adapter without an IP interface is not an uncovered active adapter.
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["Policy"]["Prerequisites"]["AllActivePhysicalCovered"])

    def test_mocked_install_keeps_every_adapter_when_ip_interfaces_cannot_be_read(self):
        # Nothing is left out on a guess: the firewall then rejects the adapter, as before the change.
        proc = self._run_mocked_kill_switch(
            self.INSTALL_ALL, extra_setup=self.ADAPTER_WITHOUT_IP_INTERFACE,
            env_overrides={"KS_IP_INTERFACES": "unreadable"},
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("The specified interface was not found on the system.", proc.stderr)
        self.assertIn("Rollback: completed", proc.stderr)
        self.assertNotIn("leaves out", proc.stderr)


if __name__ == "__main__":
    unittest.main()

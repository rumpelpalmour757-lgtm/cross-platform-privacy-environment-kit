"""Run the LAN DNS command against in-memory policy stores; never call Windows Firewall."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
LAN = "Manage-WindowsLanDnsGuard.ps1"
SHELL = shutil.which("powershell.exe") or shutil.which("pwsh")
MOCKS = r"""
# Do not touch the system, even when the test runs elevated on a Windows host.
function Assert-Elevated { 'test-operator' }
function Assert-SafeElevatedScriptPath {}
function Assert-UnlinkedLocalDirectory {
    param($Path,$Label)
    if ($env:GUARD_BROKEN_LOG -eq '1') { throw 'Simulated unwritable log directory' }
    $Path
}
function Set-PrivateFileAcl { param($FilePath,$OperatorSid) }
function Export-GuardBackup { param($BackupPath,$OperatorSid) 'test-hash' }
function Get-Service {
    @([pscustomobject]@{Status='Running'},[pscustomobject]@{Status='Running'})
}
function Get-NetAdapter {
    param([switch]$IncludeHidden)
    $list = @([pscustomobject]@{ Name='Wi-Fi'; Status='Up'; HardwareInterface=$true })
    if ($env:GUARD_ADAPTERS -eq 'no-ip-interface') {
        # A cloud VM with accelerated networking: the SR-IOV virtual function is up and physical
        # but has no IP interface. A spare adapter that is switched off has none either.
        $list += [pscustomobject]@{ Name='Ethernet 5'; Status='Up'; HardwareInterface=$true }
        $list += [pscustomobject]@{ Name='Ethernet 9'; Status='Disabled'; HardwareInterface=$true }
    }
    if ($env:GUARD_TUNNEL -eq 'up') {
        $list += [pscustomobject]@{ Name='xray_tun'; Status='Up'; HardwareInterface=$false; InterfaceIndex=77; InterfaceDescription='Wintun Tunnel' }
    }
    $list
}
function Get-NetIPInterface {
    # Lists every IP interface, like the real cmdlet without -InterfaceAlias.
    param($ErrorAction)
    if ($env:GUARD_IP_INTERFACES -eq 'unreadable') { throw 'Simulated CIM failure' }
    foreach ($name in 'Wi-Fi','Loopback Pseudo-Interface 1','xray_tun') { [pscustomobject]@{ InterfaceAlias=$name } }
}
function Get-NetRoute {
    param($PolicyStore)
    if ($env:GUARD_TUNNEL -eq 'up') {
        @([pscustomobject]@{ InterfaceIndex=77; DestinationPrefix='0.0.0.0/0'; State='Alive' })
    } else {
        @()
    }
}
function Get-NetFirewallProfile {
    param($PolicyStore)
    foreach ($name in 'Domain','Public','Private') {
        $aliases = if ($name -eq 'Public') { $env:GUARD_EXCLUSION } else { 'NotConfigured' }
        [pscustomobject]@{Name=$name; Enabled='True'; AllowLocalFirewallRules='True'; DisabledInterfaceAliases=$aliases}
    }
}
$script:rules = @{}
function New-MockRule {
    param($Name,$Protocol,$RemoteAddress)
    [pscustomobject]@{Name=$Name; Group=$Group; Description=$Owner; Direction='Outbound'; Action='Block'
        Profile='Any'; Enabled='False'; PolicyStoreSourceType='Local'; EnforcementStatus='NotApplicable'; Owner=''
        Protocol=$Protocol; RemoteAddress=$RemoteAddress}
}
function Get-NetFirewallRule {
    param($PolicyStore,[switch]$TracePolicyStore)
    if ($PolicyStore -eq 'ActiveStore' -and -not $TracePolicyStore) { throw 'Effective store was not traced.' }
    if ($PolicyStore -eq 'ActiveStore' -and $env:GUARD_CASE -eq 'foreign') {
        $foreign = New-MockRule $KnownNames[0] 'UDP' $LanIPv4Prefixes
        $foreign.PolicyStoreSourceType = 'GroupPolicy'
        $foreign
    }
    if ($PolicyStore -eq 'ActiveStore' -and $env:GUARD_CASE -eq 'prefix') {
        $other = New-MockRule "$Group-unexpected" 'UDP' $LanIPv4Prefixes
        $other.Group = 'Unrelated group'
        $other
    }
    foreach ($rule in $script:rules.Values) {
        $copy = $rule.PSObject.Copy()
        if ($PolicyStore -eq 'ActiveStore') {
            # What Windows Server 2025 (build 26100) reports for an enabled rule for all three
            # profiles while one network profile is active: a list, "ProfileInactive, Enforced".
            $copy.EnforcementStatus = switch ($env:GUARD_ENFORCEMENT) {
                'all-profiles-active' { @('Enforced') }
                'cim-names'           { 'Full' }
                'inactive-only'       { @('ProfileInactive') }
                'interface-missing'   { @('ProfileInactive', 'Enforced', 'InterfaceResolutionEmpty') }
                'empty'               { @() }
                default               { @('ProfileInactive', 'Enforced') }
            }
            if ($env:GUARD_CASE -eq 'inactive') { $copy.EnforcementStatus = 'InterfaceResolutionEmpty' }
        }
        $copy
    }
}
function New-NetFirewallRule {
    param($PolicyStore,$Name,$DisplayName,$Group,$Description,$Direction,$Action,$Enabled,$Profile,
          $InterfaceAlias,$Protocol,$RemotePort,$RemoteAddress)
    if ($Enabled -ne 'False') { throw 'Created an enabled rule directly.' }
    if (@($InterfaceAlias) -contains 'Ethernet 5') { throw 'The specified interface was not found on the system.' }
    $script:rules[$Name] = New-MockRule $Name $Protocol $RemoteAddress
    "new $Name" | Add-Content (Join-Path $LogDirectory calls)
    if ($env:GUARD_CASE -eq 'partial' -and $script:rules.Count -eq 2) { throw 'failed after creation' }
}
function Enable-NetFirewallRule {
    param($PolicyStore,$Name)
    if ($script:rules.Count -lt 4) { throw 'Enabled before all rules existed.' }
    foreach ($n in @($Name)) { $script:rules[$n].Enabled='True' }
    'enable' | Add-Content (Join-Path $LogDirectory calls)
}
function Disable-NetFirewallRule {
    param($PolicyStore,$Name)
    if ($PolicyStore -ne 'PersistentStore') { throw 'Tried to disable active/group-policy rule.' }
    foreach ($n in @($Name)) {
        if (-not $script:rules.ContainsKey($n)) { throw 'Tried to disable an unrelated rule.' }
        $script:rules[$n].Enabled='False'
        "disable $n" | Add-Content (Join-Path $LogDirectory calls)
    }
}
function Remove-NetFirewallRule {
    param($PolicyStore,$Name)
    if ($PolicyStore -ne 'PersistentStore') { throw 'Tried to remove active/group-policy rule.' }
    if (-not $script:rules.ContainsKey($Name)) { throw 'Tried to delete an unrelated rule.' }
    $script:rules.Remove($Name)
    "remove $Name" | Add-Content (Join-Path $LogDirectory calls)
}
function Get-NetFirewallAddressFilter { process { [pscustomobject]@{RemoteAddress=$_.RemoteAddress;LocalAddress='Any'} } }
function Get-NetFirewallPortFilter { process { [pscustomobject]@{Protocol=$_.Protocol;RemotePort='53';LocalPort='Any'} } }
function Get-NetFirewallInterfaceFilter { process { [pscustomobject]@{InterfaceAlias='Wi-Fi'} } }
function Get-NetFirewallInterfaceTypeFilter { process { [pscustomobject]@{InterfaceType='Any'} } }
function Get-NetFirewallApplicationFilter { process { [pscustomobject]@{Program='Any'} } }
function Get-NetFirewallSecurityFilter {
    process {
        $user = if ($env:GUARD_CASE -eq 'restricted') { 'D:(A;;CC;;;SY)' } else { 'Any' }
        [pscustomobject]@{LocalUser=$user;RemoteUser='Any';RemoteMachine='Any';Authentication='NotRequired';
                          Encryption='NotRequired';OverrideBlockRules='False'}
    }
}
function Get-NetFirewallServiceFilter { process { [pscustomobject]@{Service='Any'} } }
if ($env:GUARD_CASE -in @('already', 'suspended', 'foreign-enabled')) {
    foreach ($r in (New-LanDnsGuardPlan -Aliases @('Wi-Fi')).Rules) {
        $script:rules[$r.Name] = New-MockRule $r.Name $r.Protocol $r.RemoteAddresses
        $script:rules[$r.Name].Enabled = if ($env:GUARD_CASE -eq 'suspended') { 'False' } else { 'True' }
    }
}
if ($env:GUARD_CASE -eq 'foreign-enabled') {
    $extra = New-MockRule "$Group-CustomExtra" 'UDP' $LanIPv4Prefixes
    $extra.Description = 'Edited in wf.msc'
    $extra.Enabled = 'True'
    $script:rules[$extra.Name] = $extra
}
"""


@unittest.skipUnless(SHELL, "PowerShell is required for mocked NetSecurity tests")
class LanDnsGuardSafetyTests(unittest.TestCase):
    def invoke(self, action, case="", exclusion="", lock=False, extra_args=(), env_overrides=None,
               aliases=("-InterfaceAlias", "Wi-Fi")):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "guard.ps1"
            text = (ROOT / LAN).read_text(encoding="utf-8")
            # Bypass only the platform gate; all firewall cmdlets, elevation and OS ACL calls are mocked.
            text = text.replace("[Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT", "$false", 1)
            # Isolate the test mutex from real runs and other tests.
            namespace = "Global\\GuardFixture-" + root.name
            text = text.replace('"Global\\$Group"', f'"{namespace}"', 1)
            mock = MOCKS
            if lock:
                # A separate thread must own it: a mutex is recursive on a single thread.
                mock += r"""
$ready = [Threading.ManualResetEventSlim]::new()
$holder = [PowerShell]::Create()
[void]$holder.AddScript({
    param($key,$ready)
    $m = [Threading.Mutex]::new($false,$key); [void]$m.WaitOne()
    try { $ready.Set(); Start-Sleep -Seconds 4 } finally { $m.ReleaseMutex(); $m.Dispose() }
}).AddArgument('NAMESPACE').AddArgument($ready)
[void]$holder.BeginInvoke()
if (-not $ready.Wait(10000)) { throw 'Test mutex holder did not start.' }
""".replace("NAMESPACE", namespace)
            self.assertEqual(text.count("\n$plan = $null\n"), 1)
            script.write_text(text.replace("\n$plan = $null\n", "\n" + mock + "\n$plan = $null\n", 1), encoding="utf-8-sig")
            command = [SHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                       "-File", str(script), "-Action", action, "-LogDirectory", str(root), *aliases,
                       *extra_args]
            proc_env = dict(os.environ, GUARD_CASE=case, GUARD_EXCLUSION=exclusion, **(env_overrides or {}))
            result = subprocess.run(command, capture_output=True, timeout=25, env=proc_env)
            calls = root / "calls"
            # PS 5.1 and 7 both write ASCII test markers, which do not depend on the active code page.
            mutations = calls.read_text(encoding="ascii").splitlines() if calls.exists() else []
            logs = [[json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
                    for log in root.glob("*.jsonl")]
            return result.returncode, result.stdout, result.stderr, mutations, logs

    def test_preview_and_failed_preflight_leave_no_files_or_rules(self):
        for action, case, excluded, lock, expected in [
            ("Preview", "", "Any", False, 0),
            ("Install", "", "Any", False, 1),
            ("Install", "", "Wi-*", False, 1),
            ("Install", "", "Wi-Fi", False, 1),
            ("Install", "foreign", "", False, 1),
            ("Install", "prefix", "", False, 1),
            ("Install", "", "", True, 1),
        ]:
            with self.subTest(action=action, case=case, excluded=excluded, lock=lock):
                code, _, err, changes, logs = self.invoke(action, case, excluded, lock)
                self.assertEqual(code, expected, err)
                self.assertEqual((changes, logs), ([], []))

    def test_status_exposes_exclusion_and_external_rule(self):
        for case, excluded in [("", "Wi-*"), ("foreign", "")]:
            with self.subTest(case=case):
                code, out, err, mutations, logs = self.invoke("Status", case, excluded)
                self.assertEqual(code, 2, err)
                status = json.loads(out)
                self.assertFalse(status["MatchedPlan"])
                if excluded:
                    self.assertIn("excludes", status["CheckError"])
                else:
                    self.assertEqual(len(status["ForeignOrUnexpectedRules"]), 1)
                self.assertEqual((mutations, logs), ([], []))

    def test_fresh_install_retry_and_partial_rollback(self):
        for case in ("fresh", "already", "partial", "inactive", "restricted"):
            with self.subTest(case=case):
                code, out, err, mutations, logs = self.invoke("Install", case)
                self.assertEqual(len(logs), 1)
                if case in ("fresh", "already"):
                    self.assertEqual(code, 0, err)
                    self.assertTrue(json.loads(out)["Verified"])
                    if case == "already":
                        self.assertEqual(mutations, [])
                    else:
                        self.assertEqual(sum(x.startswith("new ") for x in mutations), 4)
                        self.assertEqual(mutations[-1], "enable")
                else:
                    self.assertNotEqual(code, 0)
                    new = [x.split(" ", 1)[1] for x in mutations if x.startswith("new ")]
                    removed = [x.split(" ", 1)[1] for x in mutations if x.startswith("remove ")]
                    self.assertEqual(len(new), 2 if case == "partial" else 4, err)
                    if case == "partial":
                        self.assertCountEqual(removed, new[:-1])
                        self.assertEqual(logs[0][-1]["Data"]["UnconfirmedRuleName"], new[-1])
                        self.assertEqual(logs[0][-1]["Data"]["Rollback"], "completed")
                    else:
                        self.assertCountEqual(new, removed)

    def test_up_physical_adapter_without_ip_interface_is_left_out_not_fatal(self):
        vf = {"GUARD_ADAPTERS": "no-ip-interface"}
        everything = ("-IncludeAllPhysicalAdapters",)

        code, out, err, mutations, _ = self.invoke("Preview", env_overrides=vf, aliases=everything)
        self.assertEqual(code, 0, err)
        # The adapter that is switched off stays in the plan, as before.
        self.assertEqual(json.loads(out)["InterfaceAliases"], ["Ethernet 9", "Wi-Fi"])
        self.assertIn("leaves out 1 adapter(s): Ethernet 5", err.decode("utf-8", "replace"))
        self.assertEqual(mutations, [])

        code, out, err, mutations, _ = self.invoke("Install", "fresh", env_overrides=vf, aliases=("-InterfaceAlias", "Wi-Fi"))
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["Status"], "installed")
        self.assertEqual(sum(x.startswith("new ") for x in mutations), 4)

        code, out, err, _, _ = self.invoke("Status", "already", env_overrides=vf)
        self.assertEqual(code, 0, err)
        status = json.loads(out)
        self.assertTrue(status["MatchedPlan"])
        self.assertTrue(status["AllActivePhysicalCovered"])
        self.assertEqual(status["PhysicalAdaptersWithoutIpInterface"], ["Ethernet 5"])

        # Naming it is refused before anything is created, with a message that says why.
        code, _, err, mutations, _ = self.invoke("Install", "fresh", env_overrides=vf,
                                                 aliases=("-InterfaceAlias", "Ethernet 5"))
        self.assertEqual(code, 1, err)
        self.assertIn("The selected adapter cannot be used: Ethernet 5", err.decode("utf-8", "replace"))
        self.assertEqual(mutations, [])

        # When the IP interfaces cannot be read, nothing is left out on a guess.
        unreadable = dict(vf, GUARD_IP_INTERFACES="unreadable")
        code, out, err, _, _ = self.invoke("Preview", env_overrides=unreadable, aliases=everything)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["InterfaceAliases"], ["Ethernet 5", "Ethernet 9", "Wi-Fi"])
        self.assertNotIn("leaves out", err.decode("utf-8", "replace"))

    def test_enforcement_status_list_reported_by_windows_counts_as_in_force(self):
        # The default mock reports "ProfileInactive, Enforced", as a real Windows host does; the
        # other tests in this file run with it. Here: the other shapes that must pass or fail.
        for reported, in_force in [
            ("", True),
            ("all-profiles-active", True),
            ("cim-names", True),
            ("inactive-only", False),
            ("interface-missing", False),
            ("empty", False),
        ]:
            env = {"GUARD_ENFORCEMENT": reported}
            with self.subTest(reported=reported or "ProfileInactive, Enforced", action="Install"):
                code, out, err, mutations, _ = self.invoke("Install", "fresh", env_overrides=env)
                new = [x for x in mutations if x.startswith("new ")]
                removed = [x for x in mutations if x.startswith("remove ")]
                if in_force:
                    self.assertEqual(code, 0, err)
                    self.assertEqual(json.loads(out)["Status"], "installed")
                    self.assertEqual((len(new), removed), (4, []))
                else:
                    self.assertNotEqual(code, 0)
                    self.assertIn("Verification after enabling the rules failed", err.decode("utf-8", "replace"))
                    self.assertEqual((len(new), len(removed)), (4, 4))
            with self.subTest(reported=reported or "ProfileInactive, Enforced", action="Resume"):
                code, out, err, mutations, _ = self.invoke("Resume", "suspended", env_overrides=env)
                if in_force:
                    self.assertEqual(code, 0, err)
                    self.assertEqual(json.loads(out)["Status"], "resumed")
                else:
                    self.assertNotEqual(code, 0)
                    self.assertIn("Verification after resuming the rules failed", err.decode("utf-8", "replace"))
            with self.subTest(reported=reported or "ProfileInactive, Enforced", action="Status"):
                code, out, err, _, _ = self.invoke("Status", "already", env_overrides=env)
                self.assertEqual(code, 0 if in_force else 2, err)
                self.assertEqual(json.loads(out)["MatchedPlan"], in_force)

    def test_remove_leaves_foreign_effective_rule_visible(self):
        code, out, err, changes, _ = self.invoke("Remove", "foreign")
        self.assertEqual(code, 2, err)
        self.assertEqual(changes, [])
        self.assertEqual(len(json.loads(out)["RemainingRules"]), 1)

    def test_install_start_suspended_and_resume_require_active_tunnel(self):
        code, out, err, mutations, _ = self.invoke("Install", "fresh", extra_args=("-StartSuspended",))
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["Status"], "installed-suspended")
        self.assertEqual(payload["GuardState"], "suspended")
        self.assertEqual(payload["DeferredReason"], "start-suspended")
        self.assertTrue(payload["Verified"])
        self.assertEqual(sum(x.startswith("new ") for x in mutations), 4)
        self.assertNotIn("enable", mutations)

        code, out, err, _, _ = self.invoke("Install", "fresh", extra_args=("-RequireActiveTunnel",), env_overrides={"GUARD_TUNNEL": "down"})
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["Status"], "installed-suspended")
        self.assertEqual(payload["DeferredReason"], "no-active-tunnel")

        code, out, err, mutations, _ = self.invoke("Status", "suspended")
        self.assertEqual(code, 2, err)
        status = json.loads(out)
        self.assertEqual(status["GuardState"], "suspended")
        self.assertEqual(status["ArmedCount"], 0)
        self.assertEqual(status["SuspendedCount"], 4)
        self.assertFalse(status["MatchedPlan"])
        self.assertEqual(mutations, [])

        code, out, err, mutations, _ = self.invoke("Resume", "suspended", extra_args=("-RequireActiveTunnel",), env_overrides={"GUARD_TUNNEL": "down"})
        self.assertEqual(code, 2, err)
        res = json.loads(out)
        self.assertEqual(res["Status"], "deferred-no-tunnel")
        self.assertEqual(res["GuardState"], "suspended")
        self.assertFalse(res["Armed"])
        self.assertEqual(mutations, [])

        code, out, err, mutations, _ = self.invoke("Resume", "suspended", extra_args=("-RequireActiveTunnel",), env_overrides={"GUARD_TUNNEL": "up"})
        self.assertEqual(code, 0, err)
        res = json.loads(out)
        self.assertEqual(res["Status"], "resumed")
        self.assertEqual(res["GuardState"], "armed")
        self.assertTrue(res["Armed"])
        self.assertIn("enable", mutations)

        code, out, err, mutations, _ = self.invoke("Suspend", "already")
        self.assertEqual(code, 0, err)
        sus = json.loads(out)
        self.assertEqual(sus["Status"], "suspended")
        self.assertEqual(sus["GuardState"], "suspended")
        self.assertEqual(sus["SuspendedCount"], 4)
        self.assertEqual(sum(x.startswith("disable ") for x in mutations), 4)

    def test_suspend_succeeds_when_log_directory_is_unwritable_and_reports_foreign_rules(self):
        code, out, err, mutations, logs = self.invoke("Suspend", "already", env_overrides={"GUARD_BROKEN_LOG": "1"})
        self.assertEqual(code, 0, err)
        self.assertIn("WARNING: No log is written for this Suspend", err.decode("utf-8", "replace"))
        payload = json.loads(out)
        self.assertEqual(payload["Status"], "suspended")
        self.assertIsNone(payload["LogPath"])
        self.assertEqual(sum(x.startswith("disable ") for x in mutations), 4)
        self.assertEqual(logs, [])

        code, out, err, mutations, _ = self.invoke("Suspend", "foreign-enabled")
        self.assertEqual(code, 2, err)
        payload = json.loads(out)
        self.assertEqual(payload["Status"], "suspended-other-rules-remain")
        self.assertEqual(payload["SuspendedCount"], 4)
        self.assertEqual(payload["RemainingEnabledRules"], ["CPPEK-LanDnsGuard-v1-CustomExtra"])
        self.assertEqual(sum(x.startswith("disable ") for x in mutations), 4)

    def test_shared_acl_grants_distinguish_read_and_change_bits(self):
        scripts = [LAN, "Manage-WindowsKillSwitch.ps1", "Watch-WindowsTunnelGuard.ps1"]
        for name in scripts:
            with self.subTest(script=name):
                text = (ROOT / name).read_text(encoding="utf-8")
                function = text.split("function Get-SharedWriteGrant {", 1)[1].split("\n}", 1)[0]
                command = "function Get-SharedWriteGrant {" + function + "\n}\n" + r"""
$ace = [pscustomobject]@{IdentityReference='S-1-5-32-545'; FileSystemRights=0;
                        AccessControlType='Allow'; PropagationFlags=0}
foreach ($right in 2,4,16,64,256,65536,262144,524288,0x40000000,0x10000000) {
    $ace.FileSystemRights=$right
    if (@(Get-SharedWriteGrant $ace).Count -ne 1) { throw "Allowed write permission $right" }
}
foreach ($right in 131209,131241,1048576,0x20000000,197055) {
    $ace.FileSystemRights=$right; $ace.PropagationFlags=0
    if ($right -eq 197055) { $ace.PropagationFlags=2 }
    if (@(Get-SharedWriteGrant $ace).Count) { throw "Rejected read/execute or inherit-only $right" }
}
"""
                result = subprocess.run([SHELL, "-NoProfile", "-NonInteractive", "-Command", command],
                                        capture_output=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_remove_and_suspend_only_warn_about_a_redirected_script_folder(self):
        # A kit unpacked to a OneDrive desktop (a redirected folder) or a new folder under C:\ (which
        # Authenticated Users may change) must still be able to switch its rules off. Install and
        # Resume keep refusing and say how to undo by hand.
        for name in (LAN, "Manage-WindowsKillSwitch.ps1"):
            source = (ROOT / name).read_text(encoding="utf-8")
            function = source.split("function Assert-SafeElevatedScriptPath {", 1)[1].split("\n}", 1)[0]
            for action in ("Remove", "Suspend", "Install", "Resume"):
                with self.subTest(script=name, action=action), tempfile.TemporaryDirectory() as tmp:
                    harness = Path(tmp) / "harness.ps1"
                    harness.write_text(
                        f"$Action = '{action}'\n$Group = 'CPPEK-Test-v1'\n$Owner = 'Test owner'\n"
                        "function Assert-UnlinkedLocalDirectory { param($Path, $Label) throw \"$Label must be a real directory without redirected parents.\" }\n"
                        "function Assert-SafeElevatedScriptPath {" + function + "\n}\n"
                        "try { Assert-SafeElevatedScriptPath -WarnOnly:($Action -in @('Remove', 'Suspend')); 'passed' }\n"
                        "catch { [Console]::Error.WriteLine(\"REFUSED: $($_.Exception.Message)\"); exit 3 }\n",
                        encoding="utf-8-sig",
                    )
                    result = subprocess.run(
                        [SHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(harness)],
                        capture_output=True, timeout=25,
                    )
                    err = result.stderr.decode("utf-8", "replace")
                    if action in ("Remove", "Suspend"):
                        self.assertEqual(result.returncode, 0, err)
                        self.assertIn(b"passed", result.stdout)
                        self.assertIn("WARNING: Script directory must be a real directory", err)
                        self.assertIn(f"WARNING: {action} continues anyway", err)
                    else:
                        self.assertEqual(result.returncode, 3, err)
                        self.assertIn("REFUSED: Script directory must be a real directory", err)
                        self.assertIn("Disable-NetFirewallRule -PolicyStore PersistentStore -Name", err)
                        self.assertIn("CPPEK-Test-v1", err)


if __name__ == "__main__":
    unittest.main()

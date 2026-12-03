"""Test Watch-WindowsTunnelGuard.ps1 decision engine and mocked firewall orchestration."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
WATCHER = "Watch-WindowsTunnelGuard.ps1"
SHELL = shutil.which("powershell.exe" if os.name == "nt" else "pwsh")

BASE_MOCKS = r"""
function Assert-Elevated { 'test-operator' }
function Assert-SafeElevatedScriptPath {}
function Assert-UnlinkedLocalDirectory { param($Path, $Label) $Path }
function Set-PrivateFileAcl { param($FilePath, $OperatorSid) }

$script:fixtureRoot = $env:WATCH_FIXTURE_ROOT
function Get-GroupMutexName {
    param([string]$GroupName)
    "Global\WatchFixture-$($script:fixtureRoot)-$GroupName"
}

$script:simNow = [DateTimeOffset]::Parse('2026-12-02T12:00:00Z')
function Get-WatcherUtcNow { $script:simNow }
function Start-Sleep {
    param([int]$Seconds)
    $script:simNow = $script:simNow.AddSeconds($Seconds)
}

function Invoke-WlanInterfaceQuery {
    if ($env:WATCH_WLAN_CONNECTED -eq '1') {
        @(
            '    State                  : connected',
            '    SSID                   : Secret-Hotel-WiFi-XYZ'
        )
    } else {
        @('    State                  : disconnected')
    }
}

$script:probeQueue = New-Object 'System.Collections.Generic.Queue[string]'
if ($env:WATCH_PROBE_SEQ) {
    foreach ($code in ($env:WATCH_PROBE_SEQ -split ',')) {
        if ($code.Trim()) { $script:probeQueue.Enqueue($code.Trim()) }
    }
}
function Invoke-PortalHttpProbe {
    param([string]$Url)
    if ($script:probeQueue.Count -gt 0) {
        return $script:probeQueue.Dequeue()
    }
    if ($env:WATCH_PROBE_DEFAULT) { return $env:WATCH_PROBE_DEFAULT }
    '000'
}

function Get-NetAdapter {
    param([switch]$IncludeHidden)
    $list = @([pscustomobject]@{
        Name = 'Wi-Fi'; Status = 'Up'; HardwareInterface = $true;
        InterfaceIndex = 12; InterfaceDescription = 'Intel Wi-Fi'
    })
    if ($env:WATCH_TUNNEL -eq 'up') {
        $list += [pscustomobject]@{
            Name = 'xray_tun'; Status = 'Up'; HardwareInterface = $false;
            InterfaceIndex = 77; InterfaceDescription = 'Wintun Userspace Tunnel'
        }
    }
    $list
}

function Get-NetRoute {
    param($PolicyStore)
    $rows = @()
    if ($env:WATCH_UPSTREAM -ne '0') {
        $rows += [pscustomobject]@{
            InterfaceIndex = 12; InterfaceAlias = 'Wi-Fi';
            DestinationPrefix = '0.0.0.0/0'; NextHop = '192.168.42.1'; State = 'Alive'
        }
    }
    if ($env:WATCH_TUNNEL -eq 'up') {
        $rows += [pscustomobject]@{
            InterfaceIndex = 77; InterfaceAlias = 'xray_tun';
            DestinationPrefix = '0.0.0.0/0'; NextHop = '0.0.0.0'; State = 'Alive'
        }
    }
    $rows
}

function Get-NetIPAddress {
    param($InterfaceIndex, $AddressFamily)
    if ($AddressFamily -eq 'IPv4' -and $env:WATCH_UPSTREAM -ne '0') {
        @([pscustomobject]@{ IPAddress = '192.168.42.99'; AddressState = 'Preferred'; InterfaceIndex = 12; InterfaceAlias = 'Wi-Fi' })
    } else {
        @()
    }
}

$script:fwRules = @{}
function Add-MockRule {
    param($Name, $Group, $Description, $Enabled)
    $script:fwRules[$Name] = [pscustomobject]@{
        Name = $Name; DisplayName = $Name; Group = $Group; Description = $Description;
        Direction = 'Outbound'; Action = 'Block'; Profile = 'Any'; Enabled = $Enabled
    }
}

foreach ($suffix in @('IPv4-UDP53', 'IPv4-TCP53', 'IPv6-UDP53', 'IPv6-TCP53')) {
    $initLan = if ($env:WATCH_LAN_INIT -eq 'suspended') { 'False' } else { 'True' }
    Add-MockRule "$LanDnsGroup-$suffix" $LanDnsGroup $LanDnsOwner $initLan
}
if ($env:WATCH_LAN_FOREIGN -eq '1') {
    Add-MockRule "$LanDnsGroup-CustomForeign" $LanDnsGroup 'Edited foreign rule' 'True'
}
$initKs = if ($env:WATCH_KS_INIT -eq 'suspended') { 'False' } else { 'True' }
Add-MockRule "$KillSwitchGroup-IPv6" $KillSwitchGroup $KillSwitchOwner $initKs

function Get-NetFirewallRule {
    param($PolicyStore)
    foreach ($r in $script:fwRules.Values) { $r.PSObject.Copy() }
}
function Enable-NetFirewallRule {
    param($PolicyStore, $Name)
    foreach ($n in @($Name)) {
        $script:fwRules[$n].Enabled = 'True'
        "enable $n" | Add-Content (Join-Path $LogDirectory 'calls.txt')
    }
}
function Disable-NetFirewallRule {
    param($PolicyStore, $Name)
    foreach ($n in @($Name)) {
        $script:fwRules[$n].Enabled = 'False'
        "disable $n" | Add-Content (Join-Path $LogDirectory 'calls.txt')
    }
}
"""


@unittest.skipUnless(SHELL, "PowerShell is required for watcher unit tests")
class TunnelGuardWatcherTests(unittest.TestCase):
    def run_watcher(self, args, extra_mock="", env_overrides=None, pause_setup=None, setup=None, after=None):
        self.after_result = None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if setup is not None:
                setup(root)
            script = root / "watcher.ps1"
            text = (ROOT / WATCHER).read_text(encoding="utf-8-sig")
            text = text.replace("[Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT", "$false", 1)
            mock_block = BASE_MOCKS + "\n" + extra_mock
            if os.name != "nt":
                mock_block += "\nfunction Assert-SafePauseMarkerPath { param($Path) $Path }\n"
            marker = "# CPPEK-WATCHER-ENTRY\nImport-Module NetSecurity -ErrorAction Stop"
            self.assertEqual(text.count(marker), 1)
            script.write_text(text.replace(marker, mock_block, 1), encoding="utf-8-sig")

            extra_args = list(args)
            if pause_setup is not None:
                pause_path = root / "pause.marker"
                pause_setup(pause_path)
                extra_args.extend(["-PauseFilePath", str(pause_path)])

            cmd = [
                SHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", str(script), *extra_args, "-LogDirectory", str(root),
            ]
            env = dict(
                os.environ,
                WATCH_FIXTURE_ROOT=root.name,
                WATCH_WLAN_CONNECTED="1",
                WATCH_UPSTREAM="1",
                WATCH_TUNNEL="up",
                WATCH_LAN_INIT="armed",
                WATCH_KS_INIT="armed",
            )
            if env_overrides:
                env.update(env_overrides)
            proc = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True, encoding="utf-8", timeout=25)
            calls_file = root / "calls.txt"
            calls = calls_file.read_text(encoding="ascii").splitlines() if calls_file.exists() else []
            pause_exists = (root / "pause.marker").exists() if pause_setup is not None else None
            if after is not None:
                self.after_result = after(root)
            return proc.returncode, proc.stdout, proc.stderr, calls, pause_exists

    def test_evaluate_emits_redacted_json_without_mutations(self):
        code, out, err, calls, _ = self.run_watcher(["-Action", "Evaluate", "-PortalPreset", "cn"], env_overrides={"WATCH_PROBE_DEFAULT": "204"})
        self.assertEqual(code, 0, err)
        self.assertEqual(calls, [])
        self.assertNotIn("Secret-Hotel-WiFi-XYZ", out)
        self.assertNotIn("192.168.42.99", out)
        data = json.loads(out)
        self.assertEqual(data["Action"], "Evaluate")
        self.assertTrue(data["HasUpstream"])
        self.assertTrue(data["TunnelActive"])
        self.assertTrue(re.fullmatch(r"[0-9A-F]{16}", data["NetworkSignature"]))
        self.assertEqual(data["PortalStatus"], "Open")
        self.assertEqual(data["RecommendedDecision"]["State"], "Armed")
        self.assertEqual(data["RecommendedDecision"]["DesiredLanDnsGuard"], "Armed")

        code, out, err, calls, _ = self.run_watcher(["-Action", "Evaluate"], env_overrides={"WATCH_UPSTREAM": "0", "WATCH_TUNNEL": "down"})
        self.assertEqual(code, 0, err)
        self.assertEqual(calls, [])
        data = json.loads(out)
        self.assertFalse(data["HasUpstream"])
        self.assertEqual(data["RecommendedDecision"]["State"], "WaitingForNetwork")
        self.assertEqual(data["RecommendedDecision"]["DesiredLanDnsGuard"], "Suspended")

    def test_synconce_reconciles_tunnel_state_and_skips_foreign_rules(self):
        code, out, err, calls, _ = self.run_watcher(
            ["-Action", "SyncOnce"],
            env_overrides={"WATCH_UPSTREAM": "1", "WATCH_TUNNEL": "down", "WATCH_LAN_INIT": "armed"},
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["Decision"]["State"], "TunnelInactive")
        self.assertEqual(data["LanDnsGuardSync"]["Result"], "suspended")
        self.assertEqual(sum(x.startswith("disable ") for x in calls), 4)

        code, out, err, calls, _ = self.run_watcher(
            ["-Action", "SyncOnce"],
            env_overrides={"WATCH_UPSTREAM": "1", "WATCH_TUNNEL": "up", "WATCH_LAN_INIT": "suspended"},
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["Decision"]["State"], "Armed")
        self.assertEqual(data["LanDnsGuardSync"]["Result"], "armed")
        self.assertEqual(sum(x.startswith("enable ") for x in calls), 4)

        code, out, err, calls, _ = self.run_watcher(
            ["-Action", "SyncOnce"],
            env_overrides={"WATCH_UPSTREAM": "1", "WATCH_TUNNEL": "up", "WATCH_LAN_INIT": "suspended", "WATCH_LAN_FOREIGN": "1"},
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["LanDnsGuardSync"]["Result"], "foreign-rules-skipped")
        self.assertEqual(data["LanDnsGuardSync"]["ForeignRules"], ["CPPEK-LanDnsGuard-v1-CustomForeign"])
        self.assertEqual(calls, [])

    def test_watch_grace_period_and_safe_exit_behavior(self):
        # Still inside 60s grace period -> Settling keeps LanDnsGuard suspended.
        code, out, err, _, _ = self.run_watcher(
            ["-Action", "Watch", "-GraceSeconds", "60", "-PollIntervalSeconds", "2", "-MaxIterations", "2", "-KeepStateOnExit"],
            env_overrides={"WATCH_LAN_INIT": "armed"},
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["LastDecision"]["State"], "Settling")
        self.assertEqual(data["FinalLanDnsState"]["GuardState"], "suspended")

        # Elapses 15s grace period across 2 iterations -> Armed, and -KeepStateOnExit keeps it armed.
        code, out, err, _, _ = self.run_watcher(
            ["-Action", "Watch", "-GraceSeconds", "15", "-PollIntervalSeconds", "20", "-MaxIterations", "2", "-KeepStateOnExit"],
            env_overrides={"WATCH_LAN_INIT": "suspended"},
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["LastDecision"]["State"], "Armed")
        self.assertEqual(data["FinalLanDnsState"]["GuardState"], "armed")

        # Default Watch (no -KeepStateOnExit) suspends LanDnsGuard on exit so blocks are never left orphaned.
        code, out, err, _, _ = self.run_watcher(
            ["-Action", "Watch", "-GraceSeconds", "0", "-PollIntervalSeconds", "2", "-MaxIterations", "1"],
            env_overrides={"WATCH_LAN_INIT": "suspended"},
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["LastDecision"]["State"], "Armed")
        self.assertEqual(data["FinalLanDnsState"]["GuardState"], "suspended")

    def test_watch_captive_portal_manages_killswitch_only_when_opted_in(self):
        # Without -ManageKillSwitch: Portal suspends LanDnsGuard and leaves KillSwitch unchanged.
        code, out, err, calls, _ = self.run_watcher(
            ["-Action", "Watch", "-PortalPreset", "global", "-GraceSeconds", "0", "-MaxIterations", "1", "-KeepStateOnExit"],
            env_overrides={"WATCH_PROBE_SEQ": "302,302", "WATCH_LAN_INIT": "armed", "WATCH_KS_INIT": "armed"},
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["LastDecision"]["State"], "CaptivePortal")
        self.assertEqual(data["LastKillSwitchSync"]["Result"], "unchanged")
        self.assertFalse(any("CPPEK-KillSwitch-v1" in c for c in calls))

        # With -ManageKillSwitch: Portal (iter 1: two 302s across 2 preset endpoints) suspends KillSwitch; Open 204 (iter 2) re-arms KillSwitch and LanDnsGuard.
        code, out, err, calls, _ = self.run_watcher(
            ["-Action", "Watch", "-PortalPreset", "cn", "-ManageKillSwitch", "-GraceSeconds", "0", "-PollIntervalSeconds", "2", "-MaxIterations", "2", "-KeepStateOnExit"],
            env_overrides={"WATCH_PROBE_SEQ": "302,302,204", "WATCH_LAN_INIT": "armed", "WATCH_KS_INIT": "armed"},
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["LastDecision"]["State"], "Armed")
        self.assertEqual(data["FinalLanDnsState"]["GuardState"], "armed")
        self.assertIn("disable CPPEK-KillSwitch-v1-IPv6", calls)
        self.assertIn("enable CPPEK-KillSwitch-v1-IPv6", calls)

    def test_mid_session_portal_streak_ignores_single_blip_and_timeouts(self):
        # Single custom probe URL ensures 1 probe call per cycle:
        # Iter 1 (0s): 204 -> Armed.
        # Iter 2 (20s): 000 (Blocked timeout) -> stays Armed, streak=0.
        # Iter 3 (40s): 200 (1st portal hijack) -> stays Armed, streak=1.
        # Verify at max 3 iterations: still Armed.
        probe_url = "http://connect.rom.miui.com/generate_204"
        code, out, err, _, _ = self.run_watcher(
            ["-Action", "Watch", "-PortalProbeUrl", probe_url, "-PortalRecheckSeconds", "15", "-GraceSeconds", "0", "-PollIntervalSeconds", "20", "-MaxIterations", "3", "-KeepStateOnExit"],
            env_overrides={"WATCH_PROBE_SEQ": "204,000,200", "WATCH_LAN_INIT": "suspended"},
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["LastDecision"]["State"], "Armed")
        self.assertEqual(data["FinalLanDnsState"]["GuardState"], "armed")

        # Iter 4 adds 2nd consecutive 200 -> confirmed captive portal -> suspends!
        code, out, err, _, _ = self.run_watcher(
            ["-Action", "Watch", "-PortalProbeUrl", probe_url, "-PortalRecheckSeconds", "15", "-GraceSeconds", "0", "-PollIntervalSeconds", "20", "-MaxIterations", "4", "-KeepStateOnExit"],
            env_overrides={"WATCH_PROBE_SEQ": "204,000,200,200", "WATCH_LAN_INIT": "suspended"},
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["LastDecision"]["State"], "CaptivePortal")
        self.assertEqual(data["FinalLanDnsState"]["GuardState"], "suspended")

    def test_pause_marker_ttl_blocks_and_auto_expires(self):
        sim_base = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        future_iso = (sim_base + timedelta(minutes=5)).isoformat()
        expired_iso = (sim_base - timedelta(seconds=10)).isoformat()

        code, out, err, _, exists_after = self.run_watcher(
            ["-Action", "SyncOnce", "-ManageKillSwitch"],
            pause_setup=lambda p: p.write_text(json.dumps({"expiresAt": future_iso}), encoding="utf-8"),
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["Decision"]["State"], "Paused")
        self.assertEqual(data["LanDnsGuardSync"]["Result"], "suspended")
        self.assertEqual(data["KillSwitchSync"]["Result"], "suspended")
        self.assertTrue(exists_after)

        code, out, err, _, exists_after = self.run_watcher(
            ["-Action", "SyncOnce"],
            env_overrides={"WATCH_LAN_INIT": "suspended"},
            pause_setup=lambda p: p.write_text(json.dumps({"expiresAt": expired_iso}), encoding="utf-8"),
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["Decision"]["State"], "Armed")
        self.assertEqual(data["LanDnsGuardSync"]["Result"], "armed")
        self.assertFalse(exists_after)

    # --- v0.4.5: the watcher must not open the kill switch on failed probes ---------------------

    KS_RULE_DISABLE = "disable CPPEK-KillSwitch-v1-IPv6"
    KS_RULE_ENABLE = "enable CPPEK-KillSwitch-v1-IPv6"

    def test_all_failed_probes_keep_an_armed_kill_switch_armed(self):
        # Wi-Fi switch, wake or boot: the kill switch is armed, the tunnel is not up yet, so every
        # probe fails (000). That is Unknown, not a captive portal: nothing may be suspended.
        for action in (["-Action", "SyncOnce"], ["-Action", "Watch", "-MaxIterations", "3", "-PollIntervalSeconds", "5"]):
            with self.subTest(action=action[1]):
                code, out, err, calls, _ = self.run_watcher(
                    [*action, "-PortalPreset", "global", "-ManageKillSwitch", "-GraceSeconds", "0"],
                    env_overrides={"WATCH_TUNNEL": "down", "WATCH_PROBE_DEFAULT": "000", "WATCH_KS_INIT": "armed"},
                )
                self.assertEqual(code, 0, err)
                data = json.loads(out)
                decision = data["Decision"] if action[1] == "SyncOnce" else data["LastDecision"]
                self.assertEqual(decision["State"], "TunnelInactive")
                self.assertEqual(decision["DesiredKillSwitch"], "Armed")
                self.assertNotIn(self.KS_RULE_DISABLE, calls)
                if action[1] == "SyncOnce":
                    self.assertEqual(data["PortalStatus"], "Unknown")
                else:
                    self.assertEqual(data["FinalKillSwitchState"]["GuardState"], "armed")

    def test_missing_curl_is_unknown_and_keeps_the_kill_switch_armed(self):
        # Use the real Invoke-PortalHttpProbe, pointed at a folder without curl.exe.
        source = (ROOT / WATCHER).read_text(encoding="utf-8-sig")
        body = source.split("function Invoke-PortalHttpProbe {", 1)[1].split("\nfunction ", 1)[0]
        line = "$curlPath = Join-Path ([Environment]::SystemDirectory) 'curl.exe'"
        self.assertEqual(body.count(line), 1)
        body = body.replace(line, "$curlPath = Join-Path $LogDirectory 'no-curl-here.exe'")
        code, out, err, calls, _ = self.run_watcher(
            ["-Action", "SyncOnce", "-PortalPreset", "cn", "-ManageKillSwitch"],
            extra_mock="function Invoke-PortalHttpProbe {" + body,
            env_overrides={"WATCH_TUNNEL": "down", "WATCH_KS_INIT": "armed"},
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["PortalStatus"], "Unknown")
        self.assertEqual(data["Decision"]["State"], "TunnelInactive")
        self.assertNotIn(self.KS_RULE_DISABLE, calls)

    def test_real_portal_suspends_the_kill_switch_for_at_most_the_ttl(self):
        # Every probe answers 302 (a portal). The suspension starts at 0 s, is still on at 20 s and
        # ends at 40 s (>= -PortalSuspendMaxSeconds 30); the network is not treated as a portal again.
        code, out, err, calls, _ = self.run_watcher(
            ["-Action", "Watch", "-PortalPreset", "global", "-ManageKillSwitch", "-GraceSeconds", "0",
             "-PollIntervalSeconds", "20", "-PortalSuspendMaxSeconds", "30", "-MaxIterations", "4", "-KeepStateOnExit"],
            env_overrides={"WATCH_TUNNEL": "down", "WATCH_PROBE_DEFAULT": "302", "WATCH_KS_INIT": "armed"},
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(calls.count(self.KS_RULE_DISABLE), 1)
        self.assertEqual(calls.count(self.KS_RULE_ENABLE), 1)
        self.assertLess(calls.index(self.KS_RULE_DISABLE), calls.index(self.KS_RULE_ENABLE))
        self.assertEqual(data["LastDecision"]["State"], "TunnelInactive")
        self.assertEqual(data["FinalKillSwitchState"]["GuardState"], "armed")
        self.assertIn("PortalSuspendMaxSeconds", err)

    def test_watch_exit_rearms_only_a_kill_switch_it_suspended(self):
        record = "CPPEK-TunnelGuard-KillSwitchSuspended.json"
        # The watcher suspends the kill switch for a portal and stops after one check (as after
        # Ctrl+C): the finally block re-arms it, even with -KeepStateOnExit, and removes the record.
        code, out, err, calls, _ = self.run_watcher(
            ["-Action", "Watch", "-PortalPreset", "global", "-ManageKillSwitch", "-GraceSeconds", "0",
             "-MaxIterations", "1", "-KeepStateOnExit"],
            env_overrides={"WATCH_TUNNEL": "down", "WATCH_PROBE_DEFAULT": "302", "WATCH_KS_INIT": "armed"},
            after=lambda root: (root / record).exists(),
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["LastDecision"]["State"], "CaptivePortal")
        self.assertIn(self.KS_RULE_DISABLE, calls)
        self.assertIn(self.KS_RULE_ENABLE, calls)
        self.assertLess(calls.index(self.KS_RULE_DISABLE), calls.index(self.KS_RULE_ENABLE))
        self.assertEqual(data["FinalKillSwitchState"]["GuardState"], "armed")
        self.assertIn("re-armed CPPEK-KillSwitch-v1", err)
        self.assertFalse(self.after_result)

        # Already suspended before the watcher started (for example by -Action Suspend): the
        # watcher did not suspend it, so it must not re-arm it on exit.
        code, out, err, calls, _ = self.run_watcher(
            ["-Action", "Watch", "-PortalPreset", "global", "-ManageKillSwitch", "-GraceSeconds", "0",
             "-MaxIterations", "1", "-KeepStateOnExit"],
            env_overrides={"WATCH_TUNNEL": "down", "WATCH_PROBE_DEFAULT": "302", "WATCH_KS_INIT": "suspended"},
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertNotIn(self.KS_RULE_ENABLE, calls)
        self.assertEqual(data["FinalKillSwitchState"]["GuardState"], "suspended")

    def test_next_run_restores_a_suspension_left_by_a_killed_watcher(self):
        name = "CPPEK-TunnelGuard-KillSwitchSuspended.json"
        far_future = "2099-01-01T00:00:00Z"

        def stale(root):
            # The process that wrote it is gone (no process has this id and start time).
            (root / name).write_text(json.dumps({
                "owner": "CPPEK-TunnelGuard-v1", "pid": 2147480000,
                "processStartUtc": "2000-01-01T00:00:00.0000000Z",
                "suspendedAtUtc": "2026-12-02T11:00:00Z", "expiresAt": far_future, "reason": "captive-portal-portal",
            }), encoding="utf-8")

        # Without -ManageKillSwitch the decision leaves the kill switch alone, so only the recovery
        # can re-arm it.
        code, out, err, calls, _ = self.run_watcher(
            ["-Action", "SyncOnce"],
            env_overrides={"WATCH_KS_INIT": "suspended"},
            setup=stale,
            after=lambda root: (root / name).exists(),
        )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["StaleKillSwitchSuspension"], "restored-armed")
        self.assertIn(self.KS_RULE_ENABLE, calls)
        self.assertIn("did not re-arm it", err)
        self.assertFalse(self.after_result)

        # A corrupt record is ours by name and treated as stale too.
        code, out, err, calls, _ = self.run_watcher(
            ["-Action", "SyncOnce"],
            env_overrides={"WATCH_KS_INIT": "suspended"},
            setup=lambda root: (root / name).write_text("{not json", encoding="utf-8"),
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["StaleKillSwitchSuspension"], "restored-armed")
        self.assertIn(self.KS_RULE_ENABLE, calls)

        # A record with another owner is left alone.
        code, out, err, calls, _ = self.run_watcher(
            ["-Action", "SyncOnce"],
            env_overrides={"WATCH_KS_INIT": "suspended"},
            setup=lambda root: (root / name).write_text(json.dumps({"owner": "someone-else", "expiresAt": far_future}), encoding="utf-8"),
            after=lambda root: (root / name).exists(),
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["StaleKillSwitchSuspension"], "foreign-record")
        self.assertNotIn(self.KS_RULE_ENABLE, calls)
        self.assertTrue(self.after_result)

        # Evaluate (read-only) reports it without touching anything.
        code, out, err, calls, _ = self.run_watcher(["-Action", "Evaluate"], setup=stale)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["WatcherKillSwitchSuspension"], "stale")
        self.assertEqual(calls, [])

    def test_corrupt_or_incomplete_pause_marker_counts_as_expired(self):
        for label, content in (("not-json", "pause please"), ("no-expiresAt", json.dumps({"note": "x"})),
                               ("bad-time", json.dumps({"expiresAt": "tomorrow-ish"}))):
            with self.subTest(marker=label):
                code, out, err, calls, exists_after = self.run_watcher(
                    ["-Action", "SyncOnce", "-ManageKillSwitch"],
                    env_overrides={"WATCH_LAN_INIT": "suspended", "WATCH_KS_INIT": "armed"},
                    pause_setup=lambda p, c=content: p.write_text(c, encoding="utf-8"),
                )
                self.assertEqual(code, 0, err)
                data = json.loads(out)
                self.assertFalse(data["PauseMarkerActive"])
                self.assertEqual(data["Decision"]["State"], "Armed")
                self.assertNotIn(self.KS_RULE_DISABLE, calls)
                self.assertIn("pause marker is ignored", err)
                self.assertFalse(exists_after)

    def test_watch_survives_transient_failures_and_stops_after_five_in_a_row(self):
        flaky = r"""
$script:fwFailuresLeft = [int]$env:WATCH_FW_FAILS
$script:realGetNetFirewallRule = ${function:Get-NetFirewallRule}
function Get-NetFirewallRule {
    param($PolicyStore)
    if ($script:fwFailuresLeft -gt 0) {
        $script:fwFailuresLeft -= 1
        throw 'Simulated transient firewall error'
    }
    & $script:realGetNetFirewallRule -PolicyStore $PolicyStore
}
"""
        code, out, err, _, _ = self.run_watcher(
            ["-Action", "Watch", "-GraceSeconds", "0", "-MaxIterations", "3", "-KeepStateOnExit"],
            extra_mock=flaky,
            env_overrides={"WATCH_FW_FAILS": "2", "WATCH_LAN_INIT": "suspended"},
        )
        self.assertEqual(code, 0, err)
        self.assertIn("Check 1 failed (1 of 5 in a row)", err)
        self.assertIn("Check 2 failed (2 of 5 in a row)", err)
        data = json.loads(out)
        self.assertEqual(data["Iterations"], 3)
        self.assertEqual(data["LastDecision"]["State"], "Armed")

        code, out, err, _, _ = self.run_watcher(
            ["-Action", "Watch", "-GraceSeconds", "0", "-MaxIterations", "10"],
            extra_mock=flaky,
            env_overrides={"WATCH_FW_FAILS": "1000"},
        )
        self.assertNotEqual(code, 0)
        self.assertIn("Stopping: 5 failed checks in a row", err)

    def test_rejects_unsafe_portal_probe_urls(self):
        bad_urls = (
            "https://cp.cloudflare.com/generate_204",
            "http://192.168.1.1/generate_204",
            "http://127.0.0.1/generate_204",
            "http://user:pass@example.com/generate_204",
            "http://example.com/generate_204?q=1",
        )
        for bad in bad_urls:
            with self.subTest(url=bad):
                code, _, err, calls, _ = self.run_watcher(["-Action", "Evaluate", "-PortalProbeUrl", bad])
                self.assertNotEqual(code, 0)
                self.assertIn("http://", err)
                self.assertEqual(calls, [])


class TunnelGuardWatcherSourceTests(unittest.TestCase):
    """Source checks that run without PowerShell (the behaviour tests above need pwsh or powershell.exe)."""

    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / WATCHER).read_text(encoding="utf-8-sig")

    def function(self, name):
        return self.text.split(f"function {name} {{", 1)[1].split("\nfunction ", 1)[0]

    def test_failed_probes_are_unknown_and_only_portal_evidence_suspends(self):
        probe = self.function("Test-CaptivePortal204")
        self.assertRegex(probe, r"if \(\$sawPortal\) \{ return 'Portal' \}\s+'Unknown'\s+\}")
        self.assertNotIn("'Blocked'", self.text)
        decision = self.function("Resolve-GuardDecision")
        self.assertIn("if ($PortalStatus -eq 'Portal') {", decision)
        self.assertNotRegex(self.text, r"-in @\('Portal', 'Blocked'\)")

    def test_pause_marker_problems_never_mean_paused(self):
        marker = self.function("Test-PauseMarkerActive")
        self.assertEqual(marker.count("return $true"), 1)
        self.assertIn("if ((Get-WatcherUtcNow) -lt $exp) { return $true }", marker)
        self.assertTrue(marker.rstrip().endswith("$false\n}"))

    def test_watch_restores_its_kill_switch_suspension_on_exit_and_next_start(self):
        self.assertIn("exit-rearmed-kill-switch", self.text)
        self.assertIn("[Management.Automation.PsEngineEvent]::Exiting", self.text)
        self.assertEqual(self.text.count("Resolve-StaleKillSwitchSuspension -State $killSwitchState"), 2)
        self.assertNotIn("never leaves", self.text)

    def test_unlock_actions_only_warn_about_the_script_folder(self):
        for name in ("Manage-WindowsKillSwitch.ps1", "Manage-WindowsLanDnsGuard.ps1"):
            with self.subTest(script=name):
                text = (ROOT / name).read_text(encoding="utf-8-sig")
                self.assertIn("\nAssert-SafeElevatedScriptPath -WarnOnly:($Action -in @('Remove', 'Suspend'))\n", text)
                self.assertEqual(text.count("Assert-SafeElevatedScriptPath"), 2)
                self.assertIn("Disable-NetFirewallRule -PolicyStore PersistentStore -Name", text)


if __name__ == "__main__":
    unittest.main()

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
    def run_watcher(self, args, extra_mock="", env_overrides=None, pause_setup=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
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


if __name__ == "__main__":
    unittest.main()

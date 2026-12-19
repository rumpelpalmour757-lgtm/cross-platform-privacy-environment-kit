"""Check tunnel hints against routed interfaces with local fixtures only."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import unittest

from inspect_unix_network import interface_kind, iproute_defaults, route_summary


ROOT = Path(__file__).resolve().parent
POWERSHELL = shutil.which("powershell.exe" if os.name == "nt" else "pwsh")
NAMES = ("Meta", "Meta0", "Meta12", "meta_tun", "Meta-TUN", "meTa_tUn27", "Meta-TUN12",
         "MIHOMO", "clash0", "mihomo0", "singbox0", "wintun", "utun7",
         "TUN0", "wg3", "WireGuard2", "tailscale0", "sing-box_tun", "ipsec0")
META_LOOKALIKES = ("Meta-Ethernet", "Metadata Ethernet", "Meta0-Ethernet", "Meta-TUN0-backup",
                   "MetaTunnel", "Meta-TUNdriver", "Meta12port")


class TunnelNameTests(unittest.TestCase):
    def test_standalone_windows_scripts_share_the_tunnel_pattern(self):
        scripts = (
            "Test-ProxyState.ps1",
            "Inspect-WindowsProxy.ps1",
            "Inspect-WindowsFirewall.ps1",
            "Manage-WindowsKillSwitch.ps1",
            "Manage-WindowsLanDnsGuard.ps1",
            "Watch-WindowsTunnelGuard.ps1",
        )
        patterns = []
        for name in scripts:
            text = (ROOT / name).read_text(encoding="utf-8-sig")
            matches = re.findall(r"(?m)^\s*\$(?:tunnelPattern|tunnelRegex) = '([^'\n]+)'", text)
            self.assertEqual(len(matches), 1, name)
            patterns.extend(matches)
        self.assertEqual(len(set(patterns)), 1)

    def test_exact_and_numbered_names(self):
        for name in NAMES:
            with self.subTest(name=name):
                self.assertEqual(interface_kind(name, {}), "tunnel_candidate")
        for name in (*META_LOOKALIKES, "Ethernet", "wlan0", "metadata0", "acme-clash0",
                     "opportunity", "nontun0", "mihomophone", "en-wintun"):
            with self.subTest(name=name):
                self.assertNotEqual(interface_kind(name, {}), "tunnel_candidate")
        self.assertEqual(interface_kind("Meta", {"meta": "veth"}), "virtual_or_bridge")

    def test_only_forwarding_routes_contribute_tunnel_candidates(self):
        rows = [
            {"dst": "default", "dev": "enp2s0"},
            {"dst": "default", "dev": "Meta", "flags": ["linkdown"]},
            {"dst": "default", "nexthops": [{"dev": "clash0", "flags": ["dead"]}]},
            {"dst": "default", "nexthops": [{"dev": "enp2s0"}, {"dev": "singbox0", "flags": ["linkdown"]}]},
        ]
        metadata = {"idle-only": "tun"}

        def summarize():
            return route_summary(iproute_defaults(json.dumps(rows), "ipv4"), "fixture", metadata)

        self.assertEqual(summarize()["forwarding_candidate_count"], 2)
        self.assertEqual(summarize()["candidate_interface_types"], {"wired_or_wifi_candidate": 1})
        rows.append({"dst": "default", "dev": "Meta"})
        self.assertEqual(summarize()["candidate_interface_types"], {"wired_or_wifi_candidate": 1, "tunnel_candidate": 1})

    @unittest.skipUnless(POWERSHELL, "PowerShell executable unavailable")
    def test_windows_inventory_and_kill_switch_agree_on_tunnel_names(self):
        # Run the Where-Object blocks from both standalone scripts with fixture adapters.
        script = r"""
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$Plan = [pscustomobject]@{ InterfaceAliases = @('Wi-Fi') }
foreach ($file in @('Inspect-WindowsProxy.ps1', 'Manage-WindowsKillSwitch.ps1')) {
    $tokens = $errors = $null
    $path = Join-Path (Get-Location).Path $file
    $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw $errors[0] }
    $inventory = $file -eq 'Inspect-WindowsProxy.ps1'
    $var = if ($inventory) { '$tunnelPattern' } else { '$tunnelRegex' }
    $assignment = $ast.Find({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq $var }, $true)
    . ([scriptblock]::Create($assignment.Extent.Text))
    $where = $ast.Find({ param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Where-Object' -and $n.Extent.Text.Contains($var) }, $true)
    $filter = $where.CommandElements[1].ScriptBlock.GetScriptBlock()
    $adapter = [pscustomobject]@{ Name = ''; InterfaceDescription = 'Virtual adapter'; Status = 'Up'; HardwareInterface = $false }
    foreach ($name in ($env:TUNNEL_TEST_NAMES -split ',')) {
        $adapter.Name = $name
        $kept = @($adapter | Where-Object $filter).Count -eq 1
        if ($kept -ne $inventory) { throw "$file misclassified $name" }
    }
    foreach ($name in ($env:TUNNEL_TEST_LOOKALIKES -split ',')) {
        $adapter.Name = $name
        if ((@($adapter | Where-Object $filter).Count -eq 1) -eq $inventory) { throw "$file misclassified $name" }
    }
    $adapter.Name = 'Meta'
    $adapter.HardwareInterface = $true
    if (@($adapter | Where-Object $filter).Count) { throw "$file included a physical adapter" }
}
"""
        self.run_powershell_fixture(script)

    @unittest.skipUnless(POWERSHELL, "PowerShell executable unavailable")
    def test_windows_preflight_joins_up_virtual_adapters_to_active_routes(self):
        # Load the actual function without running the top-level HTTPS probe.
        script = r"""
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$path = Join-Path (Get-Location).Path 'Test-ProxyState.ps1'
$tokens = $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
$fn = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-ActiveTunnelRoutePresent' }, $true)
. ([scriptblock]::Create($fn.Extent.Text))
function Get-NetAdapter { param([switch]$IncludeHidden, $ErrorAction) $script:adapter }
function Get-NetRoute {
    param($PolicyStore, $ErrorAction)
    if ($PolicyStore -ne 'ActiveStore') { throw 'Unexpected policy store' }
    $script:route
}
$AddressFamily = 'ipv4'
$script:adapter = [pscustomobject]@{ Name = ''; InterfaceDescription = 'Virtual adapter'; Status = 'Up'; HardwareInterface = $false; ifIndex = 9 }
$script:route = [pscustomobject]@{ InterfaceIndex = 9; DestinationPrefix = '0.0.0.0/0'; State = 'Alive' }
foreach ($name in ($env:TUNNEL_TEST_NAMES -split ',')) {
    $adapter.Name = $name
    if (-not (Test-ActiveTunnelRoutePresent)) { throw "Missed $name" }
}
$lookalikes = @('Ethernet', 'metallurgy', 'Meta Ethernet', 'USB-Meta-Network', 'notwintun', 'clashmate')
foreach ($name in ($lookalikes + ($env:TUNNEL_TEST_LOOKALIKES -split ','))) {
    $adapter.Name = $name
    if (Test-ActiveTunnelRoutePresent) { throw "False positive: $name" }
}
$adapter.Name = 'Private alias'
$adapter.InterfaceDescription = 'Wintun Userspace Tunnel'
if (-not (Test-ActiveTunnelRoutePresent)) { throw 'Missed driver description' }
$adapter.HardwareInterface = $true
if (Test-ActiveTunnelRoutePresent) { throw 'Physical adapter counted as tunnel' }
$adapter.HardwareInterface = $false
$adapter.Status = 'Disconnected'
if (Test-ActiveTunnelRoutePresent) { throw 'Disconnected tunnel counted' }
$adapter.Status = 'Up'
$route.InterfaceIndex = 22
if (Test-ActiveTunnelRoutePresent) { throw 'Route on a different interface counted' }
$route.InterfaceIndex = 9
$route.State = 'Dead'
if (Test-ActiveTunnelRoutePresent) { throw 'Dead route counted' }
$route.State = 'Alive'
$route.DestinationPrefix = '10.0.0.0/8'
if (Test-ActiveTunnelRoutePresent) { throw 'Local-only route counted' }
"""
        self.run_powershell_fixture(script)

    @unittest.skipUnless(POWERSHELL, "PowerShell executable unavailable")
    def test_windows_split_defaults_require_both_halves_on_one_tunnel(self):
        # Only load definitions from the AST. Never run a probe or a firewall command.
        self.run_powershell_fixture(r"""
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
function Get-NetAdapter {
    param([switch]$IncludeHidden, $ErrorAction)
    foreach ($i in @(9, 10)) {
        [pscustomobject]@{ Name="tun$i"; InterfaceDescription='Wintun'; Status='Up'; HardwareInterface=$false; ifIndex=$i }
    }
}
function Get-NetRoute { param($PolicyStore, $ErrorAction) $script:rows }
foreach ($file in @('Test-ProxyState.ps1','Manage-WindowsKillSwitch.ps1','Manage-WindowsLanDnsGuard.ps1')) {
    $path = Join-Path (Get-Location).Path $file
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw $errors[0] }
    $fn = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-ActiveTunnelRoutePresent' }, $true)
    if ($file -ne 'Test-ProxyState.ps1') {
        $var = if ($file -eq 'Manage-WindowsKillSwitch.ps1') { '$tunnelRegex' } else { '$tunnelPattern' }
        $def = $ast.Find({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq $var }, $true)
        . ([scriptblock]::Create($def.Extent.Text))
    }
    . ([scriptblock]::Create($fn.Extent.Text))
    foreach ($family in @('ipv4','ipv6')) {
        $AddressFamily = $family
        $lo, $hi = if ($family -eq 'ipv4') { '0.0.0.0/1','128.0.0.0/1' } else { '::/1','8000::/1' }
        $first = [pscustomobject]@{ InterfaceIndex=9; DestinationPrefix=$lo; State='Alive' }
        $second = [pscustomobject]@{ InterfaceIndex=10; DestinationPrefix=$hi; State='Alive' }
        $script:rows = @($first)
        if (Test-ActiveTunnelRoutePresent) { throw "$file accepted a single $family half" }
        $script:rows = @($first,$second)
        if (Test-ActiveTunnelRoutePresent) { throw "$file combined two $family interfaces" }
        $second.InterfaceIndex = 9
        $second.State = 'Dead'
        if (Test-ActiveTunnelRoutePresent) { throw "$file included a dead $family half" }
        $second.State = 'Alive'
        if (-not (Test-ActiveTunnelRoutePresent)) { throw "$file missed a complete $family pair" }
        if ($file -eq 'Test-ProxyState.ps1') {
            $AddressFamily = if ($family -eq 'ipv4') { 'ipv6' } else { 'ipv4' }
            if (Test-ActiveTunnelRoutePresent) { throw "$file ignored the $AddressFamily restriction" }
        }
    }
}
""")

    def run_powershell_fixture(self, script):
        result = subprocess.run(
            [POWERSHELL, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
            cwd=ROOT, env=dict(os.environ, TUNNEL_TEST_NAMES=",".join(NAMES),
                               TUNNEL_TEST_LOOKALIKES=",".join(META_LOOKALIKES)),
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()

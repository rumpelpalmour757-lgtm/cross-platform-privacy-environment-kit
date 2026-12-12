"""Exercise only the Windows summary functions, with in-memory observations."""

import json
from pathlib import Path
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parent
SHELL = shutil.which("powershell.exe") or shutil.which("pwsh")
LOAD_FUNCTIONS = r"""
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$path = Join-Path (Get-Location).Path 'Collect-WindowsEvidence.ps1'
$tokens = $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
$functions = $ast.FindAll({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -in @('Get-OptionalField', 'Get-RouteSummary', 'Get-DnsSummary')
}, $false)
foreach ($fn in $functions) { . ([scriptblock]::Create($fn.Extent.Text)) }
"""


@unittest.skipUnless(SHELL, "PowerShell executable unavailable")
class WindowsEvidenceTests(unittest.TestCase):
    def run_fixture(self, fixture):
        result = subprocess.run(
            [SHELL, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", LOAD_FUNCTIONS + fixture],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_route_states_serialize_as_canonical_strings_or_null(self):
        rows = self.run_fixture(r"""
enum FixtureState {
    Connected = 1
    Disconnected = 2
    Unknown = 3
}
$states = @([FixtureState]::Connected, [FixtureState]::Disconnected, [FixtureState]::Unknown, 'connected', $null)
$routes = foreach ($i in 0..5) {
    [pscustomobject]@{ InterfaceIndex = $i; AddressFamily = 'IPv4'; DestinationPrefix = '0.0.0.0/0' }
}
$interfaces = foreach ($i in 0..4) {
    [pscustomobject]@{ InterfaceIndex = $i; AddressFamily = 'IPv4'; ConnectionState = $states[$i] }
}
$summary = Get-RouteSummary @{ Status = 'observed'; Data = $routes } @{ Status = 'observed'; Data = $interfaces }
$summary.Candidates | ConvertTo-Json
""")
        self.assertEqual([row["InterfaceState"] for row in rows],
                         ["Connected", "Disconnected", None, "Connected", None, None])

    def test_dns_fallback_requires_complete_auto_upgrade_observations(self):
        rows = self.run_fixture(r"""
$registrations = @(
    [pscustomobject]@{ ServerAddress = 'a'; AutoUpgrade = $true; AllowFallbackToUdp = $false }
    [pscustomobject]@{ ServerAddress = 'b'; AutoUpgrade = 'True'; AllowFallbackToUdp = 'True' }
    [pscustomobject]@{ ServerAddress = 'c'; AutoUpgrade = $true }
    [pscustomobject]@{ ServerAddress = 'd'; AutoUpgrade = $true; AllowFallbackToUdp = $null }
    [pscustomobject]@{ ServerAddress = 'e'; AutoUpgrade = $true; AllowFallbackToUdp = 'invalid' }
    [pscustomobject]@{ ServerAddress = 'f'; AutoUpgrade = $false }
    [pscustomobject]@{ ServerAddress = 'g'; AutoUpgrade = $true; AllowFallbackToUdp = @($false) }
)
$i = 0
$resolvers = foreach ($names in 'a', 'a,b', 'a,c', 'd', 'b,e', 'a,f', 'g') {
    $i++
    [pscustomobject]@{ InterfaceIndex = $i; AddressFamily = '2'; ServerAddresses = $names.Split(',') }
}
$summary = Get-DnsSummary @{ Status = 'observed'; Data = $resolvers } @{ Status = 'observed'; Data = $registrations }
$summary.Interfaces | ConvertTo-Json
""")
        self.assertEqual([row["AutoUpgradeCount"] for row in rows], [1, 2, 2, 1, 2, 1, 1])
        self.assertEqual([row["AutoUpgradeWithFallback"] for row in rows], [0, 1, None, None, None, 0, None])


if __name__ == "__main__":
    unittest.main()

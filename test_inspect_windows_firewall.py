"""Inspect outbound application rules using only mocked PowerShell commands."""

import json
from pathlib import Path
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parent
SHELL = shutil.which("powershell.exe") or shutil.which("pwsh")
FIXTURE = r"""
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$path = Join-Path (Get-Location).Path 'Inspect-WindowsFirewall.ps1'
$tokens = $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
$functions = $ast.FindAll({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -in @('Invoke-LocalFirewallProbe', 'Add-AllowProgramCheck', 'Get-EnabledOutboundRuleSummary')
}, $false)
foreach ($fn in $functions) { . ([scriptblock]::Create($fn.Extent.Text)) }

$warnings = New-Object 'System.Collections.Generic.List[string]'
$script:lookups = 0
$script:unreadable = $false
function New-TestRule {
    param($Key, $Name = 'fixture-private-rule', $DisplayName = 'unrelated', $Group = 'fixture-private-group', $Action = 'Allow', $Enabled = $true, $Direction = 'Outbound')
    [pscustomobject]@{
        Key = $Key; Name = $Name; DisplayName = $DisplayName; Group = $Group
        Action = $Action; Enabled = $Enabled; Direction = $Direction
    }
}
function Get-NetFirewallRule {
    param($PolicyStore, $Direction, $Enabled)
    if ($script:unreadable) { throw 'fixture-private-policy-error' }
    if ($PolicyStore -ne 'ActiveStore' -or $Direction -ne 'Outbound' -or $Enabled -ne 'True') {
        throw 'Expected a restricted outbound query'
    }
    New-TestRule 'name-only' -DisplayName 'Claude legacy'
    New-TestRule 'store-allcap' -Name 'AnthropicPBC.Claude_19.56994.1.0_x64__fixture-private-Out-Allow-AllCapabilities' -DisplayName 'AnthropicPBC.Claude_fixture-private'
    New-TestRule 'cage-proxy' -Name 'ClaudeCage-Mihomo-Outbound' -DisplayName 'ClaudeCage-Mihomo-Outbound'
    New-TestRule 'client'
    New-TestRule 'service'
    New-TestRule 'lookalikes'
    New-TestRule 'failed'
    New-TestRule 'empty'
    New-TestRule 'missing'
    New-TestRule 'invalid'
    New-TestRule 'block' -Action 'Block'
    New-TestRule 'disabled' -Enabled $false
    New-TestRule 'inbound' -Direction 'Inbound'
}
function Get-NetFirewallPortFilter { process { [pscustomobject]@{ RemotePort = '53' } } }
function Get-NetFirewallApplicationFilter {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)]$Rule)
    process {
        $script:lookups++
        switch ($Rule.Key) {
            'name-only' { [pscustomobject]@{ Program = 'Any' } }
            'store-allcap' { [pscustomobject]@{ Program = 'Any' } }
            'cage-proxy' { [pscustomobject]@{ Program = 'C:\fixture-private\mihomo.exe' } }
            'client' {
                [pscustomobject]@{ Program = 'C:\fixture-private\app\CLAUDE.EXE' }
                [pscustomobject]@{ Program = 'Claude.exe' }
            }
            'service' { [pscustomobject]@{ Program = '"C:/fixture-private folder/app/Cowork-Svc.exe"' } }
            'lookalikes' {
                [pscustomobject]@{ Program = 'C:\Claude.exe\other.exe' }
                [pscustomobject]@{ Program = 'C:\fixture-private\notclaude.exe' }
                [pscustomobject]@{ Program = 'C:\fixture-private\cowork-svc.exe.bak' }
            }
            'failed' { throw 'fixture-private-filter-error' }
            'empty' { }
            'missing' { [pscustomobject]@{ Package = 'fixture-private' } }
            'invalid' { [pscustomobject]@{ Program = $null } }
            default { throw 'Unexpected application lookup' }
        }
    }
}
"""


@unittest.skipUnless(SHELL, "PowerShell executable unavailable")
class FirewallInventoryTests(unittest.TestCase):
    def run_fixture(self, body):
        result = subprocess.run(
            [SHELL, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", FIXTURE + body],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("fixture-private", result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_program_matches_are_per_rule_and_independent_of_name_hints(self):
        data = self.run_fixture(r"""
$summary = Get-EnabledOutboundRuleSummary
[pscustomobject]@{ Summary = $summary; Lookups = $script:lookups } | ConvertTo-Json -Depth 5
""")
        summary = data["Summary"]
        self.assertEqual(summary["Counts"], {"Allow": 10, "Block": 1, "Other": 0})
        self.assertEqual(data["Lookups"], 10)
        self.assertEqual(summary["Port53OutboundBlockCount"], 1)
        self.assertEqual(summary["MsixClaudeAllowCount"], 2)
        self.assertEqual(summary["MsixClaudeAllCapabilitiesAllowCount"], 1)
        self.assertEqual(summary["ProgramChecks"], {"ClaudeExe": 1, "CoworkSvcExe": 1, "Unavailable": 4})

    def test_unreadable_rule_store_does_not_return_zero_counts(self):
        data = self.run_fixture(r"""
$script:unreadable = $true
$summary = Invoke-LocalFirewallProbe 'ActiveStore outbound rules' { Get-EnabledOutboundRuleSummary }
[pscustomobject]@{ Summary = $summary; Warnings = $warnings.ToArray() } | ConvertTo-Json -Depth 5
""")
        self.assertIsNone(data["Summary"])
        self.assertEqual(data["Warnings"], ["ActiveStore outbound rules unavailable"])

    def test_failed_collection_has_no_placeholder_and_real_zero_is_preserved(self):
        data = self.run_fixture(r"""
$profiles = @(Invoke-LocalFirewallProbe -AsCollection 'Profiles' { throw 'fixture-private-error' })
$count = Invoke-LocalFirewallProbe 'Count' { 0 }
[pscustomobject]@{ Profiles = $profiles; Count = $count; Warnings = $warnings.ToArray() } | ConvertTo-Json -Depth 5
""")
        self.assertEqual(data["Profiles"], [])
        self.assertEqual(data["Count"], 0)
        self.assertEqual(data["Warnings"], ["Profiles unavailable"])


if __name__ == "__main__":
    unittest.main()

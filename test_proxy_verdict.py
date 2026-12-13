"""Exercise the Windows probe verdicts using synthetic curl results only."""

import json
from pathlib import Path
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parent
SHELL = shutil.which("powershell.exe") or shutil.which("pwsh")


def fixture(stage, primary, direct=None):
    # Never dot-source the script. Extract only the state classification and the
    # report/exit logic, leaving out the real probe, DNS cache and preflight.
    source = (ROOT / "Test-ProxyState.ps1").read_text(encoding="utf-8-sig")
    start = source.index("        if ($observation.HttpStatus -ge 100)")
    classify = source[start:source.index("\n    } catch {", start)]
    report = source[source.index("$targets = @([pscustomobject]"):]
    if any(token in classify + report for token in (
        "Diagnostics.Process", "Get-DnsClientCache", "Get-Net", "curl.exe", "$curlPath", "Start-Process",
    )):
        raise AssertionError("Unexpected system command in simulated verdict code")
    direct_url = "[uri]'https://direct.example.invalid/'" if direct else "$null"
    samples = ",".join(map(str, primary + (direct or ())))
    return f"""
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$Stage = '{stage}'
$AddressFamily = 'ipv4'
$ProbeUrl = [uri]'https://probe.example.invalid/'
$DirectUrl = {direct_url}
$AsJson = $true
$tunnelRouteActive = $Stage -in @('normal', 'upstream-unreachable')
$samples = @({samples})
function Test-HostInDnsCache {{ param([string]$HostName) $false }}
function Invoke-HTTPSProbe {{
    param([uri]$Url)
    $i = if ($Url -eq $ProbeUrl) {{ 0 }} else {{ 3 }}
    $observation = [ordered]@{{
        CurlExitCode = $samples[$i]
        HttpStatus = $samples[$i + 1]
        TcpConnectSeconds = $samples[$i + 2]
        CurlTotalSeconds = 2
        WallMilliseconds = 2000
        State = 'probe-process-error'
    }}
    {classify}
    [pscustomobject]$observation
}}
{report}
"""


class ProbeFixtureTests(unittest.TestCase):
    def test_fixture_contains_no_real_probe(self):
        script = fixture("tun-down", (7, 0, 0))
        self.assertNotIn("Test-ActiveTunnelRoutePresent", script)
        self.assertNotIn("Test-NonPublicIpHost", script)
        self.assertIn("function Invoke-HTTPSProbe", script)
        self.assertIn("$observation.CurlExitCode", script)
        self.assertIn("FailClosedVerified = $false", script)


@unittest.skipUnless(SHELL, "PowerShell executable unavailable")
class ProbeVerdictTests(unittest.TestCase):
    def run_case(self, stage, primary, direct=None, *, matched=False):
        outcome = subprocess.run(
            [SHELL, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", fixture(stage, primary, direct)],
            cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(outcome.returncode, 0 if matched else 2, outcome.stderr)
        data = json.loads(outcome.stdout)
        self.assertIs(data["ObservationsMatchStage"], matched)
        self.assertIs(data["FailClosedVerified"], False)
        return [(row["Observation"], row["Verdict"], row["CurlExitCode"]) for row in data["Probes"]]

    def test_failed_connection_or_timeout_never_proves_blocking(self):
        for stage in ("tun-down", "client-down"):
            with self.subTest(stage=stage):
                self.assertEqual(self.run_case(stage, (7, 0, 0), (28, 0, 0)), [
                    ("no-connection-observed", "inconclusive", 7),
                    ("no-connection-observed", "inconclusive", 28),
                ])

    def test_direct_response_cannot_turn_primary_failure_into_a_pass(self):
        self.assertEqual(self.run_case("upstream-unreachable", (28, 0, 0), (0, 200, 1)), [
            ("no-connection-observed", "inconclusive", 28),
            ("https-response", "observed", 0),
        ])

    def test_http_and_tcp_evidence_take_precedence_over_curl_failure(self):
        self.assertEqual(self.run_case("tun-down", (0, 204, 1), (28, 0, 1)), [
            ("https-response", "unexpected-connectivity", 0),
            ("tcp-connected-no-https-response", "unexpected-connectivity", 28),
        ])

    def test_dns_failure_is_inconclusive(self):
        self.assertEqual(self.run_case("client-down", (6, 0, 0)), [
            ("name-resolution-failed", "inconclusive", 6),
        ])

    def test_normal_stage_still_requires_an_https_response(self):
        self.assertEqual(self.run_case("normal", (0, 200, 1), matched=True), [
            ("https-response", "observed", 0),
        ])
        self.assertEqual(self.run_case("normal", (7, 0, 0)), [
            ("no-connection-observed", "not-observed", 7),
        ])


if __name__ == "__main__":
    unittest.main()

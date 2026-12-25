"""Offline unit tests for risk_model.py (heuristic v1 multi-layer risk engine)."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import risk_model as rm


ROOT = Path(__file__).resolve().parent


def _write_zip(path: Path, members: dict[str, object]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, obj in members.items():
            zf.writestr(name, json.dumps(obj).encode("utf-8"))
    return path


class RiskModelTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name).resolve()

    def _make_sample_env(self, *, offset=8.0, locale="Chinese (Simplified)_China", gap=True, mcp=2, fail_closed=False):
        env_path = self.folder / "env.json"
        env_path.write_text(json.dumps({
            "schemaVersion": 2,
            "network": {"status": "collected", "data": {"FailClosedVerified": fail_closed}},
            "claudeLocalData": {"status": "collected", "data": {"telemetryDirectory": {"files": 5 if gap else 0}}},
            "clientBoundary": {
                "status": "collected",
                "data": {
                    "hostEnvironment": {"utcOffsetHours": offset, "detectedLocale": locale},
                    "localMcpBridges": {"claudeCliMcpServerCount": mcp, "claudeDesktopMcpServerCount": 0},
                },
            },
            "summary": {
                "checks": [
                    {"id": "host_client_boundary", "status": "gap" if gap else "pass"},
                    {"id": "local_mcp_host_bridges", "status": "gap" if mcp else "pass"},
                ]
            },
        }), encoding="utf-8")
        return env_path

    def _make_risky_export_dir(self):
        exp = self.folder / "export"
        exp.mkdir()
        (exp / "manifest.json").write_text(json.dumps({
            "created_at": "2026-12-21T21:25:06+00:00",
            "total_files": 4,
            "data_files": [{"filename": "light.zip", "export_url": "https://example.invalid/secret-token-xyz"}],
        }), encoding="utf-8")
        _write_zip(exp / "light_metadata-000.zip", {
            "users.json": [{
                "uuid": "11111111-2222-3333-4444-555555555555",
                "full_name": "Alice Example",
                "email_address": "alice@example.com",
                "verified_phone_number": None,
            }],
            "login_history.json": {
                "login_events": [
                    {
                        "timestamp": "2026-12-21T20:15:00+00:00",
                        "ip_address": "198.51.100.11",
                        "user_agent": {"browser_family": "Android", "os_family": "Android"},
                        "method": "magic_link",
                        "location_info": {"country": "US"},
                    },
                    {
                        "timestamp": "2026-12-21T20:30:00+00:00",
                        "ip_address": "203.0.113.22",
                        "user_agent": {"browser_family": "Claude", "os_family": "iOS"},
                        "method": "magic_link",
                        "location_info": {"country": "US"},
                    },
                    {
                        "timestamp": "2026-12-21T21:05:00+00:00",
                        "ip_address": "192.0.2.33",
                        "user_agent": {"browser_family": "Chrome", "os_family": "Windows"},
                        "method": "magic_link",
                        "location_info": {"country": "US"},
                    },
                ]
            },
        })
        _write_zip(exp / "reflections-000.zip", {
            "reflections/11111111-2222-3333-4444-555555555555/time_spent.json": {
                "reflections": [{"date": "2026-12-22", "seconds": 500, "unfocused_seconds": 250}]
            }
        })
        _write_zip(exp / "conversations-000.zip", {"conversations.json": []})
        return exp

    def test_three_layer_high_risk_scoring_jsonl_export_and_zero_pii_leak(self):
        env_path = self._make_sample_env()
        exp_dir = self._make_risky_export_dir()
        log_path = self.folder / "Vaccess_sample.txt"
        log_path.write_text("\n".join([
            "2026/12/22 05:00:01 from tcp:127.0.0.1:50000 accepted tcp:claude.ai:443 [tun -> proxy]",
            "2026/12/22 05:00:02 from tcp:127.0.0.1:50001 accepted tcp:160.79.104.10:443 [tun -> proxy]",
            "2026/12/22 05:00:03 from tcp:127.0.0.1:50002 accepted udp:160.79.104.10:443 [tun -> block]",
            "2026/12/22 05:00:04 from tcp:127.0.0.1:50003 accepted tcp:browser-intake-us5-datadoghq.com:443 [tun -> direct]",
            "2026/12/22 05:00:05 from tcp:127.0.0.1:50004 accepted tcp:example.com:443 [tun -> direct]",
        ]), encoding="utf-8")
        jsonl_path = self.folder / "dataset.jsonl"

        with patch("socket.socket", side_effect=AssertionError), patch("socket.getaddrinfo", side_effect=AssertionError):
            out = StringIO()
            with redirect_stdout(out):
                rc = rm.main([
                    "--env-json", str(env_path),
                    "--vaccess-log", str(log_path),
                    "--routing-file", str(ROOT / "mobile" / "android-v2rayng-claude-routing.json"),
                    "--export", str(exp_dir),
                    "--billing-window", "first_payment_24h",
                    "--payment-channel", "apple_iap",
                    "--outcome", "hold",
                    "--appeal-result", "pending",
                    "--case-tag", "case-001",
                    "--append-jsonl", str(jsonl_path),
                    "--json",
                ])
        self.assertEqual(rc, 0)
        raw_out = out.getvalue()
        report = json.loads(raw_out)

        self.assertEqual(report["modelVersion"], "heuristic-v1")
        self.assertIs(report["calibratedProbability"], False)
        self.assertEqual(report["networkCallsMade"], 0)
        self.assertEqual(report["layersObserved"], ["environment", "routing_log", "account_export"])
        self.assertEqual(report["missingLayers"], [])
        self.assertEqual(report["observableAssessment"]["tier"], "high")
        self.assertGreaterEqual(report["observableAssessment"]["score"], 80)

        sig_ids = {s["id"] for s in report["signals"]}
        for expected in (
            "env_host_timezone_mismatch",
            "env_host_locale_mismatch",
            "vaccess_claude_direct_leak",
            "export_timezone_date_split",
            "export_burst_multi_client_switch",
            "export_mobile_native_exposure",
            "export_fragile_baseline",
            "compound_multi_high_convergence",
            "compound_first_payment_window",
        ):
            self.assertIn(expected, sig_ids)

        # Ensure bundled routing passed cleanly with explicit fallback.
        self.assertTrue(report["featureRow"]["routingValid"])
        self.assertTrue(report["featureRow"]["routingExplicitProxyFallback"])
        self.assertEqual(report["featureRow"]["vaccessClaudeConnections"], 4)
        self.assertEqual(report["featureRow"]["vaccessDirectHits"], 1)

        # Verify JSONL row written and completely redacted.
        lines = jsonl_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        row = json.loads(lines[0])
        self.assertEqual(row["schema"], "risk-feature-row-v1")
        self.assertEqual(row["caseTag"], "case-001")
        self.assertEqual(row["billingWindow"], "first_payment_24h")
        self.assertEqual(row["paymentChannel"], "apple_iap")
        self.assertEqual(row["outcome"], "hold")

        combined_text = raw_out + "\n" + lines[0] + "\n" + rm.format_text_report(report)
        for secret in (
            "alice@example.com",
            "Alice Example",
            "11111111-2222-3333-4444-555555555555",
            "198.51.100.11",
            "203.0.113.22",
            "192.0.2.33",
            "secret-token-xyz",
            str(self.folder),
        ):
            self.assertNotIn(secret, combined_text)

    def test_clean_aligned_setup_scores_low_while_keeping_blind_spots(self):
        env_path = self._make_sample_env(offset=-8.0, locale="English_United States", gap=False, mcp=0, fail_closed=True)
        log_path = self.folder / "Vaccess_clean.txt"
        log_path.write_text(
            "2026/12/22 05:00:01 from tcp:127.0.0.1:50000 accepted tcp:claude.ai:443 [tun -> proxy]\n",
            encoding="utf-8",
        )
        out = StringIO()
        with redirect_stdout(out):
            rc = rm.main([
                "--env-json", str(env_path),
                "--vaccess-log", str(log_path),
                "--routing-file", str(ROOT / "routing-claude-ecosystem.json"),
                "--expected-country", "US",
                "--json",
            ])
        self.assertEqual(rc, 0)
        report = json.loads(out.getvalue())
        self.assertEqual(report["observableAssessment"]["tier"], "low")
        self.assertEqual(report["observableAssessment"]["score"], 0)
        self.assertEqual(report["missingLayers"], ["account_export"])
        self.assertEqual(len(report["blindSpots"]), 4)

    def test_rejects_empty_invocation_bad_case_tag_and_symlinks(self):
        err = StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as raised:
            rm.main([])
        self.assertEqual(raised.exception.code, 1)

        with self.assertRaises(rm.RiskModelError):
            rm.evaluate_risk(
                routing_summary={"valid": True, "ruleCount": 8, "hasExplicitProxyFallback": True, "error": None},
                case_tag="bad tag with spaces!",
            )

        target = self.folder / "real.jsonl"
        target.write_text("", encoding="utf-8")
        link = self.folder / "link.jsonl"
        try:
            link.symlink_to(target)
        except OSError:
            pass
        else:
            with self.assertRaises(rm.RiskModelError):
                rm.append_feature_row_jsonl(link, {"schema": "risk-feature-row-v1"})


if __name__ == "__main__":
    unittest.main()

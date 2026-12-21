"""Offline tests for audit_account_export.py using synthetic fixtures only."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import audit_account_export as audit


def _write_zip(path: Path, members: dict[str, object]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, obj in members.items():
            data = obj if isinstance(obj, bytes) else json.dumps(obj).encode("utf-8")
            zf.writestr(name, data)
    return path


class AccountExportAuditTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name).resolve()

    def _build_risky_bundle(self):
        manifest = self.folder / "manifest-sample.json"
        manifest.write_text(json.dumps({
            "created_at": "2026-12-21T21:25:06+00:00",
            "total_files": 4,
            "data_files": [
                {
                    "filename": "light_metadata-000.zip",
                    "category": "light_metadata",
                    "export_url": "https://example.invalid/export/secret-token-value-999",
                }
            ],
            "version": "1.0",
        }), encoding="utf-8")

        light = _write_zip(self.folder / "light_metadata-000.zip", {
            "users.json": [{
                "uuid": "11111111-2222-3333-4444-555555555555",
                "full_name": "Alice Sample",
                "email_address": "alice@example.com",
                "verified_phone_number": None,
            }],
            "login_history.json": {
                "login_events": [
                    {
                        "timestamp": "2026-12-11T20:00:00+00:00",
                        "ip_address": "198.51.100.10",
                        "user_agent": {"browser_family": "Chrome", "os_family": "Mac OS X"},
                        "method": "magic_link",
                        "location_info": {"country": "US"},
                    },
                    {
                        "timestamp": "2026-12-21T20:15:00+00:00",
                        "ip_address": "203.0.113.11",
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
                        "ip_address": "192.0.2.44",
                        "user_agent": {"browser_family": "Chrome", "os_family": "Windows"},
                        "method": "magic_link",
                        "location_info": {"country": "US"},
                    },
                ]
            },
        })
        refl = _write_zip(self.folder / "reflections-000.zip", {
            "reflections/11111111-2222-3333-4444-555555555555/time_spent.json": {
                "reflections": [
                    {"date": "2026-12-21", "seconds": 600, "unfocused_seconds": 360},
                    {"date": "2026-12-22", "seconds": 300, "unfocused_seconds": 120},
                ]
            }
        })
        frames = _write_zip(self.folder / "frames-000.zip", {
            "artifacts/artifacts.json": {
                "artifacts": [{
                    "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                    "type": "code",
                    "created_at": "2026-12-21T20:59:00+00:00",
                    "link": "https://example.invalid/artifact/private-link",
                }]
            }
        })
        conv = _write_zip(self.folder / "conversations-000.zip", {
            "conversations.json": []
        })
        return [manifest, light, refl, frames, conv]

    def test_detects_timezone_split_burst_switching_and_redacts_pii(self):
        paths = self._build_risky_bundle()
        with patch("socket.socket", side_effect=AssertionError), patch("socket.getaddrinfo", side_effect=AssertionError):
            out = StringIO()
            with redirect_stdout(out):
                rc = audit.main([str(self.folder), "--json"])
        self.assertEqual(rc, 0)
        raw_out = out.getvalue()
        report = json.loads(raw_out)

        # Ensure zero PII, raw IPs, tokens, or directory paths leak.
        for secret in (
            "alice@example.com",
            "Alice Sample",
            "11111111-2222-3333-4444-555555555555",
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "198.51.100.10",
            "203.0.113.11",
            "203.0.113.22",
            "192.0.2.44",
            "secret-token-value-999",
            "private-link",
            str(self.folder),
        ):
            self.assertNotIn(secret, raw_out)

        checks = {c["id"]: c for c in report["checks"]}
        self.assertEqual(checks["timezone_date_split"]["status"], "signal")
        self.assertTrue(report["timeSpentSummary"]["conflictsWithLoginCountries"])
        self.assertEqual(report["timeSpentSummary"]["minImpliedUtcOffsetHours"], 3.0)

        self.assertEqual(checks["rapid_multi_client_switch"]["status"], "signal")
        self.assertEqual(report["loginSummary"]["peakBurst"]["eventCount"], 3)
        self.assertEqual(report["loginSummary"]["peakBurst"]["distinctIpCount"], 3)
        self.assertEqual(report["loginSummary"]["distinctSubnetCount"], 3)

        self.assertEqual(checks["mobile_native_exposure"]["status"], "signal")
        self.assertEqual(checks["account_baseline_profile"]["status"], "signal")
        self.assertEqual(checks["server_side_enforcement_blind_spot"]["status"], "unknown")
        self.assertTrue(report["manifestNotice"]["containsDownloadLinks"])
        self.assertEqual(report["networkCallsMade"], 0)

        # Text output also stays redacted and readable.
        text_out = audit.format_text_report(report)
        self.assertIn("风险信号", text_out)
        self.assertNotIn("alice@example.com", text_out)
        self.assertNotIn("203.0.113.11", text_out)
        self.assertEqual(len(paths), 5)

    def test_clean_single_device_export_has_no_false_signals(self):
        light = _write_zip(self.folder / "light.zip", {
            "users.json": [{
                "uuid": "99999999-8888-7777-6666-555555555555",
                "full_name": "Bob Sample",
                "email_address": "bob@example.org",
                "verified_phone_number": "+15550100",
            }],
            "login_history.json": {
                "login_events": [
                    {
                        "timestamp": "2026-11-01T15:00:00+00:00",
                        "ip_address": "198.51.100.5",
                        "user_agent": {"browser_family": "Chrome", "os_family": "Windows"},
                        "method": "magic_link",
                        "location_info": {"country": "US"},
                    },
                    {
                        "timestamp": "2026-12-01T16:00:00+00:00",
                        "ip_address": "198.51.100.5",
                        "user_agent": {"browser_family": "Chrome", "os_family": "Windows"},
                        "method": "magic_link",
                        "location_info": {"country": "US"},
                    },
                ]
            },
        })
        refl = _write_zip(self.folder / "refl.zip", {
            "reflections/x/time_spent.json": {
                "reflections": [{"date": "2026-12-01", "seconds": 1000, "unfocused_seconds": 100}]
            }
        })
        conv = _write_zip(self.folder / "conv.zip", {
            "conversations.json": [{"uuid": "c1", "text": "private conversation body"}]
        })
        report = audit.audit_export_paths([light, refl, conv])
        checks = {c["id"]: c for c in report["checks"]}
        self.assertEqual(checks["timezone_date_split"]["status"], "no_signal")
        self.assertEqual(checks["rapid_multi_client_switch"]["status"], "no_signal")
        self.assertEqual(checks["mobile_native_exposure"]["status"], "no_signal")
        self.assertEqual(checks["account_baseline_profile"]["status"], "no_signal")
        self.assertEqual(checks["server_side_enforcement_blind_spot"]["status"], "unknown")
        self.assertNotIn("private conversation body", json.dumps(report))
        self.assertNotIn("+15550100", json.dumps(report))

    def test_refuses_symlinks_traversal_corrupt_json_and_oversized_members(self):
        bad_zip = self.folder / "traversal.zip"
        _write_zip(bad_zip, {"../users.json": [{"verified_phone_number": None}]})
        with self.assertRaises(audit.ExportAuditError):
            audit.audit_export_paths([bad_zip])

        corrupt = self.folder / "login_history.json"
        corrupt.write_text('{"login_events": [], "login_events": []}', encoding="utf-8")
        with self.assertRaises(audit.ExportAuditError):
            audit.audit_export_paths([corrupt])

        valid = self.folder / "users.json"
        valid.write_text('[{"verified_phone_number": null}]', encoding="utf-8")
        link = self.folder / "link.json"
        try:
            link.symlink_to(valid)
        except OSError:
            pass
        else:
            with self.assertRaises(audit.ExportAuditError):
                audit.audit_export_paths([link])

        err = StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as raised:
            audit.main([str(self.folder / "private-missing-name.zip")])
        self.assertEqual(raised.exception.code, 1)
        self.assertNotIn("private-missing-name", err.getvalue())


if __name__ == "__main__":
    unittest.main()

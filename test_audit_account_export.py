"""Offline tests for audit_account_export.py using synthetic fixtures only."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings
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
        manifest = self.folder / "manifest.json"
        manifest.write_text(json.dumps({
            "created_at": "2026-12-01T18:00:00+00:00", "total_files": 3, "data_files": [],
        }), encoding="utf-8")
        report = audit.audit_export_paths([manifest, light, refl, conv])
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


def _event(ts="2026-12-01T16:00:00+00:00", os_family="Windows", browser="Chrome", country="US",
           method="magic_link", ip="198.51.100.5"):
    return {
        "timestamp": ts, "ip_address": ip, "method": method,
        "user_agent": {"browser_family": browser, "os_family": os_family},
        "location_info": {"country": country},
    }


def _clean_members(**changes):
    """A synthetic export on which every check but the server-side one passes."""
    members = {
        "manifest.json": {"created_at": "2026-12-01T18:00:00+00:00", "total_files": 1, "data_files": []},
        "users.json": [{"verified_phone_number": "+15550100"}],
        "login_history.json": {"login_events": [_event("2026-11-01T15:00:00+00:00"), _event()]},
        "time_spent.json": {"reflections": [{"date": "2026-12-01", "seconds": 1000, "unfocused_seconds": 100}]},
        "conversations.json": [{"uuid": "c1"}],
        "artifacts.json": {"artifacts": [{"type": "code"}]},
    }
    for name, value in changes.items():
        if value is None:
            del members[f"{name}.json"]
        else:
            members[f"{name}.json"] = value
    return members


class _ExportCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name).resolve()

    def _zip(self, members, name="export.zip"):
        return _write_zip(self.folder / name, members)

    def _audit(self, members=None, extra=()):
        report = audit.audit_export_paths([self._zip(members or _clean_members()), *extra])
        return report, {check["id"]: check["status"] for check in report["checks"]}

    def _not_checked(self, report):
        return {(item["category"], item["reason"]): item["count"] for item in report["notChecked"]}

    def _run_main(self, *args):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = audit.main([str(arg) for arg in args])
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def _assert_one_line_error(self, *args):
        code, out, err = self._run_main(*args)
        self.assertEqual((code, out), (1, ""))
        self.assertRegex(err, r"\AError: [^\n]+\n\Z")
        return err


class ExportAuditRobustnessTests(_ExportCase):
    """v0.8.4 fixes. Every test here fails on the v0.8.3 script."""

    # 1. Reference time

    def test_without_manifest_time_the_date_check_is_unknown(self):
        usage = {"reflections": [{"date": "2026-12-20", "seconds": 60}]}
        manifests = {
            "absent": None,
            "no field": {"total_files": 1, "data_files": []},
            "not a time": {"created_at": "yesterday"},
            "wrong type": {"created_at": 5},
            "date only": {"created_at": "2026-12-19"},
            "no offset": {"created_at": "2026-12-19T20:00:00"},
            "overflow": {"created_at": "0001-01-01T00:00:00+14:00"},
        }
        for label, manifest in manifests.items():
            with self.subTest(label):
                report, status = self._audit(_clean_members(manifest=manifest, time_spent=usage))
                self.assertEqual(status["timezone_date_split"], "unknown")
                self.assertFalse(report["timeSpentSummary"]["conflictsWithLoginCountries"])
                self.assertIsNone(report["timeSpentSummary"]["minImpliedUtcOffsetHours"])
                self.assertEqual(report["timeSpentSummary"]["referenceStatus"], "missing")
                text = audit.format_text_report(report)
                self.assertIn("manifest.json", text)
                self.assertNotIn("至少需 UTC+", text)

    def test_offset_beyond_utc_plus_14_is_an_invalid_reference(self):
        usage = {"reflections": [{"date": "2026-12-20", "seconds": 60}]}
        for created, expected in (
            ("2026-12-19T09:59:59+00:00", "unknown"),
            ("2026-12-01T00:00:00+00:00", "unknown"),
            ("2026-12-19T10:00:00+00:00", "signal"),
        ):
            with self.subTest(created):
                report, status = self._audit(_clean_members(manifest={"created_at": created}, time_spent=usage))
                summary = report["timeSpentSummary"]
                self.assertEqual(status["timezone_date_split"], expected)
                self.assertEqual(summary["conflictsWithLoginCountries"], expected == "signal")
                self.assertEqual(summary["referenceStatus"], "usable" if expected == "signal" else "invalid")

    # 2. Skip and list instead of aborting

    def test_oversized_conversations_are_skipped_and_never_pass(self):
        with patch.object(audit, "MAX_MEMBER_BYTES", 2000):
            report, status = self._audit(_clean_members(conversations=[{"text": "x" * 3000}]))
        self.assertEqual(self._not_checked(report), {("对话列表", "超过大小上限"): 1})
        self.assertIsNone(report["accountBaseline"]["conversationsCount"])
        self.assertEqual(status["account_baseline_profile"], "unknown")
        for check in ("timezone_date_split", "rapid_multi_client_switch", "mobile_native_exposure"):
            self.assertEqual(status[check], "no_signal")
        self.assertIn("对话列表：超过大小上限", audit.format_text_report(report))

    def test_real_size_conversations_member_does_not_abort(self):
        blob = b'[{"text": "' + b"x" * (17 * 1024 * 1024) + b'"}]'
        report, status = self._audit(_clean_members(conversations=blob))
        self.assertEqual(self._not_checked(report), {("对话列表", "超过大小上限"): 1})
        self.assertEqual(status["rapid_multi_client_switch"], "no_signal")

    def test_archive_over_32_mb_is_read(self):
        path = self._zip(_clean_members())
        with zipfile.ZipFile(path, "a", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("attachment.bin", bytes(33 * 1024 * 1024))
        report = audit.audit_export_paths([path])
        self.assertEqual(report["notChecked"], [])
        self.assertEqual(report["summary"]["counts"]["no_signal"], 4)

    def test_more_than_256_entries_are_read(self):
        members = {f"projects/{number}.json": {} for number in range(400)}
        members.update(_clean_members())
        report, _ = self._audit(members)
        self.assertEqual(report["notChecked"], [])
        self.assertEqual(report["summary"]["counts"]["no_signal"], 4)

    def test_entry_limit_keeps_recognized_names_first(self):
        members = {f"projects/{number}.json": {} for number in range(20)}
        members.update(_clean_members())
        with patch.object(audit, "MAX_ZIP_ENTRIES", 10):
            report, _ = self._audit(members)
        self.assertEqual(self._not_checked(report), {("其他 JSON 文件", "超过数量上限"): 16})
        self.assertEqual(report["summary"]["counts"]["no_signal"], 4)

    def test_unrelated_empty_or_broken_files_are_listed_without_their_names(self):
        members = _clean_members()
        members.update({"projects/alice-private.json": b"", "bob-private.json": b"{broken"})
        loose = self.folder / "carol-private.json"
        loose.write_bytes(b"")
        report, status = self._audit(members, [loose])
        self.assertEqual(self._not_checked(report), {
            ("其他 JSON 文件", "空文件"): 2, ("其他 JSON 文件", "无法读取或格式损坏"): 1,
        })
        self.assertEqual(report["summary"]["counts"]["no_signal"], 4)
        for output in (json.dumps(report, ensure_ascii=False), audit.format_text_report(report)):
            self.assertNotIn("private", output)

    def test_check_with_a_skipped_input_is_unknown(self):
        affected = {
            "manifest": {"timezone_date_split"},
            "time_spent": {"timezone_date_split", "account_baseline_profile"},
            "login_history": {"timezone_date_split", "rapid_multi_client_switch", "mobile_native_exposure",
                              "account_baseline_profile"},
            "users": {"account_baseline_profile"},
            "conversations": {"account_baseline_profile"},
        }
        for name, expected in affected.items():
            for second_copy in (False, True):
                with self.subTest(name, second_copy=second_copy):
                    members = _clean_members()
                    members[f"part2/{name}.json" if second_copy else f"{name}.json"] = b"{broken"
                    report, status = self._audit(members)
                    self.assertEqual(
                        {check for check, value in status.items() if value == "unknown"},
                        expected | {"server_side_enforcement_blind_spot"},
                    )
                    self.assertEqual(len(report["notChecked"]), 1)

    def test_broken_archive_does_not_stop_the_others(self):
        broken = self.folder / "conversations-001.zip"
        broken.write_bytes(b"not an archive")
        report, status = self._audit(extra=[broken])
        self.assertEqual(self._not_checked(report), {("压缩包", "无法读取或格式损坏"): 1})
        self.assertEqual(status["account_baseline_profile"], "unknown")
        self.assertEqual(status["rapid_multi_client_switch"], "no_signal")
        # The content of an archive with an unfamiliar name could be anything.
        unnamed = self.folder / "alice-private.zip"
        unnamed.write_bytes(b"not an archive")
        report, status = self._audit(extra=[unnamed])
        self.assertEqual(set(status.values()), {"unknown"})
        self.assertNotIn("private", json.dumps(report, ensure_ascii=False))

    def test_unsafe_members_and_linked_files_are_listed(self):
        path = self._zip({**_clean_members(), "../users.json": [], "/etc/login_history.json": {}})
        link = zipfile.ZipInfo("time_spent.json.json")
        link.external_attr = 0o120777 << 16
        with zipfile.ZipFile(path, "a") as archive:
            archive.writestr(link, "/etc/passwd")
        report = audit.audit_export_paths([path])
        self.assertEqual(self._not_checked(report), {
            ("账号资料", "链接、特殊文件或不安全路径"): 1,
            ("登录历史", "链接、特殊文件或不安全路径"): 1,
            ("使用时长", "链接、特殊文件或不安全路径"): 1,
        })
        self.assertEqual(report["accountBaseline"]["userRecords"], 1)
        try:
            (self.folder / "conversations.json").symlink_to(path)
        except OSError:
            self.skipTest("symbolic links are not available")
        report = audit.audit_export_paths([self.folder])
        self.assertEqual(self._not_checked(report)[("对话列表", "链接、特殊文件或不安全路径")], 1)

    def test_directory_limits_are_listed(self):
        self._zip(_clean_members(), "a.zip")
        for number in range(3):
            (self.folder / f"z{number}.json").write_text("{}", encoding="utf-8")
        with patch.object(audit, "MAX_DIR_FILES", 2):
            report = audit.audit_export_paths([self.folder])
        self.assertEqual(self._not_checked(report), {("其他 JSON 文件", "超过数量上限"): 2})
        (self.folder / "1/2/3/4/5").mkdir(parents=True)
        report = audit.audit_export_paths([self.folder])
        self.assertEqual(self._not_checked(report), {("子目录", "目录层级过深"): 1})
        self.assertEqual(report["summary"]["counts"]["no_signal"], 0)

    def test_memory_and_decompression_limits_hold(self):
        # Total decompressed size, also when every member is damaged.
        path = self._zip({**_clean_members(), **{f"p{n}/users.json": b" " * 5000 for n in range(10)}})
        with patch.object(audit, "MAX_TOTAL_JSON_BYTES", 12_000):
            report = audit.audit_export_paths([path])
        found = self._not_checked(report)
        self.assertGreaterEqual(found[("账号资料", "超过大小上限")], 8)
        # A central directory larger than one permitted read is not loaded.
        with patch.object(audit, "MAX_ZIP_READ_BYTES", 300):
            err = self._assert_one_line_error(path)
        self.assertIn("too large", err)
        # Archive size.
        users = self.folder / "users.json"
        users.write_text("[]", encoding="utf-8")
        with patch.object(audit, "MAX_ZIP_BYTES", 100):
            report = audit.audit_export_paths([path, users])
        self.assertEqual(self._not_checked(report), {("压缩包", "超过大小上限"): 1})
        # Rows.
        with patch.object(audit, "MAX_LOGIN_EVENTS", 1):
            report, status = self._audit()
        self.assertEqual(self._not_checked(report), {("登录历史", "超过数量上限"): 1})
        self.assertEqual(status["rapid_multi_client_switch"], "unknown")

    def test_nested_archive_is_listed(self):
        report, status = self._audit({**_clean_members(), "conversations-000.zip": b"PK"})
        self.assertEqual(self._not_checked(report), {("压缩包内的压缩包", "不会再次解压"): 1})
        self.assertEqual(status["account_baseline_profile"], "unknown")
        self.assertEqual(status["mobile_native_exposure"], "no_signal")

    # 3. Only listed values are printed

    def test_free_text_fields_are_mapped_to_fixed_labels(self):
        secret = "alice@example.com"
        events = [
            _event(os_family=secret, browser=secret, country=secret, method=secret),
            _event(os_family=[secret], browser={secret: 1}, country=[secret], method={secret: 1}),
            _event(country="u\u017f"),
            _event(country="1A"),
            _event(country=" us ", method="Magic_Link", os_family="windows 11"),
        ]
        members = _clean_members(
            login_history={"login_events": events},
            artifacts={"artifacts": [{"type": secret}, {"type": [secret]}, {"type": "Code"}, {}]},
        )
        self._zip(members)
        for flags in ((), ("--json",)):
            code, out, _err = self._run_main(self.folder, *flags)
            self.assertEqual(code, 0)
            self.assertNotIn("alice", out.lower())
            self.assertIn("其他", out)
        report = json.loads(out)
        self.assertEqual(report["loginSummary"]["countries"], ["US", "其他"])
        self.assertEqual(report["loginSummary"]["methods"], {"magic_link": 3, "其他": 2})
        self.assertEqual(report["loginSummary"]["osFamilies"], ["Windows", "其他"])
        self.assertEqual(report["accountBaseline"]["artifactTypes"], ["code", "unknown", "其他"])

    # 4. Desktop and mobile, phone field

    def test_desktop_claude_logins_are_not_mobile(self):
        cases = [
            ("Windows", "Claude", "no_signal"), ("Mac OS X", "Claude", "no_signal"),
            ("Linux", "Claude", "no_signal"), ("Ubuntu", "Aibo", "no_signal"),
            ("Other", "Chrome", "unknown"), (None, "Chrome", "unknown"), ("Plan 9", "Claude", "unknown"),
        ]
        for os_family, browser, expected in cases:
            with self.subTest(os_family=os_family, browser=browser):
                events = [_event("2026-11-01T15:00:00+00:00"), _event(os_family=os_family, browser=browser)]
                report, status = self._audit(_clean_members(login_history={"login_events": events}))
                self.assertEqual(report["loginSummary"]["mobileNativeEventCount"], 0)
                self.assertEqual(status["mobile_native_exposure"], expected)

    def test_missing_phone_field_is_unknown(self):
        for users, expected, status_expected in (
            ([{}], None, "unknown"),
            ([{"verified_phone_number": ["x"]}], None, "unknown"),
            ([{"verified_phone_number": None}, {}], None, "unknown"),
            ([{"verified_phone_number": "  "}], False, "signal"),
        ):
            with self.subTest(users=users):
                report, status = self._audit(_clean_members(users=users))
                self.assertIs(report["accountBaseline"]["phoneVerified"], expected)
                self.assertEqual(status["account_baseline_profile"], status_expected)
                if expected is None:
                    self.assertNotIn("未绑定", audit.format_text_report(report))

    # 5. Malformed exports

    def test_damaged_members_are_skipped(self):
        path = self._zip(_clean_members())
        raw = bytearray(path.read_bytes())
        with zipfile.ZipFile(path) as archive:
            info = archive.getinfo("conversations.json")
        start = info.header_offset + 30 + len("conversations.json")
        raw[start:start + info.compress_size] = b"\xff" * info.compress_size
        path.write_bytes(raw)
        report = audit.audit_export_paths([path])
        self.assertEqual(self._not_checked(report), {("对话列表", "无法读取或格式损坏"): 1})

        # Unsupported method and encryption flag, set in the central directory.
        for offset, value in ((10, 99), (10, 14), (8, 1)):
            with self.subTest(offset=offset, value=value):
                path = self._zip(_clean_members())
                raw = bytearray(path.read_bytes())
                name_at = raw.rindex(b"conversations.json")
                raw[name_at - 46 + offset] = value
                path.write_bytes(raw)
                report = audit.audit_export_paths([path])
                self.assertEqual(self._not_checked(report), {("对话列表", "无法读取或格式损坏"): 1})

    def test_zip_warnings_do_not_print_member_names(self):
        self._zip(_clean_members())
        real_open = zipfile.ZipFile.open

        def warn_then_open(archive, info, *args, **kwargs):
            if info.filename == "conversations.json":
                warnings.warn("Overlapped entries: 'alice-private.json' (possible zip bomb)")
            return real_open(archive, info, *args, **kwargs)

        with warnings.catch_warnings(), patch.object(zipfile.ZipFile, "open", warn_then_open):
            warnings.simplefilter("always")
            code, out, err = self._run_main(self.folder, "--json")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(self._not_checked(json.loads(out)), {("对话列表", "无法读取或格式损坏"): 1})

    def test_damaged_only_input_gives_one_line_error(self):
        path = self._zip({"users.json": b'[{"verified_phone_number": null}]' * 9})
        raw = bytearray(path.read_bytes())
        raw[40:50] = b"\xff" * 10
        path.write_bytes(raw)
        self._assert_one_line_error(path)
        for number, payload in enumerate((
            {"reflections": 5}, {"login_events": 5}, {"artifacts": {}, "reflections": 7},
        )):
            loose = self.folder / f"renamed{number}.json"
            loose.write_text(json.dumps(payload), encoding="utf-8")
            with self.subTest(payload=payload):
                self._assert_one_line_error(loose)

    def test_bad_rows_are_skipped_and_counted(self):
        rows = [
            {"date": "2026-12-01", "seconds": 1000},
            {"date": "2026-12-01", "seconds": float("inf")},
            {"date": "2026-12-01", "seconds": float("nan")},
            {"date": "2026-12-01", "seconds": 10 ** 400},
            {"date": "2026-12-01", "seconds": -5},
            {"date": "2026-12-01", "seconds": 5, "unfocused_seconds": float("inf")},
            {"date": "9999-12-31", "seconds": 5},
            {"date": 5, "seconds": 5},
            "text",
        ]
        events = [
            _event("2026-11-01T15:00:00+00:00"), _event(),
            _event("0001-01-01T00:00:00+14:00"), _event("9999-12-31T23:59:59+00:00"), _event(5), 7,
            {"timestamp": "2026-12-01T16:00:00+00:00", "ip_address": ["x"], "user_agent": 5, "location_info": 5},
            _event(ip="fe80::1%eth0"),
        ]
        report, status = self._audit(_clean_members(
            time_spent={"reflections": rows}, login_history={"login_events": events},
            manifest={"created_at": "2026-12-01T18:00:00+00:00", "data_files": 5, "total_files": 10 ** 400},
        ))
        counts = {}
        for item in report["notChecked"]:
            self.assertEqual(item["reason"], "含无效条目")
            counts[item["category"]] = counts.get(item["category"], 0) + item["count"]
        self.assertEqual(counts, {"使用时长": 8, "登录历史": 4})
        self.assertEqual(report["timeSpentSummary"]["totalSeconds"], 1000)
        self.assertEqual(report["loginSummary"]["eventCount"], 4)
        self.assertIsNone(report["manifestNotice"]["totalFilesDeclared"])
        self.assertNotIn("no_signal", status.values())
        json.loads(json.dumps(report, allow_nan=False))


class ExportAuditReviewTests(_ExportCase):
    """Follow-up fixes to the first v0.8.4 commit."""

    COPY_SUFFIXES = (" (1)", "(2)", "-1", "-000", "_2", " 2", " copy", " copy 2", " - Copy (3)", " - 副本")

    # Skipped or readable copies are matched by name

    def test_skipped_copy_with_a_suffixed_name_makes_its_checks_unknown(self):
        login_checks = {"timezone_date_split", "rapid_multi_client_switch", "mobile_native_exposure",
                        "account_baseline_profile"}
        self._zip(_clean_members())
        for suffix in self.COPY_SUFFIXES:
            for blob, reason in ((b"", "空文件"), (b'{"login_events": [', "无法读取或格式损坏"),
                                 (b'{"login_events": []}' + b" " * 3000, "超过大小上限")):
                for loose in (True, False):
                    with self.subTest(suffix=suffix, reason=reason, loose=loose):
                        name = f"login_history{suffix}.json"
                        extra = self.folder / (name if loose else "light_metadata-001.zip")
                        extra.write_bytes(blob) if loose else _write_zip(extra, {name: blob})
                        with patch.object(audit, "MAX_MEMBER_BYTES", 2000):
                            report = audit.audit_export_paths([self.folder])
                        extra.unlink()
                        self.assertEqual(self._not_checked(report), {("登录历史", reason): 1})
                        status = {check["id"]: check["status"] for check in report["checks"]}
                        self.assertEqual({status[check] for check in login_checks}, {"unknown"})

    def test_other_known_names_accept_a_copy_suffix(self):
        for name in ("time_spent", "users", "conversations", "artifacts"):
            with self.subTest(name):
                report, _ = self._audit({**_clean_members(), f"{name} (1).json": b"{broken"})
                self.assertEqual(report["notChecked"][0]["affects"], [report["notChecked"][0]["category"]])
        # A skipped file whose name mentions a kind may be part of it, so that kind is affected.
        report, status = self._audit({**_clean_members(), "users-of-alice.json": b"{broken"})
        self.assertEqual(self._not_checked(report), {("账号资料", "无法读取或格式损坏"): 1})
        self.assertEqual(status["account_baseline_profile"], "unknown")

    def test_readable_copy_with_a_suffixed_name_is_used(self):
        report, status = self._audit(_clean_members(), [])
        self.assertEqual(status["account_baseline_profile"], "no_signal")
        members = _clean_members(users=None)
        members["users (1).json"] = [{"verified_phone_number": None}]
        report, status = self._audit(members)
        self.assertIs(report["accountBaseline"]["phoneVerified"], False)
        self.assertEqual(status["account_baseline_profile"], "signal")
        # The structure decides when the name says something else.
        members = _clean_members(login_history=None)
        members["users (1).json"] = {"login_events": [_event(os_family="iOS")]}
        report, status = self._audit(members)
        self.assertEqual(report["notChecked"], [])
        self.assertEqual(status["mobile_native_exposure"], "signal")

    # Memory

    def test_unused_or_long_values_are_not_retained(self):
        extra = {"x": [[], []], "full_name": "alice"}
        event = {**_event(method="m" * 5000), **extra}
        event["user_agent"] = {**event["user_agent"], **extra, "os_family": [[]] * 9}
        event["location_info"] = {**event["location_info"], **extra}
        rows = [{"date": "2026-12-01", "seconds": 10 ** 400, "unfocused_seconds": [[]], **extra}]
        bundle = audit._load_export_bundle([self._zip(_clean_members(
            login_history={"login_events": [event]}, time_spent={"reflections": rows},
            users=[{"verified_phone_number": None}] * 3000,
        ))])
        self.assertEqual((len(bundle.login_events), len(bundle.time_spent)), (1, 1))
        for row in (*bundle.login_events, *bundle.time_spent):
            self.assertIsInstance(row, tuple)
            for value in row:
                self.assertNotIsInstance(value, (list, dict))
                self.assertLess(len(repr(value)), 200)
        self.assertLess(len(bundle.phone_states), 4)
        report, _ = self._audit(_clean_members(users=[{"verified_phone_number": None}] * 3000))
        self.assertEqual(report["accountBaseline"]["userRecords"], 3000)

    # Reference time

    def test_one_manifest_without_a_time_makes_the_reference_unknown(self):
        usage = {"reflections": [{"date": "2026-06-01", "seconds": 60}]}
        members = _clean_members(manifest={"total_files": 1}, time_spent=usage)
        members["old/manifest.json"] = {"created_at": "2026-05-31T23:00:00Z"}
        report, status = self._audit(members)
        self.assertEqual(status["timezone_date_split"], "unknown")
        self.assertFalse(report["timeSpentSummary"]["conflictsWithLoginCountries"])
        self.assertIn("同一次导出", audit.format_text_report(report))

    # Switching

    def test_burst_without_usable_ip_or_client_is_unknown(self):
        def run(events):
            report, status = self._audit(_clean_members(login_history={"login_events": events}))
            detail = next(c["detail"] for c in report["checks"] if c["id"] == "rapid_multi_client_switch")
            return status["rapid_multi_client_switch"], detail

        times = [f"2026-12-01T16:0{minute}:00+00:00" for minute in range(4)]
        for ip in (None, 7, ""):
            with self.subTest(ip=ip):
                status, detail = run([_event(ts, ip=ip) for ts in times])
                self.assertEqual(status, "unknown")
                self.assertIn("4 次", detail)
        self.assertEqual(run([_event(ts, os_family=None, browser=None) for ts in times])[0], "unknown")
        self.assertEqual(run([_event(ts, ip=None if ts == times[0] else "198.51.100.5") for ts in times])[0], "unknown")
        self.assertEqual(run([_event(ts) for ts in times])[0], "no_signal")
        self.assertEqual(run([_event(ts, ip=f"198.51.100.{n}") for n, ts in enumerate(times)])[0], "signal")
        self.assertEqual(run([_event(ts, ip=None) for ts in times[:2]])[0], "no_signal")
        # The incomplete window need not be the busiest one.
        busy = [_event(f"2026-11-01T10:0{minute}:00+00:00") for minute in range(6)]
        self.assertEqual(run(busy + [_event(ts, ip=None) for ts in times])[0], "unknown")

    def test_archive_and_its_extracted_copy_count_once(self):
        members = _clean_members(login_history={"login_events": [
            _event("2026-12-01T15:40:00+00:00"), _event(ip="203.0.113.9"),
        ]})
        self._zip(members, "light_metadata.zip")
        for name, value in members.items():
            (self.folder / name).write_text(json.dumps(value), encoding="utf-8")
        report = audit.audit_export_paths([self.folder])
        status = {check["id"]: check["status"] for check in report["checks"]}
        self.assertEqual(report["loginSummary"]["eventCount"], 2)
        self.assertEqual(report["timeSpentSummary"]["totalSeconds"], 1000)
        self.assertEqual(status["rapid_multi_client_switch"], "no_signal")
        # A full row limit is not exceeded by a copy.
        with patch.object(audit, "MAX_LOGIN_EVENTS", 2):
            self.assertEqual(audit.audit_export_paths([self.folder])["notChecked"], [])
        # Repeated rows inside one file are kept.
        report, _ = self._audit(_clean_members(login_history={"login_events": [_event()] * 3}))
        self.assertEqual(report["loginSummary"]["eventCount"], 3)

    def test_windows_phone_is_not_desktop_windows(self):
        for name in ("Windows Phone", "windows  mobile", "Windows Phone 8.1"):
            with self.subTest(name):
                events = [_event("2026-11-01T15:00:00+00:00"), _event(os_family=name, browser="IE Mobile")]
                report, status = self._audit(_clean_members(login_history={"login_events": events}))
                self.assertEqual(status["mobile_native_exposure"], "unknown")
                self.assertEqual(report["loginSummary"]["osFamilies"], ["Windows", "其他"])


class ExportAuditSecondReviewTests(_ExportCase):
    """Fixes after the second review of v0.8.4."""

    TIMES = tuple(f"2026-12-01T16:0{minute}:00+00:00" for minute in range(4))

    def _switch(self, events):
        report, status = self._audit(_clean_members(login_history={"login_events": events}))
        detail = next(c["detail"] for c in report["checks"] if c["id"] == "rapid_multi_client_switch")
        return status["rapid_multi_client_switch"], detail, report["loginSummary"]

    # Switching

    def test_unusable_client_values_cannot_be_compared(self):
        for values in (["a" * 101, "b" * 101, "c" * 101], [["a"], ["b"], ["c"]], [1, 2, 3],
                       [{"a": 1}, True, 1.5], ["N/A", "n/a", "None"], ["redacted"] * 3):
            for field in ("browser", "os_family"):
                with self.subTest(field=field, values=[repr(value)[:12] for value in values]):
                    events = [_event(ts, **{field: value}) for ts, value in zip(self.TIMES, values)]
                    status, detail, _ = self._switch(events)
                    self.assertEqual(status, "unknown")
                    self.assertIn("3 次缺少可用", detail)
        # Short names that are not on the list can still be told apart.
        events = [_event(ts, browser=f"Browser {ts}") for ts in self.TIMES]
        self.assertEqual(self._switch(events)[0], "signal")

    def test_switching_outside_the_busiest_window_is_found(self):
        busy = [_event(f"2026-12-01T10:{minute:02}:00+00:00") for minute in range(0, 60, 10)]
        ips = [_event(f"2026-12-05T10:0{n}:00+00:00", ip=f"198.51.{n}.7") for n in range(3)]
        clients = [_event(f"2026-12-05T10:0{n}:00+00:00", browser=name)
                   for n, name in enumerate(("Chrome", "Firefox", "Safari"))]
        for burst in (ips, clients):
            status, detail, login = self._switch(busy + burst)
            self.assertEqual(status, "signal")
            self.assertIn("记录到 3 次登录", detail)
            self.assertEqual(login["peakBurst"]["startTimestampUtc"], "2026-12-05T10:00:00Z")
        # Without a window that meets the threshold the busiest one is reported.
        status, detail, _ = self._switch(busy + ips[:2])
        self.assertEqual(status, "no_signal")
        self.assertIn("峰值 6 次", detail)

    def test_text_that_is_not_an_address_is_not_a_shared_ip(self):
        for ip in ("redacted", "N/A", "unknown", "0.0.0.0", "::", "198.51.100.x", "alice-home"):
            with self.subTest(ip):
                status, _, login = self._switch([_event(ts, ip=ip) for ts in self.TIMES])
                self.assertEqual(status, "unknown")
                self.assertEqual((login["distinctIpCount"], login["distinctSubnetCount"]), (0, 0))
                self.assertEqual({row["ipAlias"] for row in login["redactedTimeline"]}, {"unknown"})
        # One address written in two ways is one address.
        events = [_event(ts, ip=ip) for ts, ip in zip(self.TIMES, ("2001:DB8::1", "2001:db8:0::1", "2001:db8::1"))]
        status, _, login = self._switch(events)
        self.assertEqual((status, login["distinctIpCount"]), ("no_signal", 1))

    def test_missing_client_field_is_not_a_second_client(self):
        for missing in ({"browser": None}, {"os_family": None}, {"os_family": None, "browser": None},
                        {"browser": ["x"]}, {"os_family": "Other"}):
            with self.subTest(missing=missing):
                events = [_event(self.TIMES[0]), _event(self.TIMES[1]), _event(self.TIMES[2], **missing)]
                status, detail, login = self._switch(events)
                self.assertEqual(status, "unknown")
                self.assertIn("1 次缺少可用", detail)
                self.assertEqual(login["peakBurst"]["distinctClientCount"], 1)

    def test_known_differences_count_when_the_other_field_is_missing(self):
        # Passes before the fix too: guards against losing real signals.
        for field, values in (("os_family", ("Windows", "iOS", "iOS")), ("browser", ("Chrome", "Firefox", "Chrome"))):
            other = "browser" if field == "os_family" else "os_family"
            events = [_event(ts, **{field: value, other: None}) for ts, value in zip(self.TIMES, values)]
            status, _, login = self._switch(events)
            self.assertEqual((status, login["peakBurst"]["distinctClientCount"]), ("signal", 2))

    # Files left out

    def test_skipped_file_that_mentions_a_known_name_affects_that_kind(self):
        for name in ("login_history_part2.json", "login_history-old.json", "login_history（1）.json",
                     "login_history 拷贝.json", "batch-0000-login_history.json", "login_history.json.json",
                     "Login-History.json", "loginHistory2.json"):
            with self.subTest(name):
                report, status = self._audit({**_clean_members(), name: b"{broken"})
                self.assertEqual(self._not_checked(report), {("登录历史", "无法读取或格式损坏"): 1})
                self.assertEqual(set(status.values()), {"unknown"})
        report, status = self._audit({**_clean_members(), "users and conversations.json": b""})
        self.assertEqual(report["notChecked"][0]["affects"], ["账号资料", "对话列表"])
        report, status = self._audit({**_clean_members(), "my-manifest.json": b""})
        self.assertEqual(status["timezone_date_split"], "unknown")

    def test_readable_file_that_is_not_recognized_is_listed(self):
        rows = [_event(), _event(os_family="iOS")]
        report, status = self._audit({**_clean_members(), "other.json": rows, "empty.json": {}})
        self.assertEqual(self._not_checked(report), {("其他 JSON 文件", "内容未识别"): 1})
        self.assertEqual(status["mobile_native_exposure"], "no_signal")
        report, status = self._audit({**_clean_members(), "login_history_part2.json": rows})
        self.assertEqual(self._not_checked(report), {("登录历史", "内容未识别"): 1})
        self.assertEqual(status["mobile_native_exposure"], "unknown")

    def test_oddly_named_archive_members_are_not_passed_over(self):
        members = _clean_members()
        login = members.pop("login_history.json")
        for name in ("login_history.json ", "login_history.json.", "login_history.json. ."):
            with self.subTest(name):
                report, _ = self._audit({**members, name: login})
                self.assertEqual(report["loginSummary"]["eventCount"], 2)
                self.assertEqual(report["notChecked"], [])
        report, status = self._audit({**_clean_members(), "login_history.json/": login})
        self.assertEqual(self._not_checked(report), {("登录历史", "无法读取或格式损坏"): 1})
        self.assertEqual(status["rapid_multi_client_switch"], "unknown")
        report, _ = self._audit({**_clean_members(), "folder.json/": b""})
        self.assertEqual(report["notChecked"], [])

    def test_directory_file_limit_keeps_recognized_names_first(self):
        for number in range(256):
            (self.folder / f"a{number}.json").write_text("{}", encoding="utf-8")
        nested = self.folder / "z"
        nested.mkdir()
        for name, value in _clean_members().items():
            (nested / name).write_text(json.dumps(value), encoding="utf-8")
        report = audit.audit_export_paths([self.folder])
        self.assertEqual(self._not_checked(report), {("其他 JSON 文件", "超过数量上限"): 6})
        self.assertEqual(report["summary"]["counts"]["no_signal"], 4)
        with patch.object(audit, "MAX_DIR_FILES", 0):
            self.assertIn("count limit", self._assert_one_line_error(self.folder))

    def test_read_error_in_a_loose_file_skips_only_that_file(self):
        for name, value in _clean_members().items():
            (self.folder / name).write_text(json.dumps(value), encoding="utf-8")
        real_read = audit._read_bounded

        def failing_read(stream, max_bytes):
            if os.path.sameopenfile(stream.fileno(), broken.fileno()):
                raise OSError(5, "Input/output error")
            return real_read(stream, max_bytes)

        login = self.folder / "login_history.json"
        with login.open("rb") as broken, patch.object(audit, "_read_bounded", failing_read):
            report = audit.audit_export_paths([self.folder])
            self._assert_one_line_error(login)
        self.assertEqual(self._not_checked(report), {("登录历史", "无法读取或格式损坏"): 1})
        status = {check["id"]: check["status"] for check in report["checks"]}
        self.assertEqual(status["rapid_multi_client_switch"], "unknown")


if __name__ == "__main__":
    unittest.main()

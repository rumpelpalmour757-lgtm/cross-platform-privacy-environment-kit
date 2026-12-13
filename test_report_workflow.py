"""End-to-end report checks using synthetic evidence, without external connections."""

from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import audit_client_boundary
import environment_report as er
import live_network
import network_monitor
from share_report import CHECK_LABELS_ZH


ROOT = Path(__file__).resolve().parent
PRIVATE = "local-only-fixture-name"


def evidence():
    return {
        "platform": "Linux",
        "network": {"status": "collected", "data": {}},
        "clientBoundary": {"status": "collected", "data": {
            "hostEnvironment": {"timezoneName": PRIVATE, "detectedLocale": PRIVATE},
            "boundaryNotes": [PRIVATE],
        }},
        "claudeLocalData": {"status": "collected", "data": {
            "files": 0, "bytes": 0, "unsafe_or_unavailable": 0,
        }},
        "privateMemo": PRIVATE,
    }


def checks(report):
    return {item["id"]: item["status"] for item in report["summary"]["checks"]}


def download(html):
    link = re.search(r'download="privacy-summary.html"[^>]*;base64,([^"]+)"', html)
    return b64decode(link[1], validate=True).decode("utf-8")


class ReportWorkflowTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.source = self.root / "data.json"
        self.source.write_text(json.dumps(evidence()), encoding="utf-8")
        self.share = self.root / "public.html"
        self.full = self.root / "personal.html"
        self.out = self.root / "private.json"
        self.stdout = io.StringIO()
        self.stderr = io.StringIO()

    def invoke(self, *args):
        with redirect_stdout(self.stdout), redirect_stderr(self.stderr):
            return er.main(list(map(str, args)))

    def test_export_button_cli_and_static_reimport_match_without_free_text(self):
        with patch.object(live_network, "collect", side_effect=AssertionError("offline only")):
            self.assertEqual(self.invoke("--from-json", self.source, "--html-out", self.full,
                                         "--share-out", self.share, "--json-out", self.out), 0)
        report = json.loads(self.out.read_text(encoding="utf-8"))
        page = self.full.read_text(encoding="utf-8")
        public = self.share.read_text(encoding="utf-8")
        self.assertIn(PRIVATE, page)
        self.assertEqual(public, download(page))
        self.assertNotIn(PRIVATE, public)
        self.assertNotIn("privateMemo", public)
        self.assertEqual(self.stdout.getvalue(), "")
        self.assertEqual(self.stderr.getvalue(), "")
        self.assertEqual(set(checks(report)), set(CHECK_LABELS_ZH))
        self.assertTrue(all(checks(report)[k] == "unknown" for k in checks(report) if k.startswith("live_")))

    def test_import_never_trusts_cached_pass_or_invokes_a_probe(self):
        with patch.object(live_network, "collect", side_effect=AssertionError("offline only")):
            for source in (evidence(), {}, {"network": {"status": "unavailable"}}):
                source["summary"] = {"checks": [{"id": "live_wifi", "status": "pass", "detail": PRIVATE}]}
                source["liveNetwork"] = {"schema": 1, "wifi": {"changed": True, "status": "pass"}}
                self.source.write_text(json.dumps(source), encoding="utf-8")
                self.invoke("--from-json", self.source, "--share-out", self.share, "--json-out", self.out)
                self.assertEqual(checks(json.loads(self.out.read_text(encoding="utf-8")))["live_wifi"], "unknown")
                self.assertNotIn(PRIVATE, self.share.read_text(encoding="utf-8"))

    def test_history_follows_the_input_mode_even_if_a_saved_report_claims_to_be_current(self):
        data = evidence()
        stamp = "2001-02-03T04:05:06Z"
        data.update(evidenceOrigin="current_run", generatedAtUtc=stamp,
                    liveNetwork={"schema": 1, "baseline": {"ipv4": "tls", "ipv6": "no_address"}})
        self.source.write_text(json.dumps(data), encoding="utf-8")
        with patch.object(er, "build_report", side_effect=AssertionError("offline")):
            self.assertEqual(self.invoke("--from-json", self.source, "--share-out", self.share,
                                         "--html-out", self.full, "--json-out", self.out), 0)
        replay = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(replay["evidenceOrigin"], "saved_report")
        self.assertEqual(replay["generatedAtUtc"], stamp)
        layers = {row["id"]: row["evidenceTier"] for row in replay["summary"]["checks"]}
        self.assertEqual(layers["live_dns"], "saved_probe")
        self.assertEqual(layers["live_ipv6"], "not_measured")
        self.assertEqual(replay["summary"]["evidenceTiers"]["live_probe"], 0)
        page, shared = (f.read_text(encoding="utf-8") for f in (self.full, self.share))
        self.assertIn("历史联网记录", page)
        self.assertIn(stamp, page)
        self.assertNotIn(stamp, shared)
        self.assertIn("历史记录复核", shared)
        self.assertNotIn("evidenceOrigin", shared)
        self.assertEqual(shared, download(page))

    def test_local_directory_totals_cannot_change_or_leak_into_conclusions(self):
        data = evidence()
        clean = er.render_share_html(data)
        cache = data["claudeLocalData"]["data"]
        for item, expected in (
            ({"status": "observed", "files": 2, "bytes": 987654}, "987,654 字节"),
            ({"status": "observed", "files": 0, "bytes": 0}, "0 个普通文件"),
            ({"status": "absent"}, "未找到该目录"),
            ({"status": "unavailable"}, "待核实"),
            ({"status": "observed", "files": False, "bytes": 0}, "待核实"),
            ({"status": "observed", "files": 0, "bytes": 13}, "待核实"),
            ({"status": "observed", "files": 4097, "bytes": 13}, "待核实"),
            ({"status": "observed", "files": 1, "bytes": PRIVATE}, "待核实"),
        ):
            with self.subTest(item=item):
                cache["telemetryDirectory"] = item
                self.assertIn(expected, er._telemetry_note(data))
                page = er.render_html_report(data)
                self.assertIn("文件大小不能换算成上传量", page)
                self.assertEqual(download(page), clean)
                self.assertEqual(er.render_share_html(data), clean)

    def test_ambiguous_saved_fields_are_rejected_before_writing(self):
        self.source.write_text('{"liveNetwork":{"baseline":{"ipv6":"timeout","ipv6":"tls"}}}', encoding="utf-8")
        with self.assertRaises(SystemExit):
            self.invoke("--from-json", self.source, "--share-out", self.share)
        self.assertFalse(self.share.exists())
        self.assertIn("duplicate field", self.stderr.getvalue())

    def test_current_project_override_never_receives_green_in_any_output(self):
        settings = self.root / "project" / ".claude"
        settings.mkdir(parents=True)
        (settings / "settings.json").write_text('{"env":{"OTEL_LOG_TOOL_CONTENT":"1"}}', encoding="utf-8")
        data = audit_client_boundary.collect_boundary_audit(
            system="Linux", home=self.root, env={}, project_dir=settings.parent)
        original = evidence()
        original["clientBoundary"]["data"] = data
        original["summary"] = {"checks": [{"id": "cli_content_logging", "status": "pass"}]}
        self.source.write_text(json.dumps(original), encoding="utf-8")
        self.invoke("--from-json", self.source, "--html-out", self.full, "--json-out", self.out)
        self.assertEqual(checks(json.loads(self.out.read_text(encoding="utf-8")))["cli_content_logging"], "unknown")
        page = self.full.read_text(encoding="utf-8")
        self.assertIn("待核实</span> 工具输出", page)
        self.assertRegex(download(page), r"CLI 内容日志配置</th>[^\n]*待核实")

    def test_sharing_rejects_colliding_inputs_and_outputs_before_sampling(self):
        with patch.object(er, "build_report", side_effect=AssertionError("no collection")):
            for option in ("--from-json", "--json-out", "--html-out"):
                with self.subTest(option=option), self.assertRaises(SystemExit):
                    self.invoke(option, self.source, "--share-out", self.source)
            self.assertEqual(json.loads(self.source.read_text(encoding="utf-8")), evidence())

    def test_live_actions_never_run_on_import_or_with_noninteractive_drills(self):
        with patch.object(live_network, "collect", side_effect=AssertionError("no live probes")), \
                patch.object(er.sys, "stdin", io.StringIO("")):
            for argv in (("--from-json", self.source, "--live"), ("--drill", "wifi"),
                         ("--from-json", self.source, "--drill", "disconnect")):
                with self.subTest(argv=argv), self.assertRaises(SystemExit):
                    self.invoke(*argv)

    def test_monitor_is_bounded_explicit_and_separate_from_drills_and_replay(self):
        with patch.object(network_monitor, "collect", side_effect=AssertionError("no probes")), \
                patch.object(er, "build_report", side_effect=AssertionError("no collection")):
            options = [("--monitor", value) for value in ("0", "-7", "9", "301", "10.5", "word")]
            options.extend([("--from-json", self.source, "--monitor", "30"),
                            ("--live", "--monitor", "30"), ("--drill", "wifi", "--monitor", "30"),
                            ("--monitor", "30", "--share-out", self.share, "--html-out", self.share)])
            for args in options:
                with self.subTest(args=args), self.assertRaises(SystemExit):
                    self.invoke(*args)
            self.assertFalse(self.share.exists())
            self.invoke("--from-json", self.source, "--share-out", self.share)
            self.assertIn("未实测", self.share.read_text(encoding="utf-8"))
        with patch.object(network_monitor, "collect", side_effect=AssertionError("offline")), \
                patch.object(er, "build_report", return_value=evidence()):
            self.assertEqual(self.invoke("--share-out", self.share), 0)

    def test_private_timeline_and_sharing_do_not_conflate_recovery_with_success(self):
        ok = {"ipv4": "tls", "ipv6": "tls"}
        raw = {"schema": 1, "samples": [ok, dict(ok, ipv6="timeout"), ok],
               "end": "complete", "wifiSeen": 3, "wifiChanges": 1}
        with patch.object(er, "build_report", return_value=evidence()), \
                patch.object(live_network, "collect", side_effect=AssertionError("no second baseline")), \
                patch.object(network_monitor, "collect", return_value=raw) as sampler:
            self.assertEqual(self.invoke("--monitor", "10", "--html-out", self.full, "--share-out", self.share,
                                         "--json-out", self.out), 0)
            self.assertEqual(sampler.call_count, 1)
            self.assertEqual(sampler.call_args.args[0], 10)
            data = json.loads(self.out.read_text(encoding="utf-8"))
            self.assertEqual(checks(data)["live_ipv6"], "pass")
            self.assertEqual(checks(data)["live_monitor"], "unknown")
            self.assertEqual(data["liveNetwork"]["baseline"], ok)
            self.assertEqual(self.stdout.getvalue(), "")
            full = self.full.read_text(encoding="utf-8")
            public = self.share.read_text(encoding="utf-8")
            self.assertEqual(download(full), public)
            self.assertIn("中途异常", full)
            self.assertIn("第 2 轮", full)
            self.assertIn("实测超时", public)
            for marker in ("wifiSeen", "第 2 轮", "example.com", "末轮恢复", PRIVATE):
                self.assertNotIn(marker, public)
            self.invoke("--from-json", self.out, "--html-out", self.full)
            self.assertEqual(sampler.call_count, 1)
            replay = self.full.read_text(encoding="utf-8")
            self.assertIn("历史连续采样", replay)
            self.assertIn("历史记录复核", download(replay))
            self.assertIn("实测超时", download(replay))
            self.assertNotIn(PRIVATE, download(replay))

    def test_contradictory_or_partial_history_never_shows_a_false_pass(self):
        ok = {"ipv4": "tls", "ipv6": "tls"}
        slow = dict(ok, ipv6="timeout")
        for first, baseline, partial in ((ok, slow, False), (slow, ok, False), (ok, ok, True)):
            data = evidence()
            data["networkMonitor"] = {"schema": 1, "samples": [first, ok, ok], "end": "complete",
                                      "wifiSeen": 3, "wifiChanges": 0}
            data["liveNetwork"] = {"schema": 1, "baseline": baseline}
            if partial:
                del data["network"]
            self.source.write_text(json.dumps(data), encoding="utf-8")
            self.invoke("--from-json", self.source, "--json-out", self.out,
                        "--html-out", self.full, "--share-out", self.share)
            replay = json.loads(self.out.read_text(encoding="utf-8"))
            self.assertTrue(all(v == "unknown" for k, v in checks(replay).items() if k.startswith("live_")))
            public = self.share.read_text(encoding="utf-8")
            self.assertEqual(download(self.full.read_text(encoding="utf-8")), public)
            self.assertIn('<strong>%d</strong>已通过' % replay["summary"]["counts"]["pass"], public)
            if not partial:
                self.assertIn("记录不一致", public)
                self.assertNotIn("第 2 轮", self.full.read_text(encoding="utf-8"))

    def test_cancelled_and_malformed_samples_cannot_claim_success(self):
        ok = {"ipv4": "tls", "ipv6": "tls"}
        raw = {"schema": 1, "samples": [ok] * 4, "end": "cancelled", "wifiSeen": 0, "wifiChanges": 0}
        with patch.object(er, "build_report", return_value=evidence()), \
                patch.object(network_monitor, "collect", return_value=raw):
            self.assertEqual(self.invoke("--monitor", "30", "--share-out", self.share), 130)
            self.assertIn("已取消", self.share.read_text(encoding="utf-8"))
        data = evidence()
        data["networkMonitor"] = dict(raw, end="complete", samples=[ok, ok, dict(ok, ipv6=PRIVATE)])
        data["summary"] = {"checks": [{"id": "live_monitor", "status": "pass"}]}
        self.source.write_text(json.dumps(data), encoding="utf-8")
        self.invoke("--from-json", self.source, "--json-out", self.out, "--share-out", self.share,
                    "--html-out", self.full)
        replay = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(checks(replay)["live_monitor"], "unknown")
        self.assertNotIn("第 2 轮", self.full.read_text(encoding="utf-8"))
        self.assertNotIn(PRIVATE, self.share.read_text(encoding="utf-8"))
        with self.assertRaises(ValueError):
            er.attach_monitor(replay, raw)

    def test_replay_recovers_only_a_valid_first_round_and_preserves_partial_timeout(self):
        first = {"ipv4": "tls", "ipv6": "tls"}
        data = evidence()
        monitor = data["networkMonitor"] = {"schema": 1, "end": "incomplete", "samples": [first] * 3,
                                             "partial": {"ipv4": "timeout"}, "wifiSeen": 2, "wifiChanges": 1}
        self.source.write_text(json.dumps(data), encoding="utf-8")
        with patch.object(live_network, "_resolve", side_effect=AssertionError("offline only")), \
                patch.object(network_monitor, "collect", side_effect=AssertionError("offline only")):
            self.invoke("--from-json", self.source, "--share-out", self.share, "--html-out", self.full,
                        "--json-out", self.out)
        replay = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(replay["networkMonitor"], monitor)
        states = checks(replay)
        self.assertEqual([states[k] for k in ("live_dns", "live_ipv6", "live_monitor")], ["pass", "pass", "unknown"])
        levels = {x["id"]: x["evidenceTier"] for x in replay["summary"]["checks"]}
        self.assertEqual(levels["live_ipv6"], "saved_probe")
        private = self.full.read_text(encoding="utf-8")
        public = self.share.read_text(encoding="utf-8")
        self.assertEqual(download(private), public)
        self.assertIn("IPv4 · 超时<br>IPv6 · 未实测", private)
        self.assertIn("历史联网记录", private)
        self.assertIn("实测超时", public)
        for marker in (PRIVATE, "wifiChanges", "partial", "第 4 轮"):
            self.assertNotIn(marker, public)

    def test_dns_timeout_does_not_claim_an_ipv6_connection_was_attempted(self):
        data = evidence()
        row = {"ipv4": "dns_timeout", "ipv6": "dns_timeout"}
        er.attach_monitor(data, {"schema": 1, "end": "incomplete", "samples": [row],
                                 "wifiSeen": 0, "wifiChanges": 0})
        page = er.render_share_html(data)
        self.assertRegex(page, r"系统域名解析可用性</th>[^\n]*待核实[^\n]*解析超时")
        self.assertRegex(page, r"IPv6 连通性</th>[^\n]*待核实[^\n]*未实测")
        self.assertRegex(page, r"连续网络采样</th>[^\n]*待核实[^\n]*解析超时")
        self.assertEqual(download(er.render_html_report(data)), page)
        self.assertNotIn("dns_timeout", page)

    def test_unknown_project_and_impossible_inventory_never_pass_in_share_html(self):
        data = evidence()
        data["claudeLocalData"]["data"]["bytes"] = 3024
        bridges = {"claudeCliMcpServerCount": 0, "claudeDesktopMcpServerCount": 0,
                   "claudeCliMcpUnreadableConfigCount": 0, "claudeDesktopMcpUnreadableConfigCount": 0}
        data["clientBoundary"]["data"]["localMcpBridges"] = bridges
        for value in (False, None, 1, "true", True):
            with self.subTest(value=value):
                bridges["projectMcpConfigInspected"] = value
                page = er.render_share_html(data)
                self.assertEqual(download(er.render_html_report(data)), page)
                self.assertRegex(page, r"本地 Claude 数据脱敏盘点</th>[^\n]*待核实")
                if value is True:
                    self.assertRegex(page, r"本地 MCP 与宿主机桥接工具</th>[^\n]*已通过")
                else:
                    self.assertRegex(page, r"本地 MCP 与宿主机桥接工具</th>[^\n]*待核实[^\n]*未检查项目")
                self.assertNotIn("3024", page)
                self.assertNotIn(PRIVATE, page)

    def test_explicit_drill_is_replayable_offline_and_never_imports_endpoint_names(self):
        sample = {"ipv4": "tls", "ipv6": "tls"}
        raw = {"schema": 1, "baseline": sample, "wifi": {"changed": True, "before": sample, "after": sample}}
        with patch.object(er, "build_report", return_value=evidence()), \
                patch.object(live_network, "collect", return_value=raw) as collect, \
                patch.object(er.sys, "stdin") as terminal:
            terminal.isatty.return_value = True
            self.assertEqual(self.invoke("--drill", "wifi", "--json-out", self.out, "--share-out", self.share), 0)
            self.invoke("--from-json", self.out, "--html-out", self.full, "--quiet")
            collect.assert_called_once_with("wifi")
        statuses = checks(json.loads(self.out.read_text(encoding="utf-8")))
        self.assertEqual([statuses["live_" + k] for k in ("dns", "ipv6", "disconnect", "wifi")],
                         ["pass", "pass", "unknown", "pass"])
        page = self.full.read_text(encoding="utf-8")
        self.assertIn("Wi-Fi 切换前", page)
        self.assertIn("Wi-Fi 切换后", page)
        self.assertNotIn("example.com", download(page))
        saved, current = download(page), self.share.read_text(encoding="utf-8")
        self.assertIn("历史记录复核", saved)
        self.assertNotIn("历史记录复核", current)
        self.assertEqual(saved.split("<h1>")[1], current.split("<h1>")[1])

    @unittest.skipUnless(shutil.which("node"), "Node not installed")
    def test_command_builder_calls_current_cli_and_defaults_to_offline(self):
        program = """const fn=require('./docs/app.js').buildReportCommand;
        console.log(JSON.stringify(['windows','unix'].flatMap(os =>
            ['offline','live','wifi','disconnect','both','monitor','unexpected'].map(mode=>fn(os,mode)))));"""
        commands = json.loads(subprocess.check_output(["node", "-e", program], cwd=ROOT))
        with patch.object(er, "build_report", side_effect=lambda *args: evidence()), \
                patch.object(live_network, "collect", return_value={}) as collect, \
                patch.object(network_monitor, "collect", return_value={}) as monitor, \
                patch.object(er.sys, "stdin") as terminal:
            terminal.isatty.return_value = True
            for index, command in enumerate(commands):
                tool, args = command.split("environment_report.py ")
                self.assertEqual(tool.strip(), "py -3" if index < 7 else "python3")
                args = args.replace("env-health.html", "PRIVATE_PATH").replace("privacy-summary.html", "PUBLIC_PATH")
                argv = [{"PRIVATE_PATH": self.full, "PUBLIC_PATH": self.share}.get(token, token) for token in args.split()]
                self.assertEqual(self.invoke(*argv), 0)
                self.assertTrue(self.full.exists() and self.share.exists())
                self.full.unlink()
                self.share.unlink()
            self.assertEqual([call.args[0] for call in collect.call_args_list],
                             [None, "wifi", "disconnect", "both"] * 2)
            self.assertEqual([call.args[0] for call in monitor.call_args_list], [30, 30])


if __name__ == "__main__":
    unittest.main()

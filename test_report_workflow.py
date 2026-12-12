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
        self.assertEqual(download(page), self.share.read_text(encoding="utf-8"))

    @unittest.skipUnless(shutil.which("node"), "Node not installed")
    def test_command_builder_calls_current_cli_and_defaults_to_offline(self):
        program = """const fn=require('./docs/app.js').buildReportCommand;
        console.log(JSON.stringify(['windows','unix'].flatMap(os =>
            ['offline','live','wifi','disconnect','both','unexpected'].map(mode=>fn(os,mode)))));"""
        commands = json.loads(subprocess.check_output(["node", "-e", program], cwd=ROOT))
        with patch.object(er, "build_report", side_effect=lambda *args: evidence()), \
                patch.object(live_network, "collect", return_value={}) as collect, \
                patch.object(er.sys, "stdin") as terminal:
            terminal.isatty.return_value = True
            for index, command in enumerate(commands):
                tool, args = command.split("environment_report.py ")
                self.assertEqual(tool.strip(), "py -3" if index < 6 else "python3")
                args = args.replace("env-health.html", "PRIVATE_PATH").replace("privacy-summary.html", "PUBLIC_PATH")
                argv = [{"PRIVATE_PATH": self.full, "PUBLIC_PATH": self.share}.get(token, token) for token in args.split()]
                self.assertEqual(self.invoke(*argv), 0)
                self.assertTrue(self.full.exists() and self.share.exists())
                self.full.unlink()
                self.share.unlink()
            self.assertEqual([call.args[0] for call in collect.call_args_list],
                             [None, "wifi", "disconnect", "both"] * 2)


if __name__ == "__main__":
    unittest.main()

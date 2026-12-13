"""离线回归测试。将本文件放到 environment_report.py 旁边即可运行。"""

import base64
import copy
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

import share_report


ROOT = Path(__file__).resolve().parent
SAMPLE = ROOT / "sample" / "synthetic.json"
OK = {"ipv4": "tls", "ipv6": "tls"}
WIFI = "Wi-Fi 切换后连通性"
MARKER = "DEMO_ONLY_"
LIVE_IDS = ("live_wifi", "live_dns", "live_ipv6", "live_disconnect", "live_monitor")


def sample_data():
    """随附样本存在时校验原样本。精简发行包用同一组内置虚构数据。"""
    if SAMPLE.is_file():
        return json.loads(SAMPLE.read_text(encoding="utf-8-sig"))
    return {
        "platform": "Linux",
        "network": {"status": "collected", "data": {}},
        "clientBoundary": {"status": "collected", "data": {
            "hostEnvironment": {
                "timezoneName": "DEMO_ONLY_TIMEZONE",
                "detectedLocale": "DEMO_ONLY_LOCALE",
            },
            "boundaryNotes": ["DEMO_ONLY_NOTE"],
        }},
        "claudeLocalData": {"status": "collected", "data": {
            "files": 0, "bytes": 0, "unsafe_or_unavailable": 0,
        }},
        "privateMemo": "DEMO_ONLY_PRIVATE",
        "summary": {"checks": [
            {"id": "live_wifi", "status": "pass", "detail": "DEMO_ONLY_OLD_STATUS"},
        ]},
    }


def check(report, key):
    rows = [row for row in report["summary"]["checks"] if row["id"] == key]
    if len(rows) != 1:
        raise AssertionError(f"{key} 应恰好出现一次，实际为 {len(rows)} 次")
    return rows[0]


def share_status(page, label=WIFI):
    rows = re.findall(re.escape(label) + r'</th>\s*<td>\s*<span class="(\w+)"', page)
    if len(rows) != 1:
        raise AssertionError(f"分享页应包含一行 {label}，实际为 {len(rows)} 行")
    return rows[0]


class ShareTags(HTMLParser):
    """只检查标记的用途，不依赖某个特定版本的标记名。"""

    def __init__(self, page):
        super().__init__()
        self.tags = []
        self.feed(page)
        self.close()

    def handle_starttag(self, tag, attrs):
        meta = dict(attrs)
        if tag == "meta" and meta.get("content") == "share" and meta.get("name"):
            self.tags.append(self.get_starttag_text())


class DemoSampleTests(unittest.TestCase):
    def setUp(self):
        self.sample = sample_data()

    def run_report(self, source, *, with_page=False):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            target = work / "sample" / "synthetic.json"
            target.parent.mkdir()
            raw = json.dumps(source, ensure_ascii=True).encode("utf-8")
            target.write_bytes(raw)
            cmd = [
                sys.executable, "-E", "-s", "-B", str(ROOT / "environment_report.py"),
                "--from-json", "sample/synthetic.json", "--share-out", "demo-share.html",
                "--json-out", "demo-check.json", "--quiet",
            ]
            expected = {"sample/synthetic.json", "demo-share.html", "demo-check.json"}
            if with_page:
                cmd.extend(["--html-out", "demo-page.html"])
                expected.add("demo-page.html")
            env = {name: os.environ[name] for name in (
                "PATH", "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "PATHEXT", "LANG", "LC_ALL",
            ) if name in os.environ}
            env.update(dict.fromkeys(("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
                                      "TMPDIR", "TEMP", "TMP"), str(work)))
            done = subprocess.run(cmd, cwd=work, env=env, stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=60)
            done.check_returncode()
            self.assertFalse(done.stdout, "静默导入不应在标准输出打印私有数据")
            self.assertNotIn(MARKER.encode(), done.stderr)
            self.assertEqual({p.relative_to(work).as_posix() for p in work.rglob("*")},
                             expected | {"sample"})
            self.assertEqual(target.read_bytes(), raw, "导入不应改写原始记录")
            private = json.loads((work / "demo-check.json").read_text(encoding="utf-8"))
            share_path = work / "demo-share.html"
            share = share_path.read_text(encoding="utf-8")
            tags = ShareTags(share).tags
            self.assertEqual(len(tags), 1)
            self.assertTrue(share_report.is_share_page(share_path))
            # 单独识别标记，避免页面标题的兼容判断掩盖错误。
            marker_file = work / "only-marker.html"
            marker_file.write_text(tags[0], encoding="utf-8")
            self.assertTrue(share_report.is_share_page(marker_file))
            self.assertNotIn(MARKER, share)
            page = (work / "demo-page.html").read_text(encoding="utf-8") if with_page else ""
            return private, share, page

    def test_sample_keeps_its_stale_pass_record(self):
        stale = check(self.sample, "live_wifi")
        self.assertEqual(stale["status"], "pass")
        self.assertEqual(stale["detail"], "DEMO_ONLY_OLD_STATUS")
        self.assertNotIn("liveNetwork", self.sample)
        self.assertNotIn("networkMonitor", self.sample)

    def test_documented_command_reports_wifi_unknown_and_shares_no_demo_markers(self):
        private, share, _ = self.run_report(self.sample)
        wifi = check(private, "live_wifi")
        self.assertEqual((wifi["status"], wifi.get("evidenceTier")), ("unknown", "not_measured"))
        self.assertNotIn(MARKER, wifi["detail"])
        self.assertEqual(share_status(share), "unknown")
        self.assertRegex(share, re.escape(WIFI) +
                         r'</th>\s*<td><span class="unknown">待核实</span></td>\s*<td>未实测</td>')

    def test_no_historical_status_or_detail_survives_in_any_check(self):
        source = copy.deepcopy(self.sample)
        source["summary"]["checks"] = [
            {"id": key, "status": "pass", "detail": "DEMO_ONLY_OLD_" + key,
             "evidenceTier": "DEMO_ONLY_TIER"} for key in LIVE_IDS
        ]
        private, share, _ = self.run_report(source)
        for key in LIVE_IDS:
            with self.subTest(key=key):
                item = check(private, key)
                self.assertEqual((item["status"], item.get("evidenceTier")), ("unknown", "not_measured"))
                self.assertEqual(share_status(share, share_report.CHECK_LABELS_ZH[key]), "unknown")
        self.assertNotIn(MARKER, json.dumps(private["summary"]))

    def test_pass_flags_inside_saved_live_section_are_not_evidence(self):
        good = {"changed": True, "before": OK, "after": OK}
        for live in ({"schema": 1, "wifi": {}},
                     {"schema": 1, "wifi": {"status": "pass", "detail": "DEMO_ONLY_FLAG"},
                      "live_wifi": "pass"},
                     {"schema": 2, "wifi": good},
                     {"schema": True, "wifi": good},
                     {"schema": 1, "wifi": dict(good, changed="true")},
                     {"schema": 1, "wifi": dict(good, changed=False)},
                     {"schema": 1, "wifi": {"changed": True, "before": OK}}):
            with self.subTest(live=live):
                private, share, _ = self.run_report(dict(self.sample, liveNetwork=live))
                self.assertEqual(check(private, "live_wifi")["status"], "unknown")
                self.assertEqual(share_status(share), "unknown")

    def test_complete_saved_drill_still_passes(self):
        raw = {"schema": 1, "wifi": {"changed": True, "before": OK, "after": OK}}
        private, share, _ = self.run_report(dict(self.sample, liveNetwork=raw))
        wifi = check(private, "live_wifi")
        self.assertEqual((wifi["status"], wifi.get("evidenceTier")), ("pass", "saved_probe"))
        self.assertEqual(share_status(share), "pass")
        self.assertIn("历史记录复核", share)

    def test_demo_fields_stay_in_private_outputs_only(self):
        private, share, page = self.run_report(self.sample, with_page=True)
        self.assertEqual(private["privateMemo"], "DEMO_ONLY_PRIVATE")
        self.assertIn("DEMO_ONLY_PRIVATE", page)
        blobs = re.findall(r'download="privacy-summary.html"[^>]*;base64,([A-Za-z0-9+/=]+)"', page)
        self.assertEqual(len(blobs), 1)
        embedded = base64.b64decode(blobs[0], validate=True).decode("utf-8")
        self.assertNotIn(MARKER, embedded)
        self.assertEqual(embedded, share)

    def test_share_renderer_alone_does_not_trust_the_stale_record(self):
        page = share_report.render_share_html(copy.deepcopy(self.sample))
        self.assertEqual(share_status(page), "unknown")
        self.assertNotIn(MARKER, page)


if __name__ == "__main__":
    unittest.main()

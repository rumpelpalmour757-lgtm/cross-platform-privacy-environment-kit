"""Exercise the share export using synthetic local data. No network calls."""

from base64 import b64decode
from copy import deepcopy
from html.parser import HTMLParser
import unittest

from share_report import CHECK_LABELS_ZH, evidence_label, render_share_html, share_button


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.links.append(dict(attrs))


def _report(*checks):
    return {
        "network": {"status": "collected", "data": {"Routing": {"ActiveStore": "observed"}}},
        "clientBoundary": {"status": "unavailable"},
        "claudeLocalData": {"status": "unavailable"},
        "summary": {"checks": list(checks)},
    }


class ShareReportTests(unittest.TestCase):
    def test_download_contains_exactly_the_same_standalone_conclusions(self):
        source = _report({"id": "network_collector", "status": "pass"})
        page = render_share_html(source)
        link = share_button(source)
        parser = _Links()
        parser.feed(link)
        self.assertEqual(len(parser.links), 1)
        anchor = parser.links[0]
        self.assertEqual(anchor["download"], "privacy-summary.html")
        self.assertIn("只导出检查结论", link)
        header, encoded = anchor["href"].split(",", 1)
        self.assertEqual(header, "data:text/html;charset=utf-8;base64")
        self.assertEqual(b64decode(encoded, validate=True).decode("utf-8"), page)
        self.assertIn("default-src 'none'", page)
        self.assertNotRegex(page.lower(), r"<(?:script|details|a|img|form|link|iframe|pre)\b|https?://|url\(")

    def test_export_ignores_everything_except_known_ids_and_statuses(self):
        clean = _report(
            {"id": "network_collector", "status": "pass"},
            {"id": "routing_and_ipv6_surface", "status": "gap"},
        )
        private = deepcopy(clean)
        marker = "fixture-only-1234</title><script>ignored()</script>"
        private.update({
            "kitVersion": marker, "generatedAtUtc": marker, "scope": marker, "platform": marker,
            "privateMemo": marker, "liveProbeData": {"networkName": marker},
        })
        private["clientBoundary"]["data"] = {
            "hostEnvironment": {"timezoneName": marker, "detectedLocale": marker, "utcOffsetHours": marker},
            "localClientFootprints": {marker: True},
        }
        private["summary"].update({"counts": {"pass": 99999}, "totalChecks": 99999, "blindSpots": [marker]})
        for check in private["summary"]["checks"]:
            check.update({"category": marker, "title": marker, "evidenceTier": marker, "detail": marker})
        private["summary"]["checks"].reverse()
        private["summary"]["checks"].append({"id": marker, "status": "pass"})
        before = deepcopy(private)
        safe = render_share_html(private)
        self.assertEqual(safe, render_share_html(clean))
        self.assertEqual(share_button(private), share_button(clean))
        self.assertEqual(before, private)
        self.assertNotIn("fixture-only", safe)
        self.assertNotIn("99999", safe)
        self.assertIn("<strong>1</strong>已通过", safe)
        self.assertIn("<strong>1</strong>存在缺口", safe)
        self.assertIn("<strong>14</strong>待核实", safe)

    def test_missing_duplicate_and_malformed_check_values_fail_closed(self):
        all_unknown = render_share_html({})
        self.assertIn("<strong>16</strong>待核实", all_unknown)
        self.assertIn("<strong>0</strong>已通过", all_unknown)
        self.assertEqual(len(CHECK_LABELS_ZH), 16)
        for label in CHECK_LABELS_ZH.values():
            self.assertIn(f">{label}</th>", all_unknown)
        for source in (None, [], {"summary": None}, {"summary": {"checks": {}}},
                       _report(None, [], {"id": ["live_dns"]}, {"id": "live_dns"})):
            self.assertEqual(render_share_html(source), all_unknown)
        check = {"id": "network_collector", "status": "pass"}
        for status in ("pass", "gap", "unknown", None, True, 0, {}, [], "PASS", "pass\n", "extra-data"):
            with self.subTest(status=status):
                other = {"id": "network_collector", "status": status}
                self.assertEqual(render_share_html(_report(check, other, check)), all_unknown)
                if status not in ("pass", "gap"):
                    self.assertEqual(render_share_html(_report(other)), all_unknown)

    def test_offline_timeout_and_unusable_evidence_have_distinct_fixed_labels(self):
        source = _report({"id": "live_ipv6", "status": "unknown", "evidenceTier": "live_probe",
                          "reason": "timeout", "detail": "timeout"})
        self.assertEqual(evidence_label(source, "live_ipv6"), "未实测")
        before = render_share_html(source)
        self.assertIn('IPv6 连通性</th><td><span class="unknown">待核实</span></td><td>未实测</td>', before)
        for ipv6, label in (("no_address", "未实测"), ("timeout", "实测超时"), ("unavailable", "连接未完成"),
                            ("denied", "本机拒绝"), ("unverified", "证书未验证"),
                            (None, "证据不足"), (["timeout"], "证据不足"), ("timeout private", "证据不足")):
            with self.subTest(ipv6=ipv6):
                source["liveNetwork"] = {"schema": 1, "baseline": {"ipv4": "tls", "ipv6": ipv6}}
                self.assertEqual(evidence_label(source, "live_ipv6"), label)
                page = render_share_html(source)
                self.assertIn("待核实</span></td><td>" + label + "</td>", page)
                self.assertIn("<strong>16</strong>待核实", page)
                self.assertNotIn("private", page)
        self.assertEqual(evidence_label(source, []), "证据不足")
        self.assertEqual(evidence_label(source, "made_up"), "证据不足")

    def test_timeout_is_scoped_to_a_verified_drill(self):
        source = _report({"id": "live_wifi", "status": "unknown"},
                         {"id": "live_disconnect", "status": "unknown"})
        ok = {"ipv4": "tls", "ipv6": "tls"}
        expired = {"ipv4": "tls", "ipv6": "timeout"}
        blocked = {"ipv4": "denied", "ipv6": "timeout"}
        raw = source["liveNetwork"] = {"schema": 1, "baseline": expired}
        for key in ("live_wifi", "live_disconnect"):
            self.assertEqual(evidence_label(source, key), "未实测")
        raw["wifi"] = {"changed": True, "before": ok, "after": expired}
        raw["disconnect"] = {"connected": True, "before": ok, "down": True,
                             "attempts": [blocked, blocked], "restored": True, "after": ok}
        for key in ("live_wifi", "live_disconnect"):
            self.assertEqual(evidence_label(source, key), "实测超时")
        raw["wifi"]["changed"] = "true"
        raw["disconnect"]["down"] = False
        for key in ("live_wifi", "live_disconnect"):
            self.assertEqual(evidence_label(source, key), "证据不足")
        raw["wifi"] = {}
        self.assertEqual(evidence_label(source, "live_wifi"), "演练未完成")

    def test_monitor_labels_use_validated_samples_not_imported_text(self):
        safe = {"ipv4": "tls", "ipv6": "tls"}
        marker = "synthetic-only-9876</td><script>secret()</script>"
        for end, middle, status, label in (
                ("complete", "tls", "pass", "连续采样"),
                ("complete", "timeout", "unknown", "实测超时"),
                ("complete", "denied", "gap", "本机拒绝"),
                ("cancelled", "tls", "unknown", "已取消"),
                ("incomplete", "tls", "unknown", "证据不足"),
                ("complete", marker, "unknown", "证据不足")):
            with self.subTest(end=end, middle=middle):
                source = _report({"id": "live_monitor", "status": status, "detail": marker, "reason": marker})
                source["networkMonitor"] = {"schema": 1, "samples": [safe, dict(safe, ipv6=middle), safe],
                                            "end": end, "wifiSeen": 2, "wifiChanges": 1}
                source.update(evidenceOrigin="saved_report", notes=marker)
                page = render_share_html(source)
                self.assertIn("历史记录复核", page)
                self.assertEqual(evidence_label(source, "live_monitor"), label)
                self.assertIn('连续网络采样</th><td><span class="' + status + '">', page)
                self.assertNotRegex(page, r"synthetic-only|wifiChanges|wifiSeen|networkMonitor|<script")
                parser = _Links()
                parser.feed(share_button(source))
                self.assertEqual(b64decode(parser.links[0]["href"].split(",")[1]).decode(), page)
                source["networkMonitor"]["wifiChanges"] = 0
                self.assertEqual(render_share_html(source), page)
                source["networkMonitor"]["extra"] = marker
                self.assertEqual(evidence_label(source, "live_monitor"), "证据不足")
                self.assertIn("<strong>16</strong>待核实", render_share_html(source))

    def test_live_pass_requires_corresponding_evidence_and_a_unique_check(self):
        source = _report(*({"id": key, "status": "pass"} for key in CHECK_LABELS_ZH if key.startswith("live_")))
        self.assertIn("<strong>0</strong>已通过", render_share_html(source))
        source["liveNetwork"] = {"schema": 1, "baseline": {"ipv4": "tls", "ipv6": "timeout"}}
        self.assertIn("<strong>1</strong>已通过", render_share_html(source))
        self.assertEqual(evidence_label(source, "live_dns"), "联网实测")
        self.assertEqual(evidence_label(source, "live_ipv6"), "实测超时")
        source["summary"]["checks"].append({"id": "live_dns", "status": "pass"})
        self.assertIn("<strong>0</strong>已通过", render_share_html(source))
        self.assertEqual(evidence_label(source, "live_dns"), "证据不足")

    def test_summary_only_cannot_turn_cached_passes_into_confirmed_results(self):
        source = {"summary": {"checks": [{"id": key, "status": "pass"} for key in CHECK_LABELS_ZH]}}
        self.assertEqual(render_share_html(source), render_share_html({}))
        self.assertIn("无法证明没有泄漏", render_share_html(source))
        self.assertIn("当时解析得到公网地址", render_share_html(source))


if __name__ == "__main__":
    unittest.main()

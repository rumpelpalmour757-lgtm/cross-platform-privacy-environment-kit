"""Exercise the share export using synthetic local data. No network calls."""

from base64 import b64decode
from copy import deepcopy
from html.parser import HTMLParser
import unittest

from share_report import CHECK_LABELS_ZH, render_share_html, share_button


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
        self.assertIn("<strong>13</strong>待核实", safe)

    def test_missing_duplicate_and_malformed_check_values_fail_closed(self):
        all_unknown = render_share_html({})
        self.assertIn("<strong>15</strong>待核实", all_unknown)
        self.assertIn("<strong>0</strong>已通过", all_unknown)
        self.assertEqual(len(CHECK_LABELS_ZH), 15)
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

    def test_summary_only_cannot_turn_cached_passes_into_confirmed_results(self):
        source = {"summary": {"checks": [{"id": key, "status": "pass"} for key in CHECK_LABELS_ZH]}}
        self.assertEqual(render_share_html(source), render_share_html({}))
        self.assertIn("无法证明没有泄漏", render_share_html(source))
        self.assertIn("当时解析得到公网地址", render_share_html(source))


if __name__ == "__main__":
    unittest.main()

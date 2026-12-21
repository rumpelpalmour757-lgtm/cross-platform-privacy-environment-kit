from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import routing_review as review
from refresh_allowlists import compile_rules


ROOT = Path(__file__).resolve().parent


class RoutingReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name).resolve()
        self.old = self.folder / "private-old.json"
        self.new = self.folder / "private-new.json"
        self.rules = compile_rules(["full:private-name.example"], ["192.0.2.0/24"])
        self.old.write_text(json.dumps(self.rules), encoding="utf-8-sig")

    def compare(self, rows):
        self.new.write_text(json.dumps(rows), encoding="utf-8")
        return review.review_files(self.old, self.new)

    def test_bundled_formats_and_no_implicit_default(self):
        mobile = ROOT / "mobile" / "android-v2rayng-claude-routing.json"
        result = review.review_files(mobile, mobile.with_suffix(".pretty.json"))
        self.assertIn("未见规则差异", result)
        self.assertIn("全端口兜底第 8 条代理", result)
        result = review.review_files(ROOT / "routing-claude-ecosystem.json", ROOT / "routing-claude-global.json")
        self.assertIn("全端口兜底第 7 条代理", result)
        self.assertIn("移除 2 条", result)

    def test_no_network_writes_or_private_content(self):
        self.rules[0]["remarks"] = "secret-note"
        self.new.write_text(json.dumps(self.rules), encoding="utf-8")
        before = {p: p.read_bytes() for p in self.folder.iterdir()}
        with patch("socket.socket", side_effect=AssertionError), patch("socket.getaddrinfo", side_effect=AssertionError):
            output = StringIO()
            with redirect_stdout(output):
                self.assertEqual(review.main([str(self.old), str(self.new)]), 0)
        self.assertEqual(before, {p: p.read_bytes() for p in self.folder.iterdir()})
        self.assertIn("未见规则差异", output.getvalue())
        for private in ("private", "secret-note", "192.0.2.", "geosite", str(self.folder)):
            self.assertNotIn(private, output.getvalue())

    def test_flags_actions_and_order(self):
        self.rules[0], self.rules[1] = self.rules[1], self.rules[0]
        self.rules[0]["enabled"] = False
        self.rules[-1]["outboundTag"] = "block"
        text = self.compare(self.rules)
        for part in ("动作变化 1 条", "启用状态变化 1 条", "相对顺序已变化", "第 6 条阻断", "从第 1 条"):
            self.assertIn(part, text)

    def test_ip_and_domain_replacement_even_at_equal_counts(self):
        updated = compile_rules(["full:other.example"], ["2001:db8::/32"])
        text = self.compare(updated)
        self.assertIn("匹配条件新增 2 条，移除 2 条", text)
        self.assertEqual(text.count("新增 1，移除 1"), 2)
        self.assertNotIn("other.example", text)
        self.assertNotIn("2001:", text)

    def test_duplicate_match_and_shadowed_or_disabled_fallback(self):
        self.rules.append(dict(self.rules[0], outboundTag="proxy"))
        self.assertIn("可能被遮挡", self.compare(self.rules))
        self.rules[-2]["enabled"] = False
        text = self.compare(self.rules)
        self.assertIn("全端口兜底未声明", text)
        self.assertNotIn("可能被遮挡", text)
        self.assertIn("匹配条件新增 1 条", text)
        self.rules[-2].update(enabled=True, network="udp")
        self.assertIn("全端口兜底未声明", self.compare(self.rules))

    def test_unsupported_or_invalid_fields(self):
        for fields in ({"enabled": 1}, {"outboundTag": "private"}, {"notSupported": 0},
                       {"ip": ["private"]}, {"domain": "private"}, {"domain": []},
                       {"domain": [False]}, {"port": "65000-20"}, {"network": []}):
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, "未完成对比"):
                self.compare([dict(self.rules[0], **fields)])
        with patch.object(review, "MAX_RULES", 5), self.assertRaises(ValueError):
            self.compare(self.rules)
        with patch.object(review, "MAX_ENTRIES", 3), self.assertRaises(ValueError):
            self.compare(self.rules)

    def test_private_errors_and_file_limits(self):
        for data in (b"", b"{}", b"[]", b"[", b"\xff", b"[" * 2000,
                     b'[{"enabled":false,"enabled":true,"port":"443","outboundTag":"direct"}]'):
            self.new.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "未完成对比"):
                review.review_files(self.old, self.new)
        with patch.object(review, "MAX_BYTES", 16), self.assertRaises(ValueError):
            review.review_files(self.old, self.old)
        with self.assertRaises(ValueError):
            review.review_files(self.old, self.folder)
        stream = StringIO()
        with redirect_stdout(stream):
            self.assertEqual(review.main([self.old, self.folder / "private-missing"]), 2)
        self.assertNotIn("private", stream.getvalue())
        self.assertNotIn(str(self.folder), stream.getvalue())

    def test_reject_hard_links(self):
        try:
            os.link(self.old, self.new)
        except OSError:
            self.skipTest("hard links unavailable")
        with self.assertRaises(ValueError):
            review.review_files(ROOT / "routing-template.json", self.new)

    def test_reject_redirected_parent_or_leaf(self):
        link = self.folder / "linked"
        try:
            link.symlink_to(self.folder, target_is_directory=True)
            self.new.symlink_to(self.old)
        except OSError:
            self.skipTest("symlinks unavailable")
        for path in (self.new, link / self.old.name):
            with self.assertRaises(ValueError):
                review.review_files(self.old, path)


if __name__ == "__main__":
    unittest.main()

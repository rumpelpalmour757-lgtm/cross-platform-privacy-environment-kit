"""Keep private CLI outputs out of files people already use for sharing."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import environment_report as er


# Both historical releases used the same page title, before any new marker.
LEGACY_SHARE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>网络环境检查结论 · 脱敏分享版</title>
</head>
<body><main>
<small>脱敏分享版</small>
<h1>网络环境检查结论</h1>
<table aria-label="各项检查结论">
<thead><tr><th scope="col">检查项</th><th scope="col">结论</th>{}</tr></thead>
</table></main></body></html>
"""


class ShareOverwriteTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.source = self.root / "source.json"
        self.data = {key: {"status": "collected", "data": {}}
                     for key in ("network", "clientBoundary", "claudeLocalData")}
        self.data["privateMemo"] = "synthetic-private-note"
        self.source.write_text(json.dumps(self.data), encoding="utf-8")
        for module in (er.live_network, er.network_monitor):
            probe = patch.object(module, "collect", side_effect=AssertionError("unexpected network probe"))
            probe.start()
            self.addCleanup(probe.stop)

    def invoke(self, *args):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return er.main(["--quiet", *map(str, args)])

    def assert_private_refused(self, path):
        before = {p: p.read_bytes() for p in self.root.iterdir()}
        other = self.root / "another-share.html"
        with patch.object(er, "build_report", side_effect=AssertionError("unexpected collection")):
            for private in ("--html-out", "--json-out"):
                for mode in (("--live",), ("--monitor", "30"), ("--from-json", self.source)):
                    with self.subTest(name=path.name, output=private, mode=mode[0]):
                        with self.assertRaises(SystemExit) as error:
                            self.invoke(*mode, "--share-out", other, private, path)
                        self.assertEqual(error.exception.code, 2)
                        self.assertEqual({p: p.read_bytes() for p in self.root.iterdir()}, before)

    def test_default_share_name_is_reserved_even_before_first_export(self):
        for name in ("privacy-summary.html", "Privacy-Summary.HTML", "privacy-summary.html. "):
            self.assert_private_refused(self.root / name)

    def test_custom_and_renamed_shares_keep_their_protection(self):
        shared = self.root / "分享 结论.html"
        self.assertEqual(self.invoke("--from-json", self.source, "--share-out", shared), 0)
        self.assertNotIn(self.data["privateMemo"], shared.read_text(encoding="utf-8"))
        self.assert_private_refused(shared)
        renamed = shared.rename(self.root / "renamed.txt")
        self.assert_private_refused(renamed)
        # The new page marker still identifies a copy whose title was edited.
        page = renamed.read_text(encoding="utf-8")
        renamed.write_text(page.replace("网络环境检查结论", "报告副本"), encoding="utf-8")
        self.assert_private_refused(renamed)

    def test_legacy_shares_without_new_markers_are_protected(self):
        for name, extra in (("old-five.html", ""), ("old-six.html", '<th scope="col">依据</th>')):
            shared = self.root / name
            shared.write_text(LEGACY_SHARE.format(extra), encoding="utf-8")
            self.assert_private_refused(shared)

    def test_share_created_during_collection_is_rechecked_before_any_output(self):
        target = self.root / "late.html"
        other = self.root / "another-share.html"
        public = er.render_share_html(self.data).encode("utf-8")

        def collect(*args, **kwargs):
            target.write_bytes(public)
            return self.data

        with patch.object(er, "build_report", side_effect=collect), self.assertRaises(SystemExit) as error:
            self.invoke("--html-out", target, "--share-out", other)
        self.assertEqual(error.exception.code, 2)
        self.assertEqual(target.read_bytes(), public)
        self.assertFalse(other.exists())

    def test_intended_refresh_of_private_and_public_outputs_still_works(self):
        full = self.root / "personal.html"
        raw = self.root / "private.json"
        share = self.root / "privacy-summary.html"
        share.write_text(LEGACY_SHARE.format(""), encoding="utf-8")
        for marker in ("first-private-note", "second-private-note"):
            self.data["privateMemo"] = marker
            self.source.write_text(json.dumps(self.data), encoding="utf-8")
            self.assertEqual(self.invoke("--from-json", self.source, "--html-out", full,
                                         "--json-out", raw, "--share-out", share), 0)
            self.assertIn(marker, full.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(raw.read_text(encoding="utf-8"))["privateMemo"], marker)
            public = share.read_text(encoding="utf-8")
            self.assertIn("历史记录复核", public)
            self.assertNotIn(marker, public)


if __name__ == "__main__":
    unittest.main()

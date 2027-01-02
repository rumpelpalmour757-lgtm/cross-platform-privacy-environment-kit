"""Synthetic backups only. A changed source must not lead to a deletion suggestion."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest
from unittest.mock import patch

import haven_cleanup as cleanup
import haven_core as core
from test_haven_cleanup import Made


class OutcomeTests(Made):
    def test_logout_alone_cannot_be_undone_and_moves_nothing(self):
        self.prepared(caches=[], sign_out=True)
        with patch.object(cleanup, "sign_out", return_value="这台电脑已经退出。"), patch.object(core, "MAC", False):
            result = self.page.apply()
        self.assertTrue(result["lines"][0][2])
        self.assertFalse(result["undo"])
        self.assertFalse(cleanup.copies()[0]["undo"])
        self.assertFalse(result["moved"])
        self.assertTrue((self.folder() / cleanup.MANIFEST).is_file())

    def test_switch_only_can_be_undone_but_moves_nothing(self):
        self.prepared(caches=[], switches={"skill:短": False})
        result = self.page.apply()
        self.assertTrue(result["undo"])
        self.assertFalse(result["moved"])
        self.assertTrue(self.page.undo(result["id"])["done"])

    def test_missing_cache_cannot_be_counted_as_success(self):
        self.prepared(caches=["logs"])
        (self.config / "logs/old.log").unlink()
        result = self.page.apply()
        self.assertFalse(result["lines"][0][2])
        self.assertFalse(result["moved"])
        self.assertEqual((self.folder() / "claude/logs/old.log").read_bytes(), b"old")

    def test_never_count_unselected_hard_links_as_missing(self):
        other = self.home / "outside"
        other.write_bytes(b"untouched")
        linked = self.config / "logs/link.log"
        os.link(other, linked)
        self.prepared(caches=["logs"])
        result = self.page.apply()
        self.assertTrue(result["lines"][0][2])
        self.assertTrue(result["moved"])
        self.assertEqual(linked.read_bytes(), other.read_bytes())

    def test_only_move_files_in_the_confirmation(self):
        other = self.home / "outside"
        other.write_bytes(b"not selected")
        linked = self.config / "logs/link.log"
        os.link(other, linked)
        self.prepared(caches=["logs"])
        other.unlink()  # This path is newly eligible, but was never in the confirmed file count.
        result = self.page.apply()
        self.assertFalse(result["lines"][0][2])
        self.assertEqual(linked.read_bytes(), b"not selected")
        self.assertTrue(result["moved"])

    def test_failed_confirmation_list_cannot_leave_an_applicable_request(self):
        self.assertTrue(self.page.look()["done"])
        with patch.object(cleanup, "caches", side_effect=OSError("busy")):
            self.assertFalse(self.page.prepare({"caches": ["logs"]})["done"])
        self.assertFalse(self.page.apply()["done"])
        self.assertEqual((self.config / "logs/old.log").read_bytes(), b"old")

    def test_new_packaged_data_must_not_go_along_with_uninstall(self):
        with patch.object(core, "WINDOWS", True), patch.object(core, "MAC", False), \
                patch.object(cleanup, "_io", os.fspath), patch.object(cleanup, "desktop_app", return_value=("msix", "Claude_test")), \
                patch.object(cleanup, "remove_app", return_value=("unexpected", False)) as remove:
            self.prepared(caches=[], app=True)
            root = cleanup.desktop_places()["desktop-2"]
            root.mkdir(parents=True)
            fresh = root / "fresh.json"
            fresh.write_bytes(b"not backed up")
            result = self.page.apply()
            remove.assert_not_called()
            self.assertFalse(result["lines"][-1][2])
            self.assertIn("没有移除应用", result["lines"][-1][1])
            self.assertEqual(fresh.read_bytes(), b"not backed up")

    def test_missing_one_of_two_cached_files_still_reports_actual_move(self):
        self.prepared(caches=["debug"])
        (self.config / "debug/a.txt").unlink()
        result = self.page.apply()
        self.assertFalse(result["lines"][0][2])
        self.assertTrue(result["moved"])
        self.assertTrue(result["undo"])
        self.assertIn("移走 1 个文件", result["lines"][0][1])
        self.assertTrue(self.page.undo(result["id"])["done"])

    def test_missing_root_or_file_or_new_slot_prevents_uninstall(self):
        for system in ("windows", "mac"):
            for change in ("missing", "one_missing", "file", "new", "replaced"):
                with self.subTest(system=system, change=change), patch.object(core, "WINDOWS", system == "windows"), \
                        patch.object(core, "MAC", system == "mac"), patch.object(cleanup, "_io", os.fspath), \
                        patch.object(cleanup, "remove_app", return_value=("unexpected", False)) as remove, ExitStack() as temp:
                    app = ("msix", "Claude_test") if system == "windows" else ("mac", self.home / "Claude.app")
                    roots = cleanup.desktop_places()
                    a, b = roots["desktop-1"], roots["desktop-2"]
                    for root in (a, b):
                        temp.callback(shutil.rmtree, root, ignore_errors=True)
                    a.mkdir(parents=True)
                    (a / "config.json").write_bytes(b"original")
                    (a / "keep.log").write_bytes(b"keep")
                    if change == "one_missing":
                        b.mkdir(parents=True)
                        (b / "file.log").write_bytes(b"other")
                    with patch.object(cleanup, "desktop_app", return_value=app):
                        self.prepared(caches=[], data=True, app=True)
                        if change in ("missing", "one_missing"):
                            shutil.rmtree(a if change == "missing" else b)
                        elif change == "file":
                            (a / "config.json").unlink()
                        elif change == "new":
                            b.mkdir(parents=True)
                            (b / "new.log").write_bytes(b"new")
                        else:
                            (a / "config.json").write_bytes(b"changed since backup")
                        result = self.page.apply()
                    remove.assert_not_called()
                    self.assertTrue(result["done"])
                    self.assertFalse(result["lines"][0][2])
                    self.assertIn("保留", result["lines"][0][1])
                    self.assertIn("没有移除应用", result["lines"][-1][1])
                    self.assertFalse(result["moved"])
                    self.assertEqual((self.root / result["id"] / "desktop-1/config.json").read_bytes(), b"original")
                    if a.exists():
                        self.assertEqual((a / "keep.log").read_bytes(), b"keep")

    def test_earlier_cache_move_can_still_be_undone_after_desktop_change(self):
        folder = cleanup.desktop_places()["desktop-1"]
        folder.mkdir(parents=True)
        (folder / "old.log").write_bytes(b"saved")
        self.prepared(caches=["logs"], data=True)
        shutil.rmtree(folder)
        result = self.page.apply()
        self.assertEqual([line[2] for line in result["lines"]], [True, False])
        self.assertTrue(result["moved"] and result["undo"])
        self.assertTrue(self.page.undo(result["id"])["done"])
        self.assertEqual((self.config / "logs/old.log").read_bytes(), b"old")


@unittest.skipUnless(shutil.which("node"), "Node.js")
class ResultPageTests(unittest.TestCase):
    def test_requires_a_real_success_and_files_in_the_backup(self):
        script = """
const vm = require("node:vm"), fs = require("node:fs");
const box = {window: {addEventListener() {}}, document: {addEventListener() {}}};
vm.createContext(box);
vm.runInContext(fs.readFileSync(process.argv[1], "utf8"), box);
const results = [ [[],false], [[["退出登录","已退出",true]],false],
                  [[["缓存和日志","已完成",true]],true], [[["桌面版数据","待核实",false]],true] ];
console.log(JSON.stringify(results.map(([lines,moved])=>{
  box.reply = {lines,moved,batch:"claude-full-20270102-010203-a1a1a1a1"};
  return vm.runInContext("clean = reply; cleaned()", box);
})));
"""
        src = Path(__file__).with_name("ui") / "app.js"
        empty, logout, moved, partial = json.loads(subprocess.check_output(["node", "-e", script, str(src)], timeout=15))
        for page in (empty, logout, partial):
            self.assertNotIn("删掉", page)
            self.assertIn("请勿分享", page)
        for page in (empty, logout):
            self.assertNotIn("移走的文件先放", page)
        self.assertNotIn("清理好了", empty)
        self.assertIn("请保留", empty)
        self.assertIn("清理好了", logout)
        self.assertIn("用几天没问题", moved)
        self.assertIn("还没有省出空间", moved)
        self.assertIn("还没有省出空间", partial)
        self.assertIn("请保留", partial)

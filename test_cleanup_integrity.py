"""Check both sides of the backup before cleanup moves a file. Synthetic data only."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest
from unittest.mock import patch

import haven_cleanup as cleanup
from test_haven_cleanup import Made, tree


def rewrite(path, data):
    before = path.stat()
    path.write_bytes(data)
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = path.stat()
    assert (after.st_size, after.st_mtime_ns) == (before.st_size, before.st_mtime_ns)


class IntegrityTests(Made):
    def test_cancel_during_copy_check_still_invalidates_the_request(self):
        self.prepared(caches=["logs"])
        check = cleanup.config_snapshot.hash_regular_file

        def cancel(path):
            value = check(path)
            self.page.cancel()
            return value

        with patch.object(cleanup.config_snapshot, "hash_regular_file", cancel):
            result = self.page.apply()
        self.assertFalse(result["done"])
        self.assertIn("取消", result["text"])
        self.assertFalse(self.page.apply()["done"])
        self.assertEqual(tree(self.config), self.before)

    def test_damaged_copy_stops_before_any_moves_or_logout(self):
        self.prepared(caches=["debug", "logs"], sign_out=True)
        folder = self.folder()
        rewrite(folder / "claude/logs/old.log", b"XXX")
        with patch.object(cleanup, "sign_out", return_value="unexpected") as logout:
            result = self.page.apply()
        logout.assert_not_called()
        self.assertFalse(result["done"])
        self.assertIn("备份副本", result["text"])
        self.assertIn("停止", result["text"])
        self.assertEqual(tree(self.config), self.before)
        self.assertFalse((folder / cleanup.REMOVED).exists())
        self.assertFalse(self.page.apply()["done"])

    def test_missing_desktop_copy_keeps_the_app_and_the_original(self):
        desktop = cleanup.desktop_places()["desktop-1"]
        desktop.mkdir(parents=True)
        chat = desktop / "chat.jsonl"
        chat.write_bytes(b"old")
        with patch.object(cleanup, "desktop_app", return_value=("mac", self.home / "Claude.app")):
            self.prepared(caches=[], data=True, app=True)
        (self.folder() / "desktop-1/chat.jsonl").unlink()
        with patch.object(cleanup, "remove_app", return_value=("unexpected", True)) as remove:
            result = self.page.apply()
        remove.assert_not_called()
        self.assertFalse(result["done"])
        self.assertIn("备份副本", result["text"])
        self.assertEqual(chat.read_bytes(), b"old")

    def test_even_identical_changes_to_both_files_cannot_replace_the_original_digest(self):
        self.prepared(caches=["logs"])
        source = self.config / "logs/old.log"
        saved = self.folder() / "claude/logs/old.log"
        for path in (source, saved):
            rewrite(path, b"NEW")
        result = self.page.apply()
        self.assertFalse(result["done"])
        self.assertIn("备份副本", result["text"])
        self.assertEqual(source.read_bytes(), b"NEW")

    @unittest.skipIf(os.name == "nt", "creating symlinks requires a special privilege")
    def test_link_in_backup_path_is_not_a_valid_copy(self):
        self.prepared(caches=["logs"])
        logs = self.folder() / "claude/logs"
        logs.rename(logs.with_name("elsewhere"))
        logs.symlink_to(logs.with_name("elsewhere"), target_is_directory=True)
        result = self.page.apply()
        self.assertFalse(result["done"])
        self.assertIn("备份副本", result["text"])
        self.assertEqual(tree(self.config), self.before)

    def test_recheck_each_copy_even_if_it_was_good_when_the_first_file_moved(self):
        self.prepared(caches=["debug", "logs"], sign_out=True)
        folder = self.folder()
        later = "debug/旧 日志/b 1.txt"
        move = cleanup._move

        def between(source, target):
            move(source, target)
            if source.name == "a.txt":
                rewrite(folder / "claude" / later, b"!" * len(self.before[later]))

        with patch.object(cleanup, "_move", between), patch.object(cleanup, "sign_out", return_value="unexpected") as logout:
            result = self.page.apply()
        logout.assert_not_called()
        self.assertTrue(result["moved"] and result["undo"])
        self.assertTrue(result["backup_failed"])
        self.assertFalse(result["lines"][0][2])
        self.assertIn("备份副本", result["lines"][0][1])
        self.assertIn("移走 1 个文件", result["lines"][0][1])
        self.assertEqual((self.config / later).read_bytes(), self.before[later])
        self.assertEqual((self.config / "logs/old.log").read_bytes(), b"old")
        self.assertEqual(tree(folder / "removed/claude"), {"debug/a.txt": self.before["debug/a.txt"]})
        self.assertTrue(self.page.undo(result["id"])["done"])
        self.assertEqual(tree(self.config), self.before)

    def test_same_size_and_time_desktop_edit_stays_and_blocks_uninstall(self):
        desktop = cleanup.desktop_places()["desktop-1"]
        desktop.mkdir(parents=True)
        chat = desktop / "chat.jsonl"
        chat.write_bytes(b"old")
        with patch.object(cleanup, "desktop_app", return_value=("mac", self.home / "Claude.app")):
            self.prepared(caches=[], data=True, app=True)
        rewrite(chat, b"NEW")
        with patch.object(cleanup, "remove_app", return_value=("unexpected", True)) as remove:
            result = self.page.apply()
        remove.assert_not_called()
        self.assertFalse(result["moved"])
        self.assertEqual([line[2] for line in result["lines"]], [False, False])
        self.assertIn("原文件内容", result["lines"][0][1])
        self.assertIn("没有移除应用", result["lines"][-1][1])
        self.assertNotIn("chat.jsonl", str(result))
        self.assertEqual(chat.read_bytes(), b"NEW")
        self.assertEqual((self.folder() / "desktop-1/chat.jsonl").read_bytes(), b"old")
        self.assertFalse((self.folder() / "removed/desktop-1/chat.jsonl").exists())

    def test_changed_cache_content_between_moves_is_not_moved(self):
        self.prepared(caches=["debug", "logs"])
        later = self.config / "logs/old.log"
        move = cleanup._move

        def between(source, target):
            move(source, target)
            if source.name == "a.txt":
                rewrite(later, b"NEW")

        with patch.object(cleanup, "_move", between):
            result = self.page.apply()
        self.assertFalse(result["lines"][0][2])
        self.assertIn("原文件内容", result["lines"][0][1])
        self.assertIn("移走 2 个文件", result["lines"][0][1])
        self.assertEqual(later.read_bytes(), b"NEW")
        self.assertEqual((self.folder() / "claude/logs/old.log").read_bytes(), b"old")
        self.assertFalse((self.folder() / "removed/claude/logs/old.log").exists())
        self.assertTrue(self.page.undo(result["id"])["done"])
        self.assertEqual(tree(self.config), {**self.before, "logs/old.log": b"NEW"})


@unittest.skipUnless(shutil.which("node"), "Node.js")
class IntegrityPageTests(unittest.TestCase):
    def test_damaged_copy_never_promises_a_complete_backup(self):
        script = """
const vm = require('node:vm'), fs = require('node:fs');
const box = {window: {addEventListener() {}}, document: {addEventListener() {}}};
vm.createContext(box);
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8'), box);
console.log(JSON.stringify(vm.runInContext(`
  clean = {lines: [['缓存和日志', '已停止', false]], backupFailed: true, moved: true, id: 'undo-me'};
  cleaned();
`, box)));
"""
        source = Path(__file__).with_name("ui") / "app.js"
        page = json.loads(subprocess.check_output(["node", "-e", script, str(source)], timeout=15))
        self.assertIn("撤回这次清理", page)
        self.assertIn("请勿分享", page)
        self.assertIn("请保留", page)
        self.assertNotIn("完整备份", page)
        self.assertNotIn("清理好了", page)
        self.assertNotIn("删掉", page)

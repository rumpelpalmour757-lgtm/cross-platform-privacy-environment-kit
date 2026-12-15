"""Offline rescue and interrupted configuration promotion, with dummy local files."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import config_snapshot as snapshots


class ConfigRecoveryTests(unittest.TestCase):
    def test_no_sensitive_copies_on_windows_volume_without_acls(self):
        with patch.object(snapshots, "_windows_volume_supports_acls", return_value=False) as support:
            with self.assertRaisesRegex(snapshots.SnapshotError, "access controls"):
                snapshots._require_private_windows_volume(r"X:\fixture")
            support.assert_called_once_with("X:\\")

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.target = self.root / "GUI & 恢复"
        self.target.mkdir()
        self.marker = self.target / snapshots.CONFIG_NAME
        self.marker.write_bytes(b"test-sensitive-value")
        self.backup = snapshots.create_snapshot(self.target, self.root / "back ups")
        self.guide = self.backup / snapshots.FIRST_AID_NAME
        self.marker.write_bytes(b"current")
        (self.target / "empty").mkdir()
        self.original = snapshots.inventory(self.target)

    def apply(self):
        with patch.object(snapshots, "ensure_v2rayn_stopped"):
            return snapshots.restore_snapshot(self.backup, self.target, apply=True, client_stopped=True)

    def fail_after_promotion(self, callback):
        rename = Path.rename

        def injected(source, dest):
            result = rename(source, dest)
            if source.name == "prepared":
                callback()
            return result

        with patch.object(Path, "rename", injected), self.assertRaises(snapshots.SnapshotError) as stop:
            self.apply()
        return str(stop.exception)

    def test_guide_is_private_and_offline_preview_command_works(self):
        text = self.guide.read_text(encoding="utf-8")
        self.assertEqual(text, snapshots.first_aid_text())
        for private in ("test-sensitive-value", self.target.name, str(self.root), str(self.backup)):
            self.assertNotIn(private, text)
        self.assertIn("py -3 -I -B restore.py --apply --client-stopped", text)
        for preview in ("config_snapshot.py verify .", "restore.py"):
            self.assertIn(f"py -3 -I -B {preview}\n", text)
            subprocess.run([sys.executable, "-I", "-B", *preview.split()], cwd=self.backup,
                           timeout=15, capture_output=True, check=True)
        self.assertEqual(self.original, snapshots.inventory(self.target))
        self.assertFalse((self.backup / "__pycache__").exists())

    def test_missing_or_edited_guide_stops_restore(self):
        self.guide.write_bytes(b"changed")
        with self.assertRaisesRegex(snapshots.SnapshotError, "launcher does not match"):
            self.apply()
        self.guide.unlink()
        with self.assertRaisesRegex(snapshots.SnapshotError, "missing or incomplete"):
            self.apply()
        self.assertEqual(self.original, snapshots.inventory(self.target))

    def test_pre_guide_backup_still_verifies_and_recovers(self):
        manifest_path = self.backup / snapshots.MANIFEST_NAME
        manifest = json.loads(manifest_path.read_bytes())
        del manifest["launcher"][snapshots.FIRST_AID_NAME]
        self.guide.unlink()
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        recovered = snapshots.recover_snapshot(self.backup, self.root)
        self.assertEqual(snapshots.inventory(recovered), manifest["inventory"])
        self.assertEqual(self.original, snapshots.inventory(self.target))

    def test_changed_helper_does_not_run(self):
        (self.backup / "config_snapshot.py").write_text("raise AssertionError('unexpected import')", encoding="utf-8")
        result = subprocess.run([sys.executable, "-I", "-B", "restore.py"], cwd=self.backup,
                                timeout=15, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"helper changed", result.stderr)
        self.assertNotIn(b"unexpected import", result.stderr)

    def test_corrupt_promotion_rolls_back_and_retains_failed_candidate(self):
        def corrupt():
            self.marker.write_bytes(b"changed")
            (self.target / "other").write_bytes(b"keep me")

        error = self.fail_after_promotion(corrupt)
        self.assertIn("remains at its original path", error)
        self.assertNotIn(str(self.root), error)
        self.assertEqual(self.original, snapshots.inventory(self.target))
        failed, = self.root.glob(".v2rayn-restore-*/failed")
        self.assertEqual((failed / "other").read_bytes(), b"keep me")
        self.assertEqual((failed / snapshots.CONFIG_NAME).read_bytes(), b"changed")

    def test_interrupt_after_rename_restores_directory_even_before_return(self):
        def interrupt():
            raise KeyboardInterrupt()

        self.assertIn("remains at its original path", self.fail_after_promotion(interrupt))
        self.assertEqual(self.original, snapshots.inventory(self.target))

    def test_failed_promotion_with_initially_absent_target_reverts_to_absence(self):
        snapshots.safe_rmtree(self.target)
        self.fail_after_promotion(lambda: self.marker.write_bytes(b"damaged"))
        self.assertFalse(self.target.exists())
        failed, = self.root.glob(".v2rayn-restore-*/failed")
        self.assertEqual((failed / snapshots.CONFIG_NAME).read_bytes(), b"damaged")

    def test_new_occupant_is_never_renamed_or_removed(self):
        def replace_directory():
            self.target.rename(self.root / "moved")
            self.target.mkdir()
            self.marker.write_bytes(b"unrelated")

        error = self.fail_after_promotion(replace_directory)
        self.assertIn("Automatic recovery failed", error)
        self.assertEqual(self.marker.read_bytes(), b"unrelated")
        previous, = self.root.glob(".v2rayn-restore-*/previous")
        self.assertEqual(snapshots.inventory(previous), self.original)

    def test_ambiguous_rollback_keeps_both_directories(self):
        def conflict():
            stage, = self.root.glob(".v2rayn-restore-*")
            (stage / "failed").mkdir()
            self.marker.write_bytes(b"damaged")

        self.assertIn("Automatic recovery failed", self.fail_after_promotion(conflict))
        stage, = self.root.glob(".v2rayn-restore-*")
        self.assertTrue((stage / "failed").is_dir())
        self.assertEqual(snapshots.inventory(stage / "previous"), self.original)
        self.assertEqual(self.marker.read_bytes(), b"damaged")

    def test_unexpected_staging_entry_survives_aborted_promotion(self):
        def preempt():
            stage, = self.root.glob(".v2rayn-restore-*")
            (stage / "previous").mkdir()
            (stage / "previous" / "other").write_bytes(b"unrelated")

        with patch.object(snapshots, "ensure_v2rayn_stopped") as stopped:
            # Inject the change at the final process check, without starting any processes.
            stopped.side_effect = lambda: preempt() if stopped.call_count == 2 else None
            with self.assertRaisesRegex(snapshots.SnapshotError, "already occupied"):
                snapshots.restore_snapshot(self.backup, self.target, apply=True, client_stopped=True)
        self.assertEqual(self.original, snapshots.inventory(self.target))
        stage, = self.root.glob(".v2rayn-restore-*")
        self.assertEqual((stage / "previous" / "other").read_bytes(), b"unrelated")

    def test_original_changed_before_promotion_is_not_replaced(self):
        with patch.object(snapshots, "ensure_v2rayn_stopped") as stopped:
            stopped.side_effect = lambda: self.marker.write_bytes(b"recent") if stopped.call_count == 2 else None
            with self.assertRaisesRegex(snapshots.SnapshotError, "original files changed"):
                snapshots.restore_snapshot(self.backup, self.target, apply=True, client_stopped=True)
        self.assertEqual(self.marker.read_bytes(), b"recent")
        self.assertFalse(list(self.root.glob(".v2rayn-restore-*")))


if __name__ == "__main__":
    unittest.main()

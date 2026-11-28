from io import BytesIO, StringIO, TextIOWrapper
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import config_snapshot as snapshots


class ConfigSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(lambda: snapshots.safe_rmtree(self.temp.name))
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.config = self.root / "guiConfigs"
        self.config.mkdir()
        self.marker = self.config / snapshots.CONFIG_NAME
        self.marker.write_text('{"fixture": "baseline"}', encoding="utf-8")
        (self.config / "profiles").mkdir()
        (self.config / "profiles" / "example.db").write_bytes(b"fixture-db")
        (self.config / "empty").mkdir()
        self.backups = self.root / "backups"

    def create(self):
        return snapshots.create_snapshot(self.config, self.backups)

    def test_verified_copy_covers_directories_and_data(self):
        path = self.create()
        original, contents = snapshots.verify_snapshot(path)
        self.assertEqual(original, self.config)
        self.assertEqual(contents["directories"], ["empty", "profiles"])
        self.assertEqual(set(contents["files"]), {snapshots.CONFIG_NAME, "profiles/example.db"})

    def test_self_contained_restore_launcher_previews_and_rejects_injected_modules(self):
        path = self.create()
        self.marker.write_text("current", encoding="utf-8")
        env = dict(os.environ, PYTHONSAFEPATH="1")
        result = subprocess.run([sys.executable, str(path / "restore.py")], capture_output=True,
                                check=True, timeout=10, text=True, env=env)
        self.assertIn("Restore preview validated", result.stdout)
        self.assertEqual(self.marker.read_text(encoding="utf-8"), "current")
        self.assertFalse((path / "__pycache__").exists())

        # Dropping an unexpected file in the snapshot directory is caught by both verify and restore.py
        (path / "rogue.py").write_text("raise RuntimeError('hijacked')\n", encoding="utf-8")
        with self.assertRaisesRegex(snapshots.SnapshotError, "unexpected files"):
            snapshots.verify_snapshot(path)
        with self.assertRaisesRegex(snapshots.SnapshotError, "'rogue.py'"):
            snapshots.verify_snapshot(path)
        blocked = subprocess.run([sys.executable, str(path / "restore.py")], capture_output=True,
                                 timeout=10, text=True, env=env)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("unexpected files", blocked.stderr)
        self.assertIn("'rogue.py'", blocked.stderr)

    def test_snapshots_from_earlier_releases_still_verify_and_recover(self):
        path = self.create()
        manifest_path = path / snapshots.MANIFEST_NAME
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        # Launchers are checked against the hashes recorded at backup time, not the current template.
        (path / "restore.py").write_text("# restore launcher written by an earlier release\n", encoding="utf-8")
        manifest["launcher"] = {
            name: snapshots.hash_regular_file(path / name) for name in snapshots.LAUNCHER_FILES
        }
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        self.assertEqual(snapshots.verify_snapshot(path)[0], self.config)
        # Snapshots made before the launcher existed have no launcher files or record.
        for name in snapshots.LAUNCHER_FILES:
            (path / name).unlink()
        del manifest["launcher"]
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        recovered = snapshots.recover_snapshot(path, self.root)
        self.assertEqual(snapshots.inventory(recovered), manifest["inventory"])

    def test_default_backup_root_is_resolved_on_use(self):
        code = (
            "import pathlib, sys\n"
            "def no_home(*args, **kwargs):\n"
            "    raise RuntimeError('no home directory')\n"
            "pathlib.Path.home = classmethod(no_home)\n"
            f"sys.path.insert(0, {str(Path(snapshots.__file__).resolve().parent)!r})\n"
            "import config_snapshot, claude_local_data\n"
            "print('imported')\n"
        )
        result = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("imported", result.stdout)
        with patch.object(snapshots.Path, "home", return_value=self.root):
            with patch("sys.stdout", new_callable=StringIO):
                self.assertEqual(snapshots.main(["backup", "--config-dir", str(self.config)]), 0)
        snapshot, = (self.root / snapshots.DEFAULT_BACKUP_DIR_NAME).iterdir()
        self.assertEqual(snapshots.verify_snapshot(snapshot)[0], self.config)

    def test_printed_paths_survive_an_output_encoding_without_their_characters(self):
        # Redirected or piped output on Windows uses the ANSI code page; cp950 (Traditional
        # Chinese) has no simplified characters such as 备. The snapshot is already made when
        # its path is printed, so printing must not turn the run into a failure.
        backup_root = self.root / "快照备份"
        output = BytesIO()
        stream = TextIOWrapper(output, encoding="cp950", errors="strict")
        with patch("sys.stdout", stream):
            code = snapshots.main(["backup", "--config-dir", str(self.config), "--backup-root", str(backup_root)])
            stream.flush()
        self.assertEqual(code, 0)
        self.assertIn(b"Verified snapshot: ", output.getvalue())
        self.assertIn(b"\\u5907", output.getvalue())
        self.assertEqual(len(list(backup_root.iterdir())), 1)

    def test_entry_point_reports_runtime_errors_in_one_line(self):
        path = self.create()
        (path / snapshots.MANIFEST_NAME).write_text("[" * 200000 + "]" * 200000, encoding="utf-8")
        with self.assertRaisesRegex(snapshots.SnapshotError, "manifest is invalid"):
            snapshots.verify_snapshot(path)
        # Path.expanduser("~unknown-user") raises RuntimeError on POSIX only; make the
        # failure explicit so Windows exercises the same branch.
        with patch("sys.stderr", new_callable=StringIO) as errors, \
                patch.object(snapshots, "create_snapshot", side_effect=RuntimeError("no home")):
            self.assertEqual(snapshots.main(["backup", "--config-dir", "~no-such-user-fixture/x"]), 1)
        self.assertEqual(errors.getvalue(), "Snapshot operation stopped (RuntimeError).\n")

    def test_apply_off_windows_points_to_recover(self):
        with patch.object(snapshots, "os", SimpleNamespace(name="posix", environ={})):
            with self.assertRaisesRegex(snapshots.SnapshotError, "requires Windows.*use recover"):
                snapshots.ensure_v2rayn_stopped()

    def test_linux_mount_table_uses_the_top_mount_and_decodes_escapes(self):
        base = "/dev/sda1 / ext4 rw 0 0\n"
        cases = (
            (base + "auto.home /home autofs rw 0 0\nserver:/home /home nfs4 rw 0 0\n", "/home/example/b", True),
            (base + "server:/data /data nfs4 rw 0 0\n/dev/sdb1 /data ext4 rw 0 0\n", "/data/b", False),
            (base + "server:/x /mnt/a\\011b nfs rw 0 0\n", "/mnt/a\tb/c", True),
            (base + "server:/x /mnt/a\\134b cifs rw 0 0\n", "/mnt/a\\b/c", True),
            (base + "server:/x /mnt/share nfs rw 0 0\n", "/mnt/shared/c", False),
            ("/dev/sda1 / ext4 rw 0 0\n", "/srv/b", False),
        )
        for fstype in ("ceph", "glusterfs", "fuse.gvfsd-fuse", "fuse.s3fs", "virtiofs", "vboxsf"):
            cases += ((base + f"share /mnt/share {fstype} rw 0 0\n", "/mnt/share/b", True),)
        with patch.object(snapshots.sys, "platform", "linux"):
            for mounts, target, rejected in cases:
                with self.subTest(mounts=mounts, target=target), patch.object(
                    snapshots, "_read_proc_mounts", return_value=mounts
                ):
                    problem = snapshots.storage_problem(PurePosixPath(target))
                    self.assertEqual(problem is not None, rejected, problem)
            with patch.object(snapshots, "_read_proc_mounts", return_value=None):
                self.assertIsNone(snapshots.storage_problem(PurePosixPath("/srv/b")))

    def test_macos_cloud_folders_are_rejected(self):
        home = PurePosixPath("/Users/example")
        with patch.object(snapshots.sys, "platform", "darwin"), patch.object(
            snapshots.Path, "home", return_value=home
        ):
            for target, rejected in (
                (home / "Library" / "Mobile Documents" / "x", True),
                (home / "Library" / "cloudstorage" / "Drive" / "x", True),
                (home / "backups", False),
            ):
                with self.subTest(target=target):
                    self.assertEqual(snapshots.storage_problem(target) is not None, rejected)

    def test_tampered_restore_launcher_is_rejected_by_verify(self):
        path = self.create()
        (path / "restore.py").write_text("# tampered\n", encoding="utf-8")
        with self.assertRaisesRegex(snapshots.SnapshotError, "launcher does not match"):
            snapshots.verify_snapshot(path)

    @unittest.skipUnless(os.name == "nt", "Requires Windows NTFS ACLs")
    def test_windows_snapshot_directory_removes_inherited_shared_user_acls(self):
        path = self.create()
        out = subprocess.check_output(["icacls", str(path)], text=True)
        for shared_principal in ("BUILTIN\\Users", "NT AUTHORITY\\Authenticated Users", "Everyone"):
            self.assertNotIn(shared_principal, out)

    def test_hardlinked_config_file_is_rejected(self):
        outside = self.root / "outside-secret.json"
        outside.write_text('{"secret": true}', encoding="utf-8")
        try:
            os.link(outside, self.config / "hardlinked.json")
        except OSError:
            self.skipTest("hardlinks unavailable")
        with self.assertRaisesRegex(snapshots.SnapshotError, "hard-linked"):
            self.create()

    def test_modified_backup_is_rejected(self):
        path = self.create()
        (path / snapshots.PAYLOAD_NAME / snapshots.CONFIG_NAME).write_text("changed", encoding="utf-8")
        with self.assertRaisesRegex(snapshots.SnapshotError, "does not match"):
            snapshots.verify_snapshot(path)

    def test_invalid_manifest_json_raises_snapshot_error(self):
        path = self.create()
        (path / snapshots.MANIFEST_NAME).write_text("{corrupted", encoding="utf-8")
        with self.assertRaisesRegex(snapshots.SnapshotError, "manifest is invalid"):
            snapshots.verify_snapshot(path)

    def test_readonly_files_can_abort_and_clean_stage(self):
        readonly_file = self.config / "profiles" / "readonly.json"
        readonly_file.write_text("{}", encoding="utf-8")
        os.chmod(readonly_file, stat.S_IREAD)
        try:
            actual_copy = snapshots.shutil.copy2

            def copy_and_change(source, destination, **kwargs):
                actual_copy(source, destination, **kwargs)
                self.marker.write_text("changed", encoding="utf-8")

            with patch.object(snapshots.shutil, "copy2", side_effect=copy_and_change):
                with self.assertRaisesRegex(snapshots.SnapshotError, "changed during"):
                    self.create()
            self.assertEqual(list(self.backups.iterdir()), [])
        finally:
            os.chmod(readonly_file, stat.S_IWRITE | stat.S_IREAD)

    def test_readonly_cleanup_leaves_parent_permissions_alone(self):
        readonly_file = self.config / "readonly.json"
        readonly_file.write_text("fixture", encoding="utf-8")
        readonly_file.chmod(stat.S_IREAD)
        original_parent_mode = self.config.stat().st_mode
        snapshots._remove_readonly(os.unlink, readonly_file, PermissionError())
        self.assertFalse(readonly_file.exists())
        self.assertEqual(self.config.stat().st_mode, original_parent_mode)

    def test_readonly_cleanup_does_not_change_link_target(self):
        link = self.config / "linked.json"
        try:
            link.symlink_to(self.marker)
        except OSError:
            self.skipTest("Creating a fixture symlink is unavailable")
        original_mode = self.marker.stat().st_mode
        with self.assertRaisesRegex(snapshots.SnapshotError, "link or reparse point"):
            snapshots._remove_readonly(os.unlink, link, PermissionError())
        self.assertEqual(self.marker.stat().st_mode, original_mode)

    def test_tampered_inventory_cannot_select_paths(self):
        path = self.create()
        manifest_path = path / snapshots.MANIFEST_NAME
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["inventory"]["files"]["../outside"] = {"size": 0, "sha256": "0" * 64}
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaisesRegex(snapshots.SnapshotError, "does not match"):
            snapshots.verify_snapshot(path)
        self.assertFalse((self.root / "outside").exists())

    def test_unrecognized_directory_and_overlapping_backup_are_rejected(self):
        with self.assertRaises(snapshots.SnapshotError):
            snapshots.create_snapshot(self.config, self.config / "backups")
        self.marker.unlink()
        with self.assertRaises((snapshots.SnapshotError, FileNotFoundError)):
            self.create()
        self.assertFalse(self.backups.exists())

    def test_symbolic_links_are_rejected(self):
        try:
            (self.config / "linked.json").symlink_to(self.marker)
        except OSError:
            self.skipTest("Creating a fixture symlink is unavailable")
        with self.assertRaisesRegex(snapshots.SnapshotError, "link or reparse point"):
            self.create()
        self.assertEqual(list(self.backups.iterdir()), [])

    def test_source_change_during_copy_leaves_no_published_backup(self):
        actual_copy = snapshots.shutil.copy2

        def copy_and_change(source, destination, **kwargs):
            actual_copy(source, destination, **kwargs)
            self.marker.write_text("modified while copying", encoding="utf-8")

        with patch.object(snapshots.shutil, "copy2", side_effect=copy_and_change):
            with self.assertRaisesRegex(snapshots.SnapshotError, "changed during"):
                self.create()
        self.assertEqual(list(self.backups.iterdir()), [])

    def test_restore_requires_original_path(self):
        path = self.create()
        with self.assertRaisesRegex(snapshots.SnapshotError, "target does not match"):
            snapshots.restore_snapshot(path, self.root / "other")
        self.assertIn("baseline", self.marker.read_text(encoding="utf-8"))

    def test_recover_cli_with_missing_marker_preserves_damaged_original(self):
        snapshot = self.create()
        self.marker.unlink()
        database = self.config / "profiles" / "example.db"
        database.write_bytes(b"remaining local data")
        with self.assertRaisesRegex(snapshots.SnapshotError, snapshots.CONFIG_NAME):
            snapshots.restore_snapshot(snapshot, self.config)

        script = Path(snapshots.__file__).resolve()
        subprocess.run([sys.executable, "-B", str(script), "recover", str(snapshot),
                        "--destination", str(self.root)], capture_output=True, check=True, timeout=10)
        recovered, = self.root.glob("v2rayn-recovery-*/guiConfigs")
        _, expected = snapshots.verify_snapshot(snapshot)
        self.assertEqual(snapshots.inventory(recovered), expected)
        self.assertFalse(self.marker.exists())
        self.assertEqual(database.read_bytes(), b"remaining local data")

    def test_detached_recovery_and_retries_do_not_touch_original_or_each_other(self):
        snapshot = self.create()
        snapshots.safe_rmtree(self.config)
        actual_local_path = snapshots.local_path

        def accessible_path(value):
            if Path(value) == self.config:
                self.fail("Recovery queried the original path")
            return actual_local_path(value)

        with patch.object(snapshots, "local_path", side_effect=accessible_path):
            first = snapshots.recover_snapshot(snapshot, self.root)
            (first / snapshots.CONFIG_NAME).write_text("prior recovery")
            second = snapshots.recover_snapshot(snapshot, self.root)
        self.assertNotEqual(first.parent, second.parent)
        self.assertEqual((first / snapshots.CONFIG_NAME).read_text(), "prior recovery")
        self.assertIn("baseline", (second / snapshots.CONFIG_NAME).read_text())
        self.assertFalse(self.config.exists())

    def test_recovery_rejects_overlapping_and_missing_destinations(self):
        snapshot = self.create()
        for destination in (snapshot, snapshot / snapshots.PAYLOAD_NAME, self.config, self.config / "empty"):
            with self.subTest(destination=destination), self.assertRaisesRegex(snapshots.SnapshotError, "outside"):
                snapshots.recover_snapshot(snapshot, destination)
        with self.assertRaises(FileNotFoundError):
            snapshots.recover_snapshot(snapshot, self.root / "missing")
        self.assertFalse(list(self.root.rglob("v2rayn-recovery-*")))

    def test_recovery_rejects_linked_destination(self):
        snapshot = self.create()
        link = self.root / "linked-destination"
        try:
            link.symlink_to(self.root, target_is_directory=True)
        except OSError:
            self.skipTest("Creating a fixture directory symlink is unavailable")
        try:
            with self.assertRaisesRegex(snapshots.SnapshotError, "link or reparse point"):
                snapshots.recover_snapshot(snapshot, link)
            self.assertFalse(list(self.root.glob("v2rayn-recovery-*")))
        finally:
            link.unlink()

    def test_recovery_rejects_tampering_and_cleans_partial_copy(self):
        snapshot = self.create()
        with patch.object(snapshots.shutil, "copy2", side_effect=OSError("fixture copy failure")):
            with self.assertRaisesRegex(OSError, "fixture copy failure"):
                snapshots.recover_snapshot(snapshot, self.root)
        self.assertFalse(list(self.root.glob("v2rayn-recovery-*")))
        (snapshot / snapshots.PAYLOAD_NAME / snapshots.CONFIG_NAME).write_text("damaged")
        with self.assertRaisesRegex(snapshots.SnapshotError, "does not match"):
            snapshots.recover_snapshot(snapshot, self.root)
        self.assertFalse(list(self.root.glob("v2rayn-recovery-*")))

    def test_preview_and_missing_stop_confirmation_do_not_write(self):
        path = self.create()
        self.marker.write_text("current", encoding="utf-8")
        with patch.object(snapshots, "ensure_v2rayn_stopped") as check:
            self.assertIsNone(snapshots.restore_snapshot(path, self.config))
            with self.assertRaisesRegex(snapshots.SnapshotError, "Close the GUI"):
                snapshots.restore_snapshot(path, self.config, apply=True)
            check.assert_not_called()
        self.assertEqual(self.marker.read_text(encoding="utf-8"), "current")
        self.assertFalse(list(self.root.glob(".v2rayn-restore-*")))

    def test_running_gui_blocks_restore(self):
        path = self.create()
        self.marker.write_text("current", encoding="utf-8")
        with patch.object(snapshots, "ensure_v2rayn_stopped", side_effect=snapshots.SnapshotError("running")):
            with self.assertRaisesRegex(snapshots.SnapshotError, "running"):
                snapshots.restore_snapshot(path, self.config, apply=True, client_stopped=True)
        self.assertEqual(self.marker.read_text(encoding="utf-8"), "current")
        self.assertFalse(list(self.root.glob(".v2rayn-restore-*")))

    def test_windows_restore_check_counts_gui_and_all_supported_cores(self):
        windows = SimpleNamespace(name="nt", environ={"SystemRoot": str(self.root)})
        with patch.object(snapshots, "os", windows), patch.object(
            snapshots.subprocess, "run",
            return_value=subprocess.CompletedProcess([], 0, stdout=b"1\n"),
        ) as run:
            with self.assertRaisesRegex(snapshots.SnapshotError, "proxy core is running"):
                snapshots.ensure_v2rayn_stopped()
            arguments = run.call_args.args[0]
        for name in ("v2rayN", "xray", "sing-box", "v2ray", "mihomo", "hysteria2", "tuic-client", "naive"):
            self.assertIn(f"'{name}'", arguments[-1])

    def test_restore_process_check_uses_native_windows_powershell(self):
        relative_exe = Path("WindowsPowerShell") / "v1.0" / "powershell.exe"
        sysnative_exe = self.root / "Sysnative" / relative_exe
        sysnative_exe.parent.mkdir(parents=True)
        for wow64, available, expected in (
            (True, False, "System32"), (True, True, "Sysnative"), (False, True, "System32")
        ):
            env = {"SystemRoot": str(self.root)}
            if wow64:
                env["PROCESSOR_ARCHITEW6432"] = "AMD64"
            if available:
                sysnative_exe.touch()
            else:
                sysnative_exe.unlink(missing_ok=True)
            windows = SimpleNamespace(name="nt", environ=env)
            with (
                self.subTest(wow64=wow64, available=available),
                patch.object(snapshots, "os", windows),
                patch.object(snapshots.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=b"0")) as run,
            ):
                snapshots.ensure_v2rayn_stopped()
                self.assertEqual(run.call_args.args[0][0], str(self.root / expected / relative_exe))

    def test_non_windows_restore_process_check_stops_before_launch(self):
        with patch.object(snapshots, "os", SimpleNamespace(name="posix")), patch.object(snapshots.subprocess, "run") as run:
            with self.assertRaisesRegex(snapshots.SnapshotError, "requires Windows"):
                snapshots.ensure_v2rayn_stopped()
            run.assert_not_called()

    def test_restore_promotes_verified_copy_and_preserves_previous(self):
        path = self.create()
        self.marker.write_text("current", encoding="utf-8")
        with patch.object(snapshots, "ensure_v2rayn_stopped") as check:
            previous = snapshots.restore_snapshot(path, self.config, apply=True, client_stopped=True)
            self.assertEqual(check.call_count, 2)
        self.assertIn("baseline", self.marker.read_text(encoding="utf-8"))
        self.assertEqual((previous / snapshots.CONFIG_NAME).read_text(encoding="utf-8"), "current")

    def test_failed_promotion_rolls_back_previous(self):
        path = self.create()
        self.marker.write_text("current", encoding="utf-8")
        actual_rename = Path.rename

        def fail_promotion(source, target):
            if source.name == "prepared":
                raise OSError("fixture error during promotion")
            return actual_rename(source, target)

        with patch.object(snapshots, "ensure_v2rayn_stopped"), patch.object(Path, "rename", fail_promotion):
            with self.assertRaisesRegex(snapshots.SnapshotError, "remains at its original path"):
                snapshots.restore_snapshot(path, self.config, apply=True, client_stopped=True)
        self.assertEqual(self.marker.read_text(encoding="utf-8"), "current")
        self.assertFalse(list(self.root.glob(".v2rayn-restore-*")))

    def test_interrupted_promotion_can_restore_previous(self):
        path = self.create()
        self.marker.write_text("current", encoding="utf-8")
        actual_rename = Path.rename

        def interrupt_promotion(source, target):
            if source.name == "prepared":
                raise KeyboardInterrupt()
            return actual_rename(source, target)

        with patch.object(snapshots, "ensure_v2rayn_stopped"), patch.object(Path, "rename", interrupt_promotion):
            with self.assertRaisesRegex(snapshots.SnapshotError, "remains at its original path"):
                snapshots.restore_snapshot(path, self.config, apply=True, client_stopped=True)
        self.assertEqual(self.marker.read_text(encoding="utf-8"), "current")

    def test_failed_automatic_recovery_retains_previous(self):
        path = self.create()
        self.marker.write_text("current", encoding="utf-8")
        actual_rename = Path.rename

        def fail_both_moves(source, target):
            if source.name in {"prepared", "previous"}:
                raise OSError("fixture error during promotion or recovery")
            return actual_rename(source, target)

        with patch.object(snapshots, "ensure_v2rayn_stopped"), patch.object(Path, "rename", fail_both_moves):
            with self.assertRaisesRegex(snapshots.SnapshotError, "Automatic recovery failed"):
                snapshots.restore_snapshot(path, self.config, apply=True, client_stopped=True)
        self.assertFalse(self.config.exists())
        previous, = self.root.glob(".v2rayn-restore-*/previous")
        self.assertEqual((previous / snapshots.CONFIG_NAME).read_text(encoding="utf-8"), "current")


if __name__ == "__main__":
    unittest.main()

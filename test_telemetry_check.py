"""Only synthetic settings in a temporary directory. No client, account or home directory."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from haven_telemetry_check import compare


class TelemetryCheck(unittest.TestCase):
    def setUp(self):
        holder = TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        root = Path(holder.name).resolve()
        self.saved, self.live = (root / side / "settings.json" for side in ("备份", "当前"))
        self.saved.parent.mkdir()
        self.live.parent.mkdir()

    def check_both(self, expected):
        self.assertIs(compare(self.saved.parent, self.live.parent), expected)
        self.assertIs(compare(self.live.parent, self.saved.parent), expected)

    def test_missing_settings_env_and_keys(self):
        self.check_both(True)
        self.live.write_bytes(b'{"theme":"dark","DO_NOT_TRACK":1}')
        self.check_both(True)
        self.saved.write_bytes(b'{"env":{"other":"x"}}')
        self.check_both(True)
        self.live.write_bytes(b'{"env":{"DO_NOT_TRACK":null}}')
        self.check_both(False)
        self.saved.unlink()
        self.check_both(False)

    def test_each_switch_preserves_exact_value_and_type(self):
        for key in ("DISABLE_TELEMETRY", "DO_NOT_TRACK", "DISABLE_ERROR_REPORTING",
                    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"):
            with self.subTest(key=key):
                self.saved.write_text(json.dumps({"env": {key: "1"}}), encoding="utf-8-sig")
                for value in ("1", "true", "0", " 1", 1, True, None):
                    self.live.write_text(json.dumps({"env": {key: value}}), encoding="utf-8")
                    self.check_both(value == "1")
        for left, right in (("1", "true"), ("0", "false"), ("1", "1.0"),
                            ("0.10000000000000001", "0.1"), ("[true]", "[1]")):
            for path, value in ((self.saved, left), (self.live, right)):
                path.write_text('{"env":{"DO_NOT_TRACK":' + value + '}}', encoding="utf-8")
            self.check_both(False)

    def test_only_settings_files_opened_read_only_and_no_output(self):
        self.saved.write_bytes(b'{"env":{"DO_NOT_TRACK":"private","OTHER":"x"}}')
        self.live.write_bytes(b'{"theme":"dark","env":{"DO_NOT_TRACK":"private"}}')
        output = io.StringIO()
        with patch.object(Path, "home", side_effect=AssertionError), patch.object(os, "open", wraps=os.open) as opened, \
                redirect_stderr(output), redirect_stdout(output):
            self.assertIs(compare(self.saved.parent, self.live.parent), True)
            self.assertEqual([call.args[0] for call in opened.call_args_list], [self.saved, self.live])
            for call in opened.call_args_list:
                self.assertFalse(call.args[1] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC))
            opened.side_effect = PermissionError("private path")
            self.check_both(None)
        self.assertEqual(output.getvalue(), "")

    def test_invalid_unreadable_and_non_regular_are_unknown(self):
        for raw in (b"", b"\xff", b"{", b"[]", b'{"env":null}', b'{"env":[]}', b'{"env":{},"env":{}}',
                    b'{"env":{"DO_NOT_TRACK":1,"DO_NOT_TRACK":1}}', b'{"env":{"DO_NOT_TRACK":NaN}}'):
            self.saved.write_bytes(raw)
            self.check_both(None)
        self.saved.unlink()
        self.saved.mkdir()
        self.check_both(None)

    def test_replaced_during_read_is_unknown_even_with_same_size(self):
        self.saved.write_bytes(b"{}")
        replacement = self.saved.with_name("new")
        replacement.write_bytes(b"{}")

        def replace_after_read(path, info, limit):
            data = path.read_bytes()
            replacement.replace(path)
            return data

        with patch("config_snapshot.read_checked_file", side_effect=replace_after_read):
            self.assertIsNone(compare(self.saved.parent, self.live.parent))

    def test_no_file_or_directory_links_followed(self):
        self.saved.write_bytes(b"{}")
        try:
            self.live.symlink_to(self.saved)
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links unavailable")
        self.check_both(None)
        self.saved.unlink()
        self.check_both(None)
        self.live.unlink()
        self.live.parent.rmdir()
        self.live.parent.symlink_to(self.saved.parent, target_is_directory=True)
        self.check_both(None)

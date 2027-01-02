"""All observations and writes use doubles. No system time zone is changed."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import MagicMock, call, patch

import taipei_time as tz


class TaipeiTimeTests(unittest.TestCase):
    def setUp(self):
        # Even on a platform-specific runner, a test cannot reach the real setters.
        self.run = self.fake("_run")
        self.macos_link = self.fake("_macos_link_zone")
        self.macos_link.side_effect = OSError("unavailable")
        self.zone = self.fake("_windows_zone")
        self.automatic = self.fake("_windows_automatic")
        self.disable = self.fake("_disable_windows_automatic")
        self.set_zone = self.fake("_set_windows_zone")
        self.timedate = self.fake("_timedatectl")
        self.timedate.return_value = "/usr/bin/timedatectl"
        self.system = self.fake("platform").system
        self.system.return_value = "Windows"

    def fake(self, name):
        stub = patch.object(tz, name)
        self.addCleanup(stub.stop)
        return stub.start()

    def test_windows_needs_identity_offset_and_disabled_automatic(self):
        for name in (tz.WINDOWS_ZONE, "China Standard Time", tz.ZONE, "UTC+08:00"):
            for minutes in (480, 540):
                for automatic in (True, False, None):
                    self.zone.return_value = name, minutes
                    self.automatic.return_value = automatic
                    good = name == tz.WINDOWS_ZONE and minutes == 480 and automatic is False
                    self.assertIs(tz.check()["matched"], good)
        self.disable.assert_not_called()
        self.set_zone.assert_not_called()
        self.run.assert_not_called()

    def test_windows_apply_requires_fresh_observations_and_is_idempotent(self):
        self.zone.side_effect = [("other", 480), (tz.WINDOWS_ZONE, 480), (tz.WINDOWS_ZONE, 480)]
        self.automatic.side_effect = [True, False, False]
        self.assertTrue(tz.apply()["matched"])
        self.assertTrue(tz.apply()["matched"])
        self.disable.assert_called_once_with()
        self.set_zone.assert_called_once_with()
        self.assertEqual(self.zone.call_count, 3)
        self.assertEqual(self.automatic.call_count, 3)

    def test_windows_missing_switch_or_failed_apply_is_not_a_success(self):
        self.zone.return_value = "other", 480
        self.automatic.return_value = None
        self.assertFalse(tz.apply()["matched"])
        self.disable.assert_not_called()
        self.set_zone.assert_not_called()
        self.automatic.return_value = True
        self.set_zone.side_effect = PermissionError("private-path")
        result = tz.apply()
        self.assertFalse(result["matched"])
        self.assertNotIn("private-path", result["message"])
        self.assertEqual(self.zone.call_count, 3)

    def test_unix_requires_named_zone_and_offset_even_when_automatic_is_unknown(self):
        for name, plus in [("Asia/Shanghai", "+0800"), ("Asia/Taipei", "+0900"), ("Asia/Taipei", "+0800")]:
            for system in ("Darwin", "Linux"):
                self.system.return_value = system
                self.run.side_effect = (["Time Zone: " + name, OSError("private"), plus]
                                        if system == "Darwin" else [name, plus])
                result = tz.check()
                self.assertNotIn("private", result["message"])
                self.assertEqual(result["matched"], name == "Asia/Taipei" and plus == "+0800")
                if result["matched"]:
                    self.assertIn("无法核实自动时区", result["message"])

    def test_macos_permission_denied_falls_back_to_verified_link_only_for_reading(self):
        self.system.return_value = "Darwin"
        self.macos_link.side_effect = ["Asia/Taipei", "Asia/Shanghai"]
        for error, current in ((PermissionError("private-path"), True), ("administrator required", False)):
            self.run.side_effect = [error, OSError(), "+0800"]
            state = tz.check()
            self.assertEqual(state["matched"], current)
            self.assertIn("无法核实自动时区", state["message"])
            self.assertNotIn("private-path", state["message"])
            if current:
                self.assertIn("未确认锁定", state["message"])
        self.assertEqual(self.macos_link.call_count, 2)

    def test_macos_automatic_requires_manual_action(self):
        self.system.return_value = "Darwin"
        self.run.side_effect = ["Time Zone: Asia/Taipei", "1", "+0800"]
        self.assertFalse(tz.apply()["matched"])
        self.assertEqual(self.run.call_count, 3)
        self.assertNotIn("-settimezone", str(self.run.call_args_list))

    def test_macos_systemsetup_applies_fixed_zone_and_checks_again(self):
        self.system.return_value = "Darwin"
        self.run.side_effect = ["Time Zone: UTC", "0", "+0000", "", "Time Zone: Asia/Taipei", "0", "+0800"]
        self.assertTrue(tz.apply()["matched"])
        self.assertEqual(self.run.call_args_list[3], call("/usr/sbin/systemsetup", "-settimezone", "Asia/Taipei"))
        self.assertEqual(self.run.call_count, 7)

    def test_linux_exit_success_without_effect_still_fails(self):
        self.system.return_value = "Linux"
        self.run.side_effect = ["UTC", "+0000", "", "UTC", "+0000"]
        self.assertFalse(tz.apply()["matched"])
        self.assertEqual(self.run.call_args_list[2],
                         call("/usr/bin/timedatectl", "--no-ask-password", "set-timezone", "Asia/Taipei"))
        self.assertEqual(self.run.call_count, 5)

    def test_unavailable_system_commands_do_not_leak_errors(self):
        for system in ("Linux", "Darwin", "unsupported"):
            self.system.return_value = system
            self.run.side_effect = subprocess.TimeoutExpired(["private-path"], 5)
            for action in (tz.check, tz.apply):
                result = action()
                self.assertFalse(result["matched"])
                self.assertNotIn("private", result["message"])

    def test_cli_only_writes_on_an_exact_apply_flag(self):
        with patch.object(tz, "check", return_value={"matched": True, "message": "ok"}) as check, \
                patch.object(tz, "apply", return_value={"matched": False, "message": "failed"}) as apply, \
                redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(tz.main([]), 0)
            check.assert_called_once_with()
            for bad in (["--app"], ["--apply", "other"], ["--zone", "other"]):
                with self.assertRaises(SystemExit) as error:
                    tz.main(bad)
                self.assertEqual(error.exception.code, 2)
            apply.assert_not_called()
            self.assertEqual(tz.main(["--apply"]), 1)
            apply.assert_called_once_with()


class NativeAdapterTests(unittest.TestCase):
    def test_macos_link_requires_a_real_zone_under_a_known_database(self):
        with patch.object(Path, "readlink") as link, patch.object(Path, "is_file", return_value=True) as regular, \
                patch.object(Path, "resolve", autospec=True, side_effect=lambda path, **kw: path) as resolve:
            for root in ("/var/db/timezone/zoneinfo", "/private/var/db/timezone/zoneinfo", "/usr/share/zoneinfo"):
                link.return_value = Path(root) / "Asia/Taipei"
                self.assertEqual(tz._macos_link_zone(), "Asia/Taipei")
            for other in ("Asia/Taipei", "/tmp/private/Asia/Taipei", "/usr/share/zoneinfo/../Asia/Taipei"):
                link.return_value = Path(other)
                with self.assertRaises(OSError):
                    tz._macos_link_zone()
            link.return_value = Path("/usr/share/zoneinfo/Asia/Taipei")
            resolve.side_effect = [Path("/tmp/zone"), Path("/usr/share/zoneinfo")]
            with self.assertRaises(OSError):
                tz._macos_link_zone()
            regular.return_value = False
            with self.assertRaises(OSError):
                tz._macos_link_zone()
            link.side_effect = OSError("not a symlink")
            with self.assertRaises(OSError):
                tz._macos_link_zone()

    def test_only_time_zone_autoupdate_switch_is_written(self):
        registry = MagicMock()
        with patch.dict(sys.modules, {"winreg": registry}):
            key = registry.OpenKey.return_value.__enter__.return_value
            registry.QueryValueEx.return_value = 3, registry.REG_DWORD
            self.assertTrue(tz._windows_automatic())
            tz._disable_windows_automatic()
            registry.OpenKey.assert_called_with(registry.HKEY_LOCAL_MACHINE,
                                                r"SYSTEM\CurrentControlSet\Services\tzautoupdate",
                                                0, registry.KEY_SET_VALUE)
            registry.SetValueEx.assert_called_once_with(key, "Start", 0, registry.REG_DWORD, 4)
            registry.QueryValueEx.return_value = 4, registry.REG_DWORD
            self.assertFalse(tz._windows_automatic())
            registry.QueryValueEx.return_value = 1, registry.REG_DWORD
            self.assertIsNone(tz._windows_automatic())

    def test_windows_adapter_uses_the_system_directory_and_reads_actual_offset(self):
        import ctypes

        system_dir = Path(sys.executable).resolve().parent
        def native_dir(buffer, size):
            buffer.value = str(system_dir)
            return len(buffer.value)

        def native_state(ref):
            ref._obj.key = "Taipei Standard Time"
            ref._obj.bias = -480
            ref._obj.daylight_bias = -60
            return 2

        with patch.object(ctypes, "WinDLL", create=True) as native, patch.object(tz, "_run") as run:
            native.return_value.GetSystemDirectoryW.side_effect = native_dir
            native.return_value.GetDynamicTimeZoneInformation.side_effect = native_state
            tz._set_windows_zone()
            run.assert_called_once_with(system_dir / "tzutil.exe", "/s", "Taipei Standard Time")
            self.assertEqual(tz._windows_zone(), ("Taipei Standard Time", 540))

    def test_command_is_isolated_bounded_and_never_uses_a_shell(self):
        trusted = Path(sys.executable).resolve()
        with patch.object(tz.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"+0800\n")) as run:
            self.assertEqual(tz._run(trusted, "fixture"), "+0800")
            self.assertEqual(run.call_args.args[0], [str(trusted), "fixture"])
            options = run.call_args.kwargs
            self.assertFalse(options["shell"])
            self.assertTrue(options["check"])
            self.assertNotIn("TZ", options["env"])
            self.assertTrue(0 < options["timeout"] <= 10)
            self.assertEqual(options["stdin"], subprocess.DEVNULL)
            with self.assertRaises(ValueError):
                tz._run("some-tool-on-path")


class Fixed(unittest.TestCase):
    def test_only_explicit_taipei_with_automatic_off_passes(self):
        with patch.object(tz, "apply") as apply:
            for name in ("Darwin", "Windows", "Linux"):
                for zone in (True, False):
                    for offset in (True, False):
                        for automatic in (True, False, None):
                            with patch.object(tz.platform, "system", return_value=name), \
                                    patch.object(tz, "_observe", return_value=tz._State(zone, offset, automatic)):
                                self.assertEqual(tz.fixed(), name != "Linux" and zone and offset and automatic is False)
            apply.assert_not_called()


if __name__ == "__main__":
    unittest.main()

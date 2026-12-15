"""Local synthetic process inventories. No system scans or network calls here."""

import json
from queue import SimpleQueue
import subprocess
from types import SimpleNamespace
from unittest.mock import patch
import unittest

import client_review as cr
import review_window as ui


class ClientReviewTests(unittest.TestCase):
    def test_ui_and_core_grouped_without_path_disclosure(self):
        names = ["/private-name/Clash Verge.app/Contents/MacOS/clash-verge",
                 "Clash Verge Rev", "verge-mihomo", "mihomo", "not-clash-verge", "unknown-secret"]
        item = cr._observation(names)
        self.assertEqual(item.apps, ("Clash Verge",))
        self.assertEqual(item.cores, ("Mihomo",))
        output = cr.render("Darwin", item)
        self.assertNotIn("多个客户端", output)
        for forbidden in ("private-name", "unknown-secret", "not-clash-verge"):
            self.assertNotIn(forbidden, repr(item) + output)

    def test_macos_conflicts_only_inspect_local_process_names_and_dns(self):
        with patch.object(cr.unix, "read_command", side_effect=[
                "Surge\nMihomo Party\nxray\nsing-box", "nameserver[0] : 100.100.100.100\n"]) as read:
            item = cr.collect("Darwin")
        self.assertEqual(read.call_count, 2)
        self.assertEqual(read.call_args_list[0].args, ("ps", "-ax", "-o", "comm="))
        self.assertTrue(item.quad)
        out = cr.render("Darwin", item)
        self.assertIn("多个客户端", out)
        self.assertIn("Tailscale", out)
        self.assertNotIn(cr.QUAD100, out)
        self.assertNotIn("启用的网卡规则组", out)

    def test_unsupported_and_unavailable_are_unknown(self):
        with patch.object(cr.unix, "read_command", return_value=None), \
                patch.object(cr.unix, "read_local_file", return_value="# nameserver 100.100.100.100"):
            for name in ("Darwin", "Linux", "Other"):
                self.assertEqual(cr.collect(name), cr.Observation())
                self.assertIn("待核实", cr.render(name, cr.collect(name)))
        self.assertIsNone(cr._observation(["Other"], 1, "False").guard)
        self.assertFalse(cr._observation({"v2rayN": True}).processes_seen)

    def test_dns_marker_is_not_matched_as_substring(self):
        with patch.object(cr.unix, "read_command", return_value="tailscaled"), \
                patch.object(cr.unix, "read_local_file", return_value="nameserver 100.100.100.1000"):
            item = cr.collect("Linux")
        self.assertFalse(item.quad)
        self.assertTrue(item.tailscale)

    def test_windows_private_values_and_guard(self):
        evidence = {"names": ["v2rayN.exe", "Sample-Private-Process", "Surge.exe"],
                    "quad": True, "guard": True, "lan": False}
        with patch.object(cr.storage, "_trusted_windows_system_root", return_value="os-root"), \
                patch.object(cr.storage, "windows_powershell", return_value="native"), \
                patch.object(cr.subprocess, "run",
                             return_value=SimpleNamespace(stdout=json.dumps(evidence).encode())) as run:
            item = cr.collect("Windows")
        self.assertIn("-NoProfile", run.call_args.args[0])
        self.assertTrue(run.call_args.kwargs["check"])
        self.assertNotIn("shell", run.call_args.kwargs)
        self.assertNotIn("Sample-Private", repr(item))
        self.assertEqual(set(item.apps), {"v2rayN", "Surge"})
        output = cr.render("Windows", item)
        self.assertIn("主账户可能受影响", output)
        self.assertIn("多个客户端", output)
        self.assertNotIn("Sample-Private", output)
        self.assertIn("主账户可能受影响", cr.render("Windows", cr.Observation(lan=True)))

    def test_missing_guard_read_is_not_safe(self):
        with patch.object(cr.storage, "_trusted_windows_system_root", return_value="os-root"), \
                patch.object(cr.storage, "windows_powershell", return_value="native"), \
                patch.object(cr.subprocess, "run") as run:
            run.return_value = SimpleNamespace(stdout=b"broken")
            self.assertEqual(cr.collect("Windows"), cr.Observation())
            run.side_effect = subprocess.TimeoutExpired("private", 1)
            out = cr.render("Windows", cr.collect("Windows"))
            self.assertNotIn("private", out)
            self.assertIn("无法读全规则", out)

    def test_window_worker_sanitizes_failure(self):
        output = SimpleQueue()
        with patch.object(ui.routing_review, "review_files", side_effect=ValueError("private-data")):
            ui._run(output, ui.routing_review.review_files, "one", "two")
        msg = output.get_nowait()
        self.assertNotIn("private-data", msg)
        self.assertIn("对比未完成", msg)

    def test_desktop_copyable_commands_match_cli(self):
        import account_review
        for win, prefix in ((True, "py -3"), (False, "python3")):
            content = ui.account_steps(win)
            for role in account_review.ROLES:
                for stage in account_review.PHASES:
                    command = f"{prefix} -B account_review.py --role {role} --stage {stage}"
                    self.assertEqual(content.count(command), 1)
            self.assertIn("example.com", content)
            self.assertIn("24 小时", content)

    def test_desktop_review_flow_if_display_available(self):
        try:
            import tkinter as tk
            from tkinter import filedialog
        except ImportError:
            self.skipTest("Tk unavailable")
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("No graphical display")
        self.addCleanup(root.destroy)
        import desktop_check
        from time import monotonic, sleep
        errors = []
        root.report_callback_exception = lambda *a: errors.append(a[0])
        app = desktop_check.DesktopCheck(root)
        root.update()
        with patch.object(desktop_check.er, "build_report") as collect, \
                patch.object(ui.client_review, "review", return_value="只读结果") as hints:
            app.review.invoke()
            root.update()
            dialog = root.grab_current()
            self.assertIsNotNone(dialog)
            self.assertFalse(errors)
            dialog.destroy()
            win = ui.ReviewWindow(root)
            win.actions[3].invoke()
            self.assertIn("restore.py", win.body.get("1.0", "end"))
            win.actions[2].invoke()
            self.assertIn("account_review.py", win.body.get("1.0", "end"))
            with patch.object(filedialog, "askopenfilename", return_value=""):
                win.actions[1].invoke()
            self.assertIn("已取消", win.body.get("1.0", "end"))
            hints.assert_not_called()
            win.actions[0].invoke()
            until = monotonic() + 4
            while win.pending is not None and monotonic() < until:
                root.update()
                sleep(.01)
            self.assertIn("只读结果", win.body.get("1.0", "end"))
            collect.assert_not_called()
            self.assertFalse(errors)
            win.close()

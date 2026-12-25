"""Exercise the desktop controls with synthetic observations, no network or real settings."""

from pathlib import Path
from queue import SimpleQueue
import tempfile
from threading import Event
from time import monotonic, sleep
import unittest
from unittest.mock import patch

import desktop_check as app


SECRET = "private-probe-fixture"


def observation(*args, cancelled=None):
    report = {
        "platform": "Linux",
        "network": {"status": "collected", "data": {}},
        "clientBoundary": {"status": "collected", "data": {"boundaryNotes": [SECRET]}},
        "claudeLocalData": {"status": "collected", "data": {"files": 1, "bytes": 2, "unsafe_or_unavailable": 0}},
        "privateMemo": SECRET,
    }
    report["summary"] = app.er.build_tri_state_summary(report)
    return report


def synthetic_monitor(seconds, *, on_sample, cancelled, on_ready=None):
    assert seconds == 30 and not cancelled()
    rows = [{"ipv4": "tls", "ipv6": status} for status in ("tls", "timeout", "tls")]
    for i in range(len(rows)):
        on_sample(i + 1)
        if i == 0 and on_ready is not None:
            on_ready()
    return {"schema": 1, "samples": rows, "end": "complete", "wifiSeen": 3, "wifiChanges": 1}


class DesktopTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name).resolve()
        self.output = self.folder / "分享 结论.html"
        self.sample_loop = app.network_monitor.collect
        build = patch.object(app.er, "build_report", side_effect=observation)
        collect = patch.object(app.network_monitor, "collect", side_effect=synthetic_monitor)
        self.build = build.start()
        self.collect = collect.start()
        self.addCleanup(build.stop)
        self.addCleanup(collect.stop)

    def offline(self):
        return app.run_check(cancelled=lambda: False, progress=self.fail)

    def test_offline_shows_only_safe_results_and_does_not_write(self):
        with patch.object(app.er, "_write_text_safely", side_effect=AssertionError):
            result = self.offline()
        self.collect.assert_not_called()
        self.assertEqual(len(result.rows), 16)
        self.assertEqual([row[0] for row in result.rows], list(app.share_report.CHECK_LABELS_ZH))
        self.assertIn(("live_monitor", "unknown", "未实测"), result.rows)
        self.assertIn("不检查项目目录", result.note)
        self.assertNotIn(SECRET, repr(result))
        self.assertNotIn("privateMemo", result.share_html)
        self.assertEqual(result.share_html, app.er.render_share_html(observation()))

    def test_confirmed_monitor_reuses_first_sample_and_reports_interruption(self):
        counts = []
        result = app.run_check(True, cancelled=lambda: False, progress=counts.append)
        self.collect.assert_called_once()
        self.assertEqual(counts, [0, 1, 2, 3])
        self.assertIn(("live_dns", "pass", "联网实测"), result.rows)
        self.assertIn(("live_ipv6", "pass", "联网实测"), result.rows)
        self.assertIn(("live_monitor", "unknown", "实测超时"), result.rows)
        self.assertIn("中途异常", result.note)
        self.assertIn("实测超时", result.share_html)
        self.assertNotIn(SECRET, repr(result))
        self.assertNotIn("中途异常", result.share_html)

    def test_worker_waits_for_a_completed_success_before_suggesting_switch(self):
        monitor = app.network_monitor
        self.collect.side_effect = self.sample_loop
        now = 0.0

        def advance(seconds):
            nonlocal now
            now += seconds

        with patch.object(monitor, "monotonic", side_effect=lambda: now), \
                patch.object(monitor, "sleep", side_effect=advance), \
                patch.object(monitor, "observe_wifi", return_value=None), \
                patch.object(monitor, "observe_tunnel_token", return_value=b""), \
                patch.object(monitor, "windows_tunnel_unchanged", return_value=True), \
                patch.object(monitor.live, "_resolve", return_value={"ipv4": "fixture"}), \
                patch.object(monitor.live, "_connect") as connect:
            for success_round in (1, 3, None):
                messages = SimpleQueue()
                connect.side_effect = (["timeout"] * ((success_round or 11) - 1) + ["tls"] * 10)
                app.worker(True, Event(), messages)
                notes = []
                while True:
                    kind, message = messages.get_nowait()
                    if kind != "progress":
                        self.assertEqual(kind, "finished")
                        break
                    notes.append(message)
                self.assertIn("请先保持", notes[0])
                prompts = [text for text in notes if "切换" in text]
                if success_round:
                    self.assertIn(f"已完成 {success_round} 轮", prompts[0])
                else:
                    self.assertEqual(prompts, [])

    def test_disclose_incomplete_collection_even_if_sampling_succeeds(self):
        data = observation()
        data["network"] = {"status": "unavailable", "reason": SECRET}
        data["summary"] = app.er.build_tri_state_summary(data)
        self.build.side_effect = None
        self.build.return_value = data
        partial = self.offline()
        self.assertIn("本机体检不完整", partial.note)
        self.assertIn("网络设置", partial.note)
        self.assertNotIn("本地数据盘点", partial.note)
        self.assertNotIn(SECRET, partial.note)
        for key in ("clientBoundary", "claudeLocalData"):
            data[key] = {"status": "unavailable", "reason": SECRET}
        data["summary"] = app.er.build_tri_state_summary(data)
        for monitor in (False, True):
            result = app.run_check(monitor, cancelled=lambda: False, progress=lambda _: None)
            self.assertIn("本机体检不完整", result.note)
            self.assertIn("客户端设置", result.note)
            self.assertNotIn("体检完成", result.note)
            self.assertNotIn(SECRET, repr(result))
            if not monitor:
                self.assertTrue(all(row[1] == "unknown" for row in result.rows))

    def test_cancel_suppresses_new_requests_and_discards_in_flight_results(self):
        stopped = Event()
        stopped.set()
        self.assertIsNone(app.run_check(True, cancelled=stopped.is_set, progress=self.fail))
        self.build.assert_not_called()
        stopped.clear()
        self.build.side_effect = lambda system, *, cancelled: (stopped.set(), None)[1]
        self.assertIsNone(app.run_check(True, cancelled=stopped.is_set, progress=self.fail))
        self.assertTrue(self.build.call_args.kwargs["cancelled"]())
        self.collect.assert_not_called()
        stopped.clear()
        self.build.side_effect = observation
        self.collect.side_effect = lambda *a, **kw: stopped.set()
        self.assertIsNone(app.run_check(True, cancelled=stopped.is_set, progress=lambda _: None))

    def test_collector_error_is_never_forwarded_to_window(self):
        self.build.side_effect = RuntimeError(SECRET)
        messages = SimpleQueue()
        app.worker(False, Event(), messages)
        self.assertEqual(messages.get_nowait(), ("error", None))
        self.assertTrue(messages.empty())

    def test_exports_only_fresh_html(self):
        result = self.offline()
        app.save_share(self.output, result)
        self.assertEqual(self.output.read_bytes(), result.share_html.encode())
        self.output.write_bytes(b"do not overwrite")
        with self.assertRaises(FileExistsError):
            app.save_share(self.output, result)
        self.assertEqual(self.output.read_bytes(), b"do not overwrite")
        for name in ("report.json", "other:report.html"):
            with self.assertRaises(ValueError):
                app.save_share(self.folder / name, result)

    def test_export_rejects_linked_directory(self):
        real = self.folder / "private"
        real.mkdir()
        link = self.folder / "shortcut"
        try:
            link.symlink_to(real, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaises(app.SnapshotError):
            app.save_share(link / "summary.html", self.offline())
        self.assertEqual(list(real.iterdir()), [])

    def test_launcher_quotes_path_and_never_enables_network(self):
        cmd = Path(app.__file__).with_name("Start-Check.cmd").read_text(encoding="utf-8")
        self.assertIn('"%~dp0desktop_check.py"', cmd)
        self.assertIn("DisableDelayedExpansion", cmd)
        self.assertNotIn("--monitor", cmd)
        self.assertNotIn("--live", cmd)

    def test_tk_click_export_and_consent(self):
        try:
            import tkinter as tk
            from tkinter import filedialog, messagebox, ttk
        except ImportError:
            self.skipTest("Python Tk unavailable")
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("graphical desktop unavailable")
        self.addCleanup(root.destroy)
        root.withdraw()
        errors = []
        root.report_callback_exception = lambda kind, value, tb: errors.append(kind.__name__)
        window = app.DesktopCheck(root)

        def settle():
            until = monotonic() + 5
            while window.busy and not errors and monotonic() < until:
                root.update()
                sleep(0.01)
            self.assertFalse(errors)
            self.assertFalse(window.busy)

        self.build.assert_not_called()
        self.assertTrue(window.export.instate(["disabled"]))
        with patch.object(messagebox, "askyesno", return_value=False) as confirm:
            window.online.invoke()
            self.assertEqual(confirm.call_args.kwargs["default"], "no")
            self.assertIn("example.com", confirm.call_args.args[1])
        self.collect.assert_not_called()
        window.offline.invoke()
        settle()
        self.collect.assert_not_called()
        self.assertEqual(len(window.rows.get_children()), 16)
        self.assertEqual(window.rows.set("live_monitor", "evidence"), "未实测")
        with patch.object(filedialog, "asksaveasfilename", return_value=str(self.output)), \
                patch.object(messagebox, "showinfo"), patch.object(messagebox, "showerror"), \
                patch.object(messagebox, "showwarning"):
            window.export.invoke()
        self.assertEqual(self.output.read_bytes(), window.result.share_html.encode())
        with patch.object(messagebox, "askyesno", return_value=True):
            window.online.invoke()
        settle()
        self.assertEqual(window.rows.set("live_monitor", "evidence"), "实测超时")
        self.assertNotIn(SECRET, repr(window.result))

        # Test KPI cards, filter pills, static row guidance, and routing export dialog.
        self.assertEqual(int(window.kpi_values["pass"].cget("text"))
                         + int(window.kpi_values["gap"].cget("text"))
                         + int(window.kpi_values["unknown"].cget("text")), 16)
        window.set_filter("pass")
        self.assertLess(len(window.rows.get_children()), 16)
        window.set_filter("all")
        self.assertEqual(len(window.rows.get_children()), 16)
        window.rows.selection_set("exit_ip_reputation")
        window.on_row_select()
        self.assertIn("固定外部盲区", window.hint.cget("text"))
        self.assertNotIn(SECRET, window.hint.cget("text"))

        dlg = app.RoutingExportDialog(root)
        dlg.client_var.set("clash")
        dlg.refresh()
        self.assertIn("DOMAIN-SUFFIX,claude.ai,PROXY", dlg.current_content)
        out_yaml = self.folder / "clash-out.yaml"
        app.save_exported_routing(out_yaml, dlg.current_content, ".yaml")
        self.assertEqual(out_yaml.read_text(encoding="utf-8"), dlg.current_content)
        with self.assertRaises(FileExistsError):
            app.save_exported_routing(out_yaml, dlg.current_content, ".yaml")
        with self.assertRaises(ValueError):
            app.save_exported_routing(self.folder / "wrong.json", dlg.current_content, ".yaml")
        dlg.close()


if __name__ == "__main__":
    unittest.main()

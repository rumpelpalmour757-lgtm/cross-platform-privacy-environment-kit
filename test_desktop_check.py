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


def observation(*args):
    report = {
        "platform": "Linux",
        "network": {"status": "collected", "data": {}},
        "clientBoundary": {"status": "collected", "data": {"boundaryNotes": [SECRET]}},
        "claudeLocalData": {"status": "collected", "data": {"files": 1, "bytes": 2, "unsafe_or_unavailable": 0}},
        "privateMemo": SECRET,
    }
    report["summary"] = app.er.build_tri_state_summary(report)
    return report


def synthetic_monitor(seconds, *, on_sample, cancelled):
    assert seconds == 30 and not cancelled()
    rows = [{"ipv4": "tls", "ipv6": status} for status in ("tls", "timeout", "tls")]
    for i in range(len(rows)):
        on_sample(i + 1)
    return {"schema": 1, "samples": rows, "end": "complete", "wifiSeen": 3, "wifiChanges": 1}


class DesktopTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name).resolve()
        self.output = self.folder / "分享 结论.html"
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

    def test_cancel_suppresses_new_requests_and_discards_in_flight_results(self):
        stopped = Event()
        stopped.set()
        self.assertIsNone(app.run_check(True, cancelled=stopped.is_set, progress=self.fail))
        self.build.assert_not_called()
        stopped.clear()
        self.build.side_effect = lambda system: (stopped.set(), observation())[1]
        self.assertIsNone(app.run_check(True, cancelled=stopped.is_set, progress=self.fail))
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


if __name__ == "__main__":
    unittest.main()

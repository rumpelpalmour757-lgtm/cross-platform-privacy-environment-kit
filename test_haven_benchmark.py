"""Offline checks for the benchmark's accounting and guard path. No timing thresholds."""

import asyncio
from contextlib import redirect_stderr
from io import StringIO
import unittest
from unittest.mock import patch

from test_routing_properties import FULL_REPO


@unittest.skipUnless(FULL_REPO, "Release archives omit benchmark tools")
class BenchmarkChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tools.ci import haven_benchmark
        cls.bench = haven_benchmark

    def test_nearest_rank_and_line_count(self):
        self.assertIsNone(self.bench.percentile99({}))
        self.assertEqual(self.bench.percentile99({20000: 1, 1: 98, 7: 1}), 7)
        self.assertEqual(self.bench.percentile99({1: 98, 20000: 2}), 20000)
        source = ('"""Header\nwith notes"""\nimport sys  # hello\n\n# comment\n'
                  'def run():\n    "description"\n    x = """multiple\nlines"""\n    return x\n')
        self.assertEqual(self.bench.effective_lines(source), 5)

    def test_four_inputs_exercise_both_consumers(self):
        for mode in ("record", "policy"):
            result = self.bench.sample_workload(mode, 32)
            self.assertTrue(result["ok"])
            self.assertEqual(result["distinct_outputs"], 4)
            self.assertEqual(result["completed"], 32)
            self.assertGreater(result["peak_rss_bytes"], 0)
            self.assertGreaterEqual(result["max_us"], result["p99_us"])

    def test_invalid_settings_do_not_bind(self):
        with patch.object(asyncio, "start_server") as bind, redirect_stderr(StringIO()):
            for flag, value in [("--seconds", "0"), ("--connections", "129"), ("--bytes", "15"),
                                ("--samples", "1"), ("--connections", "-1"), ("--bytes", "65537")]:
                with self.assertRaises(SystemExit) as exc:
                    self.bench.main(["stream", flag, value])
                self.assertEqual(exc.exception.code, 2)
            bind.assert_not_called()

    def test_real_local_connections_and_broken_payload_detection(self):
        h = self.bench.guard
        with patch.object(h, "_read_exit", side_effect=AssertionError("unexpected probe")), \
                patch.object(h.taipei_time, "check", side_effect=AssertionError("unexpected host read")):
            result = asyncio.run(self.bench.loopback(1, 2, 1024, .25))
            self.assertEqual(result["accepted"], 2)
            self.assertEqual(result["completed"] + result["missed_slots"], 8)
            self.assertEqual(result["errors"], {})
            self.assertEqual(result["ok"], result["missed_slots"] == 0)
            self.assertGreaterEqual(result["synthetic_checks"], 1)
            with patch.object(self.bench, "exchange", side_effect=ValueError("bad frame")):
                broken = asyncio.run(self.bench.loopback(1, 2, 1024, 0))
            self.assertFalse(broken["ok"])
            self.assertEqual(broken["completed"], 0)
            self.assertEqual(broken["errors"]["client_ValueError"], 2)
            self.assertIsNone(broken["p99_us"])

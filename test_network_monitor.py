"""Synthetic observations only. No DNS, TLS, network changes or real waits."""

from contextlib import ExitStack
import io
import json
import unittest
from unittest.mock import call, patch

import network_monitor as monitor


def row(v4="tls", v6="tls"):
    return {"ipv4": v4, "ipv6": v6}


def record(*samples, end="complete"):
    return {"schema": 1, "end": end, "samples": list(samples), "wifiSeen": 0, "wifiChanges": 0}


class MonitorTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.now = 0.0
        self.output = io.StringIO()
        stack.enter_context(patch("sys.stderr", self.output))
        stack.enter_context(patch("sys.stdout", self.output))
        stack.enter_context(patch.object(monitor, "monotonic", side_effect=lambda: self.now))
        stack.enter_context(patch.object(monitor, "sleep", side_effect=self.advance))
        self.interim = stack.enter_context(patch.object(monitor, "windows_tunnel_unchanged", return_value=True))
        self.wifi = stack.enter_context(patch.object(monitor, "observe_wifi", return_value=None))
        self.tunnel = stack.enter_context(patch.object(monitor, "observe_tunnel_token", return_value=b""))
        self.resolve = stack.enter_context(patch.object(
            monitor.live, "_resolve", return_value=row("test-target-a", "test-target-b")))
        self.connect = stack.enter_context(patch.object(monitor.live, "_connect", return_value="tls"))
        stack.enter_context(patch.object(monitor.live.socket, "socket", side_effect=AssertionError))
        stack.enter_context(patch.object(monitor.live.subprocess, "run", side_effect=AssertionError))

    def advance(self, seconds):
        self.now += seconds

    def test_duration_and_callback_validation_precede_all_io(self):
        for invalid in (None, False, True, 9, 301, -30, "10", 30.0, [], {}):
            with self.subTest(value=invalid), self.assertRaises(ValueError):
                monitor.collect(invalid)
        for kwargs in ({"on_sample": 0}, {"cancelled": "stop"}, {"on_ready": 1}):
            with self.assertRaises(ValueError):
                monitor.collect(30, **kwargs)
        self.wifi.assert_not_called()
        self.tunnel.assert_not_called()
        self.resolve.assert_not_called()
        self.connect.assert_not_called()

    def test_repeated_resolution_and_wifi_changes_without_tokens_or_host_details(self):
        self.wifi.side_effect = ["secret-network-a", None, "secret-network-b", "secret-network-b"]
        progress = []
        raw = monitor.collect(10, on_sample=progress.append)
        self.assertEqual(progress, [1, 2, 3, 4])
        self.assertEqual(raw, dict(record(*[row()] * 4), wifiSeen=3, wifiChanges=1))
        self.assertEqual(self.resolve.call_count, 4)
        self.assertEqual(self.connect.call_args_list, [call("test-target-a"), call("test-target-b")] * 4)
        self.assertEqual(monitor.evaluate(raw)[0], "pass")
        self.assertEqual(monitor.reason(raw), "stable")
        self.assertIn("1 次变化", monitor.evaluate(raw)[1])
        artifacts = json.dumps([raw, monitor.evaluate(raw), progress]) + self.output.getvalue()
        for marker in ("secret-network", "test-target", "time", "duration", "address"):
            self.assertNotIn(marker, artifacts)

    def test_longest_run_stays_bounded_and_no_catch_up_burst(self):
        starts = []

        def slow():
            starts.append(self.now)
            self.advance(4 if len(starts) == 1 else 0)
            return row("target-a", "target-b")

        self.resolve.side_effect = slow
        raw = monitor.collect(300)
        self.assertEqual(len(raw["samples"]), 100)
        self.assertGreaterEqual(min(b - a for a, b in zip(starts, starts[1:])), 3)
        self.assertLess(starts[-1], 300)

    def test_tunnel_changes_end_sampling_before_another_lookup_despite_three_good_rounds(self):
        initial = b"private-tunnel-a"
        for changed in (b"", b"private-tunnel-b", None):
            with self.subTest(changed=changed):
                self.now = 0
                self.resolve.reset_mock()
                self.connect.reset_mock()
                self.tunnel.side_effect = [initial] * 6 + [changed]
                raw = monitor.collect(10)
                self.assertEqual(raw, record(row(), row(), row(), end="incomplete"))
                self.assertEqual(self.resolve.call_count, 3)
                self.assertEqual(self.connect.call_count, 6)
                self.assertEqual(monitor.reason(raw), "insufficient")
                self.assertEqual(monitor.evaluate(json.loads(json.dumps(raw)))[0], "unknown")
                self.assertNotIn("private-tunnel", repr(raw) + self.output.getvalue())

    def test_windows_one_second_drop_inside_three_second_interval(self):
        self.tunnel.return_value = b"active"
        self.interim.side_effect = lambda key: not 1 <= self.now < 2
        raw = monitor.collect(30)
        self.assertEqual(raw, record(row(), end="incomplete"))
        self.assertEqual(monitor.evaluate(raw)[0], "unknown")
        self.assertEqual(self.resolve.call_count, 1)
        self.assertLess(self.now, 2)

    def test_tunnel_replaced_during_last_tls_is_not_a_stable_sample(self):
        self.tunnel.side_effect = [b"first"] * 7 + [b"second"]
        raw = monitor.collect(10)
        self.assertEqual(raw, record(*([row()] * 4), end="incomplete"))
        self.assertEqual(monitor.evaluate(raw)[0], "unknown")
        self.assertIn("隧道", monitor.evaluate(raw)[1])

    def test_stable_set_no_tunnel_and_unobservable_set_are_distinct(self):
        for token, expected in ((b"private-token", "stable"), (b"", "stable"), (None, "insufficient")):
            with self.subTest(token=token):
                self.now = 0
                self.tunnel.return_value = token
                raw = monitor.collect(10)
                self.assertEqual(len(raw["samples"]), 4)
                self.assertEqual(monitor.reason(raw), expected)
                self.assertNotIn("private-token", json.dumps(raw))
                self.assertIn("轮次之间可能漏测", monitor.evaluate(raw)[1])

    def test_tunnel_observation_cannot_start_a_lookup_after_cutoff(self):
        def delayed():
            self.advance(11)
            return b"first"

        self.tunnel.side_effect = delayed
        self.assertEqual(monitor.collect(10), record(end="incomplete"))
        self.resolve.assert_not_called()
        self.connect.assert_not_called()

    def test_cancel_during_sleep_or_before_first_round(self):
        raw = monitor.collect(30, cancelled=lambda: True)
        self.assertEqual(monitor.reason(raw), "cancelled")
        self.assertFalse(monitor.measured(raw))
        self.assertIsNone(monitor.baseline(raw))
        self.wifi.assert_not_called()
        raw = monitor.collect(30, cancelled=lambda: self.now >= 1)
        self.assertEqual(raw, record(row(), end="cancelled"))
        self.assertEqual(monitor.evaluate(raw)[0], "unknown")
        self.assertEqual(self.resolve.call_count, 1)
        self.assertLess(self.now, 2)

    def test_no_new_connection_after_cancel_or_deadline(self):
        raw = monitor.collect(30, cancelled=lambda: self.connect.called)
        self.assertEqual(self.connect.call_count, 1)
        self.assertEqual(raw, dict(record(end="cancelled"), partial={"ipv4": "tls"}))
        self.assertTrue(monitor.measured(raw))
        self.assertIsNone(monitor.baseline(raw))
        self.assertEqual(monitor.reason(raw), "cancelled")

        def delayed_lookup():
            self.advance(12)
            return row("target-a", "target-b")

        self.resolve.side_effect = delayed_lookup
        raw = monitor.collect(10)
        self.assertEqual(self.connect.call_count, 1)
        self.assertEqual(raw, record(end="incomplete"))
        self.assertEqual(monitor.reason(raw), "insufficient")

    def test_deadline_retains_last_ipv4_without_fabricating_ipv6(self):
        for value, status, reason in (("timeout", "unknown", "timeout"),
                                      ("denied", "gap", "denied"),
                                      ("tls", "unknown", "insufficient")):
            with self.subTest(value=value):
                self.now = 0
                self.connect.reset_mock()
                progress = []

                def late(address):
                    if self.now >= 9:
                        self.assertEqual(address, "test-target-a")
                        self.advance(4)
                        return value
                    return "tls"

                self.connect.side_effect = late
                raw = monitor.collect(10, on_sample=progress.append)
                self.assertEqual(self.connect.call_count, 7)
                self.assertEqual(progress, [1, 2, 3])
                self.assertEqual(raw, dict(record(row(), row(), row(), end="incomplete"),
                                           partial={"ipv4": value}))
                restored = json.loads(json.dumps(raw))
                self.assertEqual(monitor.samples(restored)[-1], row(value, "not_measured"))
                self.assertEqual(monitor.baseline(restored), row())
                self.assertEqual(monitor.reason(restored), reason)
                verdict, detail = monitor.evaluate(restored)
                self.assertEqual(verdict, status)
                self.assertIn("IPv6 未实测", detail)
                self.assertIn("IPv6 3/3", detail)
                self.assertNotIn("test-target", json.dumps(raw))
                if value == "timeout":
                    self.assertIn("IPv4 3/4 轮连接成功，超时 1 轮", detail)

    def test_partial_first_round_never_becomes_baseline_or_ready(self):
        def late(_address):
            self.advance(11)
            return "timeout"

        self.connect.side_effect = late
        raw = monitor.collect(10, on_ready=self.fail, on_sample=self.fail)
        self.assertTrue(monitor.measured(raw))
        self.assertIsNone(monitor.live_observations({"networkMonitor": raw}))
        self.assertIsNone(monitor.baseline(raw))
        self.assertEqual(monitor.reason(raw), "timeout")
        self.assertEqual(monitor.samples(raw), [row("timeout", "not_measured")])
        self.assertEqual(self.connect.call_count, 1)

    def test_interruption_during_ipv6_retains_ipv4_result_only(self):
        self.connect.side_effect = ["denied", KeyboardInterrupt()]
        raw = monitor.collect(30, on_sample=self.fail, on_ready=self.fail)
        self.assertEqual(raw, dict(record(end="cancelled"), partial={"ipv4": "denied"}))
        self.assertEqual(monitor.reason(raw), "cancelled")
        self.assertIn("本机拒绝 1 轮", monitor.evaluate(raw)[1])
        self.assertEqual(self.connect.call_count, 2)

    def test_resolution_timeout_cannot_look_like_an_empty_lookup(self):
        def late():
            self.advance(11)
            return {"dns_timeout": True}

        self.resolve.side_effect = late
        raw = monitor.collect(10, on_ready=self.fail)
        self.assertEqual(raw, record(row("dns_timeout", "dns_timeout"), end="incomplete"))
        self.assertEqual(monitor.reason(raw), "dns_timeout")
        status, detail = monitor.evaluate(raw)
        self.assertEqual(status, "unknown")
        self.assertIn("解析超时", detail)
        self.connect.assert_not_called()

    def test_ready_after_first_reachable_complete_round_only(self):
        target = {"ipv4": "target"}
        self.resolve.side_effect = [{"dns_timeout": True}, target, target, target]
        self.connect.side_effect = ["timeout", "tls", "tls"]
        events = []
        raw = monitor.collect(10, on_sample=events.append, on_ready=lambda: events.append("ready"))
        self.assertEqual(events, [1, 2, 3, "ready", 4])
        self.assertEqual(monitor.evaluate(raw)[0], "unknown")
        self.assertEqual(self.connect.call_count, 3)

    def test_cancel_on_first_completed_sample_suppresses_ready(self):
        counts = []
        raw = monitor.collect(10, on_sample=counts.append, on_ready=self.fail, cancelled=lambda: bool(counts))
        self.assertEqual(raw, record(row(), end="cancelled"))
        self.assertEqual(counts, [1])
        self.assertEqual(self.resolve.call_count, 1)

    def test_missing_copy_uses_only_a_valid_first_complete_round(self):
        raw = record(row(), row(), row())
        source = {"networkMonitor": raw}
        self.assertEqual(monitor.live_observations(source), {"schema": 1, "baseline": row()})
        self.assertNotIn("liveNetwork", source)
        for invalid in (None, False, {}, {"schema": 1, "baseline": row("timeout")}):
            source["liveNetwork"] = invalid
            self.assertIs(monitor.live_observations(source), invalid)
            self.assertTrue(monitor.conflicts(source))

    def test_cancel_after_successful_rounds_never_gives_a_pass(self):
        self.wifi.side_effect = ["fixed"] * 3 + [KeyboardInterrupt()]
        raw = monitor.collect(30)
        self.assertTrue(monitor.measured(raw))
        self.assertEqual(raw["wifiChanges"], 0)
        self.assertEqual(len(raw["samples"]), 3)
        self.assertEqual(monitor.reason(raw), "cancelled")
        self.assertEqual(monitor.evaluate(raw)[0], "unknown")

    def test_timeout_recovery_and_failed_resolution_are_retained(self):
        self.connect.side_effect = ["tls", "tls", "timeout", "tls", "tls", "tls"]
        self.resolve.side_effect = [row("a", "b"), row("a", "b"), {}, row("a", "b")]
        raw = monitor.collect(10)
        self.assertEqual(raw["samples"], [row(), row("timeout"), row("no_address", "no_address"), row()])
        self.assertEqual(monitor.reason(raw), "timeout")
        status, detail = monitor.evaluate(raw)
        self.assertEqual(status, "unknown")
        self.assertIn("中途异常，末轮恢复", detail)
        self.assertIn("超时 1 轮", detail)
        self.assertEqual(self.connect.call_count, 6)

    def test_missing_family_never_passes_even_if_other_family_is_consistent(self):
        self.resolve.return_value = {"ipv4": "target-a"}
        raw = monitor.collect(10)
        self.assertEqual(self.connect.call_count, 4)
        self.assertEqual(monitor.evaluate(raw)[0], "unknown")
        self.assertIn("IPv6 无可测地址", monitor.evaluate(raw)[1])
        self.assertEqual(monitor.reason(raw), "unavailable")

    def test_replay_needs_dual_stack_and_explicit_local_denial_for_a_gap(self):
        for sample, status, code in (
            (None, "unknown", "not_measured"),
            (record(row(), row()), "unknown", "insufficient"),
            (record(row(), row(), row(), end="incomplete"), "unknown", "insufficient"),
            (record(row(), row(), row()), "pass", "stable"),
            (record(row(), row(v6="denied"), row()), "gap", "denied"),
            (record(row("denied"), row("denied"), row()), "unknown", "unavailable"),
            (record(row(), row("unverified"), row()), "unknown", "unavailable"),
            (record(row(), row("unavailable"), row()), "unknown", "unavailable"),
            (record(row(), row("timeout"), row()), "unknown", "timeout"),
        ):
            with self.subTest(sample=sample):
                self.assertEqual(monitor.evaluate(sample)[0], status)
                self.assertEqual(monitor.reason(sample), code)
        self.wifi.assert_not_called()
        self.resolve.assert_not_called()
        self.connect.assert_not_called()

    def test_only_valid_observations_can_be_reused_as_baseline_and_strips(self):
        raw = record(row(), row(), row())
        first = monitor.baseline(raw)
        readings = monitor.samples(raw)
        self.assertEqual(first, row())
        self.assertEqual(readings, raw["samples"])
        first["ipv4"] = "timeout"
        readings[1]["ipv6"] = "timeout"
        self.assertEqual(monitor.reason(raw), "stable")
        self.resolve.assert_not_called()
        self.connect.assert_not_called()

    def test_malformed_or_contradictory_records_never_render_caller_fields(self):
        base = record(row(), row(), row())
        for bad in (
            False, [], {}, {"verdict": "pass"}, dict(base, schema=True), dict(base, schema=2),
            dict(base, cached="pass"), dict(base, end="private-string"), dict(base, wifiSeen=True),
            dict(base, wifiSeen=4), dict(base, wifiChanges=-1), dict(base, wifiSeen=1, wifiChanges=1),
            dict(base, wifiChanges=0.0), dict(base, samples="private-string"),
            dict(base, samples=[row()] * 101), record(None), record([]), record({"ipv4": "tls"}),
            record(row(), row("private-string"), row()), record(row(), row(v6=[]), row()),
            record(row(), dict(row(), extra="private-string"), row()),
            record(row("dns_timeout")), dict(base, partial={"ipv4": "timeout"}),
            dict(base, end="incomplete", partial={}), dict(base, end="incomplete", partial=[]),
            dict(base, end="incomplete", partial={"ipv6": "tls"}),
            dict(base, end="incomplete", partial={"ipv4": "dns_timeout"}),
            dict(base, end="incomplete", partial={"ipv4": "private-string"}),
            dict(base, end="incomplete", partial={"ipv4": "tls", "extra": "private-string"}),
            dict(base, end="incomplete", samples=[row()] * 100, partial={"ipv4": "timeout"}),
        ):
            with self.subTest(bad=bad):
                self.assertFalse(monitor.measured(bad))
                self.assertIsNone(monitor.baseline(bad))
                self.assertEqual(monitor.samples(bad), [])
                self.assertEqual(monitor.reason(bad), "insufficient")
                status, detail = monitor.evaluate(bad)
                self.assertEqual(status, "unknown")
                self.assertNotIn("private-string", detail)


if __name__ == "__main__":
    unittest.main()

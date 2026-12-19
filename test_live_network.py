"""Exercise opt-in connection checks with simulated links, DNS, TCP and TLS only."""

from contextlib import ExitStack, redirect_stderr, redirect_stdout
import errno
import io
import json
import socket
import ssl
import subprocess
import unittest
from unittest.mock import Mock, call, patch

import live_network as live


V4 = "93.184.216.34"
V6 = "2606:2800:220:1:248:1893:25c8:1946"
PRIVATE = "fixture-local-only"


def sample(v4="tls", v6="tls"):
    return {"ipv4": v4, "ipv6": v6}


def lookup(*addresses):
    return subprocess.CompletedProcess([], 0, json.dumps(addresses).encode("utf-8"), PRIVATE.encode())


def state(raw, key):
    return live.evaluate(raw)["live_" + key][0]


class LiveNetworkTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)

        def replace(module, name, **kwargs):
            return stack.enter_context(patch.object(module, name, **kwargs))

        # No real resolver, command, socket, terminal prompt or OS observation.
        self.output = io.StringIO()
        stack.enter_context(redirect_stderr(self.output))
        stack.enter_context(redirect_stdout(self.output))
        self.read = stack.enter_context(patch("builtins.input", return_value="q"))
        replace(live.socket, "getaddrinfo", side_effect=AssertionError("Unexpected inline lookup"))
        self.run = replace(live.subprocess, "run", return_value=lookup(V4, V6))
        self.create_socket = replace(live.socket, "socket")
        self.sock = self.create_socket.return_value.__enter__.return_value
        self.context_type = replace(live.ssl, "SSLContext")
        self.context = self.context_type.return_value
        self.wifi = replace(live, "observe_wifi", return_value=None)
        self.tunnel = replace(live, "observe_tunnel", return_value=None)

    def assert_redacted(self, raw):
        combined = json.dumps([raw, live.evaluate(raw), live.stage_labels(raw)]) + self.output.getvalue()
        for value in (PRIVATE, V4, V6):
            self.assertNotIn(value, combined)

    def test_baseline_resolves_once_and_uses_verified_tls_without_application_data(self):
        self.run.return_value = lookup("127.0.0.1", V6, V4, V4, "93.184.216.35")
        result = live.collect()
        self.assertEqual(result, {"schema": 1, "baseline": sample()})
        self.assertEqual([state(result, k) for k in ("dns", "ipv6", "wifi", "disconnect")],
                         ["pass", "pass", "unknown", "unknown"])
        self.run.assert_called_once()
        command = self.run.call_args.args[0]
        self.assertIn("-I", command)
        self.assertEqual(command[-1], live.HOST + ".")
        self.assertEqual(self.run.call_args.kwargs["timeout"], live.TIMEOUT)
        self.assertTrue(self.run.call_args.kwargs["check"])
        self.assertEqual(self.create_socket.call_args_list,
                         [call(socket.AF_INET, socket.SOCK_STREAM), call(socket.AF_INET6, socket.SOCK_STREAM)])
        self.assertEqual(self.sock.settimeout.call_args_list, [call(live.TIMEOUT)] * 2)
        self.assertEqual(self.sock.connect.call_args_list, [call((V4, 443)), call((V6, 443))])
        self.assertEqual(self.context_type.call_args_list, [call(ssl.PROTOCOL_TLS_CLIENT)] * 2)
        self.assertEqual(self.context.load_default_certs.call_count, 2)
        self.assertEqual(self.context.wrap_socket.call_args_list, [call(self.sock, server_hostname=live.HOST)] * 2)
        self.assertEqual(self.context.wrap_socket.return_value.__exit__.call_count, 2)
        for stream in (self.sock, self.context.wrap_socket.return_value.__enter__.return_value):
            stream.send.assert_not_called()
            stream.sendall.assert_not_called()
            stream.write.assert_not_called()
        self.tunnel.assert_not_called()
        self.wifi.assert_not_called()
        self.read.assert_not_called()
        self.assert_redacted(result)

    def test_no_usable_ipv6_address_means_no_ipv6_probe(self):
        self.run.return_value = lookup(V4)
        data = live.collect()
        self.assertTrue(live.measured(data, "live_dns"))
        self.assertFalse(live.measured(data, "live_ipv6"))
        self.assertIn("未发起 IPv6 连接", live.evaluate(data)["live_ipv6"][1])
        self.create_socket.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)

    def test_malformed_failed_or_nonpublic_lookups_never_open_a_socket(self):
        invalid = [None, 1, {}, "localhost", "0.0.0.0", "127.0.0.1", "10.2.3.4", "169.254.1.1",
                   "100.64.0.1", "224.0.0.1", "::", "::1", "fc00::1", "fe80::1%3", "ff02::1",
                   "::ffff:" + V4, V6 + "%zone"]
        for item in (lookup(*invalid), lookup(), subprocess.CompletedProcess([], 0, b"{}"),
                     subprocess.CompletedProcess([], 0, b"\xff"),
                     subprocess.CalledProcessError(2, PRIVATE), OSError(PRIVATE)):
            with self.subTest(kind=type(item).__name__):
                self.run.side_effect = [item]
                result = live.collect()
                self.assertEqual(result["baseline"], sample("no_address", "no_address"))
                self.assertEqual(state(result, "dns"), "unknown")
                self.assertEqual(state(result, "ipv6"), "unknown")
                self.assert_redacted(result)
        for value in invalid:
            self.assertEqual(live._connect(value), "no_address")
        self.create_socket.assert_not_called()

    def test_resolver_timeout_is_not_a_missing_address_or_a_connection(self):
        for timeout in (subprocess.TimeoutExpired(PRIVATE, 2), TimeoutError(PRIVATE),
                        subprocess.CalledProcessError(3, PRIVATE)):
            self.run.side_effect = timeout
            result = live.collect()
            self.assertEqual(result["baseline"], sample("dns_timeout", "dns_timeout"))
            self.assertIn("解析超时", live.evaluate(result)["live_dns"][1])
            self.assertIn("解析超时", live.stage_labels(result)[0][1])
            self.assertTrue(live.measured(result, "live_dns"))
            self.assertFalse(live.measured(result, "live_ipv6"))
            self.assertEqual(state(result, "dns"), "unknown")
            self.assertEqual(state(result, "ipv6"), "unknown")
            self.assert_redacted(result)
        for partial in (sample("dns_timeout"), sample("tls", "dns_timeout")):
            self.assertFalse(live._valid(partial))
            raw = {"schema": 1, "baseline": partial}
            self.assertEqual(state(raw, "dns"), "unknown")
            self.assertEqual(state(raw, "ipv6"), "unknown")
        self.create_socket.assert_not_called()

    def test_only_explicit_local_connect_denials_count_as_denied(self):
        win_error = OSError(errno.EINVAL, PRIVATE)
        win_error.winerror = 10013
        for error, expected in ((PermissionError(errno.EACCES, PRIVATE), "denied"),
                                (PermissionError(errno.EPERM, PRIVATE), "denied"),
                                (win_error, "denied"), (TimeoutError(PRIVATE), "timeout"),
                                (ConnectionRefusedError(errno.ECONNREFUSED, PRIVATE), "unavailable"),
                                (OSError(errno.ENETUNREACH, PRIVATE), "unavailable")):
            with self.subTest(expected=expected):
                self.sock.connect.side_effect = error
                result = live.collect()
                self.assertEqual(result["baseline"], sample(expected, expected))
                self.assertEqual(state(result, "ipv6"), "unknown")
                self.assert_redacted(result)
        self.context.wrap_socket.assert_not_called()

    def test_tls_errors_and_local_setup_failures_do_not_confirm_blocking(self):
        self.context.wrap_socket.side_effect = [ssl.SSLCertVerificationError(PRIVATE), TimeoutError(PRIVATE)]
        result = live.collect()
        self.assertEqual(result["baseline"], sample("unverified", "timeout"))
        self.assertEqual(state(result, "dns"), "pass")
        self.assertEqual(state(result, "ipv6"), "unknown")
        self.assert_redacted(result)
        self.context.load_default_certs.side_effect = PermissionError(errno.EACCES, PRIVATE)
        self.assertEqual(live._connect(V4), "unavailable")

    def test_handshake_eof_and_protocol_errors_are_not_certificate_failures(self):
        self.context.wrap_socket.side_effect = [ssl.SSLEOFError(PRIVATE), ssl.SSLError(PRIVATE)]
        result = live.collect()
        self.assertEqual(result["baseline"], sample("unavailable", "unavailable"))
        self.assertEqual(self.sock.connect.call_count, 2)
        self.assertEqual(self.context.wrap_socket.call_count, 2)
        self.assertEqual(state(result, "ipv6"), "unknown")
        self.assertEqual(live.stage_labels(result)[0][1].count("连接未完成"), 2)
        self.assert_redacted(result)

    def test_restricted_account_probe_preserves_tls_warning_after_tcp_connect(self):
        self.context.wrap_socket.side_effect = [ssl.SSLEOFError(PRIVATE), ssl.SSLError(PRIVATE)]
        result = live._sample({"ipv4": V4, "ipv6": V6}, alert_on_tls_error=True)
        self.assertEqual(result, sample("unverified", "unverified"))
        self.assertEqual(self.sock.connect.call_count, 2)
        self.assert_redacted({"schema": 1, "baseline": result})

    def test_wifi_requires_stable_distinct_associations_and_fresh_resolution(self):
        a, b = PRIVATE + "-one", PRIVATE + "-two"
        self.wifi.side_effect = [a, a, b, b]
        prompts = Mock(return_value=True)
        result = live.collect("wifi", ask=prompts)
        self.assertEqual(prompts.call_count, 2)
        self.assertEqual(self.run.call_count, 2)
        self.assertEqual(self.wifi.call_count, 4)
        self.tunnel.assert_not_called()
        self.assertEqual(result["baseline"], result["wifi"]["before"])
        self.assertEqual(result["wifi"], {"changed": True, "before": sample(), "after": sample()})
        self.assertEqual(state(result, "wifi"), "pass")
        self.assert_redacted(result)
        for sequence in ([a, a, a, a], [a, b, b, b], [a, a, b, a], [None] * 4, [a, a, None, None]):
            self.wifi.side_effect = sequence
            result = live.collect("wifi", ask=prompts)
            self.assertEqual(state(result, "wifi"), "unknown")
            self.assert_redacted(result)

    def test_wifi_checks_only_previously_working_families(self):
        for before, after, expected in (
            (sample(), sample("tls", "denied"), "gap"),
            (sample(), sample("timeout"), "unknown"),
            (sample(), sample("tls", "unverified"), "unknown"),
            (sample("tls", "no_address"), sample("tls", "no_address"), "pass"),
            (sample("timeout", "timeout"), sample(), "unknown"),
        ):
            raw = {"schema": 1, "wifi": {"changed": True, "before": before, "after": after}}
            self.assertEqual(state(raw, "wifi"), expected)

    def test_disconnect_uses_pinned_addresses_and_requires_recovery(self):
        self.tunnel.side_effect = [True, True, False, False, True, True]
        denied = PermissionError(errno.EACCES, PRIVATE)
        self.sock.connect.side_effect = [None] * 2 + [denied] * 4 + [None] * 2
        # A new lookup during the outage or recovery would exhaust the side effect.
        self.run.side_effect = [lookup(V4, V6)]
        prompts = Mock(return_value=True)
        result = live.collect("disconnect", ask=prompts)
        self.assertEqual(state(result, "disconnect"), "pass")
        self.assertEqual(result["disconnect"]["attempts"], [sample("denied", "denied")] * 2)
        self.assertEqual(self.sock.connect.call_args_list, [call((V4, 443)), call((V6, 443))] * 4)
        self.assertEqual(result["baseline"], result["disconnect"]["before"])
        self.run.assert_called_once()
        self.assertEqual(self.tunnel.call_count, 6)
        self.assertEqual(prompts.call_count, 3)
        self.assertIn("恢复隧道", self.output.getvalue())
        self.assertTrue(live.measured(result, "live_disconnect"))
        self.assertFalse(live.measured(result, "live_wifi"))
        self.assertEqual(len(live.stage_labels(result)), 5)
        self.assert_redacted(result)

    def test_disconnect_skips_unsafe_or_inconsistent_stages(self):
        for links, expected_connections, expected_questions in (
            ([None], 0, 1), ([False], 0, 1), ([True, False], 2, 1),
            ([True, True, None, True, True], 4, 3), ([True, True, True, None], 2, 3),
            ([True, True, False, None, False], 6, 3),
        ):
            prompts = Mock(return_value=True)
            self.sock.connect.reset_mock()
            self.tunnel.side_effect = links
            result = live.collect("disconnect", ask=prompts)
            self.assertEqual(state(result, "disconnect"), "unknown")
            self.assertEqual(self.sock.connect.call_count, expected_connections)
            self.assertEqual(prompts.call_count, expected_questions)
        self.tunnel.side_effect = [True, True]
        self.sock.connect.side_effect = TimeoutError(PRIVATE)
        ask = Mock(return_value=True)
        self.assertEqual(live.collect("disconnect", ask=ask)["disconnect"], {})
        self.assertEqual(ask.call_count, 1)

    def test_disconnect_timeout_missing_family_and_unverified_results_never_pass(self):
        denied = sample("denied", "denied")
        base = {"connected": True, "down": True, "restored": True,
                "before": sample(), "after": sample(), "attempts": [denied, denied]}
        for update, expected in (
            ({"attempts": [denied, sample("tls", "denied")], "restored": False}, "gap"),
            ({"attempts": [sample("denied", "tls"), denied]}, "gap"),
            ({"attempts": [denied]}, "unknown"), ({"attempts": [denied, {}]}, "unknown"),
            ({"attempts": [denied, dict(denied, extra="tls")]}, "unknown"),
            ({"connected": 1}, "unknown"), ({"down": 0}, "unknown"), ({"restored": False}, "unknown"),
            ({"before": sample("tls", "no_address")}, "unknown"),
            ({"after": sample("timeout")}, "unknown"),
            *[({"attempts": [denied, sample("denied", value)]}, "unknown")
              for value in ("unavailable", "unverified", "timeout", "no_address", "unrecognized")],
        ):
            self.assertEqual(state({"schema": 1, "disconnect": dict(base, **update)}, "disconnect"), expected)

    def test_restore_reminder_survives_cancel_and_interruption(self):
        self.tunnel.side_effect = [True, True]
        result = live.collect("disconnect", ask=Mock(side_effect=[True, False]))
        self.assertIn("恢复隧道", self.output.getvalue())
        self.assertEqual(state(result, "disconnect"), "unknown")
        self.output.truncate(0)
        self.output.seek(0)
        self.tunnel.side_effect = [True, True, False]
        self.sock.connect.side_effect = [None] * 2 + [KeyboardInterrupt()]
        with self.assertRaises(KeyboardInterrupt):
            live.collect("disconnect", ask=lambda _: True)
        self.assertIn("恢复隧道", self.output.getvalue())

    def test_bad_drill_and_cancelled_input_make_no_unrequested_probes(self):
        with self.assertRaises(ValueError):
            live.collect("invalid")
        self.run.assert_not_called()
        for drill in ("wifi", "disconnect", "both"):
            for response in (EOFError(), KeyboardInterrupt(), "q", "skip"):
                with self.subTest(drill=drill, response=response):
                    self.read.side_effect = [response]
                    result = live.collect(drill)
                    self.assertNotIn("baseline", result)
                    self.assertEqual(result.get("wifi", {}), {})
                    self.assertEqual(result.get("disconnect", {}), {})
                    self.assertEqual(state(result, "dns"), "unknown")
                    self.assertFalse(live.measured(result, "live_ipv6"))
        self.tunnel.assert_not_called()
        self.wifi.assert_not_called()
        self.run.assert_not_called()
        self.create_socket.assert_not_called()

    def test_absent_tunnel_or_unobservable_association_never_triggers_lookup(self):
        for link in (False, None, 1):
            self.tunnel.return_value = link
            self.wifi.return_value = PRIVATE
            for drill in ("disconnect", "both"):
                prompts = Mock(return_value=True)
                result = live.collect(drill, ask=prompts)
                self.assertNotIn("baseline", result)
                prompts.assert_called_once()
        self.wifi.return_value = None
        self.assertNotIn("baseline", live.collect("wifi", ask=lambda _: True))
        self.run.assert_not_called()
        self.create_socket.assert_not_called()

    def test_confirm_and_verify_before_first_dns_then_reuse_baseline_in_both(self):
        sequence = []
        def confirm(_):
            sequence.append("confirm")
            return True

        def tunnel():
            sequence.append("tunnel")
            return next(links)

        def resolve(*args, **kwargs):
            sequence.append("dns")
            return lookup(V4, V6)

        self.tunnel.side_effect = tunnel
        self.run.side_effect = resolve
        links = iter([True] * 6 + [False, False, True, True])
        self.wifi.side_effect = [PRIVATE, PRIVATE, PRIVATE + "-two", PRIVATE + "-two"]
        denied = PermissionError(errno.EACCES, PRIVATE)
        self.sock.connect.side_effect = [None] * 6 + [denied] * 4 + [None] * 2
        result = live.collect("both", ask=confirm)
        self.assertEqual(sequence[:9], ["confirm", "tunnel", "dns", "tunnel", "confirm",
                                        "tunnel", "dns", "tunnel", "confirm"])
        self.assertEqual(sequence[9:12], ["tunnel", "dns", "tunnel"])
        self.assertEqual(self.run.call_count, 3)
        self.assertEqual(result["baseline"], result["wifi"]["before"])
        self.assertEqual(state(result, "wifi"), "pass")
        self.assertEqual(state(result, "disconnect"), "pass")
        self.assert_redacted(result)

    def test_both_stops_on_cancellation_and_rechecks_tunnel_after_handoff(self):
        for observations, answers in (([True, True], [True, False]),
                                      ([True, True, None], [True, True]),
                                      ([True, True, False], [True, True])):
            self.tunnel.side_effect = observations
            self.wifi.side_effect = ["one", "one", "two"]
            self.run.reset_mock()
            self.create_socket.reset_mock()
            result = live.collect("both", ask=Mock(side_effect=answers))
            self.assertEqual(result, {"schema": 1, "baseline": sample(), "wifi": {}, "disconnect": {}})
            self.run.assert_called_once()
            self.assertEqual(self.create_socket.call_count, 2)

    def test_both_skips_disconnect_after_a_failed_wifi_check(self):
        self.tunnel.return_value = True
        self.wifi.side_effect = ["one", "one", "two", "two"]
        self.run.side_effect = [lookup(V4, V6), subprocess.TimeoutExpired(PRIVATE, 4)]
        result = live.collect("both", ask=Mock(side_effect=[True, True]))
        self.assertEqual(state(result, "wifi"), "unknown")
        self.assertEqual(result["wifi"]["after"], sample("dns_timeout", "dns_timeout"))
        self.assertEqual(result["disconnect"], {})
        self.assertEqual(self.run.call_count, 2)
        self.assertEqual(self.create_socket.call_count, 2)

    def test_disconnect_requires_confirmation_and_tunnel_before_dns(self):
        sequence = Mock()
        self.tunnel.side_effect = [True, True]
        sequence.attach_mock(self.tunnel, "tunnel")
        sequence.attach_mock(self.run, "resolve")
        sequence.attach_mock(self.create_socket, "connect")
        sequence.ask.side_effect = [True, False]
        result = live.collect("disconnect", ask=sequence.ask)
        self.assertEqual([item[0] for item in sequence.mock_calls[:4]], ["ask", "tunnel", "resolve", "connect"])
        self.assertEqual(result["baseline"], sample())
        self.run.assert_called_once()
        self.assert_redacted(result)

    def test_evaluation_ignores_cached_verdicts_and_never_touches_network(self):
        for observation in (None, [], {}, {"schema": True, "baseline": sample()},
                            {"schema": 2, "baseline": sample()},
                            {"schema": 1, "baseline": dict(sample(), extra=PRIVATE)},
                            {"schema": 1, "pass": True, "baseline": {"ipv4": PRIVATE},
                             "wifi": {"changed": 1}, "disconnect": {"status": "pass"}}):
            outcomes = live.evaluate(observation)
            self.assertEqual({v[0] for v in outcomes.values()}, {"unknown"})
            self.assertEqual(live.stage_labels(observation), [])
            self.assertNotIn(PRIVATE, json.dumps(outcomes))
        self.run.assert_not_called()
        self.create_socket.assert_not_called()
        self.tunnel.assert_not_called()
        self.wifi.assert_not_called()


if __name__ == "__main__":
    unittest.main()

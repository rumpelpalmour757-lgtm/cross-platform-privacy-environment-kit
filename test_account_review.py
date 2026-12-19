"""Offline account checks. Never run with a real network or real profile."""

from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import call, patch

import account_review as review


TARGETS = {"ipv4": "93.184.216.34", "ipv6": "2606:2800:220:1:248:1893:25c8:1946"}
OWNER = "fictional-user"
KEY = bytes(range(12))


class AccountTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.home = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.out = stack.enter_context(redirect_stdout(io.StringIO()))
        self.err = stack.enter_context(redirect_stderr(io.StringIO()))

        def replace(module, name, **kwargs):
            return stack.enter_context(patch.object(module, name, **kwargs))

        replace(Path, "home", return_value=self.home)
        self.identity = replace(review, "_identity", return_value=OWNER)
        self.stdin = replace(review.sys, "stdin")
        self.stdin.isatty.return_value = True
        replace(self.err, "isatty", return_value=True)
        self.answer = stack.enter_context(patch("builtins.input", return_value="1"))
        self.code = replace(review.getpass, "getpass", return_value=KEY.hex())
        self.clock = replace(review.time, "time", return_value=123456)
        replace(review.secrets, "token_bytes", return_value=KEY)
        self.dns = replace(review.live, "_resolve", return_value=TARGETS.copy())
        self.connect = replace(review.live, "_connect", return_value="tls")
        self.path = review._receipt_path(KEY)

    def phase(self, stage, role="work"):
        return review.main(["--role", role, "--stage", stage])

    def test_two_rounds_recheck_and_recovery_keep_identical_addresses(self):
        self.assertEqual(self.phase("before"), 0)
        self.assertIn(KEY.hex(), self.err.getvalue())
        self.assertTrue(self.path.is_file())
        if os.name == "posix":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.connect.return_value = "denied"
        self.assertEqual(self.phase("during"), 0)
        self.assertEqual(self.phase("recheck"), 0)
        self.connect.return_value = "tls"
        self.assertEqual(self.phase("after"), 0)
        self.dns.assert_called_once_with()
        baseline = [call(addr) for addr in TARGETS.values()]
        restricted = [call(addr, alert_on_tls_error=True) for addr in TARGETS.values()]
        self.assertEqual(self.connect.call_args_list, baseline + restricted * 4 + baseline)
        for private in (OWNER, KEY.hex(), *TARGETS.values(), str(self.home), self.path.name):
            self.assertNotIn(private, self.out.getvalue())
        for private in (OWNER, KEY.hex()):
            self.assertNotIn(private, self.path.read_text(encoding="ascii"))

    def test_before_and_retest_require_explicit_consent(self):
        self.answer.return_value = ""
        self.assertEqual(self.phase("before"), 2)
        self.assertFalse(self.path.exists())
        self.dns.assert_not_called()
        self.connect.assert_not_called()
        self.answer.return_value = "1"
        self.assertEqual(self.phase("before"), 0)
        self.connect.reset_mock()
        self.answer.return_value = "q"
        self.assertEqual(self.phase("during"), 2)
        self.connect.assert_not_called()
        self.dns.assert_called_once_with()

    def test_main_impact_and_work_leak_take_priority(self):
        self.assertEqual(self.phase("before", "main"), 0)
        self.connect.side_effect = ["tls", "denied", "timeout", "tls", "tls", "tls"]
        self.assertEqual(self.phase("during", "main"), 1)
        self.assertEqual(self.phase("recheck", "main"), 2)
        self.assertEqual(self.out.getvalue().count("主账户对照异常"), 2)
        self.assertEqual(self.phase("after", "main"), 0)
        self.connect.side_effect = ["tls", "unverified"]
        self.assertEqual(self.phase("after", "main"), 2)
        self.assertEqual(self.out.getvalue().count("主账户对照异常"), 3)
        self.path.unlink()
        self.connect.side_effect = ["tls", "tls", "denied", "denied", "tls", "timeout"]
        self.assertEqual(self.phase("before"), 0)
        self.assertEqual(self.phase("during"), 1)
        self.assertIn("仍能完成测试连接", self.out.getvalue())

    def test_partial_evidence_cannot_pass(self):
        self.connect.side_effect = ["timeout", "tls", "denied", "denied", "tls"]
        self.assertEqual(self.phase("before"), 2)
        self.assertEqual(self.phase("during"), 2)
        self.assertEqual(self.phase("after"), 2)
        self.assertEqual(self.connect.call_args_list[2:],
                         [call(TARGETS["ipv6"], alert_on_tls_error=True)] * 2 + [call(TARGETS["ipv6"])])
        for state in ("timeout", "unavailable", "no_address"):
            row = {"ipv4": "denied", "ipv6": state}
            self.assertEqual(review._verdict([row, row], True), 2)
        self.assertEqual(review._verdict([dict.fromkeys(TARGETS, "denied")], True), 2)

    def test_single_stack_main_is_not_a_regression_until_a_known_target_fails(self):
        self.dns.return_value = {"ipv4": TARGETS["ipv4"]}
        self.assertEqual(self.phase("before", "main"), 2)
        self.assertEqual(self.phase("during", "main"), 2)
        self.assertNotIn("主账户对照异常", self.out.getvalue())
        self.connect.return_value = "timeout"
        self.assertEqual(self.phase("recheck", "main"), 2)
        self.assertIn("主账户对照异常", self.out.getvalue())

    def test_restricted_tls_error_is_a_warning_even_when_other_probes_denied(self):
        self.assertEqual(self.phase("before"), 0)
        self.connect.side_effect = ["denied", "unverified", "denied", "denied"]
        self.assertEqual(self.phase("during"), 1)
        self.assertIn("可能已经建立 TCP", self.out.getvalue())
        self.connect.side_effect = ["unverified", "tls"]
        self.assertEqual(self.phase("after"), 2)
        for value in TARGETS.values():
            self.assertNotIn(value, self.out.getvalue())

    def test_refuse_foreign_stale_or_modified_state_before_any_retest(self):
        self.assertEqual(self.phase("before"), 0)
        self.connect.reset_mock()
        self.assertEqual(self.phase("during", "main"), 2)
        self.identity.return_value = "different"
        self.assertEqual(self.phase("during"), 2)
        self.identity.return_value = OWNER
        for when in (123455, 123456 + review.TTL):
            self.clock.return_value = when
            self.assertEqual(self.phase("during"), 2)
        self.clock.return_value = 123456
        self.code.return_value = "0" * 24
        self.assertEqual(self.phase("during"), 2)
        self.code.return_value = KEY.hex()
        record = json.loads(self.path.read_bytes())
        record["data"]["targets"]["ipv4"] = "8.8.8.8"
        for data in (json.dumps(record).encode("ascii"), b"1" * 1025, b"[", b"{}"):
            self.path.write_bytes(data)
            self.assertEqual(self.phase("during"), 2)
        self.connect.assert_not_called()
        self.dns.assert_called_once_with()

    def test_receipt_never_overwrites_an_existing_file(self):
        self.path.write_bytes(b"fixture")
        self.assertEqual(self.phase("before"), 2)
        self.assertEqual(self.path.read_bytes(), b"fixture")
        self.assertNotIn(KEY.hex(), self.err.getvalue())

    def test_linked_receipt_stops_without_a_probe(self):
        self.assertEqual(self.phase("before"), 0)
        self.connect.reset_mock()
        os.link(self.path, self.home / "another-name")
        self.assertEqual(self.phase("during"), 2)
        self.connect.assert_not_called()

    def test_no_side_effect_when_redirected_and_no_baseline_on_dns_timeout(self):
        self.stdin.isatty.return_value = False
        self.assertEqual(self.phase("before"), 2)
        self.dns.assert_not_called()
        self.stdin.isatty.return_value = True
        self.dns.return_value = {"dns_timeout": True}
        self.assertEqual(self.phase("before"), 2)
        self.assertFalse(self.path.exists())
        self.connect.assert_not_called()

    def test_ttl_rechecked_after_user_prompt(self):
        self.assertEqual(self.phase("before"), 0)
        self.connect.reset_mock()

        def late():
            self.clock.return_value += review.TTL
            return "1"

        self.answer.side_effect = late
        self.assertEqual(self.phase("during"), 2)
        self.connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()

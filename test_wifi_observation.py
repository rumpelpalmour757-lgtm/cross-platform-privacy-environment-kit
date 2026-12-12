"""Read-only fixture coverage for wifi_observation. No network, Wi-Fi or VPN required."""

import contextlib
import io
import json
import subprocess
import unittest
from unittest.mock import call, patch

import wifi_observation as observer


def sample(system, responses, *, tunnel=False, iw=True):
    with patch.object(observer.platform, "system", return_value=system), \
            patch.object(observer, "_read", side_effect=responses) as probe, \
            patch.object(observer, "_linux_uses_iw", return_value=iw):
        result = observer.observe_tunnel() if tunnel else observer.observe_wifi()
        return result, probe.call_args_list


class WifiObservationTests(unittest.TestCase):
    def test_windows_compares_associations_without_address_or_profile_identifiers(self):
        first = b"    SSID : fixture-lab\r\n    AP BSSID : fixture-one\r\n    Profile : fixture-name\r\n"
        second = first.replace(b"fixture-one", b"fixture-two").replace(b"fixture-name", b"fixture-alt")
        third = second.replace(b"fixture-lab", b"fixture-guest")
        token, calls = sample("Windows", [first])
        self.assertEqual(calls, [call("netsh.exe", "wlan", "show", "interfaces")])
        self.assertRegex(token, r"^[a-f0-9]{32}$")
        self.assertEqual(token, sample("Windows", [second])[0])
        self.assertNotEqual(token, sample("Windows", [third])[0])
        with patch.object(observer, "_KEY", b"different-key"):
            self.assertNotEqual(token, sample("Windows", [first])[0])
        with patch.object(observer.os, "getpid", return_value=0):
            self.assertNotEqual(token, sample("Windows", [first])[0])

    def test_no_result_on_hidden_or_ambiguous_associations(self):
        for raw in (None, b"", b"BSSID : fixture", b"SSID : <redacted>", b"SSID : ???",
                    b"SSID : one\r\n   SSID : two\r\n", b"SSID :   ", b"access denied"):
            with self.subTest(raw=raw):
                self.assertIsNone(sample("Windows", [raw])[0])
        self.assertEqual(sample("Unsupported", []), (None, []))

    def test_apple_requires_single_known_airport_device_and_association(self):
        hardware = b"Hardware Port: Ethernet\nDevice: en0\nHardware Port: Wi-Fi\nDevice: en1\n"
        current = "Current Wi-Fi Network: 模拟名称\n".encode("utf-8")
        token, calls = sample("Darwin", [hardware, current])
        self.assertRegex(token, r"^[a-f0-9]{32}$")
        self.assertEqual(calls, [call("networksetup", "-listallhardwareports"),
                                 call("networksetup", "-getairportnetwork", "en1")])
        self.assertIsNone(sample("Darwin", [hardware + hardware])[0])
        self.assertIsNone(sample("Darwin", [hardware.replace(b"en1", b"en1 -help")])[0])
        self.assertIsNone(sample("Darwin", [hardware, b"Current Wi-Fi Network: <redacted>"])[0])
        self.assertIsNone(sample("Darwin", [hardware, b"You are not associated with an AirPort network."])[0])

    def test_linux_only_reads_managed_links_without_scanning_or_changing_sources(self):
        active = b"phy#0\n\tInterface wlan0\n\t\tssid fixture-active\n\t\ttype managed\n"
        hotspot = active.replace(b"managed", b"AP").replace(b"wlan0", b"wlan1")
        token, calls = sample("Linux", [active + hotspot])
        self.assertEqual(calls, [call("iw", "dev")])
        self.assertRegex(token, r"^[a-f0-9]{32}$")
        self.assertEqual(token, sample("Linux", [active])[0])
        self.assertIsNone(sample("Linux", [hotspot])[0])
        self.assertIsNone(sample("Linux", [active + active])[0])
        self.assertEqual(sample("Linux", [None]), (None, [call("iw", "dev")]))

    def test_networkmanager_uses_cached_status_only(self):
        info = b"no:fixture-inactive\nyes:fixture-active\n"
        token, calls = sample("Linux", [info], iw=False)
        self.assertEqual(calls, [call("nmcli", "-t", "-f", "ACTIVE,SSID", "device", "wifi", "list",
                                     "--rescan", "no")])
        self.assertRegex(token, r"^[a-f0-9]{32}$")
        self.assertEqual(token, sample("Linux", [info.replace(b"inactive", b"other")], iw=False)[0])
        self.assertIsNone(sample("Linux", [info + info], iw=False)[0])
        self.assertIsNone(sample("Linux", [b"no:fixture-inactive"], iw=False)[0])

    def test_timeouts_errors_and_invalid_output_are_silent_and_unavailable(self):
        for result in (OSError("fixture-sensitive"), subprocess.TimeoutExpired("fixture", 1),
                       subprocess.CompletedProcess([], 1, b"fixture-sensitive"),
                       subprocess.CompletedProcess([], 0, b"bad\x00fixture"),
                       subprocess.CompletedProcess([], 0, b"z" * (512 * 1024 + 1))):
            output = io.StringIO()
            with patch.object(observer.shutil, "which", return_value="/test/bin/iw"), \
                    patch.object(observer.subprocess, "run", side_effect=[result]) as runner, \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                value = observer._read("iw", "dev")
            self.assertIsNone(value)
            self.assertEqual(output.getvalue(), "")
            kwargs = runner.call_args.kwargs
            self.assertLessEqual(kwargs["timeout"], 4)
            self.assertIs(kwargs["stderr"], subprocess.DEVNULL)
            self.assertFalse(kwargs.get("shell", False))


class TunnelObservationTests(unittest.TestCase):
    def test_linux_candidate_requires_active_flags_and_underlay_for_absence(self):
        nic = {"ifname": "wlan0", "flags": ["UP", "LOWER_UP"], "operstate": "UP"}
        vpn = dict(nic, ifname="fixture", linkinfo={"info_kind": "wireguard"}, operstate="UNKNOWN")
        for rows, expected in (
            ([nic, vpn], True), ([nic], False), ([], None), ([dict(nic, flags=[])], None),
            ([nic, dict(vpn, flags=[])], False), ([nic, dict(vpn, flags=["UP"])], None),
            ([nic, dict(vpn, operstate="DORMANT")], None), ([nic, {}], None), ({}, None),
        ):
            with self.subTest(rows=rows):
                raw = json.dumps(rows).encode("utf-8")
                result, calls = sample("Linux", [raw], tunnel=True)
                self.assertEqual(calls, [call("ip", "-j", "-d", "link", "show")])
                self.assertIs(result, expected)
        self.assertIsNone(sample("Linux", [b"not json"], tunnel=True)[0])

    def test_mac_requires_running_candidate_or_active_other_link(self):
        normal = b"en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500\n\tstatus: active\n"
        vpn = b"utun2: flags=8051<UP,POINTOPOINT,RUNNING> mtu 1320\n"
        self.assertIs(sample("Darwin", [normal + vpn], tunnel=True)[0], True)
        self.assertIs(sample("Darwin", [normal], tunnel=True)[0], False)
        self.assertIsNone(sample("Darwin", [normal.replace(b"active", b"inactive")], tunnel=True)[0])
        self.assertIsNone(sample("Darwin", [normal + vpn.replace(b"RUNNING", b"DOWN")], tunnel=True)[0])

    def test_windows_tunnel_command_exposes_only_a_known_state(self):
        for output, expected in ((b"up\r\n", True), (b"absent\r\n", False), (b"error\r\nup", None), (None, None)):
            result, calls = sample("Windows", [output], tunnel=True)
            self.assertIs(result, expected)
            self.assertIn("-NoProfile", calls[0].args)
            self.assertIn("Get-NetAdapter", calls[0].args[-1])
        self.assertEqual(sample("Other", [], tunnel=True), (None, []))


if __name__ == "__main__":
    unittest.main()

"""Offline diagnostics tests. Only Windows CI inspects its disposable host."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

import v2rayn_watch as watch


SAMPLE = {
    "apps": [{"name": "sing-box", "id": 882481}, {"name": "v2rayn", "id": 929292}],
    "sessionApps": [929292], "sessionCores": [882481],
    "cards": [{"kind": "tun", "id": 33241, "state": "Up", "target": True},
              {"kind": "physical", "id": 82341, "state": "Up", "target": False}],
    "routes": [{"id": 33241, "route": "lo4"}, {"id": 33241, "route": "hi4"},
               {"id": 82341, "route": "v4"}],
    "proxy": "listening",
}
STUBS = r"""
function Get-Process {
    $sessionId = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
    [pscustomobject]@{ProcessName='v2rayN';Id=121;SessionId=$sessionId}
    [pscustomobject]@{ProcessName='v2rayN';Id=122;SessionId=($sessionId + 1)}
    [pscustomobject]@{ProcessName='sing-box';Id=123;SessionId=$sessionId}
    [pscustomobject]@{ProcessName='xray';Id=124;SessionId=($sessionId + 1)}
    [pscustomobject]@{ProcessName='other-private';Id=125;SessionId=$sessionId}
}
function Get-NetAdapter {
    [pscustomobject]@{Name='singbox_tun';HardwareInterface=$false;ifIndex=1;Status='Up'}
    [pscustomobject]@{Name='private';HardwareInterface=$false;InterfaceDescription='Xray TUN';ifIndex=2;Status='Up'}
    [pscustomobject]@{Name='Wintun';HardwareInterface=$false;ifIndex=3;Status='Up'}
    [pscustomobject]@{Name='sing-box';HardwareInterface=$true;ifIndex=4;Status='Up'}
    [pscustomobject]@{Name='v2rayN';HardwareInterface=$null;ifIndex=5;Status='Up'}
    [pscustomobject]@{Name='notxray';HardwareInterface=$false;ifIndex=6;Status='Up'}
}
function Get-NetRoute {
    [pscustomobject]@{DestinationPrefix='0.0.0.0/0';InterfaceIndex=1}
    [pscustomobject]@{DestinationPrefix='::/0';InterfaceIndex=2;State='Dead'}
}
function Get-ItemProperty { [pscustomobject]@{ProxyEnable=0} }
function Get-NetFirewallRule {
    [pscustomobject]@{Group='CPPEK-LanDnsGuard-v1';Direction='Outbound';Action='Block';Enabled='True'}
    [pscustomobject]@{Group='CPPEK-KillSwitch-v1';Direction='Outbound';Action='Block';Enabled='False'}
}
function Get-WinEvent { 'event 1'; 'event 2' }
"""


class V2raynReportTests(unittest.TestCase):
    def setUp(self):
        self.redactor = watch.Redactor()

    def render(self, **changes):
        return self.redactor.format("fast", dict(SAMPLE, **changes))

    def test_same_aliases_for_adapter_and_routes_no_original_identifiers(self):
        report = self.render()
        self.assertIn("隧道候选#1 已连", report)
        self.assertIn("#1 IPv4后半", report)
        self.assertIn("#2 IPv4默认", report)
        self.assertIn("sing-box#1", report)
        self.assertNotRegex(report, "33241|82341|882481|929292|sessionApps|sessionCores")

    def test_restarted_app_gets_another_alias(self):
        self.render()
        self.assertIn("sing-box#3", self.render(apps=[{"name": "sing-box", "id": 3382}]))

    def test_proxy_and_link_have_separate_results(self):
        report = self.render(proxy="missing")
        self.assertIn("本机端口未见监听", report)
        self.assertIn("隧道候选#1 已连", report)
        self.assertIn("有监听", self.render())

    def test_no_match_and_unreadable_are_distinct(self):
        self.assertIn("网卡 未读到", self.render(cards=None))
        self.assertIn("网卡 未见", self.render(cards=[]))
        self.assertIn("路由 未读到", self.render(routes=None))
        self.assertIn("路由 未见", self.render(routes=[]))
        slow = self.redactor.format("slow", {"dns": 0, "kill": None})
        self.assertIn("局域网 DNS 0", slow)
        self.assertIn("严格断网 未读到", slow)

    def test_only_allowed_labels_leave_memory(self):
        secret = "secret-network-value"
        report = self.render(cards=[dict(kind=secret, id=secret, state=secret)], proxy=secret,
                             apps=[dict(name=secret, id=secret)], routes=[dict(id=secret, route=secret)],
                             sessionApps=[secret], sessionCores=[secret])
        self.assertNotIn(secret, report)
        self.assertNotIn(secret, self.redactor.format("slow", dict(dns=secret, events=secret, kill=secret)))

    def test_transition_and_user_marker(self):
        inbox = queue.Queue()
        for item in [SAMPLE, SAMPLE, dict(SAMPLE, apps=SAMPLE["apps"][1:], cards=SAMPLE["cards"][1:],
                                         routes=[], proxy="missing"), SAMPLE]:
            inbox.put(("fast", item))
        inbox.put(("fast", None))
        report = io.StringIO()
        mark, stop = threading.Event(), threading.Event()
        mark.set()
        with redirect_stdout(io.StringIO()):
            watch.capture(report, inbox, mark, stop, duration=3)
        self.assertTrue(stop.is_set())
        output = report.getvalue()
        self.assertEqual(output.count("进程 "), 3)
        self.assertIn("用户标记", output)
        self.assertEqual(output.count("端口有监听"), 2)
        self.assertEqual(output.count("未见监听"), 1)

    def test_launcher_and_read_only_commands(self):
        for code in [watch.FAST, watch.SLOW]:
            self.assertNotRegex(code.lower(), r"(?:set|add|remove|enable|restart|disable|new|stop|start|invoke|test)-[a-z]")
            self.assertNotRegex(code.lower(), r"(?:[.](?:connect|downloadstring)|netsh|curl|nslookup|ping[.])")
            self.assertTrue(code.isascii())
            self.assertLess(len(code), 8000)
        cmd = Path(__file__).with_name("Start-Record.cmd").read_text(encoding="utf-8").lower()
        self.assertNotIn("bypass", cmd)
        self.assertIn('"%~dp0v2rayn_watch.py"', cmd)
        self.assertLess(cmd.index("cd /d"), cmd.index("py.exe"))
        self.assertNotIn(" -i ", cmd)


class RecorderWorkerTests(unittest.TestCase):
    def read(self, code, kind, *, count=1, timeout=10):
        inbox, stop = queue.Queue(), threading.Event()
        worker = threading.Thread(target=watch.start_worker,
                                  args=(code, kind, inbox, stop, .25), daemon=True)
        worker.start()
        try:
            records = []
            for _ in range(count):
                label, data = inbox.get(timeout=timeout)
                self.assertEqual(label, kind)
                self.assertIsInstance(data, dict)
                records.append(data)
            return records
        finally:
            stop.set()
            worker.join(5)
            self.assertFalse(worker.is_alive())

    def test_binary_pipe_reuse_and_shutdown(self):
        popen = subprocess.Popen

        def fake(args, **kwargs):
            self.assertEqual(args[-1], watch.FAST)
            self.assertIn("-NoProfile", args)
            self.assertNotIn("shell", kwargs)
            return popen([sys.executable, "-I", "-u", "-c", """import sys,json
for line in sys.stdin:
    if line.strip() == 'tick': print(json.dumps({'proxy':'off'}))
"""], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

        with patch.object(watch.config_snapshot, "_trusted_windows_system_root", return_value=r"C:\Windows"), \
                patch.object(subprocess, "Popen", side_effect=fake):
            self.assertEqual(self.read(watch.FAST, "fast", count=2), [{"proxy": "off"}] * 2)

    def test_missing_system_root_does_not_launch(self):
        inbox, stop = queue.Queue(), threading.Event()
        with patch.object(watch.config_snapshot, "_trusted_windows_system_root", return_value=""), \
                patch.object(subprocess, "Popen") as start:
            watch.start_worker(watch.FAST, "fast", inbox, stop, 1)
            self.assertEqual(inbox.get_nowait(), ("fast", None))
            start.assert_not_called()

    @unittest.skipUnless(os.name == "nt" or shutil.which("pwsh"), "requires PowerShell")
    def test_powershell_stubs_for_session_filter_and_target_confidence(self):
        real = subprocess.Popen

        def launch(args, **kwargs):
            if os.name != "nt":
                args[0] = shutil.which("pwsh")
                kwargs.pop("cwd")
            return real(args, **kwargs)

        root = watch.config_snapshot._trusted_windows_system_root() if os.name == "nt" else r"C:\Windows"
        with patch.object(watch.config_snapshot, "_trusted_windows_system_root", return_value=root), \
                patch.object(subprocess, "Popen", side_effect=launch):
            fast = self.read(STUBS + watch.FAST, "fast", timeout=22)[0]
            self.assertEqual(fast["sessionApps"], [121])
            self.assertEqual(fast["sessionCores"], [123])
            self.assertEqual([card["target"] for card in fast["cards"]], [True, True, False, False, False, False])
            self.assertEqual(fast["routes"], [{"id": 1, "route": "v4"}])
            self.assertEqual(fast["proxy"], "off")
            self.assertNotIn("private", repr(fast))
            self.assertEqual(self.read(STUBS + watch.SLOW, "slow", timeout=37)[0],
                             {"dns": 1, "kill": 0, "events": 2})

    @unittest.skipUnless(os.name == "nt" and os.environ.get("GITHUB_ACTIONS") == "true",
                         "read-only smoke test on the Windows CI runner")
    def test_windows_ci_reads_real_adapter_and_policy_pipes(self):
        fast = self.read(watch.FAST, "fast", timeout=22)[0]
        self.assertIsInstance(fast.get("sessionApps"), list)
        self.assertIsInstance(fast.get("sessionCores"), list)
        self.assertIsInstance(fast.get("cards"), list)
        self.assertIsInstance(fast.get("routes"), list)
        self.assertTrue(all(type(card.get("target")) is bool for card in fast["cards"]))
        slow = self.read(watch.SLOW, "slow", timeout=37)[0]
        self.assertEqual(set(slow), {"dns", "kill", "events"})
        self.assertTrue(all(x is None or type(x) is int for x in slow.values()))


if __name__ == "__main__":
    unittest.main()

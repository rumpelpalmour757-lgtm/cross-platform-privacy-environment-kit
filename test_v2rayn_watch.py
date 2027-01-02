"""Offline diagnostics tests. Only Windows CI inspects its disposable host."""
from contextlib import redirect_stdout
import io
import json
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
function Get-CimInstance($Query,$OperationTimeoutSec) {
    if ($Query -notmatch 'WHERE ProcessId=121 OR ProcessId=123$' -or $Query -match 'CommandLine') { throw 'scope' }
    $s = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
    [pscustomobject]@{Name='v2rayN.exe';ProcessId=121;SessionId=$s;CreationDate=[DateTime]::Now.AddMinutes(-5)}
    [pscustomobject]@{Name='sing-box.exe';ProcessId=123;SessionId=$s;CreationDate=[DateTime]::Now.AddMinutes(-2);ParentProcessId=121}
}
function Get-NetAdapter {
    [pscustomobject]@{Name='singbox_tun';HardwareInterface=$false;ifIndex=1;Status='Up'}
    [pscustomobject]@{Name='private';HardwareInterface=$false;InterfaceDescription='Xray TUN';ifIndex=2;Status='Up'}
    [pscustomobject]@{Name='Wintun';HardwareInterface=$false;ifIndex=3;Status='Up'}
    [pscustomobject]@{Name='sing-box';HardwareInterface=$true;ifIndex=4;Status='Up'}
    [pscustomobject]@{Name='v2rayN';HardwareInterface=$null;ifIndex=5;Status='Up'}
    [pscustomobject]@{Name='notxray';HardwareInterface=$false;ifIndex=6;Status='Up'}
    [pscustomobject]@{Name='vEthernet (Lab)';InterfaceDescription='Hyper-V Virtual Ethernet Adapter #2';HardwareInterface=$false;ifIndex=7;Status='Up'}
    [pscustomobject]@{Name='vEthernet (Lab)';InterfaceDescription='private';HardwareInterface=$false;ifIndex=8;Status='Up'}
    [pscustomobject]@{Name='private';InterfaceDescription='Hyper-V Virtual Ethernet Adapter';HardwareInterface=$false;ifIndex=9;Status='Up'}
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
                             sessionApps=[secret], sessionCores=[secret], ownedCores=[secret])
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

    def test_recorder_marks_gaps_and_resumes_without_treating_gap_as_evidence(self):
        inbox = queue.Queue()
        for value in (SAMPLE, {"samplingGap": True}, SAMPLE, None):
            inbox.put(("fast", value))
        report = io.StringIO()
        with redirect_stdout(io.StringIO()):
            watch.capture(report, inbox, threading.Event(), threading.Event(), duration=3)
        self.assertEqual(report.getvalue().count("端口有监听"), 2)
        self.assertIn("缺失期间无法判断", report.getvalue())
        self.assertNotIn("网卡 未读到", report.getvalue())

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

    def test_broken_frame_never_supplies_the_last_reading_before_rebuild(self):
        from types import SimpleNamespace
        for kind in ('fast', 'slow'):
            for frame in (b'{"routes":[]}', b'{}' + b' ' * 65534 + b'\n', b'{}\n'):
                with self.subTest(kind=kind, length=len(frame)):
                    child = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(frame), wait=lambda timeout: None)
                    stop, inbox = threading.Event(), queue.Queue()
                    # The JSON decoder's nesting limit varies with Python and the platform.
                    decode = RecursionError if frame == b'{}\n' else json.loads
                    with patch.object(watch.subprocess, 'Popen', return_value=child), \
                            patch.object(watch.json, 'loads', side_effect=decode), \
                            patch.object(stop, 'wait', return_value=False):
                        self.assertFalse(watch._sample_stream('mock', '.', 'mock', kind, inbox, stop, 1))
                    self.assertTrue(inbox.empty())
                    self.assertTrue(child.stdin.closed and child.stdout.closed)

    def test_broken_channel_rebuilt_and_all_children_reaped(self):
        popen = subprocess.Popen
        for kind in ("fast", "slow"):
            children = []

            def fake(*args, **kwargs):
                script = ("import sys; sys.stdin.readline(); print('not-json')" if not children
                          else "import sys;\nfor _ in sys.stdin: print('{}')")
                child = popen([sys.executable, "-I", "-u", "-c", script],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE)
                children.append(child)
                return child

            with patch.object(watch.config_snapshot, "_trusted_windows_system_root", return_value=r"C:\Windows"), \
                    patch.object(subprocess, "Popen", side_effect=fake):
                self.assertEqual(self.read("mock", kind, count=2), [{"samplingGap": True}, {}])
            self.assertEqual(len(children), 2)
            self.assertTrue(all(p.poll() is not None and p.stdout.closed for p in children))

    def test_rebuild_limit_and_stop_before_restart(self):
        for interrupt in (True, False):
            stop = threading.Event()
            inbox = queue.Queue()
            with patch.object(watch.config_snapshot, "_trusted_windows_system_root", return_value=r"C:\Windows"), \
                    patch.object(subprocess, "Popen", side_effect=OSError) as launch, \
                    patch.object(stop, "wait", side_effect=lambda _: stop.set() if interrupt else False):
                watch.start_worker("mock", "fast", inbox, stop, .25)
            gap = ("fast", {"samplingGap": True})
            self.assertEqual(launch.call_count, 1 if interrupt else 3)
            self.assertEqual(list(inbox.queue), [gap] if interrupt else [gap, gap, ("fast", None)])

    def test_timeout_reaps_stalled_child_before_replacement(self):
        children = []
        popen = subprocess.Popen

        def fake(*args, **kwargs):
            if not children:
                script = "import time; time.sleep(30)"
            else:
                self.assertIsNotNone(children[0].poll())
                self.assertTrue(children[0].stdout.closed)
                watch.SAMPLE_TIMEOUT["fast"] = 5
                script = "import sys;\nfor _ in sys.stdin: print('{}')"
            child = popen([sys.executable, "-I", "-u", "-c", script],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            children.append(child)
            return child

        with patch.object(watch.config_snapshot, "_trusted_windows_system_root", return_value=r"C:\Windows"), \
                patch.dict(watch.SAMPLE_TIMEOUT, fast=.01), patch.object(subprocess, "Popen", side_effect=fake):
            self.assertEqual(self.read("mock", "fast", count=2), [{"samplingGap": True}, {}])
        self.assertEqual(len(children), 2)
        self.assertTrue(all(p.poll() is not None for p in children))

    @unittest.skipUnless(os.name == "nt" or shutil.which("pwsh"), "requires PowerShell")
    def test_split_local_proxy_and_parent_identity(self):
        prefix = watch.FAST.split("while ([Console]::In.ReadLine()", 1)[0]
        cases = r"""
function Get-ItemProperty { [pscustomobject]@{ProxyEnable=1;ProxyServer=$script:proxy} }
function LocalListeners {
    [pscustomobject]@{Address='127.0.0.1';Port=10001}
    [pscustomobject]@{Address='::1';Port=10002}
    [pscustomobject]@{Address='::';Port=10003}
}
$results = @(foreach ($script:proxy in @(
    'http=127.0.0.1:10001;https=[::1]:10002;',
    'http=localhost:10001; https = 127.0.0.1:10004',
    'HTTP=127.0.0.1:10001;https=remote.invalid:10004',
    'http=127.0.0.1:10001;http=127.0.0.1:10004',
    'http=localhost:0', '127.0.0.1:10003', 'localhost:10001'
)) { ProxyState })
$data = @{sessionApps=@(121);sessionCores=@(123);apps=@(@{id=121;name='v2rayn'},@{id=123;name='sing-box'})}
$s = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
function Get-CimInstance {
    [pscustomobject]@{Name='v2rayN.exe';ProcessId=121;SessionId=$s;CreationDate=[DateTime]::Now.AddMinutes(-5)}
    [pscustomobject]@{Name='sing-box.exe';ProcessId=123;SessionId=$s;CreationDate=[DateTime]::Now.AddMinutes($age);ParentProcessId=$parent}
}
$parent=888
$age=-1
$other = @(OwnedCores $data $s ([DateTime]::Now))
$parent=121
$age=-10
$rejected=$false
try { [void](OwnedCores $data $s ([DateTime]::Now)) } catch { $rejected=$true }
Emit @{results=$results;other=$other;rejected=$rejected}
"""
        shell = "powershell.exe" if os.name == "nt" else "pwsh"
        proc = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", prefix + cases],
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        self.assertEqual(json.loads(proc.stdout), {
            "results": ["listening", "missing", "other", "other", "other", "uncertain", "listening"],
            "other": [], "rejected": True})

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
            self.assertEqual(fast["ownedCores"], [123])
            self.assertEqual([card["target"] for card in fast["cards"]], [True, True] + [False] * 7)
            self.assertEqual([card["id"] for card in fast["cards"] if card["virtualUplink"]], [7])
            self.assertEqual(fast["routes"], [{"id": 1, "route": "v4"}])
            self.assertEqual(fast["proxy"], "off")
            self.assertNotIn("private", repr(fast))
            self.assertEqual(self.read(STUBS + watch.SLOW, "slow", timeout=37)[0],
                             {"dns": 1, "kill": 0, "events": 2})

            self.assertNotIn("twins", fast)
            # Two unrelated adapters under one index, as a cloud machine really listed them.
            again = STUBS + r"""
$global:reads = 0
function Get-NetAdapter {
    $global:reads++
    [pscustomobject]@{Name='singbox_tun';HardwareInterface=$false;ifIndex=18;Status='Up';InterfaceGuid='{private-1}'}
    [pscustomobject]@{Name='vEthernet (Lab)';InterfaceDescription='Hyper-V Virtual Ethernet Adapter';HardwareInterface=$false;ifIndex=10;Status='Up';InterfaceGuid='{private-2}';Hidden=$false}
    if ($global:reads -in TWICE) {
        [pscustomobject]@{Name='private';HardwareInterface=$false;ifIndex=10;Status='Up';InterfaceGuid='{private-3}';Hidden=$true}
    }
    if ($global:reads -gt 6) { throw 'asked too often' }
}
"""
            first, second = self.read(again.replace("TWICE", "1") + watch.FAST, "fast", timeout=22, count=2)
            self.assertEqual([len(first["cards"]), len(second["cards"])], [2, 2])  # Gone at the second look.
            self.assertNotIn("twins", first)
            first, second = self.read(again.replace("TWICE", "1..9") + watch.FAST, "fast", timeout=22, count=2)
            self.assertEqual([card["id"] for card in first["cards"]], [18, 10, 10])
            self.assertEqual(first["twins"], second["twins"])
            self.assertEqual([(t["id"], t["kind"], t["state"], t["hidden"]) for t in first["twins"]],
                             [(10, "other", "Up", False), (10, "other", "Up", True)])
            self.assertEqual(len({t["ref"] for t in first["twins"]}), 2)
            self.assertTrue(all(len(t["ref"]) == 8 for t in first["twins"]))
            self.assertNotIn("private", repr(first))

            empty_routes = STUBS + "\nfunction Get-NetRoute { Write-Error -Category ObjectNotFound -Message 'empty' -ErrorAction Stop }\n"
            fast_empty = self.read(empty_routes + watch.FAST, "fast", timeout=22)[0]
            self.assertEqual(fast_empty["routes"], [])

            cancelled_routes = STUBS + "\nfunction Get-NetRoute { throw 'WBEM_E_CALL_CANCELLED' }\n"
            fast_cancelled = self.read(cancelled_routes + watch.FAST, "fast", timeout=22)[0]
            self.assertIsNone(fast_cancelled["routes"])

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

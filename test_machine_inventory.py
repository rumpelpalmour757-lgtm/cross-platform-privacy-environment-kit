"""Desktop inventory decisions use only synthetic rows and a passive recorder stub."""
import json
import subprocess
import sys
from threading import Event
import unittest
from unittest.mock import patch

import machine_inventory as inventory


def sample(**changes):
    data = dict.fromkeys(inventory._FLAGS, False)
    data.update(uplink=True, clients=1, tun_count=0, core=True, v2rayn=True,
                core_path=r'C:\test\xray.exe', parent_path=r'C:\test\v2rayN.exe')
    data.update(changes)
    return data


class InventoryTests(unittest.TestCase):
    def test_multiple_direct_parents_are_display_only(self):
        sources = [dict(name='mihomo', parent='cage', mib=54), dict(name='xray', parent='v2rayn', mib=31)]
        for changes in ({}, dict(incomplete=True, cage=True)):
            data = inventory._classify(sample(cores=2, core_sources=sources, **changes), 3210, None)
            self.assertTrue(data['conflict'])
            for key in ('port', 'parent_path', 'core_path'):
                self.assertIsNone(data[key])
            view = inventory.rows(data)
            self.assertEqual(dict(view['network'])['代理内核'], 'v2rayN → Xray　·　CAGE → Mihomo')
            resources = dict(view['resources'])
            self.assertEqual(resources['v2rayN → Xray'], '31 MiB')
            self.assertEqual(resources['CAGE → Mihomo'], '54 MiB')
            self.assertNotIn('单一内核工作集', resources)

    def test_unknown_parents_are_not_guessed_and_only_allowlisted_fields_survive(self):
        good = dict(name='mihomo', parent='v2rayn', mib=12, path='PRIVATE')
        unknown = dict(name='xray', parent='PRIVATE', mib='PRIVATE')
        record = sample(cores=2, core_sources=[unknown, good], cage=True)
        data = inventory._classify(record, None, None)
        self.assertNotIn('PRIVATE', str(dict(data)))
        for row in (record, data):
            view = inventory.rows(row)
            self.assertEqual(dict(view['network'])['代理内核'], 'v2rayN → Mihomo　·　Xray（来源未核实）')
            self.assertNotIn('PRIVATE', str(view))
        for bad in (None, [good], [good, None], [good, dict(name='PRIVATE', parent='cage')]):
            result = inventory.rows(dict(record, core_sources=bad))
            self.assertIn('未核实', dict(result['network'])['代理内核'])
            self.assertNotIn('单一内核工作集', dict(result['resources']))
            self.assertNotIn('PRIVATE', str(result))
        single = sample(cores=1, core_sources=[dict(name='xray', parent=None)],
                        core_name='xray', core_version='1.2.3')
        self.assertIn('Xray（来源未核实）', dict(inventory.rows(single)['network'])['代理内核'])
        self.assertIn('1.2.3', dict(inventory.rows(single)['network'])['代理内核'])
        self.assertIn('未核实', dict(inventory.rows(dict(single, core_sources=[]))['network'])['代理内核'])

    @unittest.skipUnless(sys.platform == 'win32', 'Windows PowerShell required')
    def test_source_query_rejects_reused_ids_and_unverified_owners(self):
        # Exercise the actual display query with synthetic Win32_Process rows.
        fixture = r"""
$ErrorActionPreference = 'Stop'
$session = 2
$sid = 'current'
$clients = @('v2rayN')
$start = [datetime]'2026-05-12T10:00:00Z'
function Get-CimInstance($Query) {
    if ($Query -match 'ProcessId=42$') { return $child }
    if ($Query -match 'ProcessId=13$') { return $parent }
    throw 'bad query'
}
function Invoke-CimMethod($InputObject, $MethodName) {
    if ($MethodName -ne 'GetOwnerSid' -or $InputObject.Denied) { throw 'unavailable' }
    return @{ReturnValue=0; Sid=$InputObject.Sid}
}
function Get-Process($Id) {
    $p = $visible | Where-Object { $_.Id -eq $Id }
    if ($p.HasExited) { throw 'exited' }
    if ($p.Reused) {
        $new = $p.Clone()
        $new.StartTime = $start.AddMinutes(1)
        return $new
    }
    return $p
}
$core = @{Id=42; ProcessName='xray'; SessionId=2; StartTime=$start; WorkingSet64=3MB; HasExited=$false}
$cores = @($core)
$gui = @{Id=13; ProcessName='Cage'; SessionId=2; StartTime=$start.AddSeconds(-1); HasExited=$false}
$visible = @($core, $gui, @{Id=14; ProcessName='v2rayN'; SessionId=2})
$child = @{Name='xray.exe'; ProcessId=42; ParentProcessId=13; SessionId=2; CreationDate=$start; Sid=$sid}
$parent = @{Name='Cage.exe'; ProcessId=13; SessionId=2; CreationDate=$gui.StartTime; Sid=$sid}
$result = @{}
function Read-Fixture {
""" + inventory._SOURCE_QUERY + r"""
    $result.core_sources[0].parent -as [string]
}
$results = @(
    Read-Fixture
    $parent.Denied = $true; Read-Fixture; $parent.Denied = $false
    $parent.Sid = 'other'; Read-Fixture; $parent.Sid = $sid
    $child.Sid = 'other'; Read-Fixture; $child.Sid = $sid
    $parent.SessionId = 4; Read-Fixture; $parent.SessionId = 2
    $gui.Reused = $true; Read-Fixture; $gui.Reused = $false
    $core.HasExited = $true; Read-Fixture; $core.HasExited = $false
    $child.CreationDate = $start.AddSeconds(-1); Read-Fixture; $child.CreationDate = $start
    $child.ParentProcessId = 99; Read-Fixture; $child.ParentProcessId = 13
    $parent.CreationDate = $start.AddSeconds(-2); Read-Fixture
    $parent.CreationDate = $gui.StartTime = $start.AddSeconds(1); Read-Fixture
    $parent.CreationDate = $gui.StartTime = $start; Read-Fixture
    $parent.CreationDate = $gui.StartTime = $start.AddSeconds(-1)
    $gui.HasExited = $core.HasExited = $null
    $parent.Name = 'v2rayN.exe'; $gui.ProcessName = 'v2rayN'; Read-Fixture
)
ConvertTo-Json -InputObject $results -Compress
"""
        storage = inventory.config_snapshot
        shell = storage.windows_powershell(storage._trusted_windows_system_root())
        run = subprocess.run([shell, '-NoProfile', '-NonInteractive', '-Command', fixture],
                             capture_output=True, timeout=15, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
        self.assertEqual(json.loads(run.stdout), ['cage'] + [''] * 11 + ['v2rayn'])

    def test_only_consistent_local_clients_can_be_selected(self):
        result = inventory._classify(sample(proxy=True), 3210, 3210)
        self.assertTrue(result['known'])
        self.assertEqual(result['port'], 3210)
        self.assertFalse(result['conflict'])
        self.assertEqual(result['core_path'], sample()['core_path'])
        self.assertNotIn('xray', str(result))
        self.assertNotIn('3210', repr(result))
        standalone = sample(v2rayn=False, clients=0, parent_path=None)
        self.assertEqual(inventory._classify(standalone, 3210, None)['port'], 3210)
        self.assertIsNone(inventory._classify(sample(), None, None)['port'])
        self.assertIsNone(inventory._classify(sample(proxy=True), 3210, 2222)['port'])

    def test_old_rules_block_a_new_setup_but_not_the_installed_tunnel(self):
        row = sample(legacy=True, legacy_blocks=3)
        self.assertTrue(inventory._classify(row, 3210, None)['conflict'])
        data = inventory._classify(row, 3210, None, managed=True)
        self.assertFalse(data['conflict'])
        self.assertEqual((data['port'], data['legacy_blocks']), (3210, 3))

    def test_unknown_inconsistent_and_conflicting_states_drop_paths_and_port(self):
        for change in (dict(tun_count=2), dict(tun_count=1, routed=False), dict(clients=2),
                       dict(uplink=False), dict(ambiguous=True), dict(guard=True), dict(cage=True),
                       dict(legacy=True), dict(proxy=True), dict(clients=True), dict(core=False),
                       dict(v2rayn=False), dict(core_path=r'C:\Cage\mihomo.exe'),
                       dict(core_path=r'..\xray.exe'), dict(core_path=r'\\network\core\xray.exe'),
                       dict(core_path=r'C:\test\other.exe'), dict(parent_path=None)):
            row = inventory._classify(sample(**change), 3210, None)
            self.assertTrue(row['conflict'])
            for key in ('core_path', 'parent_path', 'port'):
                self.assertIsNone(row[key])
        for incomplete in [None, {}, sample(legacy=0), sample(tun_count=-1), sample(clients='1')]:
            self.assertFalse(inventory._classify(incomplete, None, None)['known'])

    def test_routes_are_separate_from_proof_of_internet_access(self):
        row = inventory._classify(sample(tun_count=1, routed=True, ipv6=True,
                                         pressure=True, monitor=True), 3210, None)
        self.assertTrue(row['routed'])
        self.assertFalse(row['ipv6_routed'])
        self.assertTrue(row['pressure'])
        self.assertTrue(row['monitor'])
        self.assertFalse(row['conflict'])

    def test_unreadable_or_changed_state_never_approves_setup(self):
        with patch.object(inventory.sys, 'platform', 'win32'), \
                patch.object(inventory.taipei_time, '_observe', side_effect=PermissionError), \
                patch.object(inventory.machine_setup, 'local_port', return_value=None) as port, \
                patch.object(inventory, '_collect', side_effect=PermissionError) as collect:
            for item in (False, '3210', 0, 65536, inventory.haven_guard.DEFAULT_PORT):
                self.assertFalse(inventory.inspect_machine(item)['known'])
            collect.assert_not_called()
            self.assertFalse(inventory.inspect_machine(3210)['known'])
            collect.side_effect = None
            collect.return_value = sample()
            port.side_effect = [None, 3210]
            self.assertFalse(inventory.inspect_machine(3210)['known'])

    def test_partial_access_preserves_rows_but_denies_takeover(self):
        record = sample(incomplete=True, tun_count=1, routed=True, dns_guard=None,
                        client_version='7.5.2', mtu=1400, core_name='xray',
                        total_mib=16384, free_mib=4096, guard_state='Disabled',
                        monitor_state='Running', network_state='Missing')
        with patch.object(inventory.sys, 'platform', 'win32'), \
                patch.object(inventory.machine_setup, 'local_port', return_value=None), \
                patch.object(inventory.taipei_time, '_observe',
                             return_value=inventory.taipei_time._State(True, True, False)), \
                patch.object(inventory, '_collect', return_value=record):
            result = inventory.inspect_machine(3210)
        self.assertFalse(result['known'])
        self.assertTrue(result['conflict'])
        self.assertTrue(result['zone'])
        self.assertIsNone(result['port'])
        self.assertIsNone(result['core_path'])
        sections = inventory.rows(result)
        self.assertEqual(set(sections), {'network', 'safety', 'resources'})
        text = dict(sections['network'])
        self.assertIn('7.5.2', text['v2rayN'])
        self.assertIn('Xray', text['代理内核'])
        self.assertIn('1400', text['隧道 MTU'])
        text = dict(sections['safety'])
        self.assertEqual(text['专用账户任务'], '已禁用')
        self.assertEqual(text['开机监测任务'], '运行中')
        self.assertEqual(text['旧版 DNS 阻断'], '未能读取')
        self.assertEqual(text['自动时区'], '已关闭')
        self.assertIn('4096', dict(sections['resources'])['物理内存'])

    def test_rows_never_forward_untrusted_strings_paths_or_selected_ports(self):
        row = inventory._classify(sample(), 3210, None)
        row.update(client_version='UNTRUSTED', core_version='UNTRUSTED', driver='UNTRUSTED',
                   core_name='UNTRUSTED', guard_state='UNTRUSTED', dns_rules='UNTRUSTED',
                   mtu='UNTRUSTED', client_mib='UNTRUSTED', tun_count=1, dns_guard=True)
        text = str(inventory.rows(row))
        for detail in ('3210', 'UNTRUSTED', 'xray.exe', 'v2rayN.exe'):
            self.assertNotIn(detail, text)
        self.assertIn('效果未验证', text)
        self.assertNotIn('未见运行', str(inventory.rows(inventory._EMPTY)))
        self.assertTrue(inventory._classify(sample(network_state='Running'), None, None)['conflict'])

    def test_collector_does_not_match_its_own_parallel_process(self):
        for name in ('LocalProxyNetwork', 'Watch-WindowsTunnelGuard',
                     'Manage-WindowsKillSwitch', 'Manage-WindowsLanDnsGuard'):
            self.assertNotIn(name, inventory._QUERY)
        self.assertIn('GetOwnerSid', inventory._QUERY)
        self.assertIn('TicksPerMillisecond', inventory._QUERY)
        self.assertIn('ProcessId<>$PID', inventory._QUERY)

    def test_passive_desktop_session_handles_abort_and_never_exposes_rows(self):
        updates = []
        stop = Event()

        def worker(box, _stop):
            # Inject already-captured rows, skipping any OS access.
            for i in range(4):
                row = inventory.diag.Reading('ready', ('hidden-id',), i, 0, 3)
                inventory.queue.Queue.put(box, (100 + 4*i, row))
            inventory.queue.Queue.put(box, (116, None))

        with patch.object(inventory.sys, 'platform', 'win32'), \
                patch.object(inventory.diag.obs, '_local', worker), \
                patch.object(inventory.time, 'monotonic', return_value=100), \
                patch.object(inventory.subprocess, 'Popen') as launch:
            inventory.observe(stop, updates.append)
            launch.assert_not_called()
        self.assertTrue(stop.is_set())
        self.assertIn('采样中止', updates[-1])
        self.assertIn('疑似假在线 1 段', updates[-1])
        self.assertNotIn('hidden-id', ''.join(updates))
        inventory.observe(stop, updates.append)
        self.assertIn('取消', updates[-1])

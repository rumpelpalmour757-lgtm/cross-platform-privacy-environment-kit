import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import environment_report
import machine_inventory
import machine_network as ui
import machine_runtime as runtime
import machine_tunnel as tunnel
import net_probe


class MachineNetworkTests(unittest.TestCase):
    def test_no_duplicate_or_ambiguous_tunnel(self):
        profile = dict(port=3128, core=r'C:\app\xray.exe', parent=None)
        row = dict(known=True, conflict=False, tun_count=0, port=3128,
                   core_path=profile['core'], parent_path=None)
        self.assertTrue(runtime.eligible(row, profile))
        for diff in [dict(known=False), dict(conflict=True), dict(tun_count=1),
                     dict(core_path=None), dict(port=3129), dict(parent_path='other')]:
            self.assertFalse(runtime.eligible(dict(row, **diff), profile))

    def test_clean_mode_requires_no_existing_clients(self):
        row = dict(known=True, conflict=False, tun_count=0, core=False, clients=0, proxy=False)
        self.assertTrue(runtime.eligible(row, dict(port=None)))
        for key in ['core', 'clients', 'proxy']:
            self.assertFalse(runtime.eligible(dict(row, **{key: True}), dict(port=None)))

    def test_dns_dual_stack_and_no_direct_fallback(self):
        proxy = tunnel.upstream('127.0.0.1', 8080)
        cfg = tunnel.configuration(proxy, r'C:\test\xray.exe')
        tun = cfg['inbounds'][0]
        self.assertTrue(tun['auto_route'] and tun['strict_route'])
        self.assertEqual(tun['dns_mode'], 'hijack')
        self.assertEqual(len(tun['address']), 2)
        self.assertEqual(cfg['route']['final'], 'proxy')
        self.assertEqual(cfg['dns']['servers'][0]['detour'], 'proxy')
        # A line without IPv6 must still open sites that also have an IPv6 address.
        self.assertEqual(cfg['dns']['strategy'], 'ipv4_only')
        self.assertEqual(cfg['route']['rules'][0]['action'], 'hijack-dns')
        self.assertEqual(cfg['route']['rules'][1]['process_path'], [r'C:\test\xray.exe'])
        for rule in cfg['route']['rule_set']:
            self.assertEqual(rule['type'], 'local')
            self.assertIn(rule['path'], tunnel.FILES)
        self.assertTrue(cfg['log']['disabled'])

    def test_external_proxy_requires_valid_tls(self):
        for value in ['127.0.0.1', '10.0.0.1', 'example.org', '']:
            with self.assertRaises(ValueError):
                tunnel.upstream(value, 443, 'proxy.example')
        for name in ['', 'a@b', 'https://proxy.example', 'a\nb.example']:
            with self.assertRaises(ValueError):
                tunnel.upstream('1.1.1.1', 443, name)
        server = tunnel.upstream('1.1.1.1', 443, 'proxy.example')
        self.assertTrue(server['tls']['enabled'])
        self.assertNotIn('insecure', server['tls'])

    def test_unknown_inventory_does_not_display_private_data(self):
        data = dict(machine_inventory._EMPTY, core_path='private path', port=39817)
        for known in [False, True]:
            text = ui.describe(dict(data, known=known))
            self.assertNotIn('private path', text)
            self.assertNotIn('39817', text)
        self.assertFalse(ui.launch('--network-start'))

    def test_desktop_cancel_closes_its_child(self):
        child = MagicMock()
        child.poll.return_value = None
        child.communicate.side_effect = subprocess.TimeoutExpired('x', 1)
        stop = iter([False, False, True])
        with patch('subprocess.Popen') as start:
            start.return_value.__enter__.return_value = child
            self.assertIsNone(environment_report._run_cancellable(['test'], lambda: next(stop), timeout=20))
        child.kill.assert_called_once()
        child.wait.assert_called_once()


class SettlingTests(unittest.TestCase):
    def test_first_failures_right_after_start_do_not_undo_a_good_tunnel(self):
        clock = [0]
        with patch.object(ui.time, 'monotonic', lambda: clock[0]), \
                patch.object(ui.time, 'sleep', lambda n: clock.__setitem__(0, clock[0] + n)):
            read = MagicMock(side_effect=[OSError(), ui.http.client.RemoteDisconnected(), '8.8.8.8'])
            self.assertEqual(ui._settled(read), '8.8.8.8')
            with self.assertRaises(OSError):
                ui._settled(MagicMock(side_effect=OSError))
            self.assertGreaterEqual(clock[0], 30)
            wrong = MagicMock(side_effect=ValueError)  # An answer that is wrong is final.
            with self.assertRaises(ValueError):
                ui._settled(wrong)
            wrong.assert_called_once_with()


class WorkerLockTests(unittest.TestCase):
    def test_lock_lies_beyond_the_largest_read(self):
        self.assertGreater(runtime.LOCK_AT, runtime.LARGEST + 1)

    @unittest.skipUnless(os.name == 'nt', 'Windows byte range locks')
    def test_the_profile_can_be_verified_while_this_worker_holds_its_lock(self):
        # With the lock at byte 65537 the worker refused its own profile and the tunnel never started.
        import msvcrt
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder).resolve() / 'profile.bin'
            path.write_bytes(b'sealed')
            with path.open('r+b') as stream, patch.object(runtime, 'check_ancestors'), \
                    patch.object(runtime, 'checked_stat', os.stat):
                stream.seek(runtime.LOCK_AT)
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                self.assertEqual(runtime._read(path, runtime.LARGEST), b'sealed')
                with path.open('r+b') as second, self.assertRaises(OSError):
                    second.seek(runtime.LOCK_AT)
                    msvcrt.locking(second.fileno(), msvcrt.LK_NBLCK, 1)
                stream.seek(65537)
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                with self.assertRaises(OSError):
                    runtime._read(path, runtime.LARGEST)


class TunnelWorkerTests(unittest.TestCase):
    """The installed tunnel, with a fake clock, a fake core and a fake inventory."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        self.stop = self.home / 'stop'
        self.now = 0.0
        self.starts = []
        self.notices = []
        self.ready = dict(known=True, conflict=False, tun_count=0, cage=False, legacy=False,
                          port=3210, core_path='core', parent_path='parent', clients=1, core=True, proxy=False)
        profile = dict(port=3210, core='core', parent='parent', proxy={})
        for target, name, value in [
                (runtime, 'home', lambda: self.home), (runtime, '_verify_files', lambda *_: None),
                (runtime, 'receipt', lambda _: dict(tunnel=True, owner='me')),
                (runtime.windows_haven, 'current_sid', lambda: 'me'),
                (runtime, '_read', lambda *_: b''), (runtime, '_protect', lambda *_: json.dumps(profile)),
                (runtime.time, 'monotonic', lambda: self.now), (runtime.time, 'sleep', self.sleep),
                (runtime, '_run_core', self.core), (runtime, 'old_rules_notice', self.notices.append),
                (runtime, 'waiting_notice', self.notices.append)]:
            mock = patch.object(target, name, value)
            mock.start()
            self.addCleanup(mock.stop)

    def sleep(self, seconds):
        self.now += seconds
        if self.now > self.until:
            self.stop.touch()

    def core(self, *_):
        self.starts.append(self.now)
        self.now += self.lifetime

    def run_worker(self, inventory, until=300, lifetime=20):
        self.until, self.lifetime = until, lifetime
        with patch.object(runtime.machine_inventory, 'inspect_machine',
                          lambda *_, **__: {**self.ready, **inventory(self.now)}):
            return runtime._start_worker(None)

    def test_core_that_ends_by_itself_is_started_again_with_growing_pauses(self):
        self.assertEqual(self.run_worker(lambda _: {}, until=3600, lifetime=0), 0)
        gaps = [b - a for a, b in zip(self.starts, self.starts[1:])]
        self.assertEqual(gaps[:6], [2, 5, 15, 30, 60, 60])
        self.assertLess(len(self.starts), 70)

    def test_long_run_resets_the_pause(self):
        self.run_worker(lambda _: {}, until=5000, lifetime=1000)
        self.assertEqual({b - a for a, b in zip(self.starts, self.starts[1:])}, {1001})

    def test_client_opened_an_hour_after_logon_still_gets_the_tunnel(self):
        closed = dict(port=None, clients=0, core=False)
        self.assertEqual(self.run_worker(lambda now: closed if now < 3600 else {}, until=3700), 0)
        self.assertTrue(3600 <= self.starts[0] <= 3661)

    def test_old_rules_do_not_stop_the_installed_tunnel_and_are_explained_once(self):
        # Before the fix the worker quit here without a word, and the old rules kept blocking.
        self.run_worker(lambda _: dict(legacy=True, legacy_blocks=3))
        self.assertTrue(self.starts)
        self.assertEqual(self.notices, [self.stop])

    def test_another_tunnel_or_cage_is_never_joined_and_is_explained_once(self):
        for other in (dict(tun_count=1), dict(cage=True, conflict=True)):
            with self.subTest(other=other):
                self.now, self.starts[:], self.notices[:] = 0.0, [], []
                self.stop.unlink(missing_ok=True)
                self.assertEqual(self.run_worker(lambda _: other, until=3600), 0)
                self.assertEqual(self.starts, [])
                self.assertEqual(self.notices, [other.get('cage', False)])

    def test_slowly_vanishing_adapter_only_delays_the_next_start(self):
        # It used to end the whole worker at the third look, after 12 seconds.
        for gone in (28, 33, 36, 400, 4000):
            with self.subTest(gone=gone):
                self.now, self.starts[:] = 0.0, []
                self.stop.unlink(missing_ok=True)
                self.assertEqual(self.run_worker(lambda now: dict(tun_count=int(20 < now < gone)), until=gone + 90), 0)
                self.assertFalse([t for t in self.starts if 20 < t < gone])
                self.assertTrue([t for t in self.starts if gone <= t <= gone + 65])

    def test_failed_start_is_retried(self):
        broken = MagicMock(side_effect=[OSError, subprocess.CalledProcessError(1, 'x'), None])
        with patch.object(runtime, '_run_core', lambda *_: broken() or self.core()):
            broken.side_effect = [OSError, subprocess.CalledProcessError(1, 'x')] + [None] * 99
            self.assertEqual(self.run_worker(lambda _: {}), 0)
        self.assertTrue(self.starts)


class OldRulesNoticeTests(unittest.TestCase):
    def notice(self, online, answer, fails=False, blocks=3, stopped=False):
        boxes, commands = [], []

        def box(text, _):
            boxes.append(text)
            if stopped:
                (Path(folder) / 'stop').touch()
            return answer

        def ps(script):
            commands.append(script)
            if fails:
                raise subprocess.CalledProcessError(1, 'x')
        left = list(blocks) if isinstance(blocks, list) else None

        def read(**_):
            count = left.pop(0) if left else blocks
            if isinstance(count, (type, Exception)):
                raise count
            return dict(legacy_blocks=count)
        with (tempfile.TemporaryDirectory() as folder, patch.object(runtime, '_box', box),
              patch.object(runtime, 'ps', ps), patch.object(runtime.time, 'sleep'),
              patch.object(runtime, '_pause', lambda *_: None),
              patch.object(runtime.machine_inventory, 'inspect_machine', read),
              patch.object(runtime.net_probe, 'probe', MagicMock(side_effect=online))):
            runtime.old_rules_notice(Path(folder) / 'stop')
        return boxes, commands

    def test_working_network_is_left_alone(self):
        self.assertEqual(self.notice(['connect', 'ok'], 6), ([], []))

    def test_only_a_yes_lifts_the_rules(self):
        boxes, commands = self.notice(['dns'] * 3, 7)
        self.assertEqual((len(boxes), commands), (1, []))
        boxes, commands = self.notice(['dns'] * 4 + ['ok'], 6)
        self.assertEqual(commands, [runtime.v2rayn_recovery.UNLOCK])
        self.assertIn('可以上网了', boxes[-1])

    def test_rules_that_cannot_be_read_are_never_lifted(self):
        for blocks in (None, OSError, subprocess.TimeoutExpired('x', 1)):
            with self.subTest(blocks=blocks):
                boxes, commands = self.notice(['dns'] * 4, 6, blocks=blocks)
                self.assertEqual(commands, [])
                self.assertIn('没有做任何改动', boxes[-1])
        # One failed reading is asked again before the answer is thrown away.
        self.assertEqual(self.notice(['dns'] * 4 + ['ok'], 6, blocks=[None, 3])[1], [runtime.v2rayn_recovery.UNLOCK])

    def test_a_stop_at_any_moment_keeps_the_old_rules(self):
        # Between the yes and the command the rules are read up to three times and the line is tested.
        for moment in ('box', 'read', 'pause', 'probe'):
            for reads in ([3], [None, 3], [None, None, 3]):
                if moment == 'pause' and len(reads) == 1:
                    continue
                with self.subTest(moment=moment, reads=reads), tempfile.TemporaryDirectory() as folder:
                    stop, left, probes = Path(folder) / 'stop', list(reads), []

                    def at(now, value=None):
                        if now == moment and (now != 'probe' or len(probes) == 4):
                            stop.touch()
                        return value

                    def read(**_):
                        return at('read', dict(legacy_blocks=left.pop(0)))

                    def probe():
                        probes.append(1)
                        return at('probe', 'dns')
                    with (patch.object(runtime, '_box', lambda *_: at('box', 6)), patch.object(runtime, 'ps') as command,
                          patch.object(runtime, '_pause', lambda _, seconds: at('pause') if seconds == 5 else None),
                          patch.object(runtime.machine_inventory, 'inspect_machine', read),
                          patch.object(runtime.net_probe, 'probe', probe)):
                        runtime.old_rules_notice(stop)
                    self.assertTrue(stop.exists())
                    command.assert_not_called()

    def test_old_rules_are_named_as_a_possible_cause_only(self):
        question = self.notice(['dns'] * 3, 7)[0][0]
        self.assertIn('可能是它拦住的', question)
        self.assertIn('局域网 DNS 防护会一起停用', question)  # The command switches off both old groups.

    def test_an_answer_to_an_outdated_question_changes_nothing(self):
        self.assertEqual(self.notice(['dns'] * 3, 6, stopped=True)[1], [])
        for changed in (dict(online=['dns'] * 3 + ['ok']), dict(online=['dns'] * 3, blocks=0)):
            boxes, commands = self.notice(answer=6, **changed)
            self.assertEqual(commands, [])
            self.assertIn('没有做任何改动', boxes[-1])

    def test_failure_gives_the_manual_way(self):
        boxes, _ = self.notice(['dns'] * 4, 6, fails=True)
        self.assertIn(runtime.v2rayn_recovery.UNLOCK, boxes[-1])


class ProbeTests(unittest.TestCase):
    def probe(self, names, connect):
        with (patch.object(net_probe.socket, 'getaddrinfo', side_effect=names),
              patch.object(net_probe, '_connect', side_effect=connect)):
            return net_probe.probe(timeout=1)

    def test_second_page_saves_a_single_failure(self):
        row = [(0, 0, 0, '', ('192.0.2.1', 443))]
        self.assertEqual(self.probe([row, row], [OSError, True]), 'ok')
        self.assertEqual(self.probe([OSError, row], [True]), 'ok')
        self.assertEqual(self.probe([row, row], OSError), 'connect')
        self.assertEqual(self.probe(OSError, OSError), 'dns')

"""The fire drill, with a stand-in for Windows. The real filters are tested in tools/ci/drill_live.py."""
from contextlib import contextmanager
import itertools
from pathlib import Path
import socket
import struct
import tempfile
from threading import Event
import time
import unittest
from unittest.mock import Mock, patch

import leak_drill as drill
import leak_guard
import network_recovery as nr

SHUT = {'page': 'blocked', 'direct': 'blocked', 'lookup': 'blocked', 'udp': 'blocked', 'ipv6': 'none'}


class JudgeTests(unittest.TestCase):
    def test_a_packet_that_left_counts_even_without_an_answer(self):
        for answer in ('out', 'blocked', 'silent', 'none'):
            self.assertEqual(drill.decide(answer, True, True), 'out')
            self.assertEqual(drill.decide(answer, True, False), 'out')
        self.assertEqual(drill.decide('out', False, True), 'out')
        self.assertEqual(drill.decide('silent', False, True), 'blocked')
        self.assertEqual(drill.decide('silent', False, False), 'silent')  # A dead counter proves nothing.

    def test_only_a_proven_drill_is_called_good(self):
        self.assertEqual(drill.verdict(SHUT), ('held', None))
        self.assertEqual(drill.verdict({**SHUT, 'ipv6': 'blocked'}), ('held', None))
        for name in ('direct', 'lookup', 'udp', 'ipv6'):
            self.assertEqual(drill.verdict({**SHUT, name: 'out'}), ('leaked', None))
            self.assertEqual(drill.verdict({**SHUT, name: 'out', 'page': 'out'}), ('leaked', None))
            self.assertEqual(drill.verdict({**SHUT, name: 'silent'}), ('unclear', 'proof'))
        self.assertEqual(drill.verdict({**SHUT, 'page': 'out'}), ('unclear', 'online'))
        self.assertEqual(drill.verdict({**SHUT, 'direct': 'none'}), ('unclear', 'proof'))
        for values in itertools.product(('blocked', 'silent', 'none', 'out'), repeat=5):
            seen = dict(zip(drill.ITEMS, values))
            if drill.verdict(seen)[0] == 'held':
                self.assertNotIn('out', values)
                self.assertNotIn('silent', values)

    def test_the_worst_adapter_decides(self):
        self.assertEqual(drill._worst([SHUT, {**SHUT, 'udp': 'out', 'ipv6': 'blocked'}]),
                         {**SHUT, 'udp': 'out', 'ipv6': 'blocked'})

    def packet(self, source='192.168.1.5', server=drill.STUN, port=5000, options=0):
        head = bytes([0x40 | 5 + options]) + bytes(11) + socket.inet_aton(source) + socket.inet_aton(server[0])
        return head + bytes(options * 4) + struct.pack('!HH', port, server[1]) + b'secret'

    def test_the_counter_knows_our_own_packets_and_keeps_no_content(self):
        counter = drill.Counter.__new__(drill.Counter)
        counter.ports, counter.address = [], socket.inet_aton('192.168.1.5')
        counter.note(self.packet())
        counter.note(self.packet(port=5001, options=2))
        counter.note(self.packet(source='192.168.1.9', port=5002))  # Somebody else.
        for broken in (b'', b'\x45', self.packet()[:21], bytes(40)):
            counter.note(broken)
        self.assertEqual([counter.seen(p, drill.STUN) for p in (5000, 5001, 5002, None)], [True, True, False, False])
        self.assertFalse(counter.seen(5000, drill.LOOKUP))
        self.assertNotIn('secret', repr(counter.ports))

    def test_what_windows_answers(self):
        for code, want in ((10013, 'blocked'), (10051, 'none'), (10060, 'silent'), (10061, 'silent')):
            error = OSError(code, 'x')
            self.assertEqual(drill._try(Mock(connect=Mock(side_effect=error)), drill.DIRECT, None), want)
            self.assertEqual(drill._try(Mock(sendto=Mock(side_effect=error)), drill.STUN, b'x'), want)
        self.assertEqual(drill._try(Mock(), drill.DIRECT, None), 'out')


class CutTests(unittest.TestCase):
    """However it ends, the cut goes away."""

    def setUp(self):
        self.engine = Mock()
        self.engine.open = True
        self.engine.close.side_effect = lambda: setattr(self.engine, 'open', False)

        @contextmanager
        def transaction(_):
            yield
        self.added = []
        for target, name, value in ((leak_guard, '_Engine', lambda dynamic: self.assertTrue(dynamic) or self.engine),
                                    (leak_guard, '_transaction', transaction), (leak_guard, 'app_id', lambda p: p.encode()),
                                    (leak_guard, '_add', lambda *a: self.added.append(a))):
            mock = patch.object(target, name, value)
            mock.start()
            self.addCleanup(mock.stop)

    def test_it_ends_with_the_block_and_with_an_error(self):
        with drill.proxy_gone(['core']) as over:
            self.assertTrue(self.engine.open and not over.is_set())
        self.assertFalse(self.engine.open)
        self.engine.open = True
        with self.assertRaises(KeyboardInterrupt), drill.proxy_gone(['core']):
            raise KeyboardInterrupt
        self.assertFalse(self.engine.open)

    def test_it_ends_by_itself_when_something_hangs(self):
        with patch.object(drill, 'LIMIT', .05), drill.proxy_gone(['core']) as over:
            self.assertTrue(over.wait(5))
            time.sleep(.05)
            self.assertFalse(self.engine.open)

    def test_a_failure_while_adding_closes_it_too(self):
        with (patch.object(leak_guard, '_add', side_effect=OSError), self.assertRaises(OSError),
              drill.proxy_gone(['core'])):
            self.fail()
        self.assertFalse(self.engine.open)
        with self.assertRaises(ValueError), drill.proxy_gone([]):
            self.fail()

    def test_only_the_cores_are_refused_and_nothing_is_stored_or_allowed(self):
        with drill.proxy_gone(['a', 'b']):
            pass
        _, sublayer, _, plan, flags = self.added[0]
        self.assertEqual((sublayer, flags), (drill.SUBLAYER, 0))  # Not persistent.
        self.assertNotIn(sublayer, (leak_guard.SUBLAYER, leak_guard.GATE))
        self.assertEqual((len(plan), {permit for _, _, permit, _, _ in plan}), (4, {False}))
        for _, _, _, _, terms in plan:
            self.assertEqual(len(terms), len(leak_guard.PHYSICAL) + 1)  # Always names one program.


class RunTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name) / 'Recovery'
        self.home.mkdir()
        self.files = nr.Files(self.home)
        self.leak, self.now, self.online, self.seen = 'strict', ('ready', ('core',), False), True, dict(SHUT)
        self.cuts, self.late = [], False

        @contextmanager
        def gone(cores):
            self.cuts.append(cores)
            over = Event()
            if self.late:
                over.set()
            yield over
        for target, name, value in ((leak_guard, 'state', lambda: self.leak), (drill, 'reading', lambda: self.now),
                                    (drill.net_probe, 'probe', lambda: 'ok' if self.online else 'connect'),
                                    (drill, 'adapters', lambda: [(3, '192.168.1.5')]), (drill, 'proxy_gone', gone),
                                    (drill, 'attempts', lambda *_: self.attempt()), (drill.time, 'sleep', lambda _: None),
                                    (leak_guard, 'core_files', list), (nr, 'home', lambda: self.home)):
            mock = patch.object(target, name, value)
            mock.start()
            self.addCleanup(mock.stop)

    def attempt(self):
        if isinstance(self.seen, Exception):
            raise self.seen
        return self.seen

    def test_a_good_drill(self):
        row = drill.run()
        self.assertEqual((row['result'], row['why'], row['seen'], row['back'], len(self.cuts)), ('held', None, SHUT, 0, 1))
        self.assertIn('断网保护有效', drill.text(row))

    def test_nothing_is_cut_unless_the_drill_can_show_something(self):
        for change, why in ((dict(leak='off'), 'off'), (dict(leak='normal'), 'off'), (dict(leak='closed'), 'closed'),
                            (dict(now=('ready', ('core',), True)), 'cage'), (dict(now=('ready', ('core',), None)), 'cage'),
                            (dict(now=('tunnel', (), False)), 'proxy'), (dict(now=('ready', (), False)), 'proxy'),
                            (dict(online=False), 'offline')):
            with self.subTest(change=change):
                self.leak, self.now, self.online = 'strict', ('ready', ('core',), False), True
                vars(self).update(change)
                row = drill.run()
                self.assertEqual((row['result'], row['why'], self.cuts), ('refused', why, []))
                self.assertIn('网络没有断过', drill.text(row))
        self.leak, self.online = 'strict', True
        with patch.object(leak_guard, 'state', side_effect=OSError):
            self.assertEqual((drill.run()['why'], self.cuts), ('error', []))
        with patch.object(drill, 'adapters', lambda: []):
            self.now = ('ready', ('core',), False)
            self.assertEqual((drill.run()['why'], self.cuts), ('adapter', []))

    def test_a_leak_is_never_softened_and_a_doubt_is_never_good(self):
        self.seen['udp'] = 'out'
        self.assertEqual(drill.run()['result'], 'leaked')
        self.assertIn('没有拦住', drill.text(drill.run()))
        self.seen['udp'], self.late = 'blocked', True
        self.assertEqual((drill.run()['result'], drill.run()['why']), ('unclear', 'late'))
        self.late, self.seen = False, OSError('x')
        self.assertEqual((drill.run()['result'], drill.run()['why']), ('unclear', 'error'))
        self.seen = dict(SHUT)
        states = iter(['strict', 'off'])
        with patch.object(leak_guard, 'state', lambda: next(states)):
            self.assertEqual(drill.run()['why'], 'changed')

    def test_a_proxy_that_does_not_come_back_is_said(self):
        clock = itertools.count(0, 5)
        answers = iter(['ok'])
        with (patch.object(drill.net_probe, 'probe', lambda: next(answers, 'connect')),
              patch.object(drill.time, 'monotonic', lambda: next(clock))):
            row = drill.run()
        self.assertIsNone(row['back'])
        self.assertIn('代理还没有连回来', drill.text(row))

    def command(self, answer):
        import workbench_deploy
        with (patch.object(nr.sys, 'platform', 'win32'), patch('machine_runtime._box', return_value=answer) as box,
              patch.object(workbench_deploy, 'runtime_paths', lambda: ('py', 'exe'))):
            return nr.main('--protect-drill'), box

    def test_the_command_asks_first_stores_the_result_and_says_it(self):
        code, box = self.command(7)
        self.assertEqual((code, self.cuts, nr.drill()), (2, [], None))
        self.assertIn('断网大约 10 秒', box.call_args[0][0])
        self.assertTrue(box.call_args[0][1] & 0x100)  # No is the default.
        for change, want, result in (({}, 0, 'held'), (dict(seen={**SHUT, 'direct': 'out'}), 1, 'leaked'),
                                     (dict(leak='off'), 2, 'refused')):
            vars(self).update(change)
            code, box = self.command(6)
            self.assertEqual((code, nr.drill()['result'], box.call_count), (want, result, 2))

    def test_damaged_results_are_not_shown(self):
        good = dict(time=5, result='held', why=None, seen=SHUT, cut=9, back=3)
        self.files.write('drill.json', good)
        self.assertEqual(nr.drill(), good)
        for change in (dict(time='x'), dict(result='fine'), dict(result=[]), dict(why='10.0.0.1'), dict(why={}), dict(back='x'),
                       dict(seen=[]), dict(seen={'x': 'out'}), dict(seen={'udp': []}), dict(cut=None)):
            self.files.write('drill.json', {**good, **change})
            self.assertIsNone(nr.drill(), change)
        (self.home / 'drill.json').write_text('{')
        self.assertIsNone(nr.drill())

    def test_every_result_has_words(self):
        for result, why, back in itertools.product(drill.RESULTS, (None, *drill.WHYS), (None, 4)):
            words = drill.text(dict(result=result, why=why, seen=SHUT, cut=9, back=back))
            self.assertNotIn('None', words)


if __name__ == '__main__':
    unittest.main()

"""Recovery decisions on a fake clock. Everything here is simulated, no Windows and no network."""
import ast
from contextlib import nullcontext
import ctypes as C
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
from threading import Event
import unittest
from unittest.mock import Mock, patch

import config_snapshot
import leak_guard
import network_recovery as nr
import windows_haven as wfp
from tun_diagnostics import Reading

BOTH = frozenset({'ipv4', 'ipv6'})


class World:
    """A computer with v2rayN. Faults are switched on from outside, a reload may clear them."""

    def __init__(self, mode='recover', fixed_by=('reload',), rules=False):
        self.now = 0.0
        self.fault = None
        self.fixed_by, self.rules = fixed_by, rules
        self.sent = self.received = 0
        self.key = 1
        self.families = BOTH
        self.chatter, self.flow = 2000, 0
        self.reloads, self.flushes, self.probes = [], [], []
        self.false_cuts = 0
        self.answer = 'requested'
        self.blip = lambda: False
        self.journal, self.gaps = {}, []
        self.recovery = nr.Recovery(mode, probe=self.probe, guard=lambda: self.rules, flush=self.flush,
                                    reload=self.reload, wall=lambda: self.now,
                                    journal=lambda o: self.journal.__setitem__(o['start'], dict(o)),
                                    gap=lambda *gap: self.gaps.append(gap))

    def probe(self):
        self.probes.append(self.now)
        if self.fault in ('dns', 'guard'):
            return 'dns'
        return 'connect' if self.fault in ('stuck', 'line') or self.blip() else 'ok'

    def flush(self):
        self.flushes.append(self.now)
        if 'flush' in self.fixed_by:
            self.fault = None
        return True

    def reload(self, pid, own):
        self.reloads.append(self.now)
        if self.answer == 'requested':
            self.false_cuts += self.fault is None
            if 'reload' in self.fixed_by:
                self.fault = None
                self.families = BOTH
        return self.answer

    def tick(self, seconds=10):
        self.now += seconds
        self.sent += self.chatter
        self.received += self.flow
        families = self.families
        if self.fault in ('core', 'tunnel', 'route', 'proxy', 'uplink', 'client', 'multiple', 'unknown', 'cards'):
            row = Reading(self.fault)
            families = frozenset()
        else:
            row = Reading('ready', self.key, self.sent, self.received, 5 if self.fault == 'line' else 0)
        self.recovery.step(self.now, row, families, 42, False)

    def run(self, seconds, fault=...):
        if fault is not ...:
            self.fault = fault
        end = self.now + seconds
        while self.now < end:
            self.tick()
        return self

    @property
    def outages(self):
        return [self.journal[k] for k in sorted(self.journal)]


class RecoveryTests(unittest.TestCase):
    def assertOutage(self, world, **want):
        self.assertEqual(len(world.outages), 1, world.outages)
        self.assertEqual({k: world.outages[0][k] for k in want}, want)

    def test_every_lasting_local_fault_is_recovered_once(self):
        # On main none of stuck, proxy and a lost IPv4 route led to any action.
        for fault, cause in (('stuck', 'stuck'), ('dns', 'dns'), ('proxy', 'proxy'), ('core', 'core'),
                             ('tunnel', 'tunnel'), ('route', 'route')):
            with self.subTest(fault=fault):
                world = World().run(60).run(300, fault)
                self.assertEqual(len(world.reloads), 1)
                self.assertOutage(world, cause=cause, action='reload', result='recovered')
                self.assertLess(world.outages[0]['seconds'], 60)
                self.assertEqual(world.recovery.state, 'ok')

    def test_lost_ipv4_is_an_outage_but_ipv6_coming_and_going_is_not(self):
        world = World().run(60)
        world.families = frozenset({'ipv6'})
        world.run(120)
        self.assertOutage(world, cause='route', action='reload', result='recovered')
        world = World().run(60)
        for _ in range(50):
            world.families = frozenset({'ipv4'}) if world.families == BOTH else BOTH
            world.key += 1
            world.run(20)
        self.assertEqual((world.reloads, world.outages), ([], []))

    def test_one_failed_connection_test_changes_nothing(self):
        world = World().run(60)
        fails = iter([True, False] * 500)
        world.blip = lambda: next(fails)
        world.run(3000)
        self.assertEqual((world.reloads, world.outages), ([], []))

    def test_cleared_name_cache_is_enough_when_it_helps(self):
        world = World(fixed_by=('flush',)).run(60).run(200, 'dns')
        self.assertEqual(world.reloads, [])
        self.assertOutage(world, cause='dns', action='flush', result='recovered')

    def test_own_firewall_rules_are_only_suspected_and_neither_lifted_nor_answered_with_a_restart(self):
        world = World(rules=True).run(60).run(3600, 'guard')
        self.assertEqual(world.reloads, [])
        self.assertOutage(world, cause='dns', action='rules', result='ongoing')
        world.run(60, None)
        self.assertOutage(world, cause='dns', result='unclear')
        # With rules on, a stale name cache is still a stale name cache.
        world = World(rules=True, fixed_by=('flush',)).run(60).run(200, 'dns')
        self.assertOutage(world, cause='dns', action='flush', result='recovered')

    def test_network_coming_back_gets_a_fresh_count_and_time_to_settle(self):
        for hours, fault in ((72, 'stuck'), (72, 'proxy')):
            with self.subTest(fault=fault):
                world = World().run(60)
                for _ in range(hours):
                    world.run(3000, None).run(60, 'uplink').run(10, fault).run(60, None)
                self.assertEqual(world.reloads, [])
                self.assertEqual({(o['cause'], o['result']) for o in world.outages}, {('offline', 'self')})
                self.assertEqual(len(world.outages), hours)
        for cable in (lambda w: w.run(300, 'uplink'), lambda w: setattr(w, 'key', 2) or w.run(10)):
            for fault in ('stuck', 'core', 'tunnel', 'proxy', 'route'):
                with self.subTest(fault=fault):
                    world = World().run(60)
                    cable(world)
                    back = world.now
                    world.run(200, fault)  # It does not go away, so it is a fault of its own.
                    self.assertEqual(len(world.reloads), 1)
                    self.assertTrue(nr.SETTLE <= world.reloads[0] - back <= 90, world.reloads)
                    self.assertEqual((world.outages[-1]['cause'], world.outages[-1]['result']), (fault, 'recovered'))

    def test_the_first_good_readings_after_an_offline_time_do_not_shorten_the_wait(self):
        # The same network comes back and looks fine once or twice, then something local breaks.
        for good in (0, 1, 2, 3, 4):
            for fault in ('proxy', 'core', 'tunnel', 'route', 'stuck', 'dns'):
                for moved in (False, True):
                    with self.subTest(good=good, fault=fault, moved=moved):
                        world = World().run(60).run(120, 'uplink')
                        back = world.now + 10  # The first reading that is not offline.
                        world.key += moved
                        world.run(10 * good, None)
                        world.run(150, fault)
                        self.assertEqual(len(world.reloads), 1)
                        self.assertTrue(nr.SETTLE <= world.reloads[0] - back <= 90, world.reloads[0] - back)

    def test_failures_on_both_sides_of_missed_readings_are_not_added_up(self):
        for fault in ('core', 'proxy', 'stuck'):
            for missed in (10, 20, 30, 50, 60, 300):
                with self.subTest(fault=fault, missed=missed):
                    world = World().run(60).run(20, fault).run(missed, 'unknown').run(20, fault)
                    self.assertEqual(world.reloads, [])
                    self.assertEqual(world.outages, [])
                    world.run(120, fault)  # It is still there, so it counts on its own.
                    self.assertEqual(len(world.reloads), 1)
        # Also when nothing at all arrived, and while another outage is still on record.
        world = World().run(60).run(20, 'core')
        world.tick(30)
        self.assertEqual(world.reloads, [])
        world = World().run(60).run(120, 'uplink').run(60, None).run(20, 'core').run(10, 'unknown').run(10, 'core')
        self.assertEqual(world.reloads, [])

    def test_old_download_does_not_delay_help_for_a_dead_core(self):
        for fault in ('core', 'tunnel'):
            world = World().run(60)
            world.flow = 400_000
            world.run(30)
            world.flow = 0
            world.run(60, fault)
            self.assertEqual(len(world.reloads), 1, fault)

    def test_time_without_readings_is_listed_apart_and_never_bridged(self):
        world = World().run(60).run(20, 'core').run(50, 'unknown').run(10, 'core').run(30, None)
        self.assertEqual((world.reloads, world.outages, world.gaps), ([], [], []))
        world = World(fixed_by=()).run(60).run(90, 'core').run(1800, 'unknown')
        self.assertEqual(world.recovery.state, 'unknown')
        self.assertOutage(world, result='unknown', seconds=80)
        world.run(60, None)
        self.assertEqual(world.gaps, [(150, 1810)])
        self.assertEqual((world.recovery.state, len(world.outages)), ('ok', 1))

    def test_every_step_is_kept_with_what_is_known_about_it(self):
        world = World(fixed_by=()).run(60).run(340, 'stuck')
        world.key = 2  # The adapter is a new one: the click of the second attempt really did it.
        world.run(10)
        world.answer = 'hidden'
        world.run(700).run(60, None)
        steps = world.outages[0]['steps']
        self.assertEqual([s[1:] for s in steps], [['reload', None], ['reload', True], ['manual', False]])
        self.assertEqual(world.outages[0]['result'], 'unclear')
        world = World(fixed_by=()).run(60).run(200, 'core').run(60, None)  # Long after the click.
        self.assertEqual(world.outages[0]['steps'], [[20, 'reload', None]])
        self.assertEqual(world.outages[0]['result'], 'unclear')

    def test_connection_tests_stay_within_the_promise(self):
        world = World(mode='watch').run(60).run(3600, 'dns').run(600, None)
        self.assertGreaterEqual(min(b - a for a, b in zip(world.probes, world.probes[1:])), 60)
        self.assertOutage(world, cause='dns', result='self')
        world = World(fixed_by=()).run(60).run(86400, 'stuck')
        busy = [t for t in world.probes if t >= 60]
        self.assertLessEqual(len(busy), 1440 + 8 * len(world.reloads))

    def test_watch_mode_only_records(self):
        world = World(mode='watch').run(60).run(600, 'stuck').run(60, None)
        self.assertEqual((world.reloads, world.flushes), ([], []))
        self.assertOutage(world, cause='stuck', action='none', result='self')

    def test_a_dead_line_gets_time_and_working_traffic_is_not_cut_early(self):
        for fault, flow in (('line', 0), ('stuck', 50_000), ('line', 50_000)):
            with self.subTest(fault=fault, flow=flow):
                world = World().run(60)
                world.flow = flow
                world.run(170, fault)
                self.assertEqual(world.reloads, [])
                world.run(60, None)
                self.assertOutage(world, cause=fault, action='none', result='self')

    def test_failing_attempts_back_off_up_to_an_hour(self):
        world = World(fixed_by=()).run(60).run(86400, 'stuck')
        gaps = [round(b - a) for a, b in zip(world.reloads, world.reloads[1:])]
        self.assertEqual(gaps[:5], [300, 600, 1200, 2400, 3600])
        self.assertLessEqual(len(world.reloads), 30)
        self.assertEqual(len(world.outages), 1)

    def test_quick_repeat_does_not_restart_again_and_calm_forgets(self):
        world = World().run(60).run(100, 'stuck').run(60, 'stuck')
        self.assertEqual(len(world.reloads), 1)
        world.run(3000, None).run(100, 'stuck')
        self.assertEqual(len(world.reloads), 2)
        self.assertEqual(world.recovery.tries, 1)

    def test_no_time_limit(self):
        # The older option ends after two hours or two attempts.
        world = World().run(60)
        for _ in range(40):
            world.run(6 * 3600, None).run(200, 'stuck')
        self.assertEqual(len(world.reloads), 40)
        self.assertTrue(all(o['result'] == 'recovered' for o in world.outages))

    def test_sleep_is_not_an_outage(self):
        world = World().run(600)
        for _ in range(20):
            world.tick(8 * 3600)
            world.run(10, 'uplink').run(600, None)
        self.assertEqual((world.reloads, world.outages), ([], []))
        # A short blip on each side of a night asleep is not one long fault.
        world.run(10, 'stuck').tick(8 * 3600)
        world.run(10).run(60, None)
        self.assertEqual((world.reloads, world.outages), ([], []))

    def test_wifi_off_is_named_and_left_alone(self):
        world = World().run(60).run(1800, 'uplink').run(60, None)
        self.assertEqual(world.reloads, [])
        self.assertOutage(world, cause='offline', result='self')

    def test_an_unclear_adapter_table_pauses_nothing_and_says_what_it_is(self):
        world = World().run(60).run(20, 'cards')
        self.assertEqual((world.recovery.state, world.recovery.armed), ('ok', True))
        world.run(120, 'core')  # One or two bad tables must not cost the help.
        self.assertEqual(len(world.reloads), 1)
        world = World().run(60).run(600, 'cards')
        self.assertEqual((world.recovery.state, world.reloads, world.outages), ('cards', [], []))
        world.chatter = 0  # Unique again, and nobody is using the network.
        world.run(70, None)
        self.assertEqual(world.recovery.state, 'ok')
        world = World().run(40, 'cards')  # From the very first reading on.
        self.assertEqual(world.recovery.state, 'cards')
        world = World().run(60).run(20, 'core').run(10, 'cards').run(10, 'core')
        self.assertEqual(world.reloads, [])

    def test_another_tunnel_is_looked_at_twice_and_then_left_alone(self):
        world = World().run(60).run(10, 'multiple')
        self.assertEqual((world.recovery.state, world.recovery.armed), ('ok', True))
        world.run(120, 'core')
        self.assertEqual(len(world.reloads), 1)
        world = World().run(60).run(20, 'multiple')
        self.assertEqual((world.recovery.state, world.recovery.armed), ('multiple', False))
        world.run(600)
        self.assertEqual((world.reloads, world.outages), ([], []))
        world.run(60, None)
        self.assertEqual((world.recovery.state, world.recovery.armed), ('ok', True))
        self.assertEqual(len({nr.STATES[k] for k in ('multiple', 'cards', 'settings', 'paused', 'unknown', 'off')}), 6)

    def test_switched_off_tunnel_is_respected(self):
        world = World()
        world.answer = 'toggle'
        world.run(60).run(7200, 'tunnel')
        self.assertEqual(len(world.reloads), 1)
        self.assertOutage(world, result='user')
        world.run(3600, 'client')
        self.assertEqual(world.recovery.state, 'paused')
        world.run(120, None)
        self.assertEqual(world.recovery.state, 'ok')

    def test_hidden_window_asks_for_a_hand(self):
        world = World()
        world.answer = 'hidden'
        world.run(60).run(600, 'stuck')
        self.assertOutage(world, action='manual', result='ongoing')

    def test_unreadable_state_is_not_a_fault(self):
        world = World().run(60).run(3600, 'unknown')
        self.assertEqual((world.reloads, world.outages), ([], []))

    def test_idle_computer_is_not_probed(self):
        world = World().run(120)
        world.chatter = 0
        count = len(world.probes)
        world.run(3600)
        self.assertEqual(len(world.probes), count)
        world.chatter = 2000
        world.run(3600)
        self.assertLessEqual(len(world.probes) - count, 61)

    def test_three_days_of_mixed_trouble_without_one_false_restart(self):
        self.assertEqual(replay(3, 7)['false'], 0)


def replay(days, seed):
    """Random faults, single lost tests, network changes, sleeps and idle hours."""
    pick = random.Random(seed)
    world = World()
    world.blip = lambda: pick.random() < .02
    injected = 0
    world.run(60)
    while world.now < days * 86400:
        world.chatter = pick.choice((0, 2000, 2000))
        world.flow = pick.choice((0, 500, 400_000))
        world.run(pick.randrange(600, 10800), None)
        event = pick.randrange(6)
        if event == 0:
            world.tick(pick.randrange(600, 30000))
        elif event == 1:
            world.key += 1
        elif event == 2:
            for _ in range(8):
                world.families = frozenset({'ipv4'}) if world.families == BOTH else BOTH
                world.key += 1
                world.tick()
            world.families = BOTH
        elif event == 3:
            world.run(10, pick.choice(('stuck', 'dns', 'tunnel')))
        else:
            injected += 1
            world.chatter, world.flow = 2000, 0
            world.run(400, pick.choice(('stuck', 'dns', 'core', 'tunnel', 'route', 'proxy')))
    world.run(600, None)
    return dict(injected=injected, outages=len(world.outages), reloads=len(world.reloads), false=world.false_cuts,
                recovered=sum(o['result'] == 'recovered' for o in world.outages),
                worst=max(o['seconds'] for o in world.outages), steps=int(world.now / 10))


class FilesTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.files = nr.Files(Path(folder.name))

    def test_status_says_off_stopped_or_the_current_state(self):
        off = dict(mode='off', protect='off', state='off', cause=None, seen=None, leak='off', checks={}, hold=None)
        self.assertEqual(nr.status(self.files), off)
        self.files.write('settings.json', {'mode': 'recover'})
        self.assertEqual(nr.status(self.files)['state'], 'stopped')
        with patch.object(nr.time, 'time', lambda: 1000):
            self.files.write('state.json', dict(state='down', cause='dns', time=990, checks={'ipv6': True, 'x': 1}))
            self.assertEqual(nr.status(self.files),
                             {**off, 'mode': 'recover', 'state': 'down', 'cause': 'dns', 'checks': {'ipv6': True}})
        with patch.object(nr.time, 'time', lambda: 2000):
            self.assertEqual(nr.status(self.files)['state'], 'stopped')

    def test_history_is_bounded_updates_in_place_and_holds_plain_fields(self):
        for i in range(250):
            row = dict(start=i, cause='dns', action='none', seconds=1, result='ongoing')
            self.files.journal(row)
            self.files.journal({**row, 'action': 'reload', 'seconds': 30, 'result': 'recovered'})
        rows = nr.history(self.files)
        self.assertEqual((len(rows), rows[0]['start'], rows[0]['result']), (200, 249, 'recovered'))
        self.assertEqual(set(rows[0]), {'start', 'cause', 'action', 'seconds', 'result', 'steps'})

    def test_one_damaged_entry_neither_stops_the_start_nor_hides_the_others(self):
        good = dict(start=5, cause='dns', action='none', seconds=1, result='ongoing')
        bad = ({}, 3, None, {**good, 'start': 'x'}, {**good, 'cause': '10.0.0.1'})
        self.files.write('history.json', [*bad, {**good, 'steps': [['a']], 'more': 'C:\\Users'}, *bad])
        self.files.write('settings.json', {'mode': 'watch'})
        stop = Event()
        stop.set()
        with patch.object(nr, 'Thread'):
            self.assertEqual(nr.run(self.files, stop), 0)
        self.assertEqual(nr.history(self.files), [{**good, 'result': 'unknown', 'steps': []}])
        self.assertNotIn(b'Users', (self.files.folder / 'history.json').read_bytes())

    def test_any_damaged_field_is_skipped_marked_and_never_stops_the_start(self):
        good = dict(start=5, cause='dns', action='none', seconds=1, result='self', steps=[[0, 'reload', None]])
        for name in good:
            for value in ([], {}, [[]], [[0, [], None]], [[0, 'reload', []]], None, 1.5, True, 'x'):
                if (name, value) == ('steps', []):
                    continue  # Nothing wrong with it.
                with self.subTest(name=name, value=value):
                    self.files.write('history.json', [good, {**good, 'start': 6, name: value}, {**good, 'start': 7}])
                    self.files.write('settings.json', {'mode': 'watch'})
                    stop = Event()
                    stop.set()
                    with patch.object(nr, 'Thread'):
                        self.assertEqual(nr.run(self.files, stop), 0)
                    rows = nr.history(self.files)
                    self.assertEqual([r for r in rows if r['start'] != 6], [{**good, 'start': 7}, good])
                    self.assertEqual(nr.damaged(self.files), 1)
                    self.files.journal({**good, 'start': 8})  # Stored without the damaged one, but marked.
                    self.assertEqual((nr.damaged(self.files), nr.history(self.files)[0]['start']), (1, 8))
        for name in ('state', 'cause', 'hold', 'checks', 'seen', 'time'):
            self.files.write('state.json', {'state': 'ok', 'cause': None, 'time': int(nr.time.time()), name: [{}]})
            nr.status(self.files)

    def test_the_longest_possible_history_is_kept_and_read(self):
        steps = [[172000 + i, 'manual', False] for i in range(50)]
        row = dict(cause='stuck', action='manual', seconds=172800, result='ongoing', steps=steps)
        for i in range(230):
            self.files.journal({**row, 'start': 1700000000 + i * 180000})
        rows = nr.history(self.files)
        self.assertEqual((len(rows), rows[0]['start'], rows[0]['steps']), (200, 1700000000 + 229 * 180000, steps))
        with patch.object(nr, 'LIMIT', 20000):  # Too large after all: the oldest go, never all of them.
            self.files.journal({**row, 'start': 1800000000})
        self.assertLess((self.files.folder / 'history.json').stat().st_size, 20001)
        self.assertEqual(nr.history(self.files)[0]['start'], 1800000000)
        self.assertGreater(len(nr.history(self.files)), 5)

    def test_entries_wait_while_the_file_is_held_by_another_program(self):
        row = dict(start=1, cause='dns', action='none', seconds=1, result='self', steps=[])
        self.files.journal(row)
        with patch.object(Path, 'read_bytes', side_effect=PermissionError):
            self.files.journal({**row, 'start': 2})
        with patch.object(nr.os, 'replace', side_effect=PermissionError):
            self.files.journal({**row, 'start': 3, 'result': 'ongoing'})
            self.files.journal({**row, 'start': 3})
        self.files.flush()
        self.assertEqual([(r['start'], r['result']) for r in nr.history(self.files)], [(3, 'self'), (2, 'self'), (1, 'self')])

    def test_gaps_are_read_apart_from_outages(self):
        row = dict(start=5, cause='dns', action='none', seconds=1, result='ongoing')
        self.files.journal(row)
        self.files.journal({**row, 'cause': nr.GAP_ROW, 'seconds': 300, 'result': 'unknown'})
        self.files.journal({**row, 'start': 400})
        self.assertEqual([r['start'] for r in nr.history(self.files)], [400, 5])
        self.assertEqual(nr.gaps(self.files), [dict(start=5, seconds=300)])

    def test_a_silent_reader_is_shown_as_unknown_while_the_program_is_alive(self):
        self.files.write('settings.json', {'mode': 'watch'})
        clock, stop = Mock(t=1000.0), Event()
        clock.time = clock.monotonic = lambda: clock.t

        def get(_, timeout):
            clock.t += timeout
            if clock.t == 1005:
                return 1005, Reading('ready', 1, 100, 10, 0), BOTH, 1, False
            if clock.t == 1050:
                seen.append(nr.status(self.files))
            if clock.t >= 1305:
                stop.set()
            raise nr.queue.Empty
        seen = []
        with (patch.object(nr, 'Thread'), patch.object(nr, 'time', clock), patch.object(nr.Inbox, 'get', get),
              patch.object(nr.net_probe, 'probe', lambda: 'ok')):
            nr.run(self.files, stop)
            self.assertEqual(seen[0]['state'], 'ok')
            self.assertEqual(nr.status(self.files), dict(mode='watch', protect='off', state='unknown', cause=None,
                                                         seen=1005, leak='off', checks={}, hold=None))

    def test_damaged_files_read_as_empty(self):
        for name in ('history.json', 'state.json', 'adapters.json'):
            (self.files.folder / name).write_bytes(b'{[')
        self.assertEqual((nr.history(self.files), nr.status(self.files)['mode']), ([], 'off'))

    def test_damaged_settings_are_never_shown_as_switched_off(self):
        for text in ('{', '', '[]', '3', '{"mode":"broken"}', '{"mode":["watch"]}', '{"mode":null}',
                     '{"mode":"watch","protect":"broken"}', '{"protect":{}}'):
            with self.subTest(text=text):
                (self.files.folder / 'settings.json').write_text(text)
                now = nr.status(self.files)
                self.assertEqual((now['mode'], now['state']), (None, 'settings'))
                self.assertIn('读不出来', nr.STATES[now['state']])
                self.assertEqual((self.files.folder / 'settings.json').read_text(), text)
        with patch.object(Path, 'read_bytes', side_effect=PermissionError):
            self.assertEqual(nr.status(self.files)['state'], 'settings')

    def test_a_start_waits_for_settings_that_are_only_busy(self):
        told = []
        with (patch.object(nr.time, 'sleep'), patch('machine_runtime._box', lambda *_: told.append(1)),
              patch.object(nr, 'Inbox', side_effect=AssertionError('started'))):
            self.assertEqual(nr.run(self.files, Event()), 1)  # Never chosen: off, and nothing to say.
            read = Mock(side_effect=[None, None, dict(mode='watch', protect='strict')])
            self.assertEqual(nr._readable(self.files, lambda: False, read), dict(mode='watch', protect='strict'))
        self.assertEqual(told, [])

    def replay(self, samples, stop_at=None, mode='recover', probe=lambda: 'ok', rules=lambda: False):
        """The real loop on a fake clock. samples: (time, reason). Nothing arrives in between."""
        clock, stop, restarts, left = Mock(t=0.0), Event(), [], list(samples)
        clock.time = clock.monotonic = lambda: clock.t

        def get(_, timeout):
            if not left:
                stop.set()
                raise nr.queue.Empty
            if left[0][0] > clock.t + timeout:
                clock.t += timeout
                raise nr.queue.Empty
            at, why = left.pop(0)
            clock.t = at
            if at == stop_at:
                stop.set()
            return (at, Reading(why) if why != 'ready' else Reading('ready', 1, int(at) * 200, 0, 0), BOTH, 42, False, (), False)
        self.files.write('settings.json', {'mode': mode})
        with (patch.object(nr, 'Thread'), patch.object(nr, 'time', clock), patch.object(nr.Inbox, 'get', get),
              patch.object(nr, '_rules_on', rules), patch.object(nr.net_probe, 'probe', probe),
              patch.object(nr, '_reload', lambda *_: restarts.append(clock.t) or 'requested')):
            self.assertEqual(nr.run(self.files, stop), 0)
        return restarts

    def test_a_missing_reading_starts_the_count_again_and_a_slow_one_does_not(self):
        healthy = [(t, 'ready') for t in range(10, 61, 10)]
        for hole, restarts in ((10, [90]), (15, [95]), (19.5, [99.5]), (20, []), (20.5, []), (30, [])):
            with self.subTest(hole=hole):
                self.assertEqual(self.replay([*healthy, (70, 'core'), (80, 'core'), (80 + hole, 'core')]), restarts)
        # A computer on which every single reading takes 19 seconds still gets its help.
        slow = [(t, 'ready' if t < 100 else 'core') for t in range(19, 250, 19)]
        self.assertEqual(len(self.replay(slow)), 1)

    def test_nothing_is_restarted_together_with_or_after_a_stop(self):
        samples = [*[(t, 'ready') for t in range(10, 61, 10)], *[(t, 'core') for t in range(70, 121, 10)]]
        self.assertEqual(self.replay(samples), [90])
        for stop_at in (70, 80, 90):
            self.files.write('history.json', [])
            self.assertEqual(self.replay(samples, stop_at=stop_at), [])
            self.assertEqual(nr.history(self.files), [])  # Not even begun.
        # The stop arrives inside the last step: while the name cache is cleared, or during the
        # connection test or the look at the old rules, each of them right before the restart.
        mark, world = self.files.folder / 'stop', [(t, 'ready') for t in range(10, 200, 10)]
        for moment in (None, 'flush', 'probe', 'rules'):
            with self.subTest(moment=moment):
                mark.unlink(missing_ok=True)
                flushed = []

                def at(name, answer):
                    if name == 'flush':
                        flushed.append(1)
                    if name == moment and flushed:
                        mark.touch()
                    return answer
                with (patch.object(nr.v2rayn, '_powershell', lambda _: at('flush', 'cleared')),
                      patch.object(nr.Recovery, '_judge', lambda _, now, *__: 'ok' if now < 65 else 'dns')):
                    restarts = self.replay(world, probe=lambda: at('probe', 'dns'), rules=lambda: at('rules', False))
                self.assertEqual((bool(restarts), mark.exists(), bool(flushed)), (not moment, bool(moment), True))

    def test_shared_adapter_numbers_are_kept_without_names(self):
        twin = dict(id=10, kind='other', state='Up', hidden=True, ref='0a1b2c3d')
        bad = ({**twin, 'ref': 'Wi-Fi of Somebody'}, {**twin, 'state': '10.0.0.1'}, {**twin, 'kind': 'x'}, 3, {})
        rows = nr._twins({'twins': [twin, {**twin, 'hidden': None, 'name': 'secret'}, *bad]})
        self.assertEqual(rows, [[10, 'other', 'Up', True, '0a1b2c3d'], [10, 'other', 'Up', False, '0a1b2c3d']])
        self.assertEqual([nr._twins(x) for x in (None, {}, {'twins': 3})], [[], [], []])
        for i in range(60):
            self.files.note_twins([[i // 2, 'other', 'Up', False, '0a1b2c3d']])
        kept = self.files.read('adapters.json', [])
        self.assertEqual((len(kept), kept[-1][1][0][0]), (20, 29))

    def test_loop_survives_a_failing_step_and_stops_on_request(self):
        self.files.write('settings.json', {'mode': 'watch'})
        self.files.journal(dict(start=1, cause='dns', action='none', seconds=1, result='ongoing'))
        calls = []

        def produce(inbox, stop):
            for _ in range(3):
                super(nr.Inbox, inbox).put((nr.time.monotonic(), Reading('ready'), BOTH, 1, False, (), False))
                stop.wait(.05)
            (self.files.folder / 'stop').write_bytes(b'stop')

        def step(*_):
            calls.append(1)
            raise RuntimeError
        with patch.object(nr, '_produce', produce), patch.object(nr.Recovery, 'step', step):
            self.assertEqual(nr.run(self.files, Event()), 0)
        self.assertGreaterEqual(len(calls), 1)
        # A program whose own steps fail knows nothing. It must not go on showing the last state.
        self.assertEqual(json.loads((self.files.folder / 'state.json').read_bytes())['state'], 'unknown')
        self.assertEqual(nr.history(self.files)[0]['result'], 'unknown')


class FakeGuard:
    def __init__(self):
        self.log, self.now, self.answers = [], 'off', {}

    def normal(self, cores):
        self.log.append(('normal', cores))
        held = Mock()
        held.close = lambda: self.log.append('released')
        return held

    def strict(self, cores, gate):
        self.log.append(('strict', cores, gate))
        self.now = 'closed' if gate else 'strict'

    def state(self):
        return self.now

    def checks(self):
        return self.answers

    def open_gate(self):
        self.now = 'open'

    def covers(self, cores):
        return ('strict', cores) in [row[:2] for row in self.log[-1:]]

    def release(self):
        self.log.append('released')
        self.now = 'off'


class ProtectionTests(unittest.TestCase):
    def setUp(self):
        self.guard, self.told, self.now = FakeGuard(), [], 0

    def level(self, name, **more):
        more = {'probe': lambda: 'ok', 'cage': lambda: False, 'warn': self.told.append, 'clock': lambda: self.now, **more}
        return nr.Protection(name, self.guard, **more)

    def test_normal_lives_exactly_as_long_as_the_tunnel(self):
        shield = self.level('normal')
        for reason in ('tunnel', 'ready', 'ready', 'gap', 'unknown', 'counters', 'proxy'):
            shield.step(reason, ('core',) if reason == 'ready' else (), False)
        self.assertEqual(self.guard.log, [('normal', ('core',))])
        for reason in ('client', 'core', 'tunnel', 'route', 'multiple', 'uplink'):
            with self.subTest(reason=reason):
                shield.step('ready', ('core',), False)
                shield.step(reason, (), False)
                self.assertEqual(self.guard.log[-1], 'released')

    def test_cage_is_never_cut_by_normal_protection(self):
        shield = self.level('normal')
        shield.step('ready', ('core',), False)
        shield.step('ready', ('core',), True)
        shield.step('ready', ('core',), True)
        self.assertEqual(self.guard.log, [('normal', ('core',)), 'released'])

    def test_strict_waits_for_a_working_tunnel_and_follows_a_new_core(self):
        shield = self.level('strict')
        for reason in ('client', 'core', 'tunnel'):
            shield.step(reason, (), False)
        self.assertEqual(self.guard.log, [])  # Switching it on must not cut a computer without a tunnel.
        for cores in (('a',), ('a',), ('b',)):
            shield.step('ready', cores, False)
        shield.step('tunnel', (), False)
        self.assertEqual(self.guard.log, [('strict', ('a',), False), ('strict', ('b',), False)])

    def test_gate_opens_after_all_checks_and_a_later_failed_check_does_not_close_it(self):
        shield = self.level('gate')
        self.guard.answers = {'traffic': True, 'lookups': False}
        shield.step('ready', ('a',), False)
        self.assertEqual((self.guard.now, shield.checks['lookups']), ('closed', False))
        self.guard.answers = {'traffic': True, 'lookups': True}
        shield.step('ready', ('a',), False)
        self.assertEqual(self.guard.now, 'open')
        self.guard.answers = {'traffic': False, 'lookups': False}
        for _ in range(20):
            shield.step('ready', ('a',), False)
        self.assertEqual(self.guard.now, 'open')

    def test_cage_or_a_proxy_that_does_not_work_holds_back_the_first_cut(self):
        # Cage in the reading, unknown, started while the test ran, and a tunnel without a line.
        for level in ('strict', 'gate'):
            for seen, fresh, line, why in ((True, True, 'ok', 'cage'), (None, False, 'ok', 'unknown'),
                                           (False, True, 'ok', 'cage'), (False, None, 'ok', 'unknown'),
                                           (False, False, 'connect', 'proxy')):
                with self.subTest(level=level, why=why):
                    self.setUp()
                    shield = self.level(level, cage=lambda: fresh, probe=lambda: line)
                    for self.now in range(0, 600, 10):
                        shield.step('ready', ('a',), seen)
                    self.assertEqual((self.guard.log, self.guard.now, shield.hold), ([], 'off', why))
                    fresh, line = False, 'ok'
                    self.now += 60
                    shield.step('ready', ('a',), False)
                    self.assertEqual((self.guard.log, shield.hold), ([('strict', ('a',), level == 'gate')], None))
        self.setUp()
        shield = self.level('strict')
        for _ in range(5):
            shield.step('ready', ('a',), True)
        self.assertEqual(self.told, ['hold'])

    def test_line_is_asked_once_a_minute_while_waiting(self):
        asked = []
        shield = self.level('strict', probe=lambda: asked.append(self.now) or 'dns')
        for self.now in range(0, 600, 10):
            shield.step('ready', ('a',), False)
        self.assertEqual(asked, list(range(0, 600, 60)))

    def test_protection_in_force_is_kept_when_cage_starts_and_the_user_is_asked_once(self):
        for level, state in (('strict', 'strict'), ('gate', 'closed'), ('gate', 'open')):
            with self.subTest(state=state):
                self.setUp()
                self.guard.now, self.guard.covers = state, lambda _: True
                shield = self.level(level, probe=self.fail)  # After a restart of the computer, say.
                for reason, cage in (('uplink', True), ('ready', True), ('ready', None), ('ready', True)):
                    shield.step(reason, ('a',), cage)
                self.assertEqual((self.guard.log, self.told), ([], ['conflict']))
                shield.step('ready', ('a',), False)
                shield.step('ready', ('a',), True)
                self.assertEqual(self.told, ['conflict'] * 2)

    def test_the_gate_can_be_taken_back_to_plain_strict_at_once(self):
        self.guard.now = 'closed'
        self.level('strict', probe=self.fail).step('ready', ('a',), False)
        self.assertEqual(self.guard.now, 'strict')

    def test_choice_made_in_the_same_moment_wins(self):
        for answers, log in ((['off'], []), ([None], []), (['strict', 'off'], [('strict', ('a',), False), 'released']),
                             (['strict', None], [('strict', ('a',), False)]),
                             (['strict', 'gate'], [('strict', ('a',), False)])):
            with self.subTest(answers=answers):
                self.setUp()
                wanted = iter(answers)
                self.level('strict', wanted=lambda: next(wanted)).step('ready', ('a',), False)
                self.assertEqual(self.guard.log, log)

    def test_unreadable_filters_start_nothing(self):
        self.guard.state = Mock(side_effect=OSError)
        with self.assertRaises(OSError):
            self.level('strict').step('ready', ('a',), False)
        self.assertEqual(self.guard.log, [])

    def test_a_protection_that_cannot_be_switched_on_says_so_and_is_noted(self):
        for level, call in (('normal', 'normal'), ('strict', 'strict'), ('gate', 'strict')):
            with self.subTest(level=level):
                self.setUp()
                notes, real, tries = [], getattr(self.guard, call), []

                def refuse(*_):
                    tries.append(self.now)
                    raise OSError
                setattr(self.guard, call, refuse)
                shield = self.level(level, journal=lambda row: notes.append(dict(row)), wall=lambda: 5000 + self.now)
                for self.now in range(0, 600, 10):
                    try:
                        shield.step('ready', ('a',), False)
                    except OSError:
                        shield.failed()
                    self.assertEqual(shield.hold, 'refused')
                self.assertEqual(self.told, ['refused'])  # One window, not one every ten seconds.
                self.assertEqual(tries, [0, 10, 20, *range(80, 600, 60)])
                self.assertEqual({(n['start'], n['cause'], n['result']) for n in notes}, {(5000, 'protect', 'ongoing')})
                setattr(self.guard, call, real)
                self.now = 700
                shield.step('ready', ('a',), False)
                self.assertEqual((shield.hold, notes[-1]['seconds'], notes[-1]['result']), (None, 700, 'self'))
        # One busy moment is no news.
        self.setUp()
        notes, shield = [], self.level('strict', journal=notes.append)
        shield.failed()
        shield.step('ready', ('a',), False)
        self.assertEqual((self.told, notes, shield.hold), ([], [], None))

    def test_the_reason_fits_what_windows_reports(self):
        shield = self.level('strict')
        for state, why in (('strict', 'stale'), ('closed', 'stale'), ('off', 'refused'), ('normal', 'refused')):
            self.guard.now = state
            shield.failed()
            self.assertEqual(shield.hold, why)
        self.guard.state = Mock(side_effect=OSError)
        shield.failed()
        self.assertEqual(shield.hold, 'unread')
        self.assertLessEqual({'refused', 'stale', 'unread', 'cage', 'proxy', 'unknown', 'stopped'}, set(nr.HOLDS))

    def test_filters_that_windows_does_not_list_are_not_taken_for_protection(self):
        self.guard.strict = lambda *_: None
        with self.assertRaises(OSError):
            self.level('strict').step('ready', ('a',), False)

    def test_without_a_tunnel_the_reason_is_the_proxy(self):
        shield = self.level('strict')
        for reason in ('client', 'core', 'uplink'):
            shield.step(reason, (), False)
            self.assertEqual(shield.hold, 'proxy')
        self.guard.now = 'strict'
        shield = self.level('strict')
        shield.step('core', (), False)
        self.assertIsNone(shield.hold)

    def test_cage_is_recognised_the_same_way_everywhere(self):
        import machine_inventory
        import v2rayn_watch
        name = nr._CAGE.split("-match '")[1].split("'")[0]
        self.assertIn(name, v2rayn_watch.FAST)
        self.assertIn(name, machine_inventory._QUERY)
        import machine_runtime
        for answer, want in ((b'yes', True), (b'no\r\n', False), (b'', None), (b'no yes', None), (OSError, None)):
            with patch.object(machine_runtime, 'ps', Mock(side_effect=[answer])):
                self.assertIs(nr._cage(), want)

    @unittest.skipUnless(os.name == 'nt', 'The real process list')
    def test_the_real_question_gets_a_real_answer(self):
        self.assertIs(nr._cage(), False)

    def test_off_touches_nothing(self):
        self.level('off').step('ready', ('a',), False)
        self.assertEqual(self.guard.log, [])


class FilterPlanTests(unittest.TestCase):
    """Walk the real plan the way Windows does: in one layer the heaviest matching rule decides."""

    def decide(self, family, *, app=b'browser', kind=6, loopback=False, protocol=6, port=443, lan=None, plan=None):
        rows = plan or leak_guard.rules([b'core'])
        for name, _, permit, _, terms in sorted(rows, key=lambda r: -r[3]):
            if not name.startswith(family):
                continue
            fields = {}
            for term in terms:
                fields.setdefault(bytes(term.key), []).append(term.value)
            key = lambda text: bytes(wfp._Guid(text))  # noqa: E731
            hit = True
            for field, values in fields.items():
                if field == key(leak_guard.FLAGS):
                    hit &= loopback
                elif field == key(leak_guard.INTERFACE_TYPE):
                    hit &= kind in [v.payload.u32 for v in values]
                elif field == key(wfp.PROTOCOL):
                    hit &= protocol in [v.payload.u8 for v in values]
                elif field == key(wfp.REMOTE_PORT):
                    hit &= port in [v.payload.u16 for v in values]
                elif field == key(leak_guard.APP):
                    blob = values[0].payload.descriptor.contents
                    hit &= app == C.string_at(blob.data, blob.size)
                elif field == key(wfp.ADDRESS):
                    hit &= lan is not None and name.endswith(lan)
                else:
                    self.fail(name)
            if hit:
                return permit
        return True  # No filter of ours matches.

    def test_programs_cannot_use_a_physical_adapter_but_the_core_and_the_tunnel_can(self):
        for family in ('v4', 'v6'):
            for kind in (6, 71, 243, 244):
                with self.subTest(family=family, kind=kind):
                    self.assertFalse(self.decide(family, kind=kind))
                    self.assertFalse(self.decide(family, kind=kind, protocol=17, port=3478))  # STUN, so WebRTC.
                    self.assertTrue(self.decide(family, kind=kind, app=b'core'))
                    self.assertTrue(self.decide(family, kind=kind, app=b'core', protocol=17, port=53))
            self.assertTrue(self.decide(family, kind=53))
            self.assertTrue(self.decide(family, kind=53, protocol=17, port=53))
            self.assertTrue(self.decide(family, kind=24, loopback=True))

    def test_router_lookups_are_refused_while_printers_and_the_address_lease_work(self):
        self.assertFalse(self.decide('v4', protocol=17, port=53, lan='192.168.0.0'))
        self.assertFalse(self.decide('v6', protocol=17, port=53, lan='fe80::'))
        self.assertTrue(self.decide('v4', port=9100, lan='192.168.0.0'))
        self.assertTrue(self.decide('v4', protocol=17, port=67))
        self.assertTrue(self.decide('v6', protocol=17, port=547))

    def test_closed_gate_lets_only_the_core_and_our_own_check_out(self):
        plan = leak_guard.gate_rules([b'core'], b'check')
        for family in ('v4', 'v6'):
            self.assertFalse(self.decide(family, kind=53, plan=plan))
            self.assertTrue(self.decide(family, kind=53, app=b'check', plan=plan))
            self.assertTrue(self.decide(family, app=b'core', plan=plan))
            self.assertTrue(self.decide(family, kind=53, plan=plan + leak_guard._opened()))

    def test_names_are_unique_and_fixed_so_release_finds_every_filter(self):
        names = [r[0] for r in leak_guard.rules([b'x'] * 16)]
        self.assertEqual(len(names), len(set(names)))
        self.assertLessEqual({r[0] for r in leak_guard.rules([b'x'] * 3)}, set(names))

    def test_switching_cores_inside_one_client_is_allowed_for(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / 'bin'
            for name in ('xray/xray.exe', 'sing_box/sing-box.exe', 'mihomo/mihomo.exe', 'other/tool.exe'):
                (root / name).parent.mkdir(parents=True)
                (root / name).touch()
            found = [p.name for p in leak_guard.core_files([root / 'xray/xray.exe'])]
        self.assertEqual(sorted(found), ['mihomo.exe', 'sing-box.exe', 'xray.exe'])


class ChangeTests(unittest.TestCase):
    """Switching the mode while the scheduler refuses. The task is a stand-in."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name) / 'Recovery'
        self.files = nr.Files(self.home)
        self.registered = self.running = False
        self.broken = {}  # How often an action still fails.
        self.leak, self.stuck = 'off', False
        for target, name, value in ((nr, 'home', lambda: self.home), (nr, '_task', self.task),
                                    (leak_guard, 'state', lambda: self.leak), (leak_guard, 'release', self.release),
                                    (config_snapshot, 'check_ancestors', lambda _: None)):
            mock = patch.object(target, name, value)
            mock.start()
            self.addCleanup(mock.stop)

    def task(self, _, action):
        if self.broken.get(action, 0):
            self.broken[action] -= 1
            raise OSError(action)
        if action in ('absent', 'register'):
            self.assertFalse(self.registered)
        if action == 'run' and not self.registered:
            raise OSError('Not ready')
        self.registered = action == 'register' or self.registered and action != 'remove'
        self.running = action == 'run' or self.running and action != 'remove'

    def release(self):
        if not self.stuck:
            self.leak = 'off'

    def mode(self):
        return self.files.read('settings.json', {}).get('mode')

    def test_a_failed_change_returns_to_the_old_setting_and_program(self):
        nr.configure('exe', mode='watch')
        for action in ('remove', 'absent', 'register', 'run'):
            with self.subTest(action=action):
                self.broken = {action: 1}
                with self.assertRaises(OSError):
                    nr.configure('exe', mode='recover')
                self.assertEqual((self.mode(), self.registered, self.running), ('watch', True, True))
                self.assertFalse((self.home / 'stop').exists())
        nr.configure('exe', mode='recover')
        self.assertEqual((self.mode(), self.running), ('recover', True))

    def test_a_scheduler_that_keeps_refusing_does_not_lose_the_choice(self):
        nr.configure('exe', mode='watch')
        self.broken = {'register': 9}
        with self.assertRaises(OSError):
            nr.configure('exe', mode='recover')
        self.assertEqual((self.mode(), nr.status(self.files)['state']), ('watch', 'stopped'))

    def test_a_rollback_that_fails_as_well_still_returns_to_the_old_setting(self):
        # The first failure, and then every removal fails too.
        for action in ('register', 'run'):
            for again in (1, 2, 9):
                with self.subTest(action=action, again=again):
                    self.broken, self.registered, self.running = {}, False, False
                    nr.configure('exe', mode='watch')
                    begun = []

                    def task(exe, what):
                        if what == action and not begun:
                            begun.append(1)
                            self.broken = {'remove': again}
                            raise OSError(what)
                        return self.task(exe, what)
                    with patch.object(nr, '_task', task), self.assertRaisesRegex(OSError, action):
                        nr.configure('exe', mode='recover')
                    self.assertEqual((self.mode(), self.registered, self.running), ('watch', True, True))
                    self.assertFalse((self.home / 'stop').exists())

    def test_a_program_that_does_not_end_keeps_its_stop_mark_which_expires(self):
        nr.configure('exe', mode='watch')
        real, self.broken = self.task, {'remove': 9}

        def task(exe, what):
            return b'yes' if what == 'active' else real(exe, what)
        with patch.object(nr, '_task', task), patch.object(nr.time, 'sleep'), self.assertRaises(OSError):
            nr.configure('exe', mode='recover')
        mark = self.home / 'stop'
        self.assertEqual((self.mode(), mark.exists()), ('watch', True))
        nr._expire(mark)
        self.assertTrue(mark.exists())  # Just written: an order to the program that runs now.
        nr.os.utime(mark, (1, 1))
        nr._expire(mark)
        self.assertFalse(mark.exists())

    def test_a_failed_first_start_leaves_nothing_behind(self):
        for action in ('register', 'run'):
            self.broken = {action: 1}
            with self.assertRaises(OSError):
                nr.configure('exe', mode='watch')
            self.assertEqual((self.home.exists(), self.registered), (False, False))


    def test_a_failed_change_neither_loses_nor_lifts_the_protection(self):
        nr.configure('exe', mode='watch', protect='gate')
        self.leak = 'closed'
        for broken in ({'register': 1}, {'run': 1}, {'register': 9}, {'run': 9}):
            with self.subTest(broken=broken):
                self.broken = dict(broken)
                with self.assertRaises(OSError):
                    nr.configure('exe', mode='recover')
                self.assertEqual((nr.settings(self.files), self.leak), (dict(mode='watch', protect='gate'), 'closed'))
                self.assertEqual(self.running, 9 not in broken.values())
                self.broken = {}
                nr.configure('exe', mode='watch')

    def test_damaged_settings_never_cost_the_protection_in_force(self):
        for text in ('{', '{"mode":"recover","protect":"broken"}', '[]'):
            for leak, protect in (('strict', 'strict'), ('closed', 'gate'), ('open', 'gate'), ('normal', 'normal'), ('off', 'off')):
                with self.subTest(text=text, leak=leak):
                    self.registered, self.leak = False, leak
                    self.home.mkdir(exist_ok=True)
                    (self.home / 'settings.json').write_text(text)
                    now = nr.status(self.files)
                    self.assertEqual((now['mode'], now['protect'], now['state'], now['hold'], now['leak']),
                                     (None, None, 'settings', 'settings', leak))
                    with patch.object(nr.time, 'sleep'), patch('machine_runtime._box') as box:
                        self.assertEqual(nr.run(self.files, Event()), 1)
                    box.assert_called_once()
                    self.assertEqual((self.leak, (self.home / 'settings.json').read_text()), (leak, text))
                    nr.configure('exe', mode='watch')  # Another choice keeps what is really enforced.
                    self.assertEqual((nr.settings(self.files), self.leak), (dict(mode='watch', protect=protect), leak))
        # Nobody can tell what is in force: no guess, and nothing is changed.
        (self.home / 'settings.json').write_text('{')
        with patch.object(leak_guard, 'state', side_effect=OSError), self.assertRaises(OSError):
            nr.configure('exe', mode='watch')
        self.assertEqual((self.home / 'settings.json').read_text(), '{')
        # Giving the network back still works, as the user asks for exactly that.
        self.leak = 'strict'
        nr.configure('exe', protect='off')
        self.assertEqual((self.leak, self.home.exists()), ('off', False))

    def test_the_user_is_told_which_choices_were_lost(self):
        import workbench_deploy
        nr.configure('exe', mode='recover', protect='strict')
        for text, told in (('{', 1), (json.dumps(dict(mode='recover', protect='strict')), 0)):
            self.leak = 'strict'
            (self.home / 'settings.json').write_text(text)
            with (patch.object(nr.sys, 'platform', 'win32'), patch('machine_runtime._box', return_value=6) as box,
                  patch.object(workbench_deploy, 'runtime_paths', lambda: ('py', 'exe'))):
                self.assertEqual(nr.main('--recovery-off'), 0)
            self.assertEqual((box.call_count, self.leak), (told, 'strict'))
            self.assertEqual(nr.settings(self.files), dict(mode='off', protect='strict'))

    def test_giving_the_network_back_works_whatever_the_scheduler_does(self):
        for mode in ('off', 'watch'):
            for broken in ({}, {'remove': 9}, {'register': 9}, {'run': 9}):
                with self.subTest(mode=mode, broken=broken):
                    self.broken, self.registered, self.leak = {}, False, 'off'
                    nr.configure('exe', mode=mode, protect='strict')
                    self.leak, self.broken = 'strict', dict(broken)
                    try:
                        nr.configure('exe', protect='off')
                    except OSError:
                        self.assertTrue(broken)
                    self.assertEqual((self.leak, nr.settings(self.files)), ('off', dict(mode=mode, protect='off')))

    def test_a_release_that_did_not_work_is_never_reported_as_done(self):
        for mode in ('off', 'watch'):
            nr.configure('exe', mode=mode, protect='strict')
            self.leak, self.stuck = 'strict', True
            with self.assertRaises(OSError):
                nr.configure('exe', protect='off')
            self.assertEqual(nr.status(self.files)['leak'], 'strict')
            self.broken, self.registered, self.stuck, self.leak = {}, False, False, 'off'

    def setup_command(self, command):
        import workbench_deploy
        with patch.object(nr.sys, 'platform', 'win32'), patch.object(workbench_deploy, 'runtime_paths', lambda: ('py', 'exe')):
            return nr.main(command)

    def test_an_update_keeps_settings_history_and_protection(self):
        self.assertEqual([self.setup_command(c) for c in nr.SETUP], [0, 0, 0])  # Never switched on: nothing to do.
        self.assertFalse(self.home.exists() or self.registered)
        chosen = dict(mode='recover', protect='strict')
        nr.configure('exe', **chosen)
        self.leak = 'strict'
        self.files.journal(dict(start=5, cause='dns', action='none', seconds=1, result='self', steps=[]))
        self.assertEqual(self.setup_command('--recovery-pause'), 0)
        self.assertEqual((self.registered, nr.settings(self.files), self.leak), (False, chosen, 'strict'))
        self.broken = {'register': 1}
        self.assertEqual(self.setup_command('--recovery-resume'), 1)
        self.assertEqual(nr.settings(self.files), chosen)
        self.assertEqual(self.setup_command('--recovery-resume'), 0)
        self.assertEqual((self.running, nr.settings(self.files), self.leak), (True, chosen, 'strict'))
        self.assertEqual(len(nr.history(self.files)), 1)

    def test_an_update_stops_when_the_program_cannot_be_ended(self):
        nr.configure('exe', mode='watch')
        self.broken = {'remove': 1}
        self.assertEqual(self.setup_command('--recovery-pause'), 1)

    def test_uninstalling_gives_the_network_back_or_says_that_it_did_not(self):
        nr.configure('exe', mode='watch', protect='strict')
        self.leak, self.stuck = 'strict', True
        self.assertEqual(self.setup_command('--recovery-remove'), 1)
        self.stuck = False
        self.assertEqual(self.setup_command('--recovery-remove'), 0)
        self.assertEqual((self.home.exists(), self.registered, self.leak), (False, False, 'off'))

    def service(self, *readings, meanwhile=lambda: None, answer=None, broken=False):
        """Run the real loop on ready readings. meanwhile happens before the first one arrives."""
        stop, left, strict = Event(), list(readings), []

        def get(_, timeout):
            meanwhile()
            if not left:
                stop.set()
                raise nr.queue.Empty
            return nr.time.monotonic(), Reading('ready'), BOTH, 1, False, ('core',), left.pop(0)

        def enable(*args):
            strict.append(args)
            if broken:
                raise OSError
            self.leak = 'strict'
        boxes = []

        class Now:  # A thread that is done at once.
            def __init__(self, target, args=(), daemon=None):
                self.target = target

            def start(self):
                if self.target is not nr._produce:
                    self.target()
        import machine_runtime
        with (patch.object(nr, 'Thread', Now), patch.object(nr.Inbox, 'get', get), patch.object(leak_guard, 'strict', enable),
              patch.object(leak_guard, 'covers', lambda _: True), patch.object(nr, '_cage', lambda: False),
              patch.object(nr.net_probe, 'probe', lambda: 'ok'),
              patch.object(machine_runtime, '_box', lambda text, _: boxes.append(text) or answer)):
            nr.run(self.files, stop)
        return strict, boxes

    def test_a_reading_that_arrives_after_the_stop_switches_nothing_on(self):
        for mode in ('off', 'watch'):
            self.home.mkdir(exist_ok=True)
            self.files.write('settings.json', dict(mode=mode, protect='strict'))
            self.assertEqual(len(self.service(False)[0]), 1)
            self.leak = 'off'
            (self.home / 'state.json').unlink()
            for interrupt in (lambda: (self.home / 'stop').write_bytes(b'stop'),
                              lambda: self.files.write('settings.json', dict(mode=mode, protect='off'))):
                self.assertEqual(self.service(False, meanwhile=interrupt), ([], []))
                self.assertEqual(self.leak, 'off')
                (self.home / 'stop').unlink(missing_ok=True)
                self.files.write('settings.json', dict(mode=mode, protect='strict'))

    def test_the_window_learns_that_the_chosen_protection_is_not_in_force(self):
        self.home.mkdir(exist_ok=True)
        for mode in ('off', 'watch'):
            with self.subTest(mode=mode):
                (self.home / 'history.json').unlink(missing_ok=True)
                self.files.write('settings.json', dict(mode=mode, protect='strict'))
                boxes = self.service(*[False] * 20, broken=True)[1]
                now = nr.status(self.files)
                self.assertEqual((now['leak'], now['hold'], len(boxes)), ('off', 'refused', 1))
                self.assertIn(nr.HOLDS['refused'], boxes[0])
                self.assertEqual([(r['cause'], r['result']) for r in nr.history(self.files)], [('protect', 'ongoing')])
                with patch.object(nr.time, 'time', lambda: 9e9):  # The background program is gone.
                    self.assertEqual(nr.status(self.files)['hold'], 'stopped')
                    self.leak = 'strict'
                    self.assertIsNone(nr.status(self.files)['hold'])
                    self.leak = 'off'

    def test_cage_beside_strict_protection_asks_and_only_a_yes_gives_the_network_back(self):
        for mode in ('off', 'watch'):
            for answer, want in ((7, 'strict'), (6, 'off')):
                with self.subTest(mode=mode, answer=answer):
                    self.home.mkdir(exist_ok=True)
                    self.files.write('settings.json', dict(mode=mode, protect='strict'))
                    self.leak = 'strict'
                    strict, boxes = self.service(True, True, True, True, answer=answer)
                    self.assertEqual((strict, len(boxes), self.leak), ([], 1, want))
                    self.assertEqual(nr.settings(self.files), dict(mode=mode, protect=want))
        self.leak, self.stuck = 'strict', True
        self.files.write('settings.json', dict(mode='watch', protect='strict'))
        self.assertIn('没能恢复上网', self.service(True, True, True, answer=6)[1][-1])


class LiveCheckTests(unittest.TestCase):
    """The Windows check must not pass when nothing was loaded or nothing was read."""

    def setUp(self):
        if not (Path(__file__).parent / 'tools').is_dir():
            self.skipTest('tools/ is not part of the release package')

    def test_one_page_that_does_not_load_fails_the_check(self):
        source = (Path(__file__).parent / 'tools/ci/recovery_live.py').read_text(encoding='utf-8')
        loop = next(n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.While) and '120' in ast.unparse(n.test))
        code = compile(ast.Module([loop], []), 'loop', 'exec')
        for broken in (None, 0, 7):
            clock, calls = Mock(t=0), []

            def run(command, check=False, **_):
                calls.append(command)
                if len(calls) - 1 == broken and check:
                    raise subprocess.CalledProcessError(35, command)
            clock.monotonic = lambda: clock.t
            clock.sleep = lambda seconds: setattr(clock, 't', clock.t + seconds)
            with self.subTest(broken=broken), self.assertRaises(
                    subprocess.CalledProcessError) if broken is not None else nullcontext():
                exec(code, dict(time=clock, subprocess=Mock(run=run), begin=0))
                self.assertGreaterEqual(len(calls), 20)

    def test_too_few_pages_or_repeated_second_tries_fail_the_check(self):
        from tools.ci import recovery_live as live
        for answers in ([b'0'] * 10, [b'0'] * 20 + [b'1']):
            live.enough(answers)
        for answers in ([], [b'0'] * 9, [b'0'] * 20 + [b'1'] * 2, [b''] * 20):
            with self.subTest(answers=answers), self.assertRaises(AssertionError):
                live.enough(answers)
        with patch.object(live.subprocess, 'run', lambda command, **_: Mock(stdout=b'1\r\n')):
            with live.noted() as pages:
                live.subprocess.run(['curl.exe'])
                live.subprocess.run(['powershell.exe'])
            self.assertEqual(pages, [b'1'])

    def test_one_broken_packet_counter_fails_the_leak_check(self):
        folder = str(Path(__file__).parent / 'tools/ci')
        with patch.object(sys, 'path', [folder, *sys.path]):
            import leak_live
        attempts = {'direct connection': 'stopped', 'IPv6 over the physical adapter': 'stopped',
                    'lookup at another server': 'silent', 'direct UDP as WebRTC uses it': 'silent'}
        none = {f'{name} {source}': 0 for name in ('lookup', 'UDP') for source in ('monitor', 'socket')}
        for control, leaks, fine in (((1, 1), {}, True), ((1, 0), {}, False), ((0, 1), {}, False), ((0, 0), {}, False),
                                     ((5, 5), {'UDP socket': 1}, False), ((5, 5), {'lookup monitor': 1}, False)):
            packets = {**none, 'control monitor': control[0], 'control socket': control[1], **leaks}
            with (self.subTest(packets=packets), patch.object(leak_live, 'counted', lambda _: (attempts, packets)),
                  nullcontext() if fine else self.assertRaises(AssertionError)):
                leak_live.sealed('x')
        self.assertFalse(leak_live.both({'UDP monitor': 2, 'UDP socket': 0}, 'UDP'))
        # An error page is an answer: no good page for the user, and no proof of being cut off.
        for code, answer, loads, cut in ((0, b'200', True, False), (22, b'503', False, False), (0, b'503', True, False),
                                         (7, b'000', False, True), (28, b'000', False, True)):
            with patch.object(leak_live.subprocess, 'run', lambda *_, **__: Mock(returncode=code, stdout=answer)):
                self.assertEqual((leak_live.web(), leak_live.cut()), (loads, cut))

    def test_a_reader_that_stands_still_fails_the_check(self):
        from tools.ci.recovery_live import longest_hole
        self.assertEqual(longest_hole([995, 1005, 1005, 1015, 1030], 1000, 1040), 15)
        self.assertEqual(longest_hole([None, None], 1000, 1120), 120)
        self.assertEqual(longest_hole([1005] * 20, 1000, 1120), 115)


class OwnTunnelTests(unittest.TestCase):
    def data(self, own=True):
        return dict(cards=[dict(id=5, kind='tun', state='Up', target=True, own=own)], ownedCores=[11],
                    sessionCores=[11, 12], apps=[dict(name='v2rayn', id=10), dict(name='xray', id=11),
                                                 dict(name='sing-box', id=12)])

    def test_workbench_core_is_set_aside_only_with_its_own_adapter(self):
        data, own = nr.own_tunnel(self.data())
        self.assertTrue(own)
        self.assertEqual((data['sessionCores'], [a['id'] for a in data['apps']]), ([11], [10, 11]))
        data, own = nr.own_tunnel(self.data(own=False))
        self.assertFalse(own)
        self.assertEqual(data['sessionCores'], [11, 12])
        self.assertEqual(nr.own_tunnel({'samplingGap': True}), ({'samplingGap': True}, False))


if __name__ == '__main__':
    import sys
    print(replay(int(sys.argv[1]), 1)) if len(sys.argv) > 1 else unittest.main()

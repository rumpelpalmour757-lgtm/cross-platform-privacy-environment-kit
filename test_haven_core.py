"""The main window's checks: every state on screen comes from evidence, and a missing answer stays open."""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
import sys
from threading import Thread
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import haven_core as core
import haven_window

NAMES = ('pc', 'proxy', 'exit', 'site')


def seen(four='tunnel', six='none', reply='answered', up=True, changed=False):
    return {'ipv4': four, 'ipv6': six, 'reply': reply, 'tunnelUp': up, 'changed': changed}


def logs(changed=None, status='ok'):
    """What Windows' three logs answer; `changed` names one that did not answer fully, or not at all."""
    import workbench_events
    rows = {name: {'status': 'ok', 'events': []} for name in workbench_events.CHANNELS}
    if changed:
        rows[changed]['status'] = status
        if status is None:
            del rows[changed]
    return rows


def states(result):
    return tuple(stop['state'] for stop in result['stops'])


class PictureTests(unittest.TestCase):
    def check(self, expected, broken, *args, **kwargs):
        result = core.picture(*args, **kwargs)
        self.assertEqual((states(result), result['broken']), (expected, broken), result)
        self.assertEqual(tuple(s['name'] for s in result['stops']), NAMES)
        return result

    def test_the_break_is_shown_where_it_is(self):
        self.check(('ok',) * 4, None, seen(), None, 'ok')
        self.check(('bad', 'off', 'off', 'off'), 'pc', seen('none', 'none', None, False), None, None)
        self.check(('ok', 'bad', 'off', 'off'), 'proxy', seen(reply='silent'), None, 'failed')
        self.check(('ok', 'ok', 'bad', 'off'), 'exit', seen(), None, 'failed')
        self.check(('ok', 'bad', 'off', 'off'), 'proxy', seen('direct', reply=None, up=False), 10808, 'closed')
        self.check(('ok', 'ok', 'bad', 'off'), 'exit', seen('direct', reply=None, up=False), 10808, 'failed')
        self.check(('ok', 'bad', 'off', 'off'), 'proxy', seen('blocked', reply=None, up=False), None, 'blocked')
        # Nothing was connected to, so nobody may blame the line behind the proxy.
        self.check(('ok', 'ok', 'unknown', 'bad'), 'site', seen(), None, 'lookup')
        self.check(('ok', 'ok', 'unknown', 'bad'), 'site', seen(), None, 'blocked')
        self.check(('ok', 'bad', 'off', 'off'), 'proxy', seen('direct', reply=None, up=True), None, 'ok')

    def test_one_open_page_does_not_vouch_for_an_unread_route(self):
        for four, six in (('tunnel', 'unknown'), ('tunnel', 'other'), ('tunnel', 'direct')):
            self.assertNotEqual(core.picture(seen(four, six), None, 'ok')['level'], 'good', (four, six))
        for six in ('tunnel', 'none', 'blocked'):
            self.assertEqual(core.picture(seen(six=six), None, 'ok')['level'], 'good', six)

    def test_a_working_site_outweighs_a_silent_resolver(self):
        self.check(('ok',) * 4, None, seen(reply='silent'), None, 'ok')

    def test_only_a_reached_site_is_good(self):
        for four in ('tunnel', 'direct', 'blocked', 'none', 'other', 'unknown'):
            for reply in ('answered', 'silent', 'blocked', None):
                for port in (None, 10808):
                    for answer in (None, 'closed', 'certificate', 'unverified', 'blocked', 'lookup', 'failed'):
                        result = core.picture(seen(four, reply=reply), port, answer)
                        self.assertNotEqual(result['level'], 'good', (four, reply, port, answer))
                        self.assertNotEqual(states(result)[3], 'ok')

    def test_without_the_online_check_the_far_end_stays_open(self):
        result = self.check(('ok', 'ok', 'unknown', 'unknown'), None, seen(), None, None, client='v2rayN')
        self.assertEqual((result['stops'][1]['note'], result['level']), ('v2rayN 运行中', 'warn'))

    def test_direct_and_ipv6_around_the_tunnel_are_not_called_fine(self):
        self.assertEqual(core.picture(seen('direct', reply=None, up=False), None, 'ok')['level'], 'warn')
        self.assertEqual(core.picture(seen(six='direct'), None, 'ok')['level'], 'bad')
        self.assertEqual(core.picture(seen(), None, 'certificate')['broken'], 'site')

    def test_an_unreadable_route_claims_nothing(self):
        self.check(('unknown', 'unknown', 'unknown', 'unknown'), None, seen('unknown', 'unknown'), None, 'failed')

    def test_the_system_proxy_alone_does_not_cover_the_terminal(self):
        result = core.picture(seen('direct', reply=None, up=False), 10808, 'ok')
        self.assertEqual((result['level'], result['broken']), ('warn', None))
        self.assertIn('终端', result['title'])

    def test_tiles(self):
        good = core.tiles(seen(six='blocked'), None, 'proxy', 'on')
        self.assertEqual({t['state'] for t in good.values()}, {'ok'})
        open_ = core.tiles(seen(six='direct'), None, 'both', 'absent')
        self.assertEqual([open_[k]['state'] for k in ('names', 'address', 'six', 'guard')], ['bad', 'bad', 'bad', 'off'])
        unsure = core.tiles(seen('unknown', 'unknown'), None, None, None)
        self.assertEqual({(t['state'], t['value']) for t in unsure.values()}, {('unknown', '待核实')})
        self.assertEqual(core.tiles(seen('direct', up=False), 10808, 'direct', 'none')['address']['state'], 'warn')


class NamesTests(unittest.TestCase):
    def path(self, *servers):
        kinds = {str(i): kind for i, (kind, _) in enumerate(servers)}
        replies = {str(i): reply for i, (_, reply) in enumerate(servers)}
        with patch.object(core, 'WINDOWS', True), patch.object(core.exit_check, '_servers', lambda: list(kinds)), \
                patch.object(core.exit_check, 'path', kinds.get), patch.object(core.exit_check, '_ask', replies.get):
            return core.names_path()

    def test_an_answer_outside_the_tunnel_is_a_way_around_it(self):
        self.assertEqual(self.path(('tunnel', 'answered'), ('direct', 'silent')), 'proxy')
        self.assertEqual(self.path(('tunnel', 'answered'), ('direct', 'answered')), 'both')
        self.assertEqual(self.path(('direct', 'answered')), 'direct')
        for unclear in ((), (('tunnel', 'silent'),), (('direct', 'silent'),), (('tunnel', 'silent'), ('direct', 'answered'))):
            self.assertIsNone(self.path(*unclear))


    def test_elsewhere_a_router_is_never_contacted(self):
        with patch.object(core, 'WINDOWS', False), patch.object(core.exit_check, '_servers', lambda: ['192.168.1.1']), \
                patch.object(core.exit_check, 'path', lambda _: 'direct'), patch.object(core.exit_check, '_ask') as ask:
            self.assertEqual(core.names_path(), 'direct')
        ask.assert_not_called()


class SiteTests(unittest.TestCase):
    def test_an_unknown_issuer_accuses_nobody(self):
        for code, expected in ((20, 'unverified'), (21, 'unverified'), (62, 'certificate'), (18, 'certificate'), (None, 'certificate')):
            error = ssl.SSLCertVerificationError('x')
            if code is not None:
                error.verify_code = code
            self.assertEqual(core._failure(error), expected)
        self.assertIsNone(core.picture(seen(), None, 'unverified')['broken'])

    def proxy(self, answer):
        """A local proxy that gives one fixed answer and closes."""
        server = socket.create_server(('127.0.0.1', 0))
        asked = []

        def serve():
            with server, server.accept()[0] as client:
                asked.append(client.recv(4096))
                client.sendall(answer)
        worker = Thread(target=serve)
        worker.start()
        try:
            return core.site(server.getsockname()[1]), asked[0]
        finally:
            worker.join()

    def test_local_proxy(self):
        result, asked = self.proxy(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
        self.assertEqual(result, 'failed')
        self.assertTrue(asked.startswith(b'CONNECT example.com:443 HTTP/1.1\r\n'))
        self.assertEqual(self.proxy(b'HTTP/1.1 200 OK\r\n\r\nnot tls')[0], 'failed')
        self.assertEqual(self.proxy(b'')[0], 'failed')
        with socket.create_server(('127.0.0.1', 0)) as unused:
            port = unused.getsockname()[1]
        self.assertEqual(core.site(port), 'closed')

    def test_a_stuck_resolver_does_not_hold_the_answer(self):
        with patch.object(core, 'WAIT', .05), patch.object(core.socket, 'getaddrinfo', lambda *a, **k: time.sleep(.5)):
            started = time.monotonic()
            self.assertEqual(core.site(), 'lookup')
            self.assertLess(time.monotonic() - started, .4)


class WatchTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state, self.told = core.State(Path(folder.name) / 'a/state.json'), []
        self.watch = core.Watch(self.state, lambda *words: self.told.append(words))

    def test_two_bad_looks_make_one_break_with_its_length(self):
        for now, look, wait in ((0, 'ok', 20), (20, 'proxy', 5), (25, 'proxy', 20), (45, None, 20), (60, 'ok', 20)):
            self.assertEqual(self.watch.step(now, look), wait)
        self.assertEqual(self.state['breaks'], [{'at': 20, 'kind': 'proxy', 'seconds': 40}])
        self.assertEqual([title for title, _ in self.told], ['代理没有回应', '网络恢复了'])
        self.assertEqual(core.State(self.state.path)['breaks'], self.state['breaks'])

    def test_one_bad_look_a_start_without_proxy_and_sleep_are_no_break(self):
        for now, look in ((0, 'direct'), (20, 'direct'), (40, 'ok'), (60, 'proxy'), (65, 'ok'), (900, 'offline'), (905, 'offline')):
            self.watch.step(now, look)
        self.assertEqual((self.state['breaks'], self.told), ([], []))

    def test_a_break_whose_end_nobody_saw_stays_open(self):
        for now, look in ((0, 'ok'), (20, 'proxy'), (25, 'proxy')):
            self.watch.step(now, look)
        kept = [{'at': 20, 'kind': 'proxy', 'seconds': 5, 'open': True}]
        self.assertEqual(core.State(self.state.path)['breaks'], kept)  # Already there if the window closes now.
        for now, look in ((45, 'proxy'), (1845, 'ok'), (1865, 'ok')):  # The computer slept in between.
            self.watch.step(now, look)
        kept[0]['seconds'] = 25
        self.assertEqual(self.state['breaks'], kept)
        for now, look in ((1885, 'offline'), (1890, 'offline'), *((t, None) for t in range(1910, 3710, 20)), (3710, 'ok')):
            self.watch.step(now, look)  # Half an hour without a reading is not half an hour of break.
        self.assertEqual(self.state['breaks'], [*kept, {'at': 1885, 'kind': 'offline', 'seconds': 5, 'open': True}])
        self.state.set(breaks=[{**kept[0], 'at': int(time.time())}])
        row = core.today(self.state, system=False)['rows'][0]
        self.assertEqual((row['what'], row['note']), ('断了至少 25 秒', '代理没有回应，什么时候恢复待核实'))

    def test_reminders_can_be_off(self):
        self.state.set(remind=False)
        for now, look in ((0, 'ok'), (20, 'offline'), (25, 'offline'), (45, 'ok')):
            self.watch.step(now, look)
        self.assertEqual((len(self.state['breaks']), self.told), (1, []))

    def test_bars_are_differences_and_survive_a_reset_counter(self):
        for now, total in ((0, 100), (20, 350), (40, 10), (60, 40)):
            self.watch.count(now, total)
        self.assertEqual([b['bytes'] for b in self.watch.bars], [250, 30])

    def test_damaged_choices_fall_back(self):
        self.state.path.parent.mkdir(exist_ok=True)
        for text in ('', '[]', '{"online": "yes", "client": 3, "breaks": [{"at": 1}, {"at": 1, "kind": "x", "seconds": 1}, 7]}'):
            self.state.path.write_text(text)
            self.assertEqual(core.State(self.state.path).data, core.State.DEFAULTS)


class SetupTests(unittest.TestCase):
    def test_a_failed_installation_removes_only_what_is_new(self):
        with TemporaryDirectory() as folder:
            home = Path(folder)
            kept = home / '.claude/downloads'
            kept.mkdir(parents=True)
            (kept / 'mine').write_text('x')

            def half(*_, **__):
                (home / '.local/share/claude').mkdir(parents=True)
                (home / '.local/share/claude/part').write_text('x')
                raise subprocess.CalledProcessError(1, 'installer')
            with patch.object(core.Path, 'home', lambda: home), patch.object(core, 'powershell', half), \
                    patch.object(core.subprocess, 'run', half), patch.object(core.machine_setup, 'local_port', lambda: None):
                result = core.install_claude()
            self.assertFalse(result['done'])
            self.assertFalse((home / '.local/share/claude').exists())
            self.assertTrue((kept / 'mine').is_file())

    def test_nothing_is_installed_without_a_press(self):
        state = core.State(Path('/nonexistent/state.json'))
        with patch.object(core, 'claude_program', lambda: None), patch.object(core, 'running_client', lambda: None), \
                patch.object(core, 'client_settings', lambda _: None), patch.object(core, '_proxy_programs', lambda _: []), \
                patch.object(core, 'install_claude') as install:
            rows = core.setup(state)
        install.assert_not_called()
        self.assertEqual((rows['missing'], rows['install']), (2, ['claude']))
        self.assertEqual({r['name']: r['state'] for r in rows['rows']}['代理软件'], 'self')


class BackupTests(unittest.TestCase):
    def test_back_up_list_verify_and_take_out(self):
        with TemporaryDirectory() as folder:
            home = Path(folder).resolve()
            settings = home / 'v2rayN/guiConfigs'
            settings.mkdir(parents=True)
            (settings / 'guiNConfig.json').write_text('{}')
            (home / '.claude').mkdir()
            (home / '.claude/settings.json').write_text('{"theme": "dark"}')
            root, state = home / 'backups', core.State(home / 'state.json')
            with patch.object(core.config_snapshot, 'default_backup_root', lambda: root), \
                    patch.object(core, 'client_settings', lambda _: settings), \
                    patch.object(core.claude_local_data, 'selected_config', lambda: home / '.claude'), \
                    patch.object(core, 'open_folder') as opened, patch.dict(core._checked, clear=True):
                self.assertEqual(core.backups(), [])
                for kind in core.KINDS:
                    self.assertTrue(core.back_up(kind, state)['done'], core.back_up(kind, state))
                rows = core.backups()
                self.assertEqual({r['kind'] for r in rows}, set(core.KINDS))
                self.assertTrue(all(abs(r['at'] - time.time()) < 120 for r in rows), rows)
                core._checked.clear()
                self.assertTrue(all(core.verified(r['id']) for r in rows))
                self.assertFalse(core.verified('../' + rows[0]['id']))
                self.assertFalse(core.restore('../..')['done'])
                claude = next(r['id'] for r in rows if r['kind'] == 'claude')
                self.assertTrue(core.restore(claude)['done'])
                self.assertTrue((opened.call_args[0][0]).is_dir())


class WindowTests(unittest.TestCase):
    def test_the_page_is_complete_and_loads_nothing(self):
        page = haven_window.document()
        self.assertNotIn('/*style*/', page)
        self.assertNotIn('/*script*/', page)
        self.assertIn("default-src 'none'", page)
        self.assertEqual(re.findall(r'(?:src|href)="(?!#|\$\{m\[phone\]\}")[^"]*"|url\(|@import|https?://', page), [])

    def test_the_page_calls_only_what_exists(self):
        script = (haven_window.UI / 'app.js').read_text('utf-8')
        called = set(re.findall(r"call\('(\w+)'", script))
        self.assertTrue(called)
        self.assertEqual({name for name in called if not callable(getattr(haven_window.Api, name, None))}, set())
        pressed = set(re.findall(r'data-act="(\w+)"', script)) | set(re.findall(r"(?:button|flip)\('(\w+)'", script))
        known = set(re.findall(r'(?m)^  (?:async )?(\w+)(?:\(|:)', script.split('const acts = {')[1].split('\n};')[0]))
        self.assertEqual(pressed - known, set())

    def test_an_error_never_shows_its_details(self):
        with TemporaryDirectory() as folder:
            api = haven_window.Api(core.State(Path(folder) / 'state.json'))

            def fail():
                raise OSError('C:\\Users\\someone\\secret')
            self.assertNotIn('someone', json.dumps(api._alone(fail), ensure_ascii=False))
            self.assertRegex(api._state['errors'][0], r'^\d\d-\d\d \d\d:\d\d [\w.]+:\d+ OSError$')
            self.assertEqual(core.State(api._state.path)['errors'], api._state['errors'])
            self.assertNotIn('someone', api._state.path.read_text('utf-8'))
            api._busy.acquire()
            self.assertFalse(api._alone(lambda: {'done': True})['done'])

    def test_a_report_holds_no_address_or_path(self):
        with TemporaryDirectory() as folder:
            state = core.State(Path(folder) / 'state.json')
            state.set(breaks=[{'at': int(time.time()), 'kind': 'proxy', 'seconds': 40}])
            result = {**core.picture(seen(), None, 'failed'), 'tiles': core.tiles(seen(), None, 'proxy', 'on')}
            with patch.object(core, 'WINDOWS', False), patch.object(core, 'version', return_value='V'), \
                    patch.object(core, 'system_name', return_value=('S', True)), patch.object(core, 'strong', return_value=None):
                text = core.report(result, state)
        self.assertIn('断了 40 秒', text)
        self.assertEqual(re.findall(r'\d+\.\d+\.\d+|[A-Za-z]:\\|/home|/tmp', text), [])


    def test_an_unread_log_is_not_an_empty_one(self):
        import workbench_events
        result = {**core.picture(seen(), None, 'ok'), 'tiles': core.tiles(seen(), None, 'proxy', 'on')}
        with TemporaryDirectory() as folder, patch.object(core, 'WINDOWS', True), patch.object(core, 'running_client', return_value=None), \
                patch.object(core, 'system_name', return_value=('S', True)), patch.object(core, 'strong', return_value=None):
            state = core.State(Path(folder) / 'state.json')
            with patch.object(workbench_events, 'collect', side_effect=OSError):
                self.assertIn('读不到，这里可能不全，待核实', core.report(result, state))
            with patch.object(workbench_events, 'collect', return_value=logs()):
                self.assertIn('没有记到', core.report(result, state))
            for name, words in workbench_events.CHANNELS.items():
                for status in ('limit', 'unavailable', None):
                    with patch.object(workbench_events, 'collect', return_value=logs(name, status)):
                        text = core.report(result, state)
                        self.assertFalse(core.today(state)['complete'])
                        self.assertIn('没读全的日志：' + words, text)
                        self.assertNotIn('没有记到', text)


class GuardTests(unittest.TestCase):
    """The switch for one protection changes that one, and says it worked only when the firewall shows it."""
    def press(self, on, code, state, names=False):
        with patch.object(core, 'WINDOWS', True), patch.object(core, 'elevated', return_value=code) as call, \
                patch.object(core, 'guard_state', return_value=state), patch.object(core, '_names_guard', return_value=names), \
                patch.object(core, 'strong', return_value=None):
            return core.set_guard(on)['text'], call.call_args.args[0]

    def test_only_its_own_rules(self):
        for on, action in ((True, 'Resume'), (False, 'Suspend')):
            _, command = self.press(on, 0, 'on' if on else 'paused')
            self.assertEqual(Path(command[3]).name, 'Manage-WindowsKillSwitch.ps1')
            self.assertEqual(command[-2:], ['-Action', action])
            self.assertNotIn('CPPEK', ' '.join(command))

    def test_success_needs_the_exit_code_and_the_state(self):
        for on, good in ((True, {'on'}), (False, {'paused', 'absent'})):
            for code in (0, 1, 2):
                for state in ('on', 'paused', 'absent', 'partial', None):
                    text, _ = self.press(on, code, state)
                    done = '已恢复' in text or '已经解除' in text
                    self.assertEqual(done, code == 0 and state in good, (on, code, state, text))
        self.assertIn('什么都没改', self.press(False, None, 'on')[0])

    def test_the_other_guard_is_named_when_it_stays_on(self):
        self.assertIn('局域网 DNS 防护是另一项', self.press(False, 0, 'paused', True)[0])
        self.assertNotIn('DNS', self.press(False, 0, 'paused')[0])

    def test_the_state_is_what_the_tool_reads(self):
        for answer, expected in (('armed', 'on'), ('suspended', 'paused'), ('not-installed', 'absent'),
                                 ('partial', 'partial'), ('unverified', None)):
            out = json.dumps({'GuardState': answer, 'ForeignOrUnexpectedRules': None}).encode()
            self.assertEqual(self.read(out), expected)
        self.assertIsNone(self.read(json.dumps({'GuardState': 'armed', 'ForeignOrUnexpectedRules': ['x']}).encode()))
        self.assertIsNone(self.read(b''))
        self.assertEqual(core.tiles(seen(), None, 'proxy', 'partial')['guard']['state'], 'warn')

    def read(self, out):
        with patch.object(core, 'WINDOWS', True), patch.object(core.config_snapshot, '_trusted_windows_system_root', return_value='C'), \
                patch.object(core.config_snapshot, 'windows_powershell', return_value='p'), \
                patch.object(core.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, out)):
            return core.guard_state()


class BothProtectionsTests(unittest.TestCase):
    """A package with the background protection: releasing means both, and both are read back."""
    RULES = ('on', 'paused', 'absent', 'partial', None)
    LEAKS = ('off', 'normal', 'strict', 'closed', 'open', None)

    def press(self, on, rules, leaks, codes=(0, 0), protect='strict', why=''):
        """rules and leaks: what Windows shows before and after. codes: the tool for the rules, the background command."""
        def newer(leak):
            return {'leak': leak, 'protect': 'off' if leak == 'off' else protect, 'why': why, 'starting': leak == 'normal' and why == 'stopped'}
        run = MagicMock(side_effect=lambda arguments, program=None, wait=0: codes[1 if program else 0])
        deploy = SimpleNamespace(runtime_paths=lambda: ('haven.exe', 'haven.exe'))
        leaks = iter(leaks)
        last = [None]

        def read():
            last[0] = next(leaks, last[0])
            return newer(last[0])
        with patch.object(core, 'WINDOWS', True), patch.object(core, 'elevated', run), \
                patch.object(core, 'guard_state', side_effect=rules), patch.object(core, '_names_guard', return_value=False), \
                patch.object(core, 'strong', side_effect=read), patch.object(core.time, 'sleep'), \
                patch.dict(sys.modules, {'workbench_deploy': deploy}):
            answer = core.set_guard(on)
        return answer, [call.args[0][-1] for call in run.call_args_list]

    def test_released_only_when_nothing_of_either_is_left(self):
        for after in self.RULES:
            for leak in self.LEAKS:
                for codes in ((0, 0), (1, 0), (0, 1), (None, 0), (0, None)):
                    answer, done = self.press(False, ['on', after], ['strict', leak], codes)
                    good = codes == (0, 0) and after in ('paused', 'absent') and leak == 'off'
                    self.assertEqual('已经解除' in answer['text'], good, (after, leak, codes, answer))
                    self.assertEqual(done, ['Suspend'] if codes[0] is None else ['Suspend', '--protect-off'])
                    if leak in core.CUTS:
                        self.assertEqual(answer['state'], 'on')
                    elif leak is None and after != 'on':
                        self.assertIsNone(answer['state'])

    def test_the_background_one_alone_is_released_with_one_question(self):
        answer, done = self.press(False, ['absent'], ['strict', 'off'])
        self.assertEqual(done, ['--protect-off'])
        self.assertIn('已经解除', answer['text'])
        answer, _ = self.press(False, ['absent'], ['strict', 'strict'], (0, 1))
        self.assertIn('还开着，网络可能仍被拦着', answer['text'])
        text = self.press(False, ['absent'], ['strict', 'strict'], (0, None))[0]['text']
        self.assertTrue(text.startswith(core.REFUSED) and '还开着' in text, text)
        with patch.object(core, 'WINDOWS', True), patch.object(core, 'guard_state', return_value='absent'), \
                patch.object(core, 'strong', return_value={'leak': 'strict', 'protect': 'strict', 'why': ''}), \
                patch.object(core, '_names_guard', return_value=False), \
                patch.dict(sys.modules, {'workbench_deploy': SimpleNamespace(runtime_paths=MagicMock(side_effect=ValueError))}):
            self.assertIn('还开着，网络可能仍被拦着', core.set_guard(False)['text'])  # Even when it could not start.
        answer, done = self.press(False, ['paused', 'paused'], ['off', 'off'])
        self.assertEqual(done, ['Suspend'])
        self.assertIn('已经解除', answer['text'])

    def test_an_unread_one_is_released_too(self):
        answer, done = self.press(False, ['absent'], [None, None])
        self.assertEqual(done, ['--protect-off'])
        self.assertNotIn('已经解除', answer['text'])
        self.assertIn('待核实', answer['text'])

    def test_on_is_said_only_when_windows_shows_it_and_a_failure_gives_its_reason(self):
        for leak in self.LEAKS:
            for code in (0, 1, 2, None):
                answer, done = self.press(True, ['absent'], ['off', leak], (0, code), why='' if leak in core.CUTS else 'Windows 没有接受')
                self.assertEqual(done, ['--protect-strict'])
                self.assertEqual('已经打开' in answer['text'], code == 0 and leak in core.CUTS, (leak, code, answer))
                if code in (0, 1) and leak not in core.CUTS:
                    self.assertIn('原因：Windows 没有接受', answer['text'])
        answer, done = self.press(True, ['absent'], ['off'] + ['off'], protect='strict')
        self.assertNotIn('已经打开', answer['text'])
        answer, done = self.press(True, ['absent'], ['normal'], why='Cage 正在运行')
        self.assertEqual((answer['state'], done), ('waiting', []))
        self.assertIn('Cage 正在运行', answer['text'])
        self.assertEqual(self.press(True, ['paused', 'on'], ['off'])[1], ['Resume'])
        self.assertIn('已经打开', self.press(True, ['absent'], ['off', 'off', 'off', 'strict'])[0]['text'])  # A slow start.
        text = self.press(True, ['absent'], ['off', 'normal', 'normal', 'strict'], why='stopped')[0]['text']
        self.assertIn('已经打开', text)  # "Not running" is no reason yet while it is still starting.
        self.assertIn('过一会儿', self.press(True, ['absent'], ['off', 'normal'])[0]['text'])

    def test_one_answer_for_both(self):
        def both(rules, leak, protect='off'):
            return core.protection(rules, {'leak': leak, 'protect': protect, 'why': ''})
        self.assertEqual([both('absent', leak, 'strict') for leak in self.LEAKS], ['waiting', 'waiting', 'on', 'on', 'on', None])
        self.assertEqual([both(rules, 'off') for rules in self.RULES], list(self.RULES))
        self.assertEqual([both(rules, None) for rules in self.RULES], ['on', None, None, None, None])
        self.assertIsNone(both('absent', 'off', None))
        self.assertEqual([core.protection(rules, None) for rules in self.RULES], list(self.RULES))

    def test_the_state_is_read_from_the_package(self):
        def answer(**now):
            return SimpleNamespace(status=lambda: {'state': 'off', 'mode': 'off', **now}, HOLDS={'cage': 'Cage 正在运行'},
                                   STATES={'off': '没有开启', 'ok': '正常', 'paused': '暂停判断', 'settings': '设置读不出来，请重新选'}, CAUSES={'two': '有两条隧道'})
        with patch.object(core, 'WINDOWS', True):
            with patch.dict(sys.modules, {'network_recovery': answer(leak='strict', protect='strict', hold=None)}):
                self.assertEqual(core.strong(), {'leak': 'strict', 'protect': 'strict', 'starting': False, 'why': '',
                                                 'recovery': {'state': 'off', 'value': '没有开启', 'note': '', 'mode': 'off'}})
            for state, cause, expected in (('ok', None, ('ok', '正常', '')), ('paused', 'two', ('warn', '暂停判断', '有两条隧道')),
                                           ('settings', None, ('warn', '需要留意', '设置读不出来，请重新选')),
                                           ('new', 'new', ('unknown', '待核实', '没能确认是什么原因'))):
                with patch.dict(sys.modules, {'network_recovery': answer(leak='off', protect='off', hold=None, state=state, cause=cause)}):
                    self.assertEqual(tuple(core.strong()['recovery'].values()), (*expected, 'off'))
            with patch.dict(sys.modules, {'network_recovery': answer(leak='off', protect='strict', hold='cage')}):
                self.assertEqual(core.strong()['why'], 'Cage 正在运行')
            with patch.dict(sys.modules, {'network_recovery': answer(leak='off', protect='strict', hold='new')}):
                self.assertIn('没能确认', core.strong()['why'])
            for broken in (SimpleNamespace(status=MagicMock(side_effect=OSError)), SimpleNamespace(status=dict)):
                with patch.dict(sys.modules, {'network_recovery': broken}):
                    self.assertIsNone(core.strong()['leak'])
                    self.assertEqual(core.strong()['recovery']['state'], 'unknown')
        with patch.object(core, 'WINDOWS', False):
            self.assertIsNone(core.strong())

    @unittest.skipUnless(importlib.util.find_spec('network_recovery'), 'the background recovery')
    def test_every_reason_of_the_real_one_reaches_the_page(self):
        import network_recovery as real
        for state, words in real.STATES.items():
            shown = core._recovery(real, {'state': state})
            self.assertIn(words, (shown['value'], shown['note']))
            self.assertEqual(shown['state'] == 'ok', state == 'ok')
        with TemporaryDirectory() as folder, patch.object(core, 'WINDOWS', True), \
                patch.object(real, 'home', return_value=Path(folder)):
            for text, protect, guard in (('{', None, None), ('{"mode": "watch", "protect": "off"}', 'off', 'absent')):
                (Path(folder) / 'settings.json').write_text(text)
                newer = core.strong()
                self.assertEqual((newer['protect'], core.protection('absent', newer)), (protect, guard))
                self.assertEqual('设置文件读不出来' in newer['why'] and '设置文件读不出来' in newer['recovery']['note'], protect is None)


class DiagnosisTests(unittest.TestCase):
    """The report for a helper. Whatever stands in the sources, only this program's own words come out."""
    # Put together here, so that this file itself holds no address or home folder.
    SECRETS = ('203.0.113.' '77', '2001:db8:' ':77', 'https:' '//sub.example/api?to' 'ken=s3cr3tT0ken', 'hunter2-password', 'sk-' 'ant-api03-madeup',
               'made.up' '@' 'example.com', 'MadeUpUser', 'MadeUp-WiFi', '香港 01 节点', 'node-hk-01.example', 'C:\\Us' 'ers\\MadeUpUser\\v2rayN',
               '/Us' 'ers/MadeUpUser/notes', '这是一段聊天内容')

    def report(self, folder, *, windows=True, version_text='7.16.6.0'):
        import network_recovery as recovery
        import workbench_events
        everything, place = ' '.join(self.SECRETS), Path(folder)
        now = int(time.time())
        good = {'start': now - 90, 'cause': 'core', 'action': 'reload', 'seconds': 31, 'result': 'recovered', 'steps': []}
        (place / 'history.json').write_text(json.dumps([
            good, {**good, 'cause': everything}, {**good, 'result': everything}, {**good, 'note': everything}]), 'utf-8')
        (place / 'settings.json').write_text(json.dumps({'mode': 'recover', 'protect': 'strict', 'note': everything}), 'utf-8')
        (place / 'drill.json').write_text(json.dumps({'time': now, 'result': 'held', 'why': None, 'seen': {}, 'cut': 5, 'back': 3, 'note': everything}), 'utf-8')
        (place / 'state.json').write_text(json.dumps({
            'client': self.SECRETS[10], 'errors': [f'01-02 10:00 {x}' for x in self.SECRETS] + ['01-02 10:00 haven_core.py:12 OSError'],
            'breaks': [{'at': now - 5, 'kind': 'proxy', 'seconds': 4, 'note': everything}, {'at': now, 'kind': everything, 'seconds': 4}]}), 'utf-8')
        state = core.State(place / 'state.json')
        seen_ = {**seen(), 'address': everything}
        result = {**core.picture(seen_, None, 'failed', client='v2rayN'), 'tiles': core.tiles(seen_, None, 'proxy', 'on'), 'extra': everything}
        found = logs()
        next(iter(found.values()))['events'] = [{'kind': everything, 'at': now, 'text': everything}]
        with patch.object(core, 'WINDOWS', windows), patch.object(core, 'MAC', False), patch.object(recovery, 'home', return_value=place), \
                patch.object(core, 'processes', return_value={'v2rayn': 4, everything: 5}), patch.object(core, '_program', return_value=Path(self.SECRETS[10])), \
                patch.object(core, 'powershell', return_value=version_text), patch.object(core, 'system_name', return_value=('Windows 11', True)), \
                patch.object(core, '_unix', return_value=None), patch.object(workbench_events, 'collect', return_value=found), \
                patch.dict(os.environ, {'USERNAME': 'MadeUpUser', 'COMPUTERNAME': 'MadeUpUser-PC'}):
            return core.report(result, state)

    def test_no_secret_from_any_source_reaches_it(self):
        for version in ('7.16.6.0', ' '.join(self.SECRETS), '203.0.113.77.5 ' + self.SECRETS[3], ''):
            for windows in (True, False):
                with self.subTest(version=version, windows=windows), TemporaryDirectory() as folder:
                    text = self.report(folder, windows=windows, version_text=version)
                    for secret in self.SECRETS + (folder, 'MadeUp', 'example', '节点 01', 'token'):
                        self.assertNotIn(secret, text)

    def test_what_a_helper_needs_is_in_it(self):
        with TemporaryDirectory() as folder:
            text = self.report(folder)
        for words in ('Claude Haven：' + core.version(), '系统：Windows 11', '代理软件：v2rayN 7.16.6', '虚拟网卡：看到了', '联网检查：开着',
                      '掉线自动恢复：', '后台的断网保护：', '上次断网演练：', '断了 31 秒  代理内核停了  请 v2rayN 重启了一次服务  操作后恢复',
                      '断了 4 秒', 'haven_core.py:12 OSError'):
            self.assertIn(words, text)

    def test_an_adapter_that_is_up_and_not_used_is_told_apart(self):
        with TemporaryDirectory() as folder, patch.object(core, 'WINDOWS', False), patch.object(core, 'strong', return_value=None):
            state = core.State(Path(folder) / 'state.json')
            for up, words in ((True, '但流量没有走它'), (False, '没看到'), (None, '没读出来')):
                look = seen('direct', up=up)
                result = {**core.picture(look, None, 'ok'), 'tiles': core.tiles(look, None, 'proxy', 'on'), 'adapter': up}
                self.assertIn('虚拟网卡：' + ('看到了，' if up else '') + words, core.report(result, state))

    def test_what_is_saved_is_what_was_shown(self):
        with TemporaryDirectory() as folder:
            api = haven_window.Api(core.State(Path(folder) / 'state.json'))
            target = Path(folder) / 'report.txt'
            api._result, api._window = {}, SimpleNamespace(create_file_dialog=lambda *_, **__: [str(target)])
            with patch.object(core, 'report', side_effect=['first', 'second']), patch.dict(sys.modules, {'webview': MagicMock()}):
                shown = api.report()
                self.assertFalse(target.exists())
                api.export()
            self.assertEqual((shown, target.read_text()), ('first', 'first'))


class SettingsTests(unittest.TestCase):
    def updates(self, answer):
        opened = MagicMock()
        opened.return_value.__enter__.return_value.read.return_value = answer
        with patch('urllib.request.urlopen', opened), patch.object(core, 'version', return_value='0.9.0'):
            return core.updates(), opened

    def test_updates_only_tell(self):
        body = '## 下载安装\n[x](https://a.example)\n\n## 这次更新\n\n- **新**的[页面](https://a.example/b)\n\n## 其他\n别的'
        answer, opened = self.updates(json.dumps({'tag_name': 'v0.10.0', 'body': body}).encode())
        self.assertEqual((answer['newer'], answer['news']), (True, '- 新的页面'))
        self.assertIn('0.10.0', answer['text'])
        self.assertEqual(opened.call_count, 1)
        self.assertEqual(opened.call_args.args[0].full_url, core.NEWS)
        for tag in ('v0.9.0', '0.8.9'):
            answer = self.updates(json.dumps({'tag_name': tag, 'body': None}).encode())[0]
            self.assertEqual((answer['done'], answer['newer']), (True, False))
        for broken in (b'', b'[]', b'{"tag_name": "https://evil.example"}', b'{"tag_name": null}'):
            answer = self.updates(broken)[0]
            self.assertEqual((answer['done'], answer['newer']), (False, False))

    def test_nothing_asks_for_updates_or_changes_the_zone_by_itself(self):
        script = (haven_window.UI / 'app.js').read_text('utf-8')
        for name in ('updates', 'set_zone', 'drill', 'report'):
            self.assertEqual(script.count(f"call('{name}'"), 1, name)
        acts = script.split('const acts = {')[1].split('\n};')[0]
        for name in ('updates', 'set_zone', 'drill', 'report'):
            self.assertIn(f"call('{name}'", acts)

    def test_the_zone_is_called_changed_only_when_it_reads_so(self):
        import taipei_time
        good, bad = {'matched': True, 'message': '好了'}, {'matched': False, 'message': '不符'}

        def press(before, after, code=0):
            with patch.object(taipei_time, 'check', side_effect=[before, after]), patch.object(core, 'WINDOWS', True), \
                    patch.object(core, 'elevated', return_value=code) as call:
                return core.set_zone(), call
        answer, call = press(bad, good)
        self.assertEqual((answer['done'], call.call_count), (True, 1))
        self.assertIn('Taipei Standard Time', call.call_args.args[0][1])
        self.assertFalse(press(bad, bad)[0]['done'])
        self.assertIn('没有得到许可', press(bad, good, None)[0]['text'])
        self.assertEqual(press(good, good)[1].call_count, 0)
        for code, output, refused in ((126, b'', True), (0, b'', False)):
            with patch.object(taipei_time, 'check', side_effect=[bad, good]), patch.object(core, 'WINDOWS', False), patch.object(core, 'MAC', False), \
                    patch.object(taipei_time, '_timedatectl', return_value='/usr/bin/timedatectl'), \
                    patch.object(core.subprocess, 'run', return_value=subprocess.CompletedProcess([], code, output, output)) as run:
                self.assertEqual(core.set_zone()['done'], not refused)
                self.assertEqual(run.call_args.args[0], ['/usr/bin/pkexec', '/usr/bin/timedatectl', 'set-timezone', 'Asia/Taipei'])

    def test_a_drill_is_fine_only_when_it_proved_it(self):
        def press(code, last, leak='strict'):
            with patch.object(core, 'WINDOWS', True), patch.object(core, 'strong', return_value={'leak': leak}), \
                    patch.object(core, '_background', return_value=code) as call, patch.object(core, 'last_drill', return_value=last):
                return core.drill(), call.call_count
        now = int(time.time()) + 1
        held, leaked, unclear = ({'state': s, 'text': s, 'at': now} for s in ('ok', 'bad', 'warn'))
        self.assertEqual(press(0, held), ({'done': True, 'text': 'ok'}, 1))
        self.assertEqual([press(1, leaked)[0], press(1, unclear)[0]], [{'done': False, 'text': 'bad'}, {'done': False, 'text': 'warn'}])
        for answer in (press(0, None), press(1, None), press(1, held), press(0, {**held, 'at': 1}), press(1, {**leaked, 'at': 1})):
            self.assertIn('不能当成有效', answer[0]['text'])
        for code in (None, 2):
            self.assertIn('没有断过', press(code, held)[0]['text'])
        for leak in ('off', 'normal', 'closed', None):
            self.assertEqual(press(0, held, leak)[1], 0)


class UnixGuardTests(unittest.TestCase):
    """Mac and Linux: the same switch on their own protection."""
    def press(self, on, states, code=0):
        import leak_unix
        rows = iter(states)
        last = [None]

        def status():
            last[0] = next(rows, last[0])
            return dict(zip(('protect', 'leak', 'hold'), last[0]))
        module = SimpleNamespace(status=status, HOLDS=leak_unix.HOLDS, change=MagicMock(return_value=code))
        with patch.object(core, 'WINDOWS', False), patch.object(core, '_unix', return_value=module), patch.object(core.time, 'sleep'), \
                patch.object(core, '_names_guard', return_value=None):
            return core.set_guard(on), [c.args[0] for c in module.change.call_args_list]

    def test_on_and_off_are_read_back(self):
        off, strict, starting = ('off', 'off', None), ('strict', 'strict', None), ('strict', None, 'stopped')
        answer, asked = self.press(True, [off, starting, starting, strict])
        self.assertEqual((answer['state'], asked), ('on', ['strict']))
        self.assertIn('已经打开', answer['text'])
        answer, asked = self.press(True, [off, ('strict', 'off', 'account')])
        self.assertEqual(answer['state'], 'waiting')
        self.assertIn('服务模式', answer['text'])
        self.assertIn('没有得到许可', self.press(True, [off, off], code=2)[0]['text'])
        answer, asked = self.press(False, [strict, off])
        self.assertEqual((answer['state'], asked), ('absent', ['off']))
        self.assertIn('已经解除', answer['text'])
        answer, _ = self.press(False, [strict, strict], code=1)
        self.assertIn('没有全部解除', answer['text'])
        self.assertIn('还开着', answer['text'])
        self.assertNotIn('已经解除', self.press(False, [strict, ('strict', None, 'stopped')])[0]['text'])

    def test_a_computer_that_cannot_says_so(self):
        with patch.object(core, 'WINDOWS', False), patch.object(core, '_unix', return_value=None):
            self.assertEqual(core.guard_state(), 'none')
            self.assertIn('用不了', core.set_guard(True)['text'])
        import leak_unix
        with patch.object(leak_unix, 'supported', return_value=True):
            for mac, there in ((False, True), (True, False)):  # Not offered on a Mac before it was seen to work there.
                with patch.object(core, 'WINDOWS', False), patch.object(core, 'MAC', mac):
                    self.assertEqual((core._unix() is not None, core.strong() is not None, core.guard_state()), (there, there, 'absent' if there else 'none'))


class RecoverySwitchTests(unittest.TestCase):
    """Automatic recovery: on after one yes, never beside Cage, and only called on when Windows shows it."""
    def press(self, on, modes, *, cage=False, code=0):
        states = iter([{'recovery': {'mode': m, 'value': '没有开启'}} for m in modes])
        with patch.object(core, 'strong', side_effect=lambda: next(states)), patch.object(core, '_cage', return_value=cage), \
                patch.object(core, '_background', return_value=code) as command:
            return core.set_recovery(on), [c.args[0] for c in command.call_args_list]

    def test_only_what_was_read_back_counts(self):
        self.assertEqual([self.press(True, ['off', 'recover'])[0]['done'], self.press(False, ['recover', 'off'])[0]['done']], [True, True])
        self.assertEqual(self.press(True, ['off', 'recover'])[1] + self.press(False, ['recover', 'off'])[1], ['--recovery-on', '--recovery-off'])
        for code, words in ((None, '没有得到许可'), (2, '没有得到许可'), (1, '没有打开成功'), (0, '没有打开成功')):
            answer = self.press(True, ['off', 'off'], code=code)[0]
            self.assertFalse(answer['done'])
            self.assertIn(words, answer['text'])
        self.assertFalse(self.press(False, ['recover', None], code=0)[0]['done'])  # Unread is not off.

    def test_never_beside_cage_and_off_always_works(self):
        for cage in (True, None):
            answer, commands = self.press(True, ['off'], cage=cage)
            self.assertEqual((answer['done'], commands), (False, []))
            self.assertIn('Cage', answer['text'])
            self.assertEqual(self.press(False, ['recover', 'off'], cage=cage)[1], ['--recovery-off'])

    def test_the_first_run_offers_it_only_where_it_can_work(self):
        def row(client, mode, cage=False):
            with patch.object(core, 'WINDOWS', True), patch.object(core, 'system_name', return_value=('Windows 11', True)), \
                    patch.object(core, 'running_client', return_value=client), patch.object(core, 'claude_program', return_value=Path('x')), \
                    patch.object(core, 'client_settings', return_value=None), patch.object(core, '_proxy_programs', return_value=[]), \
                    patch.object(core, 'strong', return_value={'recovery': {'mode': mode}}), patch.object(core, '_cage', return_value=cage):
                answer = core.setup({})
            return next((r['state'] for r in answer['rows'] if r['name'] == '掉线自动恢复'), None), 'recovery' in answer['install']
        self.assertEqual(row('v2rayN', 'off'), ('add', True))
        self.assertEqual(row(None, 'off'), ('add', True))  # v2rayN is installed in the same step.
        self.assertEqual(row('v2rayN', 'recover'), ('ok', False))
        self.assertEqual(row('Clash Verge', 'off'), (None, False))
        for mode, cage in (('off', True), ('off', None), (None, False)):
            self.assertEqual(row('v2rayN', mode, cage), ('warn', False))

    def test_the_strong_protection_is_offered_once_and_only_when_it_can_work(self):
        good = dict(newer={'leak': 'off', 'protect': 'off'}, rules='absent', client='v2rayN', cage=False, asked=False, windows=True)

        def offer(**change):
            now = {**good, **change}
            with patch.object(core, 'WINDOWS', now['windows']), patch.object(core, 'strong', return_value=now['newer']), \
                    patch.object(core, 'guard_state', return_value=now['rules']), patch.object(core, 'running_client', return_value=now['client']), \
                    patch.object(core, '_cage', return_value=now['cage']):
                return core.guard_offer({'asked': now['asked']})
        self.assertTrue(offer())
        for change in (dict(asked=True), dict(windows=False), dict(newer=None), dict(newer={'leak': None, 'protect': 'off'}),
                       dict(newer={'leak': 'normal', 'protect': 'normal'}), dict(rules='on'), dict(rules=None), dict(client='Clash Verge'),
                       dict(client=None), dict(cage=True), dict(cage=None)):
            self.assertFalse(offer(**change), change)
        with TemporaryDirectory() as folder:
            api = haven_window.Api(core.State(Path(folder) / 'state.json'))
            api.guard_asked()
            self.assertTrue(core.State(Path(folder) / 'state.json')['asked'])


class OfflineCheckTests(unittest.TestCase):
    """With the online check off, nothing leaves the computer: no name, no website, no trial connection."""
    def look(self, online, kind='tunnel', guard='absent', newer=None, port=None):
        check = core.exit_check
        with patch.object(check, '_ask', return_value='answered') as ask, patch.object(check, '_refused', return_value=True) as tried, \
                patch.object(check, 'path', side_effect=lambda address: 'none' if ':' in address else kind), \
                patch.object(check, '_servers', return_value=['192.0.2.1', '192.0.2.2']), \
                patch.object(check.link, 'observe_tunnel', return_value=kind == 'tunnel'), patch.object(core, 'MAC', False), \
                patch.object(core, 'site', return_value='ok') as site, patch.object(core, 'guard_state', return_value=guard), \
                patch.object(core, 'strong', return_value=newer), patch.object(core, 'running_client', return_value=None), \
                patch.object(core.machine_setup, 'local_port', return_value=port), \
                patch.object(core.socket, 'create_connection', side_effect=OSError) as connect:
            result, beat = core.check(online), core.pulse(online)
        return result, beat, (ask.call_count, tried.call_count, site.call_count + connect.call_count)

    def test_off_sends_nothing(self):
        for kind in ('tunnel', 'direct', 'other', 'blocked', 'none'):
            self.assertEqual(self.look(False, kind)[2], (0, 0, 0), kind)
            self.assertEqual(self.look(False, kind, port=8080)[2], (0, 0, 0), kind)
        self.assertGreater(self.look(True)[2][0], 1)

    def test_off_leaves_the_proxy_port_alone(self):
        """A real listener on this computer: no connection arrives, from the watch or from the look after sign-in."""
        with socket.socket() as proxy:
            proxy.bind(('127.0.0.1', 0))
            proxy.listen()
            proxy.settimeout(.3)
            with patch.object(core.exit_check, 'path', return_value='direct'), \
                    patch.object(core.machine_setup, 'local_port', return_value=proxy.getsockname()[1]), \
                    patch.object(core, 'check', return_value={'level': 'warn'}) as check:
                self.assertEqual(core.pulse(False), 'route')
                self.assertEqual(core.boot_check({'online': False}), 0)
                self.assertRaises(TimeoutError, proxy.accept)
                self.assertEqual(core.pulse(True), 'ok')  # The same listener does notice a real look.
                proxy.accept()[0].close()
        check.assert_called_once_with(False)

    def test_off_with_only_the_system_proxy_is_not_called_broken(self):
        result, beat, _ = self.look(False, 'direct', port=8080)
        self.assertEqual((result['level'], result['mode'], result['broken'], beat), ('warn', 'system', None, 'route'))
        self.assertEqual([stop['note'] for stop in result['stops']], ['已联网', '没有查', core.UNSURE, '没有查'])

    def test_off_says_what_was_not_looked_at(self):
        result, beat, _ = self.look(False)
        self.assertEqual((result['level'], result['tiles']['names']['value'], beat), ('warn', '没有查', 'route'))
        self.assertIn('联网检查关着', result['text'])
        self.assertEqual([stop['note'] for stop in result['stops']], ['已联网', '没有查', core.UNSURE, '没有查'])

    def test_off_reads_the_rules_instead_of_trying_them(self):
        self.assertEqual(self.look(False, 'direct', 'on')[0]['tiles']['address']['value'], '没有漏出')
        self.assertEqual(self.look(False, 'direct', 'absent')[0]['tiles']['address']['value'], '会露出来')

    def test_the_page_shows_the_background_protection_and_its_reason(self):
        for leak, why, expected in (('strict', '', ('ok', '开着', '')), ('strict', 'x', ('warn', '开着', 'x')), ('off', 'x', ('warn', '还没生效', 'x')),
                                    (None, 'x', ('unknown', '待核实', 'x'))):
            tile = self.look(True, newer={'leak': leak, 'protect': 'strict', 'why': why})[0]['tiles']['guard']
            self.assertEqual((tile['state'], tile['value'], tile['note']), expected)

    def test_a_silent_proxy_is_not_back_because_nobody_asks_any_more(self):
        with TemporaryDirectory() as folder:
            watch = core.Watch(core.State(Path(folder) / 'state.json'))
            for now, look in ((0, 'ok'), (20, 'proxy'), (25, 'proxy'), (45, 'route')):
                watch.step(now, look)
            self.assertTrue(watch.state['breaks'][0]['open'])
            watch = core.Watch(core.State(Path(folder) / 'other.json'))
            for now, look in ((0, 'route'), (20, 'direct'), (25, 'direct'), (45, 'route')):
                watch.step(now, look)
            self.assertEqual(watch.state['breaks'], [{'at': 20, 'kind': 'direct', 'seconds': 25}])


class ElevatedTests(unittest.TestCase):
    def test_powershell_7_modules_are_not_handed_on(self):
        """With them the kill switch could be paused but never resumed."""
        seen = []
        shell = MagicMock()
        shell.ShellExecuteExW.side_effect = lambda _: seen.append(dict(os.environ)) or 0
        with patch.dict(os.environ, {'PSMODULEPATH': r'C:\Program Files\PowerShell\7\Modules', 'KEPT': '1'}), \
                patch.object(core.ctypes, 'WinDLL', return_value=shell, create=True), \
                patch.object(core.config_snapshot, '_trusted_windows_system_root', return_value=r'C:\Windows'), \
                patch.object(core.config_snapshot, 'windows_powershell', return_value='powershell.exe'):
            self.assertIsNone(core.elevated(['-File', 'x.ps1']))
        self.assertEqual((seen[0].get('PSMODULEPATH'), seen[0]['KEPT']), (None, '1'))

    def test_the_application_itself_gets_only_its_command(self):
        seen = []
        shell = MagicMock()
        shell.ShellExecuteExW.side_effect = lambda info: seen.append((info._obj.file, info._obj.arguments, info._obj.verb)) or 0
        with patch.object(core.ctypes, 'WinDLL', return_value=shell, create=True), \
                patch.object(core, 'WINDOWS', True), \
                patch.object(core.config_snapshot, '_trusted_windows_system_root', return_value=r'C:\Windows'):
            for paths, arguments in ((('haven.exe', 'haven.exe'), '--protect-off'), (('python.exe', 'a b.py'), '-I -S -B "a b.py" --protect-off')):
                with patch.dict(sys.modules, {'workbench_deploy': SimpleNamespace(runtime_paths=lambda: paths)}):
                    self.assertIsNone(core._background('--protect-off'))
                self.assertEqual(seen.pop(), (paths[0], arguments, 'runas'))


@unittest.skipUnless(shutil.which('node'), 'Node.js')
class RestartTests(unittest.TestCase):
    """What the page says after a restart comes from the check that followed it."""
    SCRIPT = """
const vm = require('node:vm'), code = require('node:fs').readFileSync(process.argv[1], 'utf8');
(async () => {
  const out = [];
  for (const after of JSON.parse(process.argv[2])) {
    const said = [], box = { document: { addEventListener() {} }, setTimeout: f => f(), remember: t => said.push(t),
      window: { addEventListener() {}, pywebview: { api: { restart: async () => ({ done: true, text: '' }),
        check: async () => { if (!after) throw new Error(); return after; }, today: async () => ({ rows: [] }) } } } };
    vm.createContext(box); vm.runInContext(code, box);
    await vm.runInContext("show = () => {}; toast = remember; seen = { broken: 'proxy' }; acts.restart()", box);
    out.push(said.at(-1));
  }
  console.log(JSON.stringify(out));
})();"""

    def test_only_a_good_new_check_says_it_is_over(self):
        cases = [None, {'broken': None, 'level': 'bad', 'title': 'x'}, {'broken': None, 'level': 'warn', 'title': 'x'},
                 {'broken': 'exit', 'level': 'bad', 'title': 'x'}, {'broken': None, 'level': 'good', 'title': 'x'}]
        out = subprocess.run(['node', '-e', self.SCRIPT, str(Path(core.__file__).with_name('ui') / 'app.js'), json.dumps(cases)],
                             capture_output=True, check=True, timeout=30).stdout
        self.assertEqual([text.startswith('好了') for text in json.loads(out)], [False] * 4 + [True], out.decode())


class MacTests(unittest.TestCase):
    def test_the_systems_own_adapters_are_not_a_proxy(self):
        plain = ('lo0: flags=8049<UP> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n'
                 'utun0: flags=8051<UP,POINTOPOINT,RUNNING> mtu 1500\n\tinet6 fe80::1%utun0 prefixlen 64\n'
                 'en0: flags=8863<UP> mtu 1500\n\tinet 192.0.2.7 netmask 0xffffff00\n')
        proxy = plain + 'utun4: flags=8051<UP,POINTOPOINT,RUNNING> mtu 9000\n\tinet 198.18.0.1 --> 198.18.0.1\n'
        for text, expected in ((plain, False), (proxy, True), ('', False)):
            with patch.object(core.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, text.encode())):
                self.assertIs(core.mac_tunnel(), expected)

    def test_the_router_is_never_contacted_to_find_a_route(self):
        check = core.exit_check
        with patch.object(check.sys, 'platform', 'darwin'), patch.object(check, '_unix_kind', return_value='direct') as table, \
                patch.object(check.socket, 'socket', side_effect=AssertionError('contacted')):
            self.assertEqual(check.path('192.168.1.1'), 'direct')
            self.assertEqual(check.path('fe80::1'), 'direct')
            table.side_effect = OSError
            self.assertEqual(check.path('192.168.1.1'), 'unknown')


class MovedToolsTests(unittest.TestCase):
    """What only the older window could do before it went."""
    def test_rules_for_a_computer_are_the_repository_s_own(self):
        import build_routing
        api = haven_window.Api(core.State())
        with patch.object(api, '_save', side_effect=lambda *a: a):
            for kind, ending in (('v2rayn', '.json'), ('clash', '.yaml'), ('singbox', '.json')):
                name, data, text = api.rule_file(kind)
                self.assertEqual((data.decode(), name), (build_routing.export_client_rules(kind)[0], f'claude-haven-{kind}{ending}'))
                self.assertIn('已经保存', text)
            self.assertEqual(json.loads(api.rule_file('v2rayn')[1]),
                             json.loads((Path(core.__file__).with_name('routing-claude-ecosystem.json')).read_bytes()))
            self.assertRaises(ValueError, api.rule_file, '../x')

    def test_whole_computer_routing_says_what_it_read_and_only_opens_the_guide(self):
        import machine_network
        with patch.object(core, 'WINDOWS', False):
            self.assertIsNone(core.whole())
        api = haven_window.Api(core.State())
        with patch.object(core, 'WINDOWS', True):
            for state, shown, kept, running in (('none', 'off', False, False), ('live', 'ok', True, True), ('active', 'warn', True, True),
                                                ('idle', 'warn', True, False), ('record', 'warn', True, False), ('unread', 'unknown', True, False)):
                with patch.object(machine_network, 'profile', return_value=state):
                    seen_ = api.whole()
                    self.assertEqual((seen_['state'], seen_['set'], seen_['running']), (shown, kept, running))
            for what, command in (('set', machine_network.INSTALL), ('undo', machine_network.UNDO)):
                for opened in (True, False):
                    with patch.object(machine_network, 'launch', return_value=opened) as launch:
                        self.assertIs(api.whole(what)['done'], opened)
                        launch.assert_called_once_with(command)

    def test_no_way_back_to_the_older_window_or_the_dedicated_account(self):
        page = haven_window.document()
        for word in ('旧版工具', '旧版界面', '专用账户', 'classic'):
            self.assertNotIn(word, page)
        source = Path(haven_window.__file__).read_text('utf-8')
        self.assertNotIn('desktop_check', source)
        with patch.object(core, 'WINDOWS', True), patch.object(haven_window, '_webview2', return_value=None), \
                patch.object(haven_window, '_tell') as tell, patch.object(haven_window, '_ask', return_value=False) as ask:
            self.assertFalse(haven_window.available())
            tell.assert_not_called()
            with patch.object(haven_window, '_add_webview2', side_effect=OSError):
                ask.return_value = True
                self.assertFalse(haven_window.available())
            self.assertIn('没有装上', tell.call_args.args[0])

    def test_first_run_names_an_older_edition_that_is_still_there(self):
        with TemporaryDirectory() as folder, patch.object(core, 'WINDOWS', True), patch.object(core, 'system_name', return_value=('Windows 11', True)), \
                patch.object(core, 'running_client', return_value='Clash'), patch.object(core, 'claude_program', return_value=Path('x')), \
                patch.object(core, 'client_settings', return_value=None), patch.object(core, '_proxy_programs', return_value=[]), patch.dict(os.environ, ProgramFiles=folder):
            self.assertEqual(core.setup({})['rows'][-1]['note'], '没有残留')
            (Path(folder) / 'Claude Haven Workbench').mkdir()
            self.assertEqual(core.setup({})['rows'][-1]['state'], 'warn')


class PhoneTests(unittest.TestCase):
    def test_the_app_hands_out_the_repository_files_unchanged(self):
        root = Path(core.__file__).with_name('mobile')
        for kind, name in (('android', 'android-v2rayng-claude-routing.json'), ('iphone', 'shadowrocket-local-proxy.conf')):
            self.assertEqual(core.phone_file(kind), (root / name).read_bytes())
            with TemporaryDirectory() as folder:
                api = haven_window.Api(core.State(Path(folder) / 'state.json'))
                with patch.object(api, '_save', side_effect=lambda n, data, text: (n, data)) as save:
                    self.assertEqual(api.phone_file(kind), (name, (root / name).read_bytes()))
                save.assert_called_once()
        data = core.phones()
        self.assertTrue(data['android'].startswith('data:') and data['iphone'].startswith('data:'))
        self.assertEqual(base64.b64decode(data['android'].split(',')[1]),
                         (root / 'android-v2rayng-claude-routing-qr.png').read_bytes())

    def test_the_names_to_compare_are_the_eight_rules(self):
        self.assertEqual([(r['name'], r['way']) for r in core.phones()['rules']], [
            ('Block QUIC', '拦下'), ('Claude+Google', '走代理'), ('Anthropic v4', '走代理'), ('Anthropic v6', '拦下'),
            ('LAN IP', '直连'), ('LAN+CN Domain', '直连'), ('CN IP', '直连'), ('Proxy Fallback', '走代理')])

    def test_the_iphone_code_was_read_back_for_this_address(self):
        # The picture was decoded when it was made. Change both together.
        code = Path(core.__file__).with_name('ui') / 'iphone-qr.svg'
        self.assertEqual(core.IPHONE_URL, 'https://raw.githubusercontent.com/rumpelpalmour757-lgtm/claude-haven/main/mobile/shadowrocket-local-proxy.conf')
        self.assertEqual(hashlib.sha256(code.read_bytes()).hexdigest(), '1a6bdee21d58715a47c6b954ad3b1d76ee0297662bd29789160b67c3d4234fd1')


if __name__ == '__main__':
    unittest.main()

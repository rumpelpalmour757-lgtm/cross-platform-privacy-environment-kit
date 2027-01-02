"""Leak protection for Mac and Linux. The decisions run in a real shell with stand-ins for the system.

The real filters are tested in tools/ci/unix_leak_live.py on hosted machines.
"""
from contextlib import redirect_stderr
import io
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import leak_unix as unix

CUT = unix.SCRIPT.index('[ "$(id -u)" = 0 ] || exit 1')
STUBS = r"""
DIR=$1
in_force() { [ -s "$DIR/now" ]; }
is_closed() { [ "$(cat "$DIR/now")" = closed ]; }
release() { echo release >> "$DIR/log"; : > "$DIR/now"; }
load() { text=$(cat); echo load >> "$DIR/log"; [ -z "$REFUSE" ] || return 1
    case $text in *192.168.*) echo open ;; *) echo closed ;; esac > "$DIR/now"; echo "$text" > "$DIR/loaded"; }
core_accounts() { echo "$CORE"; }
core_running() { [ "$CORE$OWN" ]; }
cage_running() { [ "$CAGE" ]; }
tunnel_up() { [ "$TUNNEL" ]; }
six_covered() { [ -z "$SIX" ]; }
page() { in_force && [ "$BREAKS" ] && return 1; [ -z "$OFFLINE" ]; }
"""


@unittest.skipUnless(os.access('/bin/sh', os.X_OK), 'POSIX shell')
class ShellTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def shell(self, text, *arguments, **variables):
        done = subprocess.run(['/bin/sh', '-c', unix.SCRIPT[:CUT] + STUBS + text, 'x', str(self.folder), *arguments],
                              capture_output=True, text=True, timeout=20,
                              env={k: '' for k in ('CORE', 'OWN', 'CAGE', 'TUNNEL', 'SIX', 'BREAKS', 'OFFLINE', 'REFUSE')} | variables)
        self.assertEqual(done.stderr, '')
        return done.stdout

    def turn(self, level, times=1, **variables):
        """One or more rounds. Returns (what is loaded, reason, what was done)."""
        (self.folder / 'log').write_text('')
        out = self.shell(f'LEVEL={level}; HOLD=$HELD; for _ in $(seq {times}); do turn; done; echo "${{HOLD:--}}"',
                         **{'HELD': '', **variables})
        now = self.folder / 'now'
        return ((now.read_text().strip() if now.exists() else '') or 'off', out.strip(),
                (self.folder / 'log').read_text().split())

    READY = dict(CORE='0', TUNNEL='1')

    def test_nothing_is_switched_on_without_a_working_proxy(self):
        for level in unix.LEVELS:
            for state, hold in ((dict(), 'proxy'), (dict(CORE='0'), 'proxy'), (dict(TUNNEL='1'), 'proxy'),
                                (dict(OWN='501', TUNNEL='1'), 'account'), (dict(self.READY, OFFLINE='1'), 'proxy'),
                                (dict(self.READY, CAGE='1'), 'cage')):
                with self.subTest(level=level, state=state):
                    self.assertEqual(self.turn(level, **state), ('off', hold, []))

    def test_it_is_switched_on_when_everything_fits(self):
        for level, stored in (('normal', 'open'), ('strict', 'open'), ('gate', 'closed')):
            with self.subTest(level=level):
                self.setUp()
                self.assertEqual(self.turn(level, **self.READY), ('open', '-', ['load']))
                kept = (self.folder / 'rules').read_text()
                self.assertEqual('192.168.' in kept, stored == 'open')
                self.assertEqual(self.turn(level, times=3, **self.READY), ('open', '-', []))

    def test_a_protection_that_breaks_pages_is_taken_back_and_not_tried_again(self):
        for level in unix.LEVELS:
            self.assertEqual(self.turn(level, times=4, **self.READY, BREAKS='1'), ('off', 'broken', ['load', 'release']))
            self.assertFalse((self.folder / 'rules').exists())  # Nothing of it returns after a restart.
        self.assertEqual(self.turn('strict', **self.READY, REFUSE='1'), ('off', 'refused', ['load', 'release']))

    def test_when_the_proxy_stops_normal_lets_go_and_the_others_never_do(self):
        for level, now in (('normal', 'off'), ('strict', 'open'), ('gate', 'open'), ('gate', 'closed')):
            for state in (dict(), dict(CORE='0'), dict(TUNNEL='1'), dict(CAGE='1')):
                with self.subTest(level=level, state=state):
                    (self.folder / 'now').write_text('closed' if now == 'closed' else 'open')
                    (self.folder / 'accounts').write_text('0')
                    self.assertEqual(self.turn(level, times=3, **state)[0], now)
                    self.assertEqual('release' in self.turn(level, **state)[2], False)

    def test_the_gate_opens_only_after_the_checks(self):
        (self.folder / 'accounts').write_text('0')
        for state, now in ((dict(self.READY, SIX='1'), 'closed'), (dict(self.READY, OFFLINE='1'), 'closed'),
                           (self.READY, 'open')):
            (self.folder / 'now').write_text('closed')
            self.assertEqual(self.turn('gate', **state)[0], now)

    def test_another_core_is_added_without_forgetting_the_first(self):
        for level in ('strict', 'gate'):
            self.setUp()
            self.turn(level, **self.READY)
            self.assertEqual(self.turn(level, CORE='977', TUNNEL='1')[2], ['load'])
            self.assertEqual((self.folder / 'accounts').read_text().split(), ['0', '977'])
            self.assertEqual(self.turn(level, CORE='977', TUNNEL='1')[2], [])

    def test_programs_are_read_by_name_and_ended_ones_do_not_count(self):
        ps = '''ps() { printf '%s\n' "Ss 0 /opt/a b/sing-box" "Z 0 claude-cage <defunct>" "R+ 501 /Applications/Claude Cage" "S 0 kthreadd"; }; '''
        real = unix.SCRIPT[unix.SCRIPT.index('cage_running() {'):unix.SCRIPT.index('# The adapter an')]
        self.assertEqual(self.shell(ps + 'programs'), '0 sing-box\n501 Claude Cage\n0 kthreadd\n')
        self.assertEqual(self.shell(ps + real + 'cage_running && echo yes'), 'yes\n')
        self.assertEqual(self.shell(ps.replace('501 /App', '501 x/App').replace('Claude Cage', 'cagey') + real + 'cage_running || echo no'), 'no\n')

    def test_people_are_never_let_out_as_a_core(self):
        text = '''programs() { printf '%s\\n' "0 sing-box" "501 xray" "1000 mihomo" "977 mihomo" "0 bash" "0 sing-box helper" "4294967294 xray"; }
        PEOPLE=$2; '''
        real = unix.SCRIPT[unix.SCRIPT.index('core_accounts() {'):unix.SCRIPT.index('core_running() {')]
        self.assertEqual(self.shell(real + text + 'core_accounts', '500'), '0')
        self.assertEqual(self.shell(real + text + 'core_accounts', '1000'), '0 501 977')

    def test_the_rules_end_with_a_refusal_and_lookups_come_before_the_local_network(self):
        for mac in ('', '1'):
            for kind in ('open', 'closed'):
                with self.subTest(mac=mac, kind=kind):
                    text = self.shell(f'MAC={mac}; rules {kind} "0 977"')
                    last = 'block return out quick all' if mac else 'reject with icmpx type admin-prohibited'
                    self.assertIn(last, text)
                    self.assertIn('0, 977', text)
                    after = text[text.rindex(last):]
                    self.assertNotRegex(after, 'pass|accept;.*accept')
                    self.assertEqual('192.168.0.0/16' in text, kind == 'open')
                    way = [line for line in text.splitlines() if 'utun' in line or '65534' in line]
                    self.assertEqual((len(way), '53, 853' in way[0]), (1, kind == 'closed'))  # Closed: lookups only.
                    if kind == 'open':
                        self.assertLess(text.index('53, 853'), text.index('192.168.0.0/16'))
                        self.assertLess(text.index('0, 977'), text.index('53, 853'))
            self.assertEqual(self.shell(f'MAC={mac}; rules open ""; echo $?'), '1\n')  # Nobody to let out: no rules.
            self.assertIn('{ 0, 977 }', self.shell(f'MAC={mac}; rules closed 977'))  # Root tests the page.

    def test_the_state_for_the_window(self):
        for level, now, want in (('normal', 'open', 'normal'), ('strict', 'open', 'strict'), ('gate', 'open', 'open'),
                                 ('gate', 'closed', 'closed'), ('strict', '', 'off')):
            (self.folder / 'now').write_text(now)
            self.shell(f'LEVEL={level}; HOLD=cage; say')
            (self.folder / 'level').write_text(level)
            with patch.object(unix, 'FOLDER', self.folder):
                self.assertEqual(unix.status(), dict(protect=level, leak=want, hold='cage'))


class ScriptTests(unittest.TestCase):
    def test_what_is_deleted_is_written_out_in_full(self):
        lines = re.sub(r'\\\n\s*', '', unix.SCRIPT).splitlines()
        words = [line.strip() for line in lines if re.search(r'\b(rm|rmdir|unlink|find)\b', line)]
        self.assertGreater(len(words), 4)
        for line in words:
            self.assertNotRegex(line, r'\s-\w*[rR]|\$DIR|\$UNIT|\$PLIST|\*')
            for path in re.findall(r"'([^']+)'|\s(/\S+)", line):
                self.assertIn('haven', ''.join(path).lower().replace(' ', ''))

    def test_it_refuses_without_root_and_changes_no_system_file(self):
        self.assertIn('[ "$(id -u)" = 0 ] || exit 1\ncase $1 in', unix.SCRIPT)
        for word in ('pf.conf', 'sysctl', 'resolv', 'networksetup', 'pfctl -d', 'pfctl -F', 'flush ruleset', 'eval'):
            self.assertNotIn(word, unix.SCRIPT)


class StatusTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name) / 'p'
        for name, value in (('FOLDER', self.folder), ('supported', lambda: True)):
            mock = patch.object(unix, name, value)
            mock.start()
            self.addCleanup(mock.stop)

    def put(self, level, state):
        self.folder.mkdir(exist_ok=True)
        (self.folder / 'level').write_text(level)
        (self.folder / 'state').write_text(state)

    def test_what_is_not_known_is_never_shown_as_off(self):
        self.assertEqual(unix.status(), dict(protect='off', leak='off', hold=None))
        with patch.object(unix.time, 'time', lambda: 1000):
            for level, state, want in (
                    ('strict\n', '990 strict -\n', ('strict', 'strict', None)),
                    ('strict\n', '990 off proxy\n', ('strict', 'off', 'proxy')),
                    ('strict', '900 strict -', ('strict', None, 'stopped')), ('strict', '', ('strict', None, 'stopped')),
                    ('strict', '2000 off -', ('strict', None, 'stopped')), ('strict', 'x off -', ('strict', None, 'stopped')),
                    ('strict', '990 fine -', ('strict', None, 'stopped')), ('strict', '990 off 10.0.0.1', ('strict', 'off', None)),
                    ('', '990 off -', (None, None, 'settings')), ('what', '990 off -', (None, None, 'settings'))):
                with self.subTest(level=level, state=state):
                    self.put(level, state)
                    self.assertEqual(tuple(unix.status().values()), want)
        with patch.object(Path, 'read_text', side_effect=PermissionError):
            self.assertEqual(unix.status(), dict(protect=None, leak=None, hold='settings'))

    def test_every_reason_has_words(self):
        used = set(re.findall(r'HOLD=([a-z]+)', unix.SCRIPT))
        self.assertEqual(used | {'stopped', 'settings'}, set(unix.HOLDS))

    def change(self, level, mac, uid, code=0, error=b''):
        run = Mock(return_value=Mock(returncode=code, stderr=error))
        with (patch.object(unix, 'MAC', mac), patch.object(unix.os, 'geteuid', lambda: uid, create=True),
              patch.object(unix.subprocess, 'run', run)):
            return unix.change(level), run

    def test_the_password_is_asked_by_the_system_and_the_script_goes_as_one_argument(self):
        _, run = self.change('strict', False, 1000)
        self.assertEqual(run.call_args[0][0],
                         ['/usr/bin/pkexec', '/bin/sh', '-c', unix.SCRIPT, 'claude-haven', 'install', 'strict', unix.SCRIPT])
        _, run = self.change('off', True, 501)
        words = run.call_args[0][0]
        self.assertEqual(words[0], '/usr/bin/osascript')
        self.assertEqual(unix.shlex.split(words[-1]), ['/bin/sh', '-c', unix.SCRIPT, 'claude-haven', 'remove'])
        self.assertNotIn(unix.SCRIPT, ''.join(words[:-1]))

    def test_the_answer_says_what_happened(self):
        for mac, code, error, want in ((False, 0, b'', 0), (False, 1, b'', 1), (False, 126, b'', 2), (False, 127, b'', 2),
                                       (False, 3, b'', 3), (True, 0, b'', 0), (True, 1, b'User canceled. (-128)', 2),
                                       (True, 1, b'non-zero status. (3)', 3), (True, 1, b'non-zero status. (1)', 1)):
            self.assertEqual(self.change('normal', mac, 501, code, error)[0], want)
        with patch.object(unix.subprocess, 'run', side_effect=OSError), patch.object(unix.os, 'geteuid', lambda: 0, create=True):
            self.assertEqual(unix.change('off'), 1)
        with patch.object(unix, 'supported', lambda: False):
            self.assertEqual(unix.change('strict'), 3)
        with self.assertRaises(ValueError):
            unix.change('strict; reboot')
        for words in ([], ['--protect-what'], ['--protect-off', 'x']):
            with redirect_stderr(io.StringIO()):
                self.assertEqual(unix.main(words), 1)


if __name__ == '__main__':
    unittest.main()

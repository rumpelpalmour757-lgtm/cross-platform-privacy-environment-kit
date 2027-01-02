"""清理: nothing outside the fixed list moves, nothing moves before a full copy and a yes, everything comes back.

Every Claude folder here is made up, inside a temporary directory.
"""
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

import haven_cleanup as cleanup
import haven_core as core
import haven_window

RUN = subprocess.run
SKILL = '---\nname: {0}\ndescription: {1}\n---\nbody\n'


def tree(root):
    """{name: bytes, or where a link points} for everything below root."""
    found = {}
    for path in sorted(Path(root).rglob('*')):
        name = path.relative_to(root).as_posix()
        if path.is_symlink():
            found[name] = ('link', os.readlink(path))
        elif path.is_file():
            found[name] = path.read_bytes()
    return found


RENAME = os.rename


def other_disk(source, target):
    """Renaming works inside a folder and fails between two, as it does across disks."""
    if Path(source).parent != Path(target).parent:
        raise OSError(errno.EXDEV, 'other disk')
    RENAME(source, target)


class Made(unittest.TestCase):
    """A made-up home with a space and Chinese characters in its name."""
    last = None

    def setUp(self):
        holder = TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.home = Path(holder.name).resolve() / '张 三'
        self.config, self.root = self.home / '.claude', self.home / 'clash-guard-backup'
        for name, text in {
            'debug/a.txt': 'x' * 3000, 'debug/旧 日志/b 1.txt': '日志', 'logs/old.log': 'old',
            'shell-snapshots/snapshot-bash-1.sh': 'alias a=b', 'cache/changelog.md': '# changes', 'cache/other.bin': 'unknown',
            'projects/-home-张-三-项目/s1.jsonl': '{"chat": 1}', 'projects/-home/memory/MEMORY.md': 'memory',
            'history.jsonl': '{"p": 1}', 'sessions/999999.json': '{}', 'CLAUDE.md': '用中文', 'paste-cache/p.txt': 'pasted',
            'image-cache/s/1.png': 'img', 'statsig/statsig.stable_id.1': 'made-up-device-id', 'telemetry/t.json': '{}',
            'skills/long/SKILL.md': SKILL.format('long', 'd' * 2000), 'skills/短/SKILL.md': SKILL.format('短', 'say hi'),
            'skills/hidden/SKILL.md': '---\ndescription: d\ndisable-model-invocation: true\n---\n',
            'skills/folder/SKILL.md': SKILL.format('another-name', 'd'),
            'agents/a.md': SKILL.format('a', 'agent'), 'commands/c.md': 'do it', 'hooks/h.sh': '#!/bin/sh',
            'plugins/cache/m/tool/1.0/skills/s/SKILL.md': SKILL.format('s', 'e' * 100),
            'plugins/cache/m/tool/1.0/commands/go.md': SKILL.format('go', 'f' * 50),
            'plugins/installed_plugins.json': json.dumps({'version': 2, 'plugins': {'tool@m': [
                {'scope': 'user', 'installPath': str(self.config / 'plugins/cache/m/tool/1.0'), 'version': '1.0'}]}}),
            'settings.json': json.dumps({'theme': 'dark', 'hooks': {'Stop': []}, 'enabledPlugins': {'tool@m': True, 'gone@m': False},
                                         'skillOverrides': {'long': 'name-only'}}, indent=4),
            '.credentials.json': '{"token": "MADE-UP-TOKEN"}',
        }.items():
            path = self.config / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, 'utf-8')
        (self.home / '.claude.json').write_text(json.dumps({
            'userID': 'made-up-user', 'machineID': 'made-up-machine', 'oauthAccount': {'emailAddress': 'nobody@example.invalid'},
            'mcpServers': {'my tool': {'command': 'x', 'env': {'KEY': 'MADE-UP-KEY'}}}}), 'utf-8')
        self.processes = [('explorer', 4)]
        for change in (patch.object(Path, 'home', lambda: self.home), patch.object(core, 'process_rows', lambda: self.processes),
                       patch.object(core, 'claude_program', lambda: None), patch.dict(os.environ)):
            change.start()
            self.addCleanup(change.stop)
        for name in ('CLAUDE_CONFIG_DIR', 'XDG_CONFIG_HOME'):
            os.environ.pop(name, None)
        os.environ.update(APPDATA=str(self.home / 'AppData/Roaming'), LOCALAPPDATA=str(self.home / 'AppData/Local'))
        self.no_app = patch.object(cleanup, 'desktop_app', lambda: None)
        if not isinstance(self, DesktopTests):
            self.no_app.start()
            self.addCleanup(self.no_app.stop)
        self.page = cleanup.Cleanup()
        self.before = tree(self.config)

    def prepared(self, **choice):
        self.assertTrue(self.page.look()['done'])
        answer = self.page.prepare({'caches': list(cleanup.CACHES), **choice})
        self.assertTrue(answer['done'], answer)
        return answer

    def folder(self):
        return self.root / (self.last or cleanup.copies()[0]['id'])

    def settings(self):
        return json.loads((self.config / 'settings.json').read_text('utf-8'))


class LookTests(Made):
    def test_looking_changes_nothing_and_shows_no_path_or_secret(self):
        answer = self.page.look()
        self.assertEqual(tree(self.config), self.before)
        self.assertFalse(self.root.exists())
        shown = json.dumps(answer, ensure_ascii=False)
        for word in ('MADE-UP', 'made-up', 'nobody@', str(self.home), '.jsonl'):
            self.assertNotIn(word, shown)
        self.assertEqual({r['id']: r['count'] for r in answer['caches']},
                         {'debug': 2, 'logs': 1, 'shell-snapshots': 1, 'cache/changelog.md': 1})

    def test_the_list_holds_only_what_the_documentation_calls_harmless(self):
        kept = ('projects', 'sessions', 'history.jsonl', 'settings.json', 'skills', 'hooks', 'plugins', 'agents', 'commands',
                'paste-cache', 'image-cache', 'file-history', 'statsig', 'telemetry', 'remote-settings.json',
                'policy-limits.json', 'backups', 'jobs', 'daemon', 'agent-memory', 'todos', 'tasks', 'plans')
        self.assertEqual(set(cleanup.CACHES) & set(kept), set())
        self.assertEqual(set(cleanup.CACHES), {'debug', 'logs', 'child-logs', 'shell-snapshots', 'cache/changelog.md'})

    def test_what_takes_room_at_the_start(self):
        rows = {r['id']: r for r in self.page.look()['switches']}
        self.assertEqual({k: r['size'] for k, r in rows.items()},
                         {'skill:long': 4 + 1536, 'skill:短': 7, 'plugin:tool@m': 101 + 52, 'plugin:gone@m': None, 'server:my tool': None})
        self.assertEqual({k for k, r in rows.items() if not r['on']}, {'plugin:gone@m'})

    def test_a_block_of_text_as_description(self):
        fields, body = cleanup._front('---\ndescription: >-\n  first\n  second\nname: "x"\n---\nbody')
        self.assertEqual((fields, body), ({'description': 'first second', 'name': 'x'}, 'body'))


class CleanTests(Made):
    def test_a_full_copy_then_one_yes_then_only_the_listed_files(self):
        answer = self.prepared()
        self.assertEqual(tree(self.config), self.before, 'nothing may move before the yes')
        folder = self.folder()
        self.assertEqual(tree(folder / 'claude'), self.before)
        self.assertEqual((folder / 'claude.json').read_bytes(), (self.home / '.claude.json').read_bytes())
        self.assertTrue(answer['login'])
        done = self.page.apply()
        self.assertTrue(all(line[2] for line in done['lines']), done)
        gone = {n for n in self.before if n.split('/')[0] in ('debug', 'logs', 'shell-snapshots') or n == 'cache/changelog.md'}
        self.assertEqual(tree(self.config), {k: v for k, v in self.before.items() if k not in gone})
        self.assertEqual(tree(folder / 'removed/claude'), {k: self.before[k] for k in gone})
        account = json.loads((self.home / '.claude.json').read_text('utf-8'))
        self.assertEqual((account['userID'], account['machineID']), ('made-up-user', 'made-up-machine'))

        self.assertTrue(cleanup.copies()[0]['undo'])
        self.assertIn('放回了 5 个文件', self.page.undo(folder.name)['text'])
        self.assertEqual(tree(self.config), self.before)
        self.assertFalse(cleanup.copies()[0]['undo'])
        self.assertFalse(self.page.undo(folder.name)['done'])

    def test_no_yes_or_a_second_yes_does_nothing(self):
        self.assertFalse(self.page.apply()['done'])
        self.assertFalse(self.page.prepare({'caches': ['debug']})['done'], 'the list comes first')
        self.prepared()
        self.assertTrue(self.page.apply()['done'])
        self.assertFalse(self.page.apply()['done'])

    def test_a_name_from_outside_the_list_is_ignored(self):
        self.page.look()
        for caches in (['projects'], ['../x', 'skills', 'statsig'], []):
            self.assertFalse(self.page.prepare({'caches': caches, 'switches': {'skill:nobody': False}})['done'])
        self.assertFalse(self.root.exists())

    @unittest.skipIf(os.name == 'nt', 'POSIX permissions')
    def test_only_the_person_can_open_the_copy(self):
        self.prepared()
        folder = self.folder()
        self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
        for path in folder.rglob('*'):
            self.assertEqual(stat.S_IMODE(path.lstat().st_mode) & 0o077, 0, path.name)

    def test_claude_still_open_stops_it_at_every_step(self):
        for rows in ([('claude', 7)], [('claude helper (renderer)', 8)], [('node', 999999)]):
            self.processes = rows
            self.assertTrue(self.page.look()['open'])
            answer = self.page.prepare({'caches': ['debug']})
            self.assertFalse(answer['done'])
            self.assertIn('还开着', answer['text'])
            self.assertEqual(list(self.root.iterdir()), [])
        self.processes = [('claude haven', 9), ('node', 5)]
        self.assertFalse(self.page.look()['open'], 'this window and other programs do not count')
        self.page.prepare({'caches': ['debug']})
        self.processes = [('claude', 7)]
        self.assertIn('还开着', self.page.apply()['text'])
        self.assertEqual(tree(self.config), self.before)

    def test_an_unreadable_process_list_is_not_taken_as_closed(self):
        with patch.object(core, 'process_rows', side_effect=OSError):
            self.assertFalse(self.page.look()['done'])

    def test_stopped_halfway_leaves_nothing_behind(self):
        self.page.look()
        real = cleanup._copy

        def stop_later(*args, **options):
            if len(calls) == 3:
                self.page.cancel()
            calls.append(1)
            return real(*args, **options)
        calls = []
        with patch.object(cleanup, '_copy', stop_later):
            answer = self.page.prepare({'caches': ['debug']})
        self.assertIn('停下', answer['text'])
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(tree(self.config), self.before)
        self.assertFalse(self.page.apply()['done'])

    def test_a_full_disk_before_and_during_the_backup(self):
        self.page.look()
        space = type('Usage', (), {'free': 1000})
        with patch.object(cleanup.shutil, 'disk_usage', lambda _: space):
            self.assertIn('空间不够', self.page.prepare({'caches': ['debug']})['text'])
        real = os.utime
        for error in (OSError(errno.ENOSPC, 'full'), OSError(errno.EACCES, 'busy')):
            with patch.object(cleanup.os, 'utime', side_effect=[None, None, error]):
                answer = self.page.prepare({'caches': ['debug']})
            self.assertFalse(answer['done'])
            self.assertEqual('磁盘满了' in answer['text'], error.errno == errno.ENOSPC)
            self.assertEqual(list(self.root.iterdir()), [])
        self.assertIs(os.utime, real)
        self.assertEqual(tree(self.config), self.before)

    def test_a_damaged_copy_or_a_changing_file_stops_it(self):
        self.page.look()
        with patch.object(cleanup, '_checksum', lambda _: 'other'):
            self.assertIn('对不上', self.page.prepare({'caches': ['debug']})['text'])
        real = cleanup._copy

        def someone_writes(source, *args, **options):
            result = real(source, *args, **options)
            (self.config / 'history.jsonl').write_text('{"p": 1}\n{"p": 2}')
            return result
        with patch.object(cleanup, '_copy', someone_writes):
            self.assertIn('有文件变了', self.page.prepare({'caches': ['debug']})['text'])
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertTrue((self.config / 'debug/a.txt').exists())

    def test_a_file_in_use_stays_and_the_rest_goes(self):
        self.prepared()
        real = os.rename

        def rename(source, target):
            if str(source).endswith('a.txt'):
                raise PermissionError(errno.EACCES, 'in use')
            return real(source, target)
        with patch.object(cleanup.os, 'rename', rename):
            line = self.page.apply()['lines'][0]
        self.assertFalse(line[2])
        self.assertIn('1 个没动', line[1])
        self.assertTrue((self.config / 'debug/a.txt').exists())
        self.assertFalse((self.config / 'logs/old.log').exists())

    def test_a_file_written_after_the_backup_stays(self):
        self.prepared()
        (self.config / 'debug/new.txt').write_text('new')
        (self.config / 'debug/a.txt').write_text('changed')
        self.assertIn('2 个没动', self.page.apply()['lines'][0][1])
        self.assertEqual((self.config / 'debug/a.txt').read_text(), 'changed')
        self.assertTrue((self.config / 'debug/new.txt').exists())

    def test_backups_on_another_disk(self):
        self.prepared()
        with patch.object(cleanup.os, 'rename', other_disk):
            self.assertTrue(self.page.apply()['lines'][0][2])
            self.assertFalse((self.config / 'debug/a.txt').exists())
            self.assertEqual((self.folder() / 'removed/claude/debug/a.txt').read_bytes(), b'x' * 3000)
            self.assertTrue(self.page.undo(self.folder().name)['done'])
        self.assertEqual(tree(self.config), self.before)

    def test_the_other_disk_fills_up_while_cleaning(self):
        self.prepared()
        with patch.object(cleanup.os, 'rename', other_disk), \
                patch.object(cleanup.os, 'utime', side_effect=OSError(errno.ENOSPC, 'full')):
            line = self.page.apply()['lines'][0]
        self.assertIn('磁盘满了', line[1])
        self.assertEqual(tree(self.config), self.before, 'a source goes only after its copy is compared')

    def test_killed_while_copying_to_the_other_disk(self):
        self.prepared()

        def killed(*_, **__):
            raise KeyboardInterrupt
        with patch.object(cleanup.os, 'rename', other_disk), patch.object(cleanup.os, 'utime', killed), \
                patch.object(cleanup.Path, 'unlink', lambda *_, **__: None), self.assertRaises(KeyboardInterrupt):
            self.page.apply()
        left = [p for p in (self.folder() / 'removed').rglob('*') if p.is_file()]
        self.assertTrue(left and all(p.name.startswith(cleanup.PART) for p in left), 'a half copy never has the real name')
        self.assertTrue(self.page.undo(self.folder().name)['done'])
        self.assertEqual(tree(self.config), self.before)

    def test_opened_again_just_before_the_yes(self):
        self.prepared()
        with patch.object(core, 'process_rows', lambda: [('claude', 5)]):
            answer = self.page.apply()
        self.assertEqual((answer['done'], answer['again']), (False, True))
        self.assertEqual(tree(self.config), self.before)
        self.assertTrue(self.page.apply()['done'], 'the same backup serves the next try')

    def test_a_program_named_by_its_version(self):
        (self.config / 'sessions').mkdir(exist_ok=True)
        (self.config / 'sessions/77.json').write_text('{}')
        for name, open_ in (('2.1.358', True), ('python3', False)):
            with patch.object(core, 'process_rows', lambda: [(name, 77)]):
                self.assertEqual(cleanup.running(self.config), open_)
        with patch.object(core, 'process_rows', lambda: [('2.1.358', 78)]):
            self.assertFalse(cleanup.running(self.config))

    @unittest.skipIf(os.name == 'nt' or sys.platform == 'darwin', 'these systems have no such names')
    def test_a_name_that_is_not_utf8(self):
        name = os.fsencode(self.config) + b'/projects/\xd6\xd0.txt'
        with open(name, 'wb') as stream:
            stream.write(b'old zip')
        self.prepared()
        self.assertTrue(self.page.apply()['done'])
        self.assertTrue(os.path.exists(os.fsencode(self.folder()) + b'/claude/projects/\xd6\xd0.txt'))

    def test_what_a_killed_backup_left_goes_later(self):
        for name, age in (('.claude-full-old', 90000), ('.claude-full-new', 60), ('mine', 90000)):
            (self.root / name).mkdir(parents=True)
            (self.root / name / 'x').write_text('x')
            os.utime(self.root / name, (time.time() - age,) * 2)
        self.prepared()
        self.assertEqual([(self.root / n).exists() for n in ('.claude-full-old', '.claude-full-new', 'mine')], [False, True, True])

    def test_settings_that_cannot_be_read_on_undo(self):
        self.page.look()
        self.page.prepare({'caches': ['debug'], 'switches': {'plugin:tool@m': False}})
        self.page.apply()
        (self.config / 'settings.json').write_text('{ // mine\n}')
        answer = self.page.undo(self.folder().name)
        self.assertTrue(answer['done'])
        self.assertIn('开关没改回', answer['text'])
        self.assertIn('放回了', answer['text'])
        self.assertTrue(cleanup.copies()[0]['undo'])

    def test_a_folder_of_someone_else(self):
        denied = PermissionError(errno.EACCES, 'denied', str(self.config / 'debug'))
        with patch.object(cleanup.os, 'scandir', side_effect=denied):
            answer = self.page.look()
        self.assertEqual((answer['done'], answer['text']), (False, '有文件读不了或写不了，多半是权限不够：debug。'))

    def test_undo_never_covers_a_newer_file(self):
        self.prepared()
        self.page.apply()
        (self.config / 'debug').mkdir(exist_ok=True)
        (self.config / 'debug/a.txt').write_text('newer')
        answer = self.page.undo(self.folder().name)
        self.assertIn('1 个没放回', answer['text'])
        self.assertEqual((self.config / 'debug/a.txt').read_text(), 'newer')
        self.assertTrue(cleanup.copies()[0]['undo'])

    def test_a_break_while_cleaning_can_still_be_undone(self):
        self.prepared()
        real = os.rename

        def crash(source, target):
            if str(source).endswith('old.log'):
                raise KeyboardInterrupt
            return real(source, target)
        with patch.object(cleanup.os, 'rename', crash), self.assertRaises(KeyboardInterrupt):
            self.page.apply()
        self.assertNotEqual(tree(self.config), self.before)
        self.assertTrue(cleanup.Cleanup().undo(self.folder().name)['done'])
        self.assertEqual(tree(self.config), self.before)

    @unittest.skipIf(os.name == 'nt', 'Windows needs a special right for links')
    def test_links_are_noted_and_never_followed(self):
        outside = self.home / '外面 的文件夹'
        outside.mkdir()
        (outside / 'mine.txt').write_text('mine')
        (self.config / 'debug/out').symlink_to(outside)
        (self.config / 'debug/latest').symlink_to(outside / 'mine.txt')
        (self.config / 'skills/linked').symlink_to(outside)
        (self.config / 'child-logs').symlink_to(outside)
        os.link(outside / 'mine.txt', self.config / 'debug/hard.txt')
        answer = self.prepared()
        self.assertEqual(answer['links'], 4)
        self.assertEqual([p for p in (self.folder() / 'claude').rglob('*') if p.is_symlink()], [])
        self.page.apply()
        self.assertEqual(tree(outside), {'mine.txt': b'mine'})
        self.assertTrue((self.config / 'debug/out').is_symlink())
        self.assertTrue((self.config / 'child-logs').is_symlink())
        self.assertTrue((self.config / 'debug/hard.txt').exists())
        self.assertFalse((self.config / 'debug/a.txt').exists())

    @unittest.skipIf(os.name == 'nt', 'Windows needs a special right for links')
    def test_a_linked_folder_swapped_in_is_not_written_through(self):
        self.prepared()
        self.page.apply()
        outside = self.home / 'outside'
        outside.mkdir()
        cleanup.shutil.rmtree(self.config / 'debug')
        (self.config / 'debug').symlink_to(outside)
        self.assertIn('没放回', self.page.undo(self.folder().name)['text'])
        self.assertEqual(tree(outside), {})

    @unittest.skipIf(os.name == 'nt', 'Windows needs a special right for links')
    def test_a_linked_claude_folder_or_account_is_refused(self):
        real = self.home / 'elsewhere'
        self.config.rename(real)
        self.config.symlink_to(real)
        self.assertIn('链接', self.page.look()['text'])
        self.config.unlink()
        real.rename(self.config)
        (self.home / '.claude.json').rename(self.home / 'a.json')
        (self.home / '.claude.json').symlink_to(self.home / 'a.json')
        self.page.look()
        self.assertIn('链接', self.page.prepare({'caches': ['debug']})['text'])

    def test_no_claude_folder(self):
        self.config.rename(self.home / 'gone')
        self.assertIn('还没有', self.page.look()['text'])

    def test_an_own_folder_for_claude(self):
        own = self.home / 'work claude'
        self.config.rename(own)
        (self.home / '.claude.json').rename(own / '.claude.json')
        os.environ['CLAUDE_CONFIG_DIR'] = str(own)
        before = tree(own)
        self.prepared()
        self.assertEqual(tree(self.folder() / 'claude'), before)
        self.assertFalse((self.folder() / 'claude.json').exists())
        self.assertTrue(self.page.apply()['lines'][0][2])


class SwitchTests(Made):
    def test_only_what_was_picked_and_back_again(self):
        text = (self.config / 'settings.json').read_bytes()
        self.page.look()
        answer = self.page.prepare({'switches': {'skill:long': False, 'plugin:tool@m': False, 'server:my tool': False, 'skill:短': True}})
        self.assertIn('关掉 3 样用不上的工具', answer['list'])
        self.assertTrue(self.page.apply()['lines'][0][2])
        self.assertEqual(self.settings(), {
            'theme': 'dark', 'hooks': {'Stop': []}, 'enabledPlugins': {'tool@m': False, 'gone@m': False},
            'skillOverrides': {'long': 'user-invocable-only'}, 'deniedMcpServers': [{'serverName': 'my tool'}]})
        after = tree(self.config)
        self.assertEqual({k for k in after if after[k] != self.before[k]}, {'settings.json'})
        rows = {r['id']: r['on'] for r in self.page.look()['switches']}
        self.assertEqual({k for k, on in rows.items() if not on}, {'skill:long', 'plugin:tool@m', 'plugin:gone@m', 'server:my tool'})
        self.assertIn('3 个开关', self.page.undo(self.folder().name)['text'])
        self.assertEqual(self.settings(), json.loads(text))

    def test_undo_keeps_a_later_choice_of_the_person(self):
        self.page.look()
        self.page.prepare({'switches': {'skill:long': False, 'plugin:tool@m': False}})
        self.page.apply()
        now = self.settings()
        now['skillOverrides']['long'] = 'off'
        (self.config / 'settings.json').write_text(json.dumps(now))
        self.assertIn('你后来改过', self.page.undo(self.folder().name)['text'])
        self.assertEqual((self.settings()['skillOverrides'], self.settings()['enabledPlugins']['tool@m']), ({'long': 'off'}, True))

    def test_settings_that_cannot_be_kept_intact_are_not_touched(self):
        path = self.config / 'settings.json'
        for text in ('{"a": 1, /* note */ "b": 2}', '{"a": 1, "a": 2}', '[1]', '{"skillOverrides": []}'):
            path.write_text(text)
            self.assertEqual(self.page.look()['switches'], [])
            with self.assertRaises(cleanup.Refused):
                cleanup.switch(self.config, {('skill', 'long'): False}, lambda rows: None)
            self.assertEqual(path.read_text(), text)

    def test_a_failed_write_leaves_the_old_settings(self):
        self.page.look()
        self.page.prepare({'switches': {'skill:long': False}})
        real = os.replace

        def replace(source, target):
            if str(target).endswith('settings.json'):
                raise OSError(errno.ENOSPC, 'full')
            return real(source, target)
        with patch.object(cleanup.os, 'replace', replace):
            line = self.page.apply()['lines'][0]
        self.assertEqual((line[2], '磁盘满了' in line[1]), (False, True))
        self.assertEqual(tree(self.config), self.before)

    def test_no_settings_file_yet(self):
        (self.config / 'settings.json').unlink()
        self.page.look()
        self.page.prepare({'switches': {'skill:短': False}})
        self.assertTrue(self.page.apply()['lines'][0][2])
        self.assertEqual(self.settings(), {'skillOverrides': {'短': 'user-invocable-only'}})
        self.page.undo(self.folder().name)
        self.assertEqual(self.settings(), {})


class DesktopTests(Made):
    """Claude Desktop's folders are made up as well, for each of the three systems in turn."""
    DATA = {'claude-code-sessions/a/local_1.json': '{"title": 1}', 'local-agent-mode-sessions/x/outputs/结果 1.txt': 'made by Claude',
            'local-agent-mode-sessions/x/memory/CLAUDE.md': 'memory', 'vm_bundles/disk.img': 'v' * 5000, 'Cache/Cache_Data/f_1': 'c',
            'logs/main.log': 'log', 'config.json': '{}'}
    STAYS = {'ant-did': 'made-up-device', 'ant-device-registry.json': '{"made-up": 1}', 'Cookies': 'made-up-cookie',
             'Local State': 'made-up-key', 'Local Storage/leveldb/1.log': 'made-up-web-id', 'Crashpad/client_id': 'made-up-crash-id',
             'claude_desktop_config.json': '{"mcpServers": {}}',
             'claude-code-worktrees/mine/app.py': 'not committed yet', 'git-worktrees.json': '{}'}

    def on(self, system):
        for name, value in (('WINDOWS', system == 'windows'), ('MAC', system == 'mac')):
            change = patch.object(core, name, value)
            change.start()
            self.addCleanup(change.stop)
        # Only the folder names of Windows are wanted here, not its long-path form.
        change = patch.object(cleanup, '_io', os.fspath)
        change.start()
        self.addCleanup(change.stop)
        os.environ.update(APPDATA=str(self.home / 'AppData/Roaming'), LOCALAPPDATA=str(self.home / 'AppData/Local'))
        os.environ.pop('XDG_CONFIG_HOME', None)

    def fill(self, slot='desktop-1', files=None):
        root = cleanup.desktop_places()[slot]
        for name, text in (files or {**self.DATA, **self.STAYS}).items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, 'utf-8')
        return root

    def app(self, answer):
        """Installed until remove_app is done with it."""
        state = [answer]
        change = patch.object(cleanup, 'desktop_app', lambda: state[0])
        change.start()
        self.addCleanup(change.stop)
        return state

    def go(self, **choice):
        look = self.page.look()
        answer = self.page.prepare(choice)
        self.assertTrue(answer['done'], answer)
        done = self.page.apply()
        self.last = done['id']
        return look, answer, done

    def test_off_unless_chosen(self):
        for system in ('windows', 'mac', 'linux'):
            with self.subTest(system):
                self.on(system)
                root = self.fill()
                before = tree(root)
                self.app(('mac', self.home / 'Claude.app'))
                with patch.object(cleanup, 'remove_app') as remove:
                    self.go(caches=['debug'])
                remove.assert_not_called()
                self.assertEqual(tree(root), before)
                self.page.undo(self.folder().name)

    def test_clear_the_data_and_put_it_back(self):
        for system in ('windows', 'mac', 'linux'):
            with self.subTest(system):
                self.on(system)
                root = self.fill()
                self.app(None)
                before = tree(root)
                look, answer, done = self.go(data=True)
                self.assertEqual(look['data']['count'], len(self.DATA))
                self.assertTrue(any('Cowork' in line and '会话列表' in line for line in answer['list']))
                self.assertTrue(done['lines'][0][2], done)
                self.assertEqual(tree(self.folder() / 'desktop-1'), before, 'a full copy, with what stays as well')
                self.assertEqual({k: v.decode() for k, v in tree(root).items()}, self.STAYS, 'every identifier stays as it was')
                self.assertEqual(tree(self.config), self.before, 'the chats of Claude Code are not part of it')
                self.assertTrue(self.page.undo(self.folder().name)['done'])
                self.assertEqual(tree(root), before)
                cleanup.shutil.rmtree(root)
                cleanup.shutil.rmtree(self.root)

    def test_every_folder_of_a_system_comes_back(self):
        for system, count in (('windows', 4), ('mac', 2), ('linux', 1)):
            with self.subTest(system):
                self.on(system)
                self.app(None)
                places = cleanup.desktop_places()
                self.assertEqual(len(places), count)
                for slot in places:
                    self.fill(slot, {'main.log': slot, 'claude-code-sessions/a.json': slot, 'ant-did': slot})
                before = {slot: tree(path) for slot, path in places.items()}
                self.go(data=True)
                self.assertEqual([sorted(tree(path)) for path in places.values()], [['ant-did']] * count)
                answer = self.page.undo(self.last)
                self.assertTrue(answer['done'], answer)
                self.assertIn(f'放回了 {2 * count} 个', answer['text'])
                self.assertEqual({slot: tree(path) for slot, path in places.items()}, before)
                for path in places.values():
                    cleanup.shutil.rmtree(path)

    def test_undo_after_the_app_was_used_again(self):
        self.on('linux')
        root = self.fill()
        self.app(None)
        before = tree(root)
        self.go(data=True)
        (root / 'config.json').write_text('{"new": 1}')
        (root / 'claude-code-sessions/new.json').write_text('new')
        answer = self.page.undo(self.folder().name)
        self.assertIn('先移到了备份文件夹', answer['text'])
        self.assertEqual(tree(root), before)
        aside = next(self.folder().glob('newer-*'))
        self.assertEqual(tree(aside / 'desktop-1'), {'config.json': b'{"new": 1}', 'claude-code-sessions/new.json': b'new'})

    def test_a_packaged_app_on_windows_takes_its_data_along(self):
        self.on('windows')
        root = self.fill('desktop-2')
        state = self.app(('msix', 'Claude_1.0.0.0_x64__pzs8sxrjxfjjc'))

        def powershell(script, **_):
            self.assertEqual(script, "Remove-AppxPackage -Package 'Claude_1.0.0.0_x64__pzs8sxrjxfjjc' -ErrorAction Stop")
            self.assertEqual({k: v.decode() for k, v in tree(root).items()}, self.STAYS, 'the data must be aside by now')
            cleanup.shutil.rmtree(root.parents[2])
            state[0] = None
            return ''
        with patch.object(core, 'powershell', powershell):
            look, answer, done = self.go(app=True)
        self.assertTrue(look['along'])
        self.assertTrue(any('撤不回' in line for line in answer['list']))
        self.assertTrue(any('桌面版数据' in line for line in answer['list']), 'said before the yes')
        self.assertEqual([line[2] for line in done['lines']], [True, True], done)
        real = cleanup.desktop_places()['desktop-1']
        self.assertEqual({k: v.decode() for k, v in tree(real).items()}, self.STAYS, 'the same identifiers for a new installation')
        self.assertTrue(self.page.undo(self.folder().name)['done'])
        self.assertEqual({k: v.decode() for k, v in tree(real).items()}, {**self.DATA, **self.STAYS})

    def test_a_newer_packaged_app_leaves_its_data(self):
        self.on('windows')
        root = self.fill('desktop-3')
        mark = self.fill('desktop-2', {'.user-data-left.claude_x': 'moved'}) / '.user-data-left.claude_x'
        readme = root.parent / 'README.txt'
        readme.write_text('by the app')
        before = tree(root)
        state = self.app(('msix', 'Claude_1.0.0.0_x64__pzs8sxrjxfjjc'))

        def powershell(*_, **__):
            cleanup.shutil.rmtree(mark.parents[3])
            state[0] = None
            return ''
        with patch.object(core, 'powershell', powershell):
            look, answer, done = self.go(app=True)
        self.assertFalse(look['along'])
        self.assertFalse(any('桌面版数据' in line for line in answer['list']), 'not chosen, and Windows does not delete it')
        self.assertEqual([line[2] for line in done['lines']], [True], done)
        self.assertEqual(tree(root), before)
        self.assertFalse(cleanup.desktop_places()['desktop-1'].exists(), 'the note of the app is not carried over')

        state[0] = ('msix', 'Claude_1.0.0.0_x64__pzs8sxrjxfjjc')
        mark = self.fill('desktop-2', {mark.name: 'moved'}) / mark.name
        self.go(data=True)
        self.assertEqual({k: v.decode() for k, v in tree(root).items()}, self.STAYS)
        self.assertTrue(mark.is_file() and readme.is_file())

    def test_the_app_stays_when_its_data_could_not_all_move(self):
        self.on('windows')
        root = self.fill('desktop-2')
        self.app(('msix', 'Claude_1.0.0.0_x64__pzs8sxrjxfjjc'))
        real = os.rename

        def rename(source, target):
            if str(source).endswith('disk.img'):
                raise PermissionError(errno.EACCES, 'in use')
            return real(source, target)
        with patch.object(cleanup.os, 'rename', rename), patch.object(core, 'powershell') as powershell:
            _, _, done = self.go(app=True)
        powershell.assert_not_called()
        self.assertIn('没有移除应用', done['lines'][-1][1])
        self.assertTrue((root / 'vm_bundles/disk.img').exists())

    def test_the_mac_app_moves_aside(self):
        self.on('mac')
        bundle = self.home / 'Applications/Claude.app'
        (bundle / 'Contents').mkdir(parents=True)
        import plistlib
        (bundle / 'Contents/Info.plist').write_bytes(plistlib.dumps({'CFBundleIdentifier': 'com.other.app'}))
        self.assertIsNone(cleanup.desktop_app(), 'another program of this name is not ours to move')
        (bundle / 'Contents/Info.plist').write_bytes(plistlib.dumps({'CFBundleIdentifier': cleanup.MAC_APP}))
        self.assertEqual(cleanup.desktop_app(), ('mac', bundle))
        root = self.fill()
        before = tree(root)
        _, _, done = self.go(app=True)
        self.assertTrue(done['lines'][0][2], done)
        self.assertFalse(bundle.exists())
        self.assertTrue((self.folder() / 'removed/app/Claude.app/Contents/Info.plist').is_file())
        self.assertEqual(tree(root), before, 'its data was not chosen')

    def test_the_system_refuses_to_remove_it(self):
        for system, app in (('windows', ('msix', 'Claude_1.0.0.0_x64__pzs8sxrjxfjjc')), ('linux', ('deb', None)),
                            ('windows', ('exe', Path('/nowhere/Update.exe'))),
                            ('mac', ('mac', Path('/nowhere/Claude.app')))):
            with self.subTest(system):
                self.on(system)
                self.app(app)
                with patch.object(core, 'powershell', side_effect=subprocess.CalledProcessError(1, 'x')), \
                        patch.object(cleanup.subprocess, 'run', side_effect=subprocess.CalledProcessError(126, 'x')):
                    text, gone = cleanup.remove_app(*app, self.home / 'folder')
                self.assertFalse(gone)
                self.assertTrue(text.startswith('没有移'), text)

    def test_undo_in_two_goes(self):
        self.on('linux')
        root = self.fill()
        self.app(None)
        before = tree(root)
        self.go(data=True)
        (root / 'config.json').write_text('newer')
        real = os.rename

        def busy(source, target):
            if str(target).endswith('1.json') and 'removed' in str(source):
                raise PermissionError(errno.EACCES, 'busy')
            real(source, target)
        with patch.object(cleanup.os, 'rename', busy):
            self.assertIn('1 个没放回', self.page.undo(self.last)['text'])
        self.assertTrue(cleanup.copies()[0]['undo'])
        self.assertIn('放回了 1 个', self.page.undo(self.last)['text'])
        self.assertEqual(tree(root), before, 'the second go leaves alone what the first one put back')

    def test_a_locked_newer_file_keeps_all_of_the_new(self):
        self.on('linux')
        root = self.fill()
        self.app(None)
        self.go(data=True)
        for name in ('config.json', 'claude-code-sessions/new.json', 'logs/main.log'):
            (root / name).parent.mkdir(exist_ok=True)
            (root / name).write_text('newer')
        now, real = tree(root), os.rename

        def busy(source, target):
            if str(source).endswith('main.log') and 'removed' not in str(source):
                raise PermissionError(errno.EACCES, 'busy')
            real(source, target)
        with patch.object(cleanup.os, 'rename', busy):
            self.assertIn('没放回', self.page.undo(self.last)['text'])
        self.assertEqual(tree(root), now)
        self.assertTrue(cleanup.copies()[0]['undo'])

    def test_undo_brings_the_identifiers_back_when_the_removal_was_cut_short(self):
        self.on('windows')
        root, other = self.fill('desktop-2'), self.fill('desktop-1', {'config.json': 'of the other kind'})
        state = self.app(('msix', 'Claude_1.0.0.0_x64__pzs8sxrjxfjjc'))

        def powershell(*_, **__):
            cleanup.shutil.rmtree(root.parents[2])
            state[0] = None
            return ''
        with patch.object(core, 'powershell', powershell), \
                patch.object(cleanup, '_keep_after_removal', side_effect=OSError(errno.ENOSPC, 'full')):
            _, _, done = self.go(app=True)
        self.assertFalse(done['lines'][-1][2])
        self.assertIn('1 个没放回', self.page.undo(self.last)['text'])
        self.assertEqual({k: v.decode() for k, v in tree(other).items()},
                         {**self.DATA, **self.STAYS, 'config.json': 'of the other kind'})

    def test_undo_after_the_app_moved_its_data(self):
        self.on('windows')
        self.fill('desktop-2')
        self.app(None)
        self.go(data=True)
        root = self.fill('desktop-3', {**self.STAYS, 'config.json': 'newer'})
        self.assertTrue(self.page.undo(self.last)['done'])
        self.assertEqual({k: v.decode() for k, v in tree(root).items()}, {**self.DATA, **self.STAYS})

    def test_an_answer_that_did_not_come_is_not_a_removal(self):
        self.on('windows')
        with patch.object(core, 'powershell', side_effect=subprocess.TimeoutExpired('x', 1)):
            self.assertEqual(self.page.look()['app'], 'unknown')
            self.assertEqual(cleanup.remove_app('msix', 'Claude_1', self.home)[1], False)
        self.on('linux')
        with patch.object(cleanup.subprocess, 'run', side_effect=subprocess.TimeoutExpired('x', 1)):
            self.assertEqual(cleanup.remove_app('deb', None, self.home)[1], False)

    def test_windows_without_its_usual_variables(self):
        self.on('windows')
        os.environ.pop('APPDATA'), os.environ.pop('LOCALAPPDATA')
        self.app(None)
        self.assertTrue(self.page.look()['done'])

    def test_the_other_windows_installer_has_its_own_uninstaller(self):
        self.on('windows')
        root = self.home / 'AppData/Local/AnthropicClaude'
        for name in ('Update.exe', 'claude.exe', 'app-1.2.3/claude.exe'):
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text('made up')
        data = self.fill()
        before = tree(data)

        def uninstall(command, **options):
            self.assertEqual(command, [str(root / 'Update.exe'), '--uninstall', '-s'])
            self.assertNotIn('shell', options)
            (root / 'claude.exe').unlink()  # What the real one does: the rest may stay, with this mark.
            (root / '.dead').write_text('1')
        with patch.object(core, 'powershell', lambda *_, **__: ''):
            self.assertEqual(self.page.look()['app'], 'exe')
            answer = self.page.prepare({'app': True})
            self.assertTrue(any('撤不回' in line for line in answer['list']))
            self.assertFalse(any('桌面版数据' in line for line in answer['list']), 'not chosen')
            with patch.object(cleanup.subprocess, 'run', uninstall):
                done = self.page.apply()
            self.assertEqual(done['lines'], [['桌面版应用', done['lines'][0][1], True]])
            self.assertIsNone(cleanup.desktop_app(), 'what the uninstaller leaves behind is no app')
        self.assertEqual(tree(data), before)

    @unittest.skipIf(os.name == 'nt', 'Windows needs a special right for links')
    def test_a_linked_data_folder_is_refused(self):
        self.on('linux')
        self.app(None)
        root = self.fill()
        root.rename(self.home / 'real')
        root.symlink_to(self.home / 'real')
        self.assertEqual(self.page.look()['data']['count'], 0)
        self.assertFalse(self.page.prepare({'data': True})['done'])


class SignOutTests(Made):
    """A made-up program in place of Claude Code, so that no account is touched."""

    def program(self, out, status, said=''):
        path = self.home / 'claude.py'
        path.write_text('import sys, pathlib\n'
                        'with open(pathlib.Path(__file__).with_suffix(".log"), "a") as f: f.write(" ".join(sys.argv[1:]) + "\\n")\n'
                        f'print({said!r})\nsys.exit({out} if sys.argv[2] == "logout" else {status})\n')
        for change in (patch.object(core, 'claude_program', lambda: path),
                       patch.object(cleanup.subprocess, 'run', lambda command, **o: RUN([sys.executable, *map(str, command)], **o))):
            change.start()
            self.addCleanup(change.stop)
        return path.with_suffix('.log')

    def test_off_unless_chosen(self):
        log = self.program(0, 1)
        self.assertIn('不退出登录', self.prepared()['list'])
        self.page.apply()
        self.assertFalse(log.exists())

    def test_claudes_own_way_and_what_it_led_to(self):
        for out, status, said, words, ok in (
                (0, 1, 'SECRET', '已经退出，下次', True), (0, 1, "Anthropic didn't confirm the login was revoked", '没确认旧登录作废', True),
                (1, 0, '', '没有退出成功', False), (0, 0, '', '没有退出成功', False), (0, 7, '', '待核实', False)):
            with self.subTest(out=out, status=status):
                log = self.program(out, status, said)
                self.page.look()
                self.assertTrue(self.page.prepare({'sign_out': True})['done'])
                line = self.page.apply()['lines'][0]
                self.assertEqual((words in line[1], line[2]), (True, ok), line)
                self.assertNotIn('SECRET', line[1])
                self.assertEqual(log.read_text().splitlines()[-2:], ['auth logout', 'auth status'])
        self.assertEqual(tree(self.config), self.before, 'the login file is for Claude Code to remove')


class WindowTests(Made):
    def test_the_page_goes_through_the_window(self):
        api = haven_window.Api(core.State(self.home / 'state.json'))
        self.assertTrue(api.clean_look()['done'])
        self.assertTrue(api.clean_prepare({'caches': ['debug'], 'switches': {}, 'sign_out': False})['done'])
        self.assertTrue(api.clean_apply()['done'])
        row = api.backups()[0]
        self.assertEqual((row['kind'], row['undo'], abs(row['at'] - time.time()) < 120), ('full', True, True))
        self.assertTrue(api.clean_undo(row['id'])['done'])
        self.assertFalse(api.clean_undo('../x')['done'])

    def test_the_copy_matches_its_list(self):
        self.prepared()
        folder = self.folder()
        files = json.loads((folder / 'manifest.json').read_text('utf-8'))['roots']['claude']['files']
        self.assertEqual(set(files), set(self.before))
        self.assertTrue(all(hashlib.sha256((folder / 'claude' / n).read_bytes()).hexdigest() == row[2] for n, row in files.items()))


if __name__ == '__main__':
    unittest.main()

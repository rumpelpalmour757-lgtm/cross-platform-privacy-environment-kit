"""Run the real cleanup service against fabricated Windows and macOS homes only."""
import json
import os
from pathlib import Path
from unittest.mock import patch

import haven_cleanup as h
from test_haven_cleanup import Made, tree


class Standard(Made):
    def platform(self, mac):
        for change in (patch.object(h.core, 'MAC', mac), patch.object(h.core, 'WINDOWS', not mac),
                       patch.object(h, '_io', os.fspath), patch.object(h.core, 'claude_program', return_value='fake')):
            change.start()
            self.addCleanup(change.stop)
        self.local = self.home / ('Library' if mac else 'AppData/Local')

    def put(self, path, data='sample'):
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(data, encoding='utf-8')
        return path

    def plan(self, **choice):
        view = self.page.look()
        self.assertTrue(view['done'], view)
        self.assertNotIn(str(self.home), json.dumps(view, ensure_ascii=False))
        answer = self.page.prepare({'standard': True, **choice})
        self.assertTrue(answer['done'], answer)
        return answer

    def done(self):
        result = self.page.apply()
        self.assertTrue(result['done'], result)
        self.assertTrue(all(r[2] for r in result['lines']), result)
        return result

    def test_original_targets_only_and_verified_undo(self):
        self.platform(True)
        for f in ('usage.jsonl', 'usage.with-fix.jsonl', 'stats-cache.json', 'usage-data/report.html',
                  'usage-more.jsonl', 'cache/private.jsonl', 'cache/CLAUDE.md', 'telemetry/hooks/start',
                  'local-history.jsonl', 'backups/user.json'):
            self.put(self.config / f)
        before = tree(self.config)
        targets = ('Caches/claude-cli-nodejs/foo', 'Caches/com.anthropic.claudefordesktop.helper/foo',
                   'Logs/Claude/app.log', 'Logs/DiagnosticReports/Claude-1.ips',
                   'Application Support/CrashReporter/Claude-test/file')
        for f in (*targets, 'Logs/DiagnosticReports/Other.ips', 'Logs/Other/Claude.log', 'Caches/not-claude'):
            self.put(self.local / f)
        system_before = tree(self.local)
        look = self.page.look()
        ids = {r['id'] for r in look['standard']['caches']}
        self.assertNotIn('debug', ids)
        self.assertTrue(any('只列名字' in s for s in look['tips']))
        answer = self.plan(caches=sorted(ids))
        self.assertIn('usage.with-fix.jsonl', str(answer['list']))
        self.assertEqual((tree(self.config), tree(self.local)), (before, system_before))
        result = self.done()
        self.assertTrue(any('遥测' in line[0] for line in result['lines']))
        self.assertEqual(before.keys() - tree(self.config).keys(), {'stats-cache.json', 'usage.jsonl',
                         'usage.with-fix.jsonl', 'cache/other.bin', 'cache/changelog.md', 'telemetry/t.json'})
        self.assertEqual(set(system_before) - set(tree(self.local)), set(targets))
        self.assertTrue(self.page.undo(result['id'])['done'])
        self.assertEqual((tree(self.config), tree(self.local)), (before, system_before))

    def test_invalid_ids_and_unsafe_opt_in_are_not_treated_as_choices(self):
        self.platform(False)
        self.page.look()
        for item in ({'caches': ['debug']}, {'caches': ['../projects']}, {'full_desktop': 'true'},
                     {'clear_account_cache': True}, {'clear_account_cache': 1, 'full_desktop': 1}):
            self.assertFalse(self.page.prepare({'standard': True, **item})['done'])
        self.assertFalse(self.root.exists())
        self.assertEqual(tree(self.config), self.before)

    def test_mac_full_explicit_local_only(self):
        self.platform(True)
        names = ('Application Support/Claude/Cookies', 'Application Support/Claude/Local State',
                 'Application Support/Claude-3p/Cookies', 'Application Support/Claude/scratch-workspaces/draft.txt',
                 'Application Support/com.anthropic.claudefordesktop/state',
                 'HTTPStorages/com.anthropic.claudefordesktop/session',
                 'Preferences/com.anthropic.claudefordesktop.plist',
                 'Preferences/ByHost/com.anthropic.claudefordesktop.host.plist',
                 'Saved Application State/com.anthropic.claudefordesktop.savedState/example',
                 'WebKit/com.anthropic.claudefordesktop/cache')
        for name in (*names, 'Preferences/ByHost/other.plist', 'Application Support/Claude/claude-code-worktrees/work/a',
                     'Application Support/Claude/skills/mine/SKILL.md', 'Application Support/Claude/hooks/pre',
                     'Application Support/Claude/foo/conversation.jsonl', 'Application Support/Claude/foo/CLAUDE.md',
                     'Application Support/Claude/foo/git-worktrees.json'):
            self.put(self.local / name, 'fake-private')
        before = tree(self.local)
        ask = self.plan(full_desktop=True)
        self.assertIn('重新登录', str(ask))
        self.assertIn('Cowork', str(ask))
        self.assertEqual(tree(self.local), before)
        with patch.object(h, 'sign_out') as out, patch.object(h.haven_mac_keychain, 'check_after_logout') as check:
            result = self.done()
            out.assert_not_called()
            check.assert_not_called()
        self.assertNotIn('fake-private', str(result))
        self.assertFalse(result['undo'])
        self.assertEqual(set(before) - set(tree(self.local)), set(names))
        self.assertEqual(len(tree(self.folder() / 'removed')), len(names))
        self.assertEqual(tree(self.config), self.before)

    def test_windows_roaming_3p_and_both_store_paths_never_reinstate_a_session(self):
        self.platform(False)
        paths = [h.desktop_places()['desktop-1'], h.desktop_places()['desktop-2'], h.desktop_places()['desktop-3'],
                 self.local / 'Claude-3p', self.local.parent / 'Roaming/Claude-3p',
                 self.local / 'Packages/AnthropicPBC.Claude_fnn82j28hfe8t/LocalCache/Roaming/Claude']
        for path in paths:
            self.put(path / 'Network/Cookies', 'fake')
        other = self.put(self.local / 'Packages/Other/LocalCache/Roaming/Claude/Network/Cookies')
        self.put(self.local / 'Claude/logs/user.log')
        self.plan(full_desktop=True, caches=['system', 'cli-cache'])
        result = self.done()
        self.assertTrue(other.exists())
        self.assertTrue(all(not (p / 'Network/Cookies').exists() for p in paths))
        self.put(paths[0] / 'Network/Cookies', 'new')
        self.assertTrue(self.page.undo(result['id'])['done'])
        self.assertEqual((paths[0] / 'Network/Cookies').read_text(), 'new')
        self.assertTrue(all(not (p / 'Network/Cookies').exists() for p in paths[1:]))
        self.assertTrue((self.local / 'Claude/logs/user.log').exists())
        self.assertEqual(tree(self.config), self.before)

    def test_official_logout_must_succeed_before_account_changes(self):
        self.platform(True)
        account = self.home / '.claude.json'
        start = account.read_bytes()
        self.plan(clear_account_cache=True, sign_out=True, reset_id=True, caches=['cli-cache'])
        with patch.object(h, 'sign_out', return_value='退出结果待核实'), patch.object(
                h.haven_mac_keychain, 'check_after_logout') as check:
            result = self.page.apply()
            check.assert_not_called()
        self.assertFalse(result['lines'][0][2])
        self.assertEqual(account.read_bytes(), start)
        self.assertEqual(tree(self.config), self.before)

    def test_verified_logout_before_removing_only_selected_cache(self):
        self.platform(True)
        account = self.home / '.claude.json'
        start = json.loads(account.read_text('utf8'))
        self.plan(clear_account_cache=True, sign_out=True)
        def logout():
            self.assertEqual(json.loads(account.read_text('utf8')), start)
            return '这台电脑已经退出。'
        with patch.object(h, 'sign_out', side_effect=logout), patch.object(
                h.haven_mac_keychain, 'check_after_logout', return_value=('未发现', True)) as check:
            result = self.done()
            check.assert_called_once_with(self.config)
        self.assertEqual(json.loads(account.read_text('utf8')), {k: v for k, v in start.items() if k != 'oauthAccount'})
        self.assertFalse(result['undo'])
        self.assertEqual(tree(self.config), self.before)

    def test_protected_paths_telemetry_and_target_inventory_rechecked_before_logout(self):
        self.platform(True)
        cookies = self.put(self.local / 'Application Support/Claude/Cookies')
        settings = self.config / 'settings.json'
        history = self.config / 'history.jsonl'
        for path, after in ((settings, b'{"env":{"DO_NOT_TRACK":"1"}}'), (history, None), (cookies, b'alter!')):
            with self.subTest(file=path.name):
                self.plan(full_desktop=True, sign_out=True, caches=['cli-cache'])
                saved = path.read_bytes()
                path.unlink() if after is None else path.write_bytes(after)
                with patch.object(h, 'sign_out') as out:
                    self.assertFalse(self.page.apply()['done'])
                    out.assert_not_called()
                self.assertTrue((self.config / 'cache/changelog.md').exists())
                path.write_bytes(saved)

    def test_cancel_and_backup_damage(self):
        self.platform(False)
        source = self.put(self.local / 'Claude-3p/Cookies')
        self.plan(full_desktop=True)
        self.page.cancel()
        self.assertFalse(self.page.apply()['done'])
        self.plan(full_desktop=True)
        backup = next(p for p in self.page._ready[1].rglob('Cookies'))
        backup.write_bytes(b'damage')
        self.assertFalse(self.page.apply()['done'])
        self.assertTrue(source.exists())

    def test_fixed_type_and_invalid_selection_do_not_expand_the_whitelist(self):
        self.platform(True)
        self.put(self.local / 'Preferences/com.anthropic.claudefordesktop.plist/file')
        logfile = self.put(self.local / 'Logs/Claude/user.log')
        page = self.page.look()
        self.assertIsNone(page['standard']['desktop'])
        self.assertTrue(page['standard']['warnings'])
        for selection in ('not-system', {'system': False}, [1], [None], None):
            self.assertFalse(self.page.prepare({'standard': True, 'caches': selection})['done'])
        self.assertFalse(self.root.exists())
        self.assertTrue(logfile.exists())

    def test_windows_uninstall_is_blocked_when_package_contains_unlisted_data(self):
        self.platform(False)
        data = h.desktop_places()['desktop-2']
        personal = self.put(data.parents[2] / 'LocalState/notes.txt')
        self.put(data / 'Cookies')
        with patch.object(h, 'desktop_app', return_value=('msix', 'fake')), patch.object(h, 'remove_app') as remove:
            self.plan(full_desktop=True, app=True)
            result = self.page.apply()
            self.assertTrue(result['done'])
            self.assertTrue(any(not ok and label == '桌面版应用' for label, _, ok in result['lines']))
            remove.assert_not_called()
        self.assertTrue(personal.exists())

    def test_preserve_login_mode_never_moves_system_logs_twice_or_replaces_new_log(self):
        self.platform(True)
        data = h.desktop_places()['desktop-1']
        login = self.put(data / 'Cookies')
        draft = self.put(data / 'draft.txt')
        skill = self.put(data / 'skills/a/SKILL.md')
        log = self.put(self.local / 'Logs/Claude/a.log')
        chat = self.put(log.parent / 'history.jsonl')
        self.plan(data=True, caches=['system'])
        result = self.done()
        self.assertTrue(login.exists() and skill.exists() and chat.exists())
        self.assertFalse(log.exists() or draft.exists())
        self.put(log, 'new')
        self.assertTrue(self.page.undo(result['id'])['done'])
        self.assertEqual(log.read_text(), 'new')
        self.assertTrue(chat.exists() and draft.exists())
        self.assertEqual((self.folder() / 'removed/system-cache/Logs/Claude/a.log').read_text(), 'sample')

    def test_git_checkout_and_linked_parent_cannot_be_cleaned(self):
        self.platform(True)
        self.put(self.config / 'cache/project/.git/HEAD')
        self.put(self.local / 'Application Support/Claude/foo/.git')
        self.assertFalse(self.page.look()['standard']['desktop'])
        self.assertFalse(self.page.prepare({'standard': True, 'caches': ['cli-cache']})['done'])
        target = self.put(self.home / 'outside/Claude/a.log')
        try:
            (self.local / 'Logs').symlink_to(self.home / 'outside', target_is_directory=True)
        except OSError:
            return  # Unprivileged Windows runners may disallow symlinks.
        self.page.look()
        self.assertFalse(self.page.prepare({'standard': True, 'caches': ['system']})['done'])
        self.assertTrue(target.exists())

    def test_cancel_during_official_logout_stops_remaining_writes(self):
        self.platform(False)
        self.plan(sign_out=True, clear_account_cache=True, caches=['cli-cache'])
        original = (self.home / '.claude.json').read_bytes()
        with patch.object(h, 'sign_out', side_effect=lambda: self.page.cancel() or '这台电脑已经退出。'):
            result = self.page.apply()
        self.assertTrue(any(not line[2] for line in result['lines']))
        self.assertEqual(original, (self.home / '.claude.json').read_bytes())
        self.assertEqual(tree(self.config), self.before)

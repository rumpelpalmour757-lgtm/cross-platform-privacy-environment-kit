"""Run the existing backup / confirm / apply sequence on disposable Claude Code folders."""
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import haven_cleanup as clean
import haven_core as core
import haven_window
from test_haven_cleanup import Made, tree


class LocalIDTests(Made):
    def setUp(self):
        super().setUp()
        self.account = self.home / '.claude.json'
        self.old = self.account.read_bytes()
        self.copy = self.config / 'backups/.claude.json.backup.1766323123910'
        self.copy.parent.mkdir()
        self.copy.write_bytes(self.old)
        self.api = haven_window.Api(core.State(self.home / 'local-test.json'))
        self.replace(core, 'WINDOWS', False)
        self.replace(core, 'MAC', True)
        if os.name != 'nt':
            self.replace(clean, '_io', os.fspath)
        self.replace(clean.subprocess, 'run', side_effect=AssertionError('no real command'))
        self.logout = self.replace(clean, 'sign_out', return_value='这台电脑已经退出，下次要重新登录。')
        self.keychain = self.replace('haven_mac_keychain', 'check_after_logout', return_value=('模拟检查', True))

    def replace(self, target, name, *args, **kwargs):
        change = (patch(target + '.' + name, *args, **kwargs) if isinstance(target, str)
                  else patch.object(target, name, *args, **kwargs))
        self.addCleanup(change.stop)
        return change.start()

    def plan(self, **choice):
        self.assertTrue(self.api.clean_look()['done'])
        return self.api.clean_prepare({'reset_id': True, **choice})

    def confirm(self, **choice):
        plan = self.plan(**choice)
        self.assertTrue(plan['done'], plan)
        return self.api.clean_apply()

    def test_default_off_and_reject_non_boolean(self):
        result = self.api.clean_look()
        self.assertTrue(result.get('reset_available'), result)
        for value in (False, 1, 'yes', {}, None):
            self.assertFalse(self.api.clean_prepare({'reset_id': value})['done'])
        self.assertFalse(self.root.exists())
        self.assertTrue(self.api.clean_prepare({'caches': ['logs']})['done'])
        self.assertTrue(self.api.clean_apply()['done'])
        self.assertEqual(self.account.read_bytes(), self.old)
        self.keychain.assert_not_called()

    def test_linux_never_enables_it_even_when_requested(self):
        with patch.object(core, 'MAC', False):
            self.assertFalse(self.api.clean_look().get('reset_available'))
            self.assertFalse(self.api.clean_prepare({'reset_id': True})['done'])
            self.assertFalse(self.root.exists())

    def test_windows_and_mac_use_existing_backup_and_keep_everything_else(self):
        for windows in (True, False):
            with self.subTest(windows=windows), patch.object(core, 'WINDOWS', windows), patch.object(core, 'MAC', not windows):
                before, old = tree(self.config), self.account.read_bytes()
                result = self.api.clean_look()
                self.assertTrue(result.get('reset_available'))
                plan = self.api.clean_prepare({'reset_id': True})
                self.assertTrue(plan['done'], plan)
                self.assertIn('设备 ID', str(plan['list']))
                self.assertEqual(self.account.read_bytes(), old)
                self.assertEqual(tree(self.config), before)
                applied = self.api.clean_apply()
                self.assertTrue(applied['done'] and all(row[2] for row in applied['lines']), applied)
                self.assertFalse(self.api.clean_apply()['done'])
                folder = self.root / applied['id']
                self.assertEqual(tree(folder / 'claude'), before)
                self.assertEqual((folder / 'claude.json').read_bytes(), old)
                fresh, prior = json.loads(self.account.read_bytes()), json.loads(old)
                self.assertEqual(fresh, json.loads(self.copy.read_bytes()))
                self.assertNotEqual(fresh['machineID'], fresh['userID'])
                shown = json.dumps([plan, result, applied], ensure_ascii=False)
                for key in ('userID', 'machineID'):
                    self.assertRegex(fresh[key], r'^[a-f0-9]{64}$')
                    self.assertNotIn(fresh[key], shown)
                    self.assertNotEqual(prior.pop(key), fresh.pop(key))
                self.assertEqual(fresh, prior)
                for private in ('made-up-', 'MADE-UP', 'nobody@', str(self.home)):
                    self.assertNotIn(private, shown)
                before['backups/' + self.copy.name] = self.copy.read_bytes()
                self.assertEqual(tree(self.config), before)
                self.logout.assert_not_called()
                self.keychain.assert_not_called()

    def test_cancel_after_backup_invalidates_pending_apply(self):
        self.assertTrue(self.plan()['done'])
        self.api.clean_cancel()
        self.assertFalse(self.api.clean_apply()['done'])
        self.assertEqual(self.account.read_bytes(), self.old)
        self.assertEqual(self.copy.read_bytes(), self.old)
        self.assertEqual(len(clean.copies()), 1)

    def test_no_action_when_claude_is_open_or_backup_fails(self):
        self.processes = [('claude', 10)]
        self.assertFalse(self.plan()['done'])
        self.processes = [('something', 4)]
        with patch.object(clean, '_checksum', return_value='wrong'):
            self.assertFalse(self.plan()['done'])
        self.assertFalse(self.api.clean_apply()['done'])
        self.assertEqual(self.account.read_bytes(), self.old)
        self.assertEqual(self.copy.read_bytes(), self.old)

    def test_custom_folder_and_no_numeric_history_match(self):
        custom = self.home / 'another profile'
        (custom / 'backups').mkdir(parents=True)
        other = custom / '.claude.json'
        other.write_bytes(self.old)
        keep = custom / 'backups/.claude.json.backup.history.jsonl'
        keep.write_bytes(b'{"userID":"chat"}')
        with patch.dict(os.environ, CLAUDE_CONFIG_DIR=str(custom)):
            applied = self.confirm()
        self.assertTrue(applied['lines'][0][2], applied)
        self.assertEqual(keep.read_bytes(), b'{"userID":"chat"}')
        self.assertEqual(self.account.read_bytes(), self.old)
        self.assertEqual(self.copy.read_bytes(), self.old)
        self.assertNotEqual(other.read_bytes(), self.old)
        self.assertEqual((self.root / applied['id'] / 'claude/.claude.json').read_bytes(), self.old)

    def test_reject_unknown_or_invalid_documents_without_partial_reset(self):
        for body in (b'{', b'[]', b'{"userID":1}', b'{"userID":"a","userID":"b"}', b'{"userID":"a","n":NaN}'):
            with self.subTest(body=body):
                self.copy.write_bytes(body)
                plan = self.plan()
                if plan['done']:
                    self.assertFalse(self.api.clean_apply()['lines'][0][2])
                self.assertEqual(self.account.read_bytes(), self.old)
                self.assertEqual(self.copy.read_bytes(), body)
        self.account.unlink()
        self.assertFalse(self.plan()['done'])

    def test_links_refused_and_no_following_backup_root(self):
        self.copy.unlink()
        os.link(self.account, self.copy)
        self.assertFalse(self.plan()['done'])
        self.copy.unlink()
        try:
            self.copy.symlink_to(self.account)
        except OSError:
            self.skipTest('cannot create links')
        self.assertFalse(self.plan()['done'])
        self.copy.unlink()
        self.root.symlink_to(self.home, target_is_directory=True)
        self.assertFalse(self.plan()['done'])
        self.assertEqual(self.account.read_bytes(), self.old)

    def test_changed_profile_is_not_accepted(self):
        self.api.clean_look()
        other = self.home / 'another'
        other.mkdir()
        (other / '.claude.json').write_bytes(self.old)
        with patch.dict(os.environ, CLAUDE_CONFIG_DIR=str(other)):
            self.assertFalse(self.api.clean_prepare({'reset_id': True})['done'])
        self.assertEqual((other / '.claude.json').read_bytes(), self.old)

    def test_changed_live_file_same_size_or_damaged_copy_blocks_every_write(self):
        for target in ('source', 'copy', 'new-backup'):
            with self.subTest(target=target):
                self.account.write_bytes(self.old)
                self.assertTrue(self.plan()['done'])
                if target == 'source':
                    path = self.account
                elif target == 'copy':
                    folder = self.api._cleanup._ready[1]
                    path = folder / 'claude.json'
                else:
                    path = self.copy.with_suffix('.111')
                    path.write_bytes(self.old)
                stamp = path.stat()
                changed = self.old.replace(b'made-up-machine', b'changed-machine')
                path.write_bytes(changed)
                os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
                result = self.api.clean_apply()
                self.assertFalse(result['lines'][0][2], result)
                self.assertEqual(self.account.read_bytes(), changed if target == 'source' else self.old)
                self.assertEqual(self.copy.read_bytes(), self.old)

    def test_second_write_fails_first_file_is_restored(self):
        replace = os.replace
        writes = []
        def fail(source, dest):
            if Path(dest).name in (self.copy.name, self.account.name):
                writes.append(Path(dest).name)
                if len(writes) == 2:
                    raise OSError('PRIVATE')
            replace(source, dest)
        with patch.object(os, 'replace', fail):
            result = self.confirm()
        self.assertFalse(result['lines'][0][2], result)
        self.assertGreaterEqual(len(writes), 3)
        self.assertNotIn('PRIVATE', str(result))
        self.assertEqual(self.account.read_bytes(), self.old)
        self.assertEqual(self.copy.read_bytes(), self.old)

    def test_mac_keychain_only_after_existing_successful_logout(self):
        order = []
        self.logout.side_effect = lambda: order.append('logout') or '这台电脑已经退出，下次要重新登录。'
        self.keychain.side_effect = lambda config: (order.append('check') or '仍有同名条目', False)
        done = self.confirm(sign_out=True, reset_id=False)
        self.assertEqual(order, ['logout', 'check'])
        self.assertEqual(done['lines'][-1], ['Mac 钥匙串', '仍有同名条目', False])
        self.assertEqual(self.account.read_bytes(), self.old)
        self.logout.side_effect = lambda: '没有退出成功'
        self.confirm(sign_out=True, reset_id=False)
        with patch.object(core, 'WINDOWS', True), patch.object(core, 'MAC', False):
            self.logout.side_effect = None
            self.confirm(sign_out=True, reset_id=False)
        self.keychain.assert_called_once_with(self.config)

    def test_no_update_before_the_required_move_record_is_durable(self):
        self.assertTrue(self.plan(caches=['logs'])['done'])
        with patch.object(clean, '_write', side_effect=OSError('full')):
            self.assertFalse(self.api.clean_apply()['done'])
        self.assertEqual(self.account.read_bytes(), self.old)
        self.assertEqual(self.copy.read_bytes(), self.old)
        self.assertTrue((self.config / 'logs/old.log').is_file())

    def test_undo_only_puts_caches_back_and_does_not_overwrite_ids(self):
        applied = self.confirm(caches=['logs'])
        self.assertTrue(applied['undo'], applied)
        changed = self.account.read_bytes()
        self.assertNotEqual(changed, self.old)
        self.assertFalse((self.config / 'logs/old.log').exists())
        self.assertTrue(self.api.clean_undo(applied['id'])['done'])
        self.assertEqual(self.account.read_bytes(), changed)
        self.assertTrue((self.config / 'logs/old.log').is_file())
        self.assertFalse(self.confirm()['undo'])

    def test_nested_lookalikes_and_byte_layout_survive(self):
        other = b'"tools":{"userID":"leave","cost":0.000100000000000000001}, "s":"machineID"'
        self.account.write_bytes(b'\xef\xbb\xbf{\r\n  "userID" : "before", ' + other + b'\r\n}\r\n')
        answer = self.confirm()
        self.assertTrue(answer['lines'][0][2], answer)
        changed = self.account.read_bytes()
        self.assertTrue(changed.startswith(b'\xef\xbb\xbf{\r\n  "userID" : "'))
        self.assertIn(other, changed)
        self.assertNotIn(b'"before"', changed)
        self.assertIn('machineID', json.loads(changed))

    def test_combined_official_logout_that_changes_id_is_not_reported_as_verified(self):
        def changed():
            self.account.write_bytes(self.old)
            return '这台电脑已经退出，下次要重新登录。'
        self.logout.side_effect = changed
        result = self.confirm(sign_out=True)
        self.assertFalse(result['lines'][0][2], result)
        self.assertEqual(self.account.read_bytes(), self.old)
        self.keychain.assert_called_once_with(self.config)

    def test_only_reset_and_logout_do_not_offer_an_empty_undo(self):
        result = self.confirm(sign_out=True)
        self.assertTrue(all(line[2] for line in result['lines']), result)
        self.assertFalse(result['undo'])
        self.assertFalse(clean.copies()[0]['undo'])

    def test_old_cancelled_apply_cannot_touch_a_newer_selection(self):
        self.assertTrue(self.plan()['done'])
        self.api.clean_cancel()
        self.assertFalse(self.api.clean_apply()['done'])
        self.assertTrue(self.api.clean_prepare({'caches': ['logs']})['done'])
        self.assertTrue(self.api.clean_apply()['done'])
        self.assertEqual(self.account.read_bytes(), self.old)

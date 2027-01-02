"""Account metadata in temporary Claude Code files. Never run Claude or a system keychain."""
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import haven_account_cache
import haven_cleanup as clean
import haven_core as core
import haven_device_id as settings
import haven_window
from test_haven_cleanup import Made, tree

# The complete list from claude_cleanup.py at blob 9cedfc11907e. Keep this independent of the implementation.
CACHE_FIELDS = (
    'additionalModelCostsCache', 'additionalModelOptionsCache', 'anonymousId', 'autoCompactWindowsCache',
    'cachedChromeExtensionInstalled', 'cachedDynamicConfigs', 'cachedExperimentData', 'cachedExperimentFeatures',
    'cachedExtraUsageDisabledReason', 'cachedGrowthBookFeatures', 'cachedGrowthBookFeaturesAt', 'cachedStatsigGates',
    'clientDataCache', 'clientDataCacheSlots', 'feedbackSurveyState', 'groveConfigCache', 'metricsStatusCache',
    'modelAccessCache', 'oauthAccount', 'orgModelDefaultCache', 'passesEligibilityCache', 's1mAccessCache',
)


class AccountCacheEdits(unittest.TestCase):
    def test_allowlist_matches_upstream(self):
        self.assertEqual(haven_account_cache.ACCOUNT_CACHE_KEYS, frozenset(CACHE_FIELDS))

    def test_first_middle_end_and_escaped_names_preserve_other_bytes(self):
        keep = (b'"tools" : {"oauthAccount": "stay", "score": 1.234567890123456789e-10},\r\n'
                b'  "s": "braces } , { and \\"oauthAccount\\"", "OAuthAccount":true')
        raw = (b'\xef\xbb\xbf{\r\n  "oauth\\u0041ccount": [{},null], "cachedStatsigGates":true, ' + keep +
               b', "cachedExperimentFeatures":null,"x":1, "feedbackSurveyState":{}, "clientDataCache":2\r\n}\r\n')
        self.assertEqual(settings._updated(raw, {}, clear_account_cache=True),
                         b'\xef\xbb\xbf{\r\n  ' + keep + b', "x":1\r\n}\r\n')

    def test_no_unrelated_fields_needed_and_absent_keys_are_a_noop(self):
        self.assertEqual(settings._updated(b'{"oauthAccount":1,"anonymousId":null}', {}, True), b'{}')
        for raw in (b'{ }', b'{ "oauthAccount_old":2}', b'{ "nested": {"oauthAccount":1}}'):
            self.assertEqual(settings._updated(raw, {}, True), raw)

    def test_invalid_data_is_never_repaired_or_partially_rewritten(self):
        for raw in (b'[]', b'{"oauthAccount":1,"oauth\\u0041ccount":2}', b'{', b'{"oauthAccount":NaN}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                settings._updated(raw, {}, True)


class AccountCacheTests(Made):
    def setUp(self):
        super().setUp()
        self.account = self.home / '.claude.json'
        self.copy = self.config / 'backups/.claude.json.backup.123'
        self.copy.parent.mkdir()
        self.original = json.loads(self.account.read_bytes())
        self.original.update({key: {'text': 'private-metadata'} for key in CACHE_FIELDS})
        self.original.update({'oauthAccountOld': True, 'nested': {'oauthAccount': 'keep', 'anonymousId': 'keep'}})
        self.raw = json.dumps(self.original).encode()
        self.account.write_bytes(self.raw)
        self.copy.write_bytes(self.raw)
        self.api = haven_window.Api(core.State(self.home / 'local-test.json'))
        self.mock(core, 'WINDOWS', False)
        self.mock(core, 'MAC', True)
        self.mock(core, 'claude_program', return_value='fake')
        if os.name != 'nt':
            self.mock(clean, '_io', os.fspath)
        self.mock(clean.subprocess, 'run', side_effect=AssertionError('no real command'))
        self.logout = self.mock(clean, 'sign_out', return_value='这台电脑已经退出，下次要重新登录。')
        self.keychain = self.mock(clean.haven_mac_keychain, 'check_after_logout', return_value=('未发现', True))

    def mock(self, obj, name, *args, **kwargs):
        change = patch.object(obj, name, *args, **kwargs)
        self.addCleanup(change.stop)
        return change.start()

    def plan(self, **choice):
        self.assertTrue(self.api.clean_look()['done'])
        result = self.api.clean_prepare({'standard': True, 'sign_out': True, 'clear_account_cache': True, **choice})
        self.assertTrue(result['done'], result)
        self.assertIn('账号缓存', str(result['list']))
        self.assertNotIn('private-metadata', str(result))
        return result

    def test_both_platforms_cache_only_removes_exactly_the_list_after_backup(self):
        for windows in (True, False):
            with self.subTest(windows=windows), patch.object(core, 'WINDOWS', windows), patch.object(core, 'MAC', not windows):
                self.account.write_bytes(self.raw)
                self.copy.write_bytes(self.raw)
                (self.copy.parent / '.claude.json.backup.history.jsonl').write_bytes(self.raw)
                before = tree(self.config)
                self.plan()
                self.assertEqual(self.account.read_bytes(), self.raw)
                self.assertEqual(tree(self.config), before)
                result = self.api.clean_apply()
                self.assertTrue(result['done'] and all(line[2] for line in result['lines']), result)
                self.assertNotIn('private-metadata', str(result))
                self.assertNotIn(str(self.home), str(result))
                folder = self.root / result['id']
                self.assertEqual((folder / 'claude.json').read_bytes(), self.raw)
                self.assertEqual(tree(folder / 'claude'), before)
                expected = {k: v for k, v in self.original.items() if k not in CACHE_FIELDS}
                self.assertEqual(json.loads(self.account.read_bytes()), expected)
                self.assertEqual(json.loads(self.copy.read_bytes()), expected)
                before['backups/' + self.copy.name] = self.copy.read_bytes()
                self.assertEqual(tree(self.config), before)
                self.assertFalse(self.api.clean_apply()['done'])
        self.assertEqual(self.logout.call_count, 2)
        self.keychain.assert_called_once_with(self.config)

    def test_cancel_and_failed_logout_never_edit_either_document(self):
        self.plan()
        self.api.clean_cancel()
        self.assertFalse(self.api.clean_apply()['done'])
        self.logout.assert_not_called()
        self.plan(reset_id=True)
        self.logout.return_value = '没有退出成功'
        result = self.api.clean_apply()
        self.assertFalse(all(line[2] for line in result['lines']), result)
        self.keychain.assert_not_called()
        self.assertEqual(self.account.read_bytes(), self.raw)
        self.assertEqual(self.copy.read_bytes(), self.raw)

    def test_cache_only_requires_explicit_choice_and_logout(self):
        self.assertTrue(self.api.clean_look()['done'])
        self.assertFalse(self.api.clean_prepare({'standard': True, 'clear_account_cache': True, 'sign_out': False})['done'])
        self.assertFalse(self.root.exists())
        for value in ('yes', 1, False, None):
            with self.subTest(value=value):
                self.assertTrue(self.api.clean_look()['done'])
                plan = self.api.clean_prepare({'standard': True, 'sign_out': True, 'clear_account_cache': value})
                if plan['done']:
                    self.assertTrue(self.api.clean_apply()['done'])
                self.assertEqual(self.account.read_bytes(), self.raw)
                self.assertEqual(self.copy.read_bytes(), self.raw)

    def test_logout_can_remove_metadata_before_combined_edit_without_adding_ids_to_old_copies(self):
        self.copy.write_bytes(b'{"oauthAccount":1,"other":4}')
        after = dict(self.original)
        del after['oauthAccount']

        def signed_out():
            self.account.write_text(json.dumps(after, indent=2), 'utf-8')
            return '这台电脑已经退出，下次要重新登录。'

        self.logout.side_effect = signed_out
        self.plan(reset_id=True)
        result = self.api.clean_apply()
        self.assertTrue(result['done'] and all(line[2] for line in result['lines']), result)
        self.assertEqual(self.copy.read_bytes(), b'{"other":4}')
        current = json.loads(self.account.read_bytes())
        self.assertFalse(current.keys() & set(CACHE_FIELDS))
        self.assertNotEqual(current['userID'], self.original['userID'])
        self.assertNotEqual(current['machineID'], self.original['machineID'])
        self.assertEqual(current['nested'], self.original['nested'])

    def test_changed_account_or_unrelated_edit_after_logout_blocks_whole_batch(self):
        for edit in ({'oauthAccount': 'other account'}, {'other': 'new field'}, {'oauthAccountOld': 1}):
            with self.subTest(keys=list(edit)):
                self.account.write_bytes(self.raw)
                changed = json.dumps({**self.original, **edit}).encode()

                def signed_out():
                    self.account.write_bytes(changed)
                    return '这台电脑已经退出，下次要重新登录。'

                self.logout.side_effect = signed_out
                self.plan()
                result = self.api.clean_apply()
                self.assertFalse(all(line[2] for line in result['lines']), result)
                self.assertEqual(self.account.read_bytes(), changed)
                self.assertEqual(self.copy.read_bytes(), self.raw)

    def test_unsupported_copy_or_changed_source_rejected_before_logout(self):
        for body in (b'[]', b'{"oauthAccount":1,"oauthAccount":2}', b'{'):
            with self.subTest(body=body):
                self.copy.write_bytes(body)
                self.plan()
                result = self.api.clean_apply()
                self.assertFalse(result['done'], result)
                self.assertEqual(self.account.read_bytes(), self.raw)
                self.assertEqual(self.copy.read_bytes(), body)
        self.copy.write_bytes(self.raw)
        self.plan()
        self.account.write_bytes(b'{"oauthAccount":"other"}')
        result = self.api.clean_apply()
        self.assertFalse(result['done'], result)
        self.assertEqual(self.account.read_bytes(), b'{"oauthAccount":"other"}')
        self.assertEqual(self.copy.read_bytes(), self.raw)
        self.logout.assert_not_called()

    def test_copy_integrity_and_target_list_are_rechecked_after_logout(self):
        for action in ('delete', 'add', 'corrupt'):
            with self.subTest(action=action):
                self.copy.write_bytes(self.raw)
                self.prepared(caches=['logs'])
                config, folder, manifest, _ = self.page._ready
                paths = settings.available(config, self.account)
                reset = settings.Reset(config, self.account, paths, reset_id=False, clear_account_cache=True)
                self.assertFalse(reset.apply(folder, manifest)[1])
                self.assertTrue(reset.prepare_logout(folder, manifest))
                extra = self.copy.with_suffix('.456')
                if action == 'delete':
                    self.copy.unlink()
                elif action == 'add':
                    extra.write_bytes(self.raw)
                else:
                    (folder / 'claude.json').write_bytes(b'{}')
                self.assertFalse(reset.apply(folder, manifest)[1])
                self.assertEqual(self.account.read_bytes(), self.raw)
                if action != 'delete':
                    self.assertEqual(self.copy.read_bytes(), self.raw)
                if action == 'add':
                    self.assertEqual(extra.read_bytes(), self.raw)
                    extra.unlink()

    def test_write_failure_rolls_back_to_signed_out_files(self):
        signed_out = json.dumps({k: v for k, v in self.original.items() if k != 'oauthAccount'}).encode()

        def logout():
            self.account.write_bytes(signed_out)
            return '这台电脑已经退出，下次要重新登录。'

        self.logout.side_effect = logout
        self.plan()
        replace = os.replace
        writes = []

        def fail(source, target):
            if Path(target) in (self.copy, self.account):
                writes.append(Path(target))
                if Path(target) == self.account:
                    raise OSError('private-metadata')
            return replace(source, target)

        with patch.object(os, 'replace', fail):
            result = self.api.clean_apply()
        self.assertFalse(all(line[2] for line in result['lines']), result)
        self.assertNotIn('private-metadata', str(result))
        self.assertEqual(writes, [self.copy, self.account, self.copy])
        self.assertEqual(self.account.read_bytes(), signed_out)
        self.assertEqual(self.copy.read_bytes(), self.raw)

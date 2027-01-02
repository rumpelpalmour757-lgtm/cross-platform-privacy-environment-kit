"""Offline checks on the boundary between the packaged app and Mac CI. No live Keychain."""
import importlib.util
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

import haven_mac_keychain

ENTRY = Path(__file__).resolve().parent / 'tools/ci/desktop_app_entry.py'
if not ENTRY.exists():
    raise unittest.SkipTest('Packaging sources are not included in release archives')
spec = importlib.util.spec_from_file_location('desktop_keychain_entry', ENTRY)
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)


class MacPackageTests(unittest.TestCase):
    def test_only_the_exact_packaged_ci_mode_can_query(self):
        with patch.object(sys, 'platform', 'darwin'), patch.object(sys, 'frozen', True, create=True), \
                patch.object(sys, 'argv', ['Claude Haven', '--self-test-keychain']), \
                patch.dict(os.environ, {'RUNNER_ENVIRONMENT': 'self-hosted', 'GITHUB_ACTIONS': 'true'}), \
                patch.object(haven_mac_keychain, 'check_after_logout') as check:
            self.assertEqual(entry.main(), 2)
            os.environ.update(RUNNER_ENVIRONMENT='github-hosted', GITHUB_ACTIONS='false')
            self.assertEqual(entry.main(), 2)
            check.assert_not_called()

    def test_explicit_keychain_is_the_only_search_location(self):
        ref, null = object(), object()
        api = SimpleNamespace(kSecClass='class', kSecClassGenericPassword='generic', kSecAttrService='service',
                              kSecUseAuthenticationUI='ui', kSecUseAuthenticationUIFail='fail',
                              kSecMatchSearchList='list', SecItemCopyMatching=Mock(return_value=(-25300, null)),
                              errSecSuccess=0, errSecItemNotFound=-25300)
        with patch.dict(os.environ, {'CLAUDE_CONFIG_DIR': ''}), \
                patch.dict(sys.modules, {'Security': api, 'objc': SimpleNamespace(NULL=null)}):
            message, good = haven_mac_keychain.check_after_logout(Path.home() / '.claude', keychain=ref)
        self.assertTrue(good)
        self.assertIn('未发现', message)
        api.SecItemCopyMatching.assert_called_once_with(
            {'class': 'generic', 'service': 'Claude Code-credentials', 'ui': 'fail', 'list': [ref]}, null)

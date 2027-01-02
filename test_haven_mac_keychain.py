"""The native API is replaced for every case, including on macOS."""
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import haven_mac_keychain as keychain


class KeychainCheckTests(unittest.TestCase):
    def setUp(self):
        home = Path('样例目录') / '临时 用户'
        self.config = home / '.claude'
        self.null = object()
        self.lookup = Mock()
        self.security = SimpleNamespace(
            kSecClass='class', kSecClassGenericPassword='generic', kSecAttrService='service',
            kSecUseAuthenticationUI='ui', kSecUseAuthenticationUIFail='fail',
            errSecSuccess=0, errSecItemNotFound=-25300, SecItemCopyMatching=self.lookup,
        )
        for change in (
            patch.object(Path, 'home', return_value=home),
            patch.dict(os.environ, {'CLAUDE_CONFIG_DIR': ''}),
            patch.dict(sys.modules, {'Security': self.security, 'objc': SimpleNamespace(NULL=self.null)}),
        ):
            change.start()
            self.addCleanup(change.stop)

    def test_not_found_is_the_only_clear_result_and_never_requests_a_value_or_ui(self):
        self.lookup.return_value = (-25300, self.null)
        text, ok = keychain.check_after_logout(self.config)
        self.assertTrue(ok)
        self.assertIn('未发现', text)
        self.lookup.assert_called_once_with(
            {'class': 'generic', 'service': 'Claude Code-credentials', 'ui': 'fail'}, self.null)

    def test_bare_status_is_also_supported(self):
        self.lookup.side_effect = [-25300, 0]
        self.assertTrue(keychain.check_after_logout(self.config)[1])
        self.assertIn('仍有', keychain.check_after_logout(self.config)[0])

    def test_malformed_responses_never_confirm_a_status(self):
        for reply in (True, False, (-25300, 'PRIVATE'), (False, self.null), (-25300.0, self.null),
                      [-25300, self.null], (-25300,), (-25300, self.null, None)):
            with self.subTest(reply=reply):
                self.lookup.return_value = reply
                text, ok = keychain.check_after_logout(self.config)
                self.assertFalse(ok)
                self.assertIn('无法确认', text)
                self.assertNotIn('仍有', text)
                self.assertNotIn('PRIVATE', text)

    def test_found_does_not_claim_that_the_account_is_still_signed_in(self):
        self.lookup.return_value = (0, self.null)
        text, ok = keychain.check_after_logout(self.config)
        self.assertFalse(ok)
        self.assertIn('仍有', text)
        self.assertNotIn('仍在登录', text)

    def test_locked_or_incompatible_does_not_count_as_absent_or_expose_errors(self):
        for result in ((-25308, self.null), (-50, self.null), None, RuntimeError('PRIVATE')):
            with self.subTest(result=result):
                self.lookup.side_effect = [result]
                text, ok = keychain.check_after_logout(self.config)
                self.assertFalse(ok)
                self.assertIn('无法确认', text)
                self.assertNotIn('仍有', text)
                self.assertNotIn('PRIVATE', text)

    def test_unavailable_bridge_and_missing_noninteractive_flag_skip_the_lookup(self):
        with patch.dict(sys.modules, {'Security': None}):
            self.assertFalse(keychain.check_after_logout(self.config)[1])
        del self.security.kSecUseAuthenticationUIFail
        self.assertFalse(keychain.check_after_logout(self.config)[1])
        self.lookup.assert_not_called()

    def test_unknown_home_is_not_treated_as_a_known_default(self):
        with patch.object(Path, 'home', side_effect=RuntimeError('PRIVATE')):
            text, ok = keychain.check_after_logout(self.config)
        self.assertFalse(ok)
        self.assertIn('无法确认', text)
        self.assertNotIn('PRIVATE', text)
        self.lookup.assert_not_called()

    def test_custom_directory_never_queries_the_default_entry(self):
        for path, override in ((self.config.parent / 'other', ''), (self.config, str(self.config))):
            with patch.dict(os.environ, {'CLAUDE_CONFIG_DIR': override}):
                text, ok = keychain.check_after_logout(path)
                self.assertFalse(ok)
                self.assertIn('自定义', text)
                self.assertNotIn(str(path), text)
        self.lookup.assert_not_called()


if __name__ == '__main__':
    unittest.main()

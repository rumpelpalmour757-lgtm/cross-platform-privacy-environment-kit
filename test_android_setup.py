"""The phone setup never guesses a device, accepts a changed download or touches an existing app."""
import contextlib
import io
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from mobile import android_setup as phone


class AndroidSetupTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.state = {'device': 'device', 'package': False, 'install': True}
        patcher = patch.object(phone.subprocess, 'run', self.fake)
        patcher.start()
        self.addCleanup(patcher.stop)

    def fake(self, command, **_):
        self.calls.append(command[1:])
        reply = ''
        if command[-1] == 'devices':
            reply = 'List of devices attached\nABC123\t' + self.state['device'] + '\n'
        elif 'path' in command:
            reply = 'package:/data/app/base.apk' if self.state['package'] else ''
        elif 'getprop' in command:
            reply = 'arm64-v8a,armeabi-v7a'
        elif 'install' in command:
            self.state['package'] = self.state['install']
        return subprocess.CompletedProcess(command, 0, reply.encode(), b'')

    def run_setup(self, *args, body=b'apk', digest=None):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.NamedTemporaryFile() as tool, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                patch.object(phone.urllib.request, 'urlopen', return_value=io.BytesIO(body)) as web, \
                patch.dict(phone.APKS, {'arm64-v8a': digest or phone.hashlib.sha256(body).hexdigest()}):
            status = phone.main(['--adb', tool.name, *args])
        self.assertNotIn('ABC123', out.getvalue() + err.getvalue())
        return status, out.getvalue() + err.getvalue(), web

    def installs(self):
        return [c for c in self.calls if 'install' in c]

    def test_check_only_changes_nothing(self):
        status, text, web = self.run_setup()
        self.assertEqual(status, 0)
        self.assertIn('--install', text)
        web.assert_not_called()
        self.assertFalse(self.installs())

    def test_install_downloads_the_matching_official_file_then_opens_the_app(self):
        status, text, web = self.run_setup('--install')
        self.assertEqual(status, 0, text)
        url = web.call_args.args[0]
        self.assertTrue(url.startswith('https://github.com/2dust/v2rayNG/releases/download/'))
        self.assertIn('arm64-v8a', url)
        self.assertEqual(len(self.installs()), 1)
        self.assertIn('USB 调试', text)

    def test_changed_download_is_never_installed(self):
        status, text, _ = self.run_setup('--install', digest='0' * 64)
        self.assertEqual(status, 1)
        self.assertIn('不一致', text)
        self.assertFalse(self.installs())

    def test_existing_app_is_left_alone(self):
        self.state['package'] = True
        status, text, web = self.run_setup('--install')
        self.assertEqual(status, 0)
        self.assertIn('没有改动', text)
        web.assert_not_called()
        self.assertFalse(self.installs())
        # Installed is not configured: the eight names of this repository must be compared on the phone.
        self.assertIn('规则还没有导入', text)
        self.assertLess(text.index('1. Block QUIC'), text.index('8. Proxy Fallback'))

    def test_refused_install_is_reported(self):
        self.state['install'] = False
        status, text, _ = self.run_setup('--install')
        self.assertEqual(status, 1)
        self.assertIn('没有装上', text)

    def test_device_problems_have_plain_answers(self):
        for state, word in (('unauthorized', '允许'), ('offline', '重新插拔')):
            self.state['device'] = state
            status, text, _ = self.run_setup('--install')
            self.assertEqual(status, 1)
            self.assertIn(word, text)
        for listing in ('List of devices attached\n\n', 'List\nA\tdevice\nB\tdevice\n'):
            with self.assertRaises(phone.Stop):
                phone.choose(listing)

    def test_pinned_release_is_complete(self):
        self.assertRegex(phone.VERSION, r'^\d+\.\d+\.\d+$')
        for digest in phone.APKS.values():
            self.assertTrue(re.fullmatch('[0-9a-f]{64}', digest) and digest != '0' * 64)


if __name__ == '__main__':
    unittest.main()

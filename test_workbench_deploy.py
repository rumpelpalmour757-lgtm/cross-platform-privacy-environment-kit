"""Source and ownership contracts. Installation belongs on the disposable Windows runner."""
import hashlib
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import workbench_deploy as setup


@unittest.skipUnless(sys.platform == 'win32', 'Windows in-memory icon encoder')
class WorkbenchIconTests(unittest.TestCase):
    def test_logo_has_native_windows_sizes_and_full_resolution_png(self):
        icon = setup._icon(Path(setup.__file__).parent)
        reserved, kind, count = struct.unpack_from('<HHH', icon)
        sizes = (16, 20, 24, 32, 40, 48, 64, 96, 128, 256)
        self.assertEqual((reserved, kind, count), (0, 1, len(sizes)))
        end = 6 + 16 * count
        for i, size in enumerate(sizes):
            fields = struct.unpack_from('<BBBBHHII', icon, 6 + i * 16)
            length, offset = fields[-2:]
            self.assertEqual(fields[:6], (size % 256, size % 256, 0, 0, 1, 32))
            self.assertEqual(offset, end)
            end += length
            frame = icon[offset:end]
            if size == 256:
                self.assertTrue(frame.startswith(b'\x89PNG\r\n\x1a\n'))
                self.assertEqual(struct.unpack_from('>IIBB', frame, 16), (256, 256, 8, 6))
                self.assertEqual(frame[-8:], b'IEND\xaeB\x60\x82')
            else:
                self.assertEqual(struct.unpack_from('<IiiHH', frame), (40, size, size*2, 1, 32))
                self.assertEqual(length, 40 + size * (size*4 + ((size+31)//32)*4))
                alpha = frame[43:40+size*size*4:4]
                self.assertGreater(max(alpha), 240)
        self.assertEqual(end, len(icon))


class WorkbenchDeploymentTests(unittest.TestCase):
    def test_source_allowlist_is_complete_and_contains_no_local_state(self):
        root = Path(setup.__file__).parent
        self.assertEqual(len(set(setup.FILES)), len(setup.FILES))
        for name in setup.FILES:
            with self.subTest(name=name):
                path = Path(name)
                self.assertFalse(path.is_absolute() or '..' in path.parts)
                self.assertIn(path.parent.as_posix(), ('.', *setup.DIRECTORIES))
                self.assertFalse(path.name.startswith(('test_', '.')))
                self.assertNotIn(path.suffix.lower(), {'.exe', '.zip', '.log', '.jsonl', '.bin', '.pyc'})
                self.assertTrue((root / name).is_file())
        self.assertTrue({'workbench.py', 'workbench_actions.py', 'workbench_events.py',
                         'workbench_deploy.py', 'machine_runtime.py', 'machine_network.py',
                         'desktop_home.py', 'docs/images/logo.png'} <= set(setup.FILES))

    def test_manifest_binds_interpreter_token_and_content(self):
        python = Path('runtime') / 'pythonw.exe'
        data = {setup.ENTRY: b'code'}
        result = setup._manifest(data, 'a' * 32, python)
        self.assertEqual(result['files'], {setup.ENTRY: hashlib.sha256(b'code').hexdigest()})
        self.assertNotEqual(result, setup._manifest(data, 'b' * 32, python))
        self.assertNotEqual(result, setup._manifest(data, 'a' * 32, Path('other')))
        self.assertNotEqual(result, setup._manifest({setup.ENTRY: b'changed'}, 'a' * 32, python))

    def test_unrecognized_arguments_do_not_touch_windows(self):
        with patch.object(setup, '_paths') as paths, patch('builtins.print'):
            for args in (['--apply', '--remove'], ['--force'], ['--apply', 'elsewhere']):
                self.assertEqual(setup.main(args), 1)
            paths.assert_not_called()

    def test_repository_is_not_an_elevation_target(self):
        root = Path('Program Files') / setup.APP
        with patch.object(setup, '_paths', return_value=(root, Path('pythonw.exe'))):
            with self.assertRaises(setup.Refused):
                setup.runtime_paths()

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.parent = Path(self.tmp.name)
        self.root = self.parent / setup.APP
        self.link = self.parent / 'Claude Haven Workbench.lnk'
        self.new_link = self.parent / 'Claude Haven.lnk'
        self.python = self.parent / 'pythonw.exe'
        self.token = 'a' * 32
        for name in ('_folder', '_protected', '_powershell', '_shortcut'):
            mock = patch.object(setup, name)
            setattr(self, name, mock.start())
            self.addCleanup(mock.stop)

    def _fixture(self, legacy=True):
        self.root.mkdir()
        for name in setup.DIRECTORIES:
            (self.root / name).mkdir()
        data = {name: b'fixture' for name in (*setup.FILES, setup.ICON)}
        for name, content in data.items():
            (self.root / name).write_bytes(content)
        (self.root / setup.MARKER).write_text(self.token)
        record = setup._manifest(data, self.token, self.python)
        if legacy:
            record.pop('shortcut', None)
        (self.root / setup.MANIFEST).write_text(json.dumps(record))

    def _main(self, args):
        with patch.object(setup, '_paths', return_value=(self.root, self.python)), \
                patch.object(setup, '_known', return_value=self.parent), \
                patch.object(setup, '_dll'), patch('builtins.print'):
            return setup.main(args)

    def test_new_deployment_uses_short_title_only_on_desktop(self):
        self.assertEqual(setup.APP, 'Claude Haven Workbench')
        with patch.object(setup, '_deploy') as deploy:
            self.assertEqual(self._main(['--apply']), 0)
            self.assertEqual(deploy.call_args.args[:3], (self.root, self.python, self.new_link))
        self.assertEqual(setup._manifest({}, self.token, self.python)['shortcut'], self.new_link.name)

    def test_same_name_prevents_new_deployment_without_overwrite(self):
        self.new_link.write_bytes(b'not ours')
        with patch.object(setup, '_deploy') as deploy:
            self.assertEqual(self._main([]), 1)
            self.assertEqual(self._main(['--apply']), 1)
            deploy.assert_not_called()
        self.assertEqual(self.new_link.read_bytes(), b'not ours')

    def test_legacy_verify_and_remove_leave_new_name_alone(self):
        self._fixture()
        self.link.write_bytes(b'owned')
        self.new_link.write_bytes(b'foreign')
        self.assertEqual(self._main([]), 0)
        self._shortcut.assert_called_once_with(self.link, self.root, self.python, self.token)
        self.assertEqual(self._main(['--remove']), 0)
        self.assertEqual(self.new_link.read_bytes(), b'foreign')
        self.assertFalse(self.link.exists())

    def test_new_verify_and_remove_leave_legacy_name_alone(self):
        self._fixture(legacy=False)
        self.link.write_bytes(b'foreign')
        self.new_link.write_bytes(b'owned')
        self.assertEqual(self._main([]), 0)
        self._shortcut.assert_called_once_with(self.new_link, self.root, self.python, self.token)
        self.assertEqual(self._main(['--remove']), 0)
        self.assertEqual(self.link.read_bytes(), b'foreign')
        self.assertFalse(self.new_link.exists())

    def test_manifest_cannot_redirect_removal(self):
        self._fixture(legacy=False)
        manifest = self.root / setup.MANIFEST
        receipt = json.loads(manifest.read_bytes())
        receipt['shortcut'] = '../unexpected.lnk'
        manifest.write_text(json.dumps(receipt))
        self.assertEqual(self._main(['--remove']), 1)
        self._shortcut.assert_not_called()
        self.assertTrue(manifest.exists())

    def test_active_profile_prevents_removal_even_without_a_task(self):
        network = self.parent / 'Claude Haven Network'
        network.mkdir()
        (network / 'receipt.json').write_text(json.dumps({'id': self.token}))
        with self.assertRaises(setup.Refused):
            setup._require_unused(self.root, {'id': self.token})
        self._powershell.assert_not_called()

    def test_access_error_is_not_absence(self):
        with patch.object(Path, 'lstat', side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                setup._require_unused(self.root, {})
        self._powershell.assert_not_called()

    def test_desktop_network_must_match_its_registration(self):
        self._fixture()
        network = self.parent / 'Claude Haven Network'
        network.mkdir()
        old = self.parent / 'Claude Haven'
        old.mkdir()
        old_id = 'b' * 32
        record = {'schema': 1, 'id': old_id, 'tunnel': True, 'nonce': 'c' * 32}
        receipt = network / 'receipt.json'
        receipt.write_text(json.dumps(record))
        (old / 'Claude Haven.exe').write_bytes(b'old')
        (old / setup.MARKER).write_text('d' * 32)
        with self.assertRaises(setup.Refused):
            setup._remove(self.root, self.python, self.link)
        self._powershell.assert_not_called()
        (old / setup.MARKER).write_text(old_id)
        setup._remove(self.root, self.python, self.link)
        self.assertFalse(self.root.exists())
        self.assertEqual(self._powershell.call_args.kwargs['NONCE'], record['nonce'])
        self.assertEqual(json.loads(receipt.read_text()), record)

    def test_unknown_or_workbench_account_protection_blocks_removal(self):
        guard = self.parent / 'ClaudeHavenAccountGuard'
        guard.mkdir()
        for name in ('unknown', 'workbench.install', 'workbench.stopped', 'workbench.cleaning'):
            with self.subTest(name=name):
                (guard / name).write_bytes(b'owned')
                with self.assertRaises(setup.Refused):
                    setup._require_unused(self.root, {})
                self.assertEqual((guard / name).read_bytes(), b'owned')
                (guard / name).unlink()
        self._powershell.assert_not_called()

    def test_independent_guard_needs_prior_identity_and_task_verification(self):
        prior = 'script-' + '1' * 64
        with patch.object(setup, '_legacy_guard', return_value=prior):
            with self.assertRaises(setup.Refused):
                setup._require_unused(self.root, {'python': str(self.python)})
            self._powershell.assert_not_called()
            record = {'python': str(self.python), 'prior_guard': prior}
            setup._require_unused(self.root, record)
            self.assertEqual(self._powershell.call_args.kwargs['KIND'], 'script')
            self._powershell.side_effect = OSError
            with self.assertRaises(OSError):
                setup._require_unused(self.root, record)

    def test_desktop_guard_is_preserved_and_missing_shortcut_is_allowed(self):
        self._fixture()
        guard = self.parent / 'ClaudeHavenAccountGuard'
        guard.mkdir()
        old = self.parent / 'Claude Haven'
        old.mkdir()
        (old / 'Claude Haven.exe').write_bytes(b'old')
        for name in ('launch.key', 'broker.json', 'desktop.install'):
            (guard / name).write_bytes(b'desktop-v1')
        setup._remove(self.root, self.python, self.link)
        self.assertFalse(self.root.exists())
        self._shortcut.assert_not_called()
        self.assertEqual(self._powershell.call_args.kwargs['KIND'], 'desktop')
        self.assertEqual((old / 'Claude Haven.exe').read_bytes(), b'old')
        self.assertEqual(len(list(guard.iterdir())), 3)

    def test_failed_removal_resumes_after_rechecking_all_remaining_files(self):
        self._fixture()
        self.link.write_bytes(b'link')
        original = Path.unlink

        def locked(path, *args, **kwargs):
            if path == self.root / setup.ENTRY:
                raise PermissionError
            return original(path, *args, **kwargs)

        with patch.object(Path, 'unlink', locked), self.assertRaises(PermissionError):
            setup._remove(self.root, self.python, self.link)
        self.assertFalse(self.link.exists())
        self.assertTrue((self.root / setup.PENDING).is_file())
        for name in ('unrelated', setup.ENTRY):
            path = self.root / name
            path.write_bytes(b'changed')
            with self.assertRaises(setup.Refused):
                setup._remove(self.root, self.python, self.link)
            self.assertEqual(path.read_bytes(), b'changed')
            path.unlink()
        setup._remove(self.root, self.python, self.link)
        self.assertFalse(self.root.exists())
        self.assertEqual(self._powershell.call_count, 2)

    def test_replaced_shortcut_keeps_deployment_intact(self):
        self._fixture()
        self.link.write_bytes(b'foreign')
        self._shortcut.side_effect = setup.Refused
        with self.assertRaises(setup.Refused):
            setup._remove(self.root, self.python, self.link)
        self.assertEqual(self.link.read_bytes(), b'foreign')
        self.assertTrue((self.root / setup.MANIFEST).exists())

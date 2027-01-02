"""Offline deployment tests. No network, administrator rights or real settings."""
from pathlib import Path
import plistlib
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch
import machine_setup as setup
import haven_service as service


class Setup(unittest.TestCase):
    def test_failed_dedicated_start_explains_recovery_without_falling_back_to_daily_mode(self):
        import desktop_check
        import haven_start
        ui = types.SimpleNamespace(messagebox=Mock())
        with patch.object(sys, 'frozen', True, create=True), patch.dict(sys.modules, tkinter=ui), \
                patch.object(haven_start, 'dedicated_login', return_value=True), \
                patch.object(haven_start, 'main', side_effect=[1, 0]), patch.object(desktop_check, 'DesktopCheck') as daily:
            self.assertEqual(desktop_check.main(), 1)
            self.assertEqual(desktop_check.main(), 0)
            ui.messagebox.showerror.assert_called_once()
            self.assertIn('尚未', ui.messagebox.showerror.call_args.args[1])
            daily.assert_not_called()

    def test_do_not_lift_windows_rules_until_the_installed_service_is_gone(self):
        from unittest.mock import call
        with tempfile.TemporaryDirectory() as tmp, patch.object(service, 'home', return_value=Path(tmp).resolve()), \
                patch.object(sys, 'platform', 'win32'), patch.object(sys, 'frozen', True, create=True), \
                patch.object(service, '_stop') as stop, patch.object(setup, '_rules') as rules, \
                patch('socket.create_connection') as connect, patch('time.sleep'), \
                patch('time.monotonic', side_effect=[0, 1, 31, 32, 33, 34]):
            folder = service.home()
            (folder / 'desktop.install').write_bytes(service.MARKER)
            for file in ('launch.key', 'broker.json'):
                (folder / file).touch()
            with self.assertRaises(TimeoutError):
                setup._remove(Path('app'))
            self.assertTrue((folder / 'remove.pending').exists())
            rules.assert_not_called()
            connect.side_effect = [TimeoutError, ConnectionRefusedError]  # Windows may time out before it refuses.
            setup._remove(Path('app'))
            self.assertFalse(folder.exists())
            self.assertEqual([c.args[0] for c in connect.call_args_list],
                             [(setup.haven_guard.LOOPBACK, setup.haven_guard.DEFAULT_PORT)] * 3)
            self.assertEqual(rules.call_args_list, [call(False)])
            stop.assert_called_once()

    def wizard(self, *, approve=True, auto=8181, typed=None, pf=None, probe_error=None, zone=True, platform='darwin'):
        ui = types.SimpleNamespace(Tk=Mock(), messagebox=Mock(), simpledialog=Mock())
        ui.messagebox.askyesno.return_value = approve
        ui.simpledialog.askinteger.return_value = typed
        rules = Mock()
        rules._edit.side_effect = pf
        binary = Path('app')
        with tempfile.TemporaryDirectory() as root, patch.dict(sys.modules, tkinter=ui), \
                patch.object(sys, 'platform', platform), patch.object(setup, 'platform_filter', return_value=rules), \
                patch.object(setup, 'local_port', return_value=auto), patch.object(service, 'home', return_value=Path(root)/'new'), \
                patch.object(setup, 'fixed_taipei', return_value=zone), patch.object(setup, 'provision') as stage, \
                patch.object(setup.haven_guard, '_read_exit', return_value='8.8.8.8', side_effect=probe_error) as probe:
            status = setup._wizard(binary)
        ui.Tk.return_value.destroy.assert_called_once()
        return status, ui, probe, stage

    def test_only_windows_source_defers_success_to_the_workbench(self):
        for frozen in (False, True):
            with self.subTest(frozen=frozen), patch.object(service, '_frozen', return_value=frozen):
                status, ui, _, stage = self.wizard(platform='win32')
                self.assertEqual(status, 0)
                stage.assert_called_once()
                self.assertEqual(ui.messagebox.showinfo.called, frozen)

    def test_cancel_or_custom_pf_cannot_start_checks_or_install(self):
        for options, expected in [({'approve': False}, 2), ({'auto': None}, 2), ({'pf': ValueError()}, 1)]:
            status, ui, probe, stage = self.wizard(**options)
            self.assertEqual(status, expected)
            probe.assert_not_called()
            stage.assert_not_called()
            if expected == 1:
                ui.messagebox.askyesno.assert_not_called()
                self.assertIn('PF', ui.messagebox.showerror.call_args.args[1])

    def test_failed_egress_does_not_install_or_expose_proxy_errors(self):
        status, ui, probe, stage = self.wizard(probe_error=TimeoutError('private fixture'))
        self.assertEqual(status, 1)
        stage.assert_not_called()
        self.assertNotIn('private fixture', ui.messagebox.showerror.call_args.args[1])

    def test_wizard_uses_one_confirmed_proxy_and_guides_timezone_without_disclosing_exit(self):
        for auto, typed in [(8181, None), (None, 8181)]:
            status, ui, probe, stage = self.wizard(auto=auto, typed=typed, zone=False)
            self.assertEqual(status, 0)
            self.assertEqual(ui.simpledialog.askinteger.called, auto is None)
            probe.assert_called_once_with(8181)
            stage.assert_called_once_with(Path('app'), 8181, '8.8.8.8')
            self.assertIn('台北', ui.messagebox.showinfo.call_args.args[1])
            self.assertNotIn('8.8.8.8', str(ui.messagebox.mock_calls))

    def test_uninstall_rejects_foreign_contents_even_when_resuming(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(service, 'home', return_value=Path(tmp).resolve()), \
                patch.object(sys, 'frozen', True, create=True), patch.object(setup, '_rules') as rules:
            folder = service.home()
            (folder / 'desktop.install').write_bytes(service.MARKER)
            (folder / 'remove.pending').touch()
            (folder / 'unknown').write_bytes(b'keep')
            with self.assertRaises(PermissionError):
                setup._remove(Path('app'))
            self.assertEqual((folder / 'unknown').read_bytes(), b'keep')
            rules.assert_not_called()

    def test_uninstall_can_resume_after_rule_removal_failed(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(service, 'home', return_value=Path(tmp).resolve()), \
                patch.object(sys, 'frozen', True, create=True), patch.object(setup, '_rules', side_effect=[OSError(),None]), \
                patch('socket.create_connection', side_effect=ConnectionRefusedError), \
                patch.object(service, '_stop') as stop:
            folder = service.home()
            (folder / 'desktop.install').write_bytes(service.MARKER)
            for file in ('launch.key', 'broker.json'):
                (folder / file).touch()
            with self.assertRaises(OSError):
                setup._remove(Path('app'))
            self.assertTrue((folder / 'remove.pending').is_file())
            setup._remove(Path('app'))
            self.assertFalse(folder.exists())
            stop.assert_called_once()

    def test_select_only_local_unambiguous_proxy_endpoints(self):
        for item in ('127.0.0.1:10809', 'http=127.0.0.1:10809;https=127.0.0.1:10809',
                     'https=localhost:10809', 'http://localhost:10809'):
            self.assertEqual(setup.windows_port(item), 10809)
        for bad in ('https=host.invalid:123', '127.0.0.1:17991', '127.0.0.1:0', '127.0.0.1:65536',
                    'http=localhost:6;https=localhost:7','socks=localhost:6','http://x@localhost:6',
                    'https=localhost:6;https=other:6','localhost:6/path','http=localhost:1;bad'):
            self.assertIsNone(setup.windows_port(bad))
        good = 'HTTPEnable : 1\nHTTPPort : 8080\nHTTPProxy : 127.0.0.1'
        self.assertEqual(setup.mac_port(good), 8080)
        for change in (good.replace(' : 1\n',' : 0\n'), good.replace('127.0.0.1','any'),
                       good + '\nHTTPPort : 1', good + '\nHTTPSEnable : 1'):
            self.assertIsNone(setup.mac_port(change))

    def test_frozen_service_commands_contain_no_configuration(self):
        binary = Path('/Applications/Claude Haven.app/Contents/MacOS/Claude Haven')
        with patch.object(sys, 'frozen', True, create=True):
            job = plistlib.loads(service.mac_job(binary, Path('/folder')))
            self.assertEqual(job['ProgramArguments'], [str(binary), '--guard-supervise'])
            self.assertEqual(service._task_action(binary, Path('/folder'))['Arguments'], '--guard-listen')
            self.assertEqual(service._names(), ('desktop.install',))

    def test_abort_before_any_changes_for_invalid_port_or_exit(self):
        for port, expected in ((17991, '8.8.8.8'), (3000, 'private'), (True, '8.8.8.8')):
            with patch.object(setup, '_rules') as rules, patch.object(service, '_stage') as stage:
                with self.assertRaises(ValueError):
                    setup.provision(Path('app'), port, expected)
                rules.assert_not_called()
                stage.assert_not_called()

    def test_rollback_only_if_this_install_created_the_filter(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(service, 'home', return_value=Path(folder) / 'missing'), \
                patch.object(setup, '_rules') as rules, \
                patch.object(service, '_stage', side_effect=OSError()) as stage:
            with self.assertRaises(OSError):
                setup.provision(Path('app'), 8080, '8.8.8.8')
            self.assertEqual([c.args for c in rules.call_args_list], [(True,), (False,)])
            rules.reset_mock()
            rules.side_effect = FileExistsError()
            with self.assertRaises(FileExistsError):
                setup.provision(Path('app'), 8080, '8.8.8.8')
            rules.assert_called_once_with(True)
            stage.assert_called_once()

    def test_existing_directory_stays_intact(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(service, 'home', return_value=Path(folder)), \
                patch.object(setup, '_rules') as rules:
            with self.assertRaises(FileExistsError):
                setup.provision(Path('app'), 8080, '8.8.8.8')
            rules.assert_not_called()

    def test_unpacked_sources_cannot_run_admin_modes(self):
        with patch.object(sys, 'frozen', False, create=True), patch.object(setup, '_rules') as rules, \
                patch.object(service, '_listen') as listener:
            for command in ('--guard-listen','--guard-supervise','--guard-install','--guard-remove','other'):
                self.assertNotEqual(setup.main(command), 0)
            rules.assert_not_called()
            listener.assert_not_called()

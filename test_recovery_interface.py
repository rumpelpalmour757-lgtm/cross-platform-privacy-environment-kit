"""What the background recovery and leak protection of another branch need from the packaged program."""
import importlib.util
import os
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

import machine_runtime

COMMANDS = ('--recovery-on', '--recovery-watch', '--recovery-off', '--recovery-run',
            '--protect-normal', '--protect-strict', '--protect-gate', '--protect-off', '--protect-drill',
            '--recovery-pause', '--recovery-resume', '--recovery-remove')
ENTRY = Path(__file__).resolve().parent / 'tools/ci/desktop_app_entry.py'
if not ENTRY.exists():
    raise unittest.SkipTest('The release archive has no packaging sources')
spec = importlib.util.spec_from_file_location('haven_desktop_entry', ENTRY)
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)


class RecoveryInterfaceTests(unittest.TestCase):
    def start(self, module, *args):
        with patch.dict(sys.modules, network_recovery=module), patch.dict(os.environ), \
                patch.object(sys, 'argv', ['Claude Haven.exe', *args]), patch.object(sys, 'platform', 'win32'):
            return entry.main()

    def test_every_command_reaches_the_recovery_program(self):
        seen = []
        module = types.ModuleType('network_recovery')
        module.main = lambda command: seen.append(command) or 7
        for command in COMMANDS:
            self.assertEqual(self.start(module, command), 7, command)
        self.assertEqual(seen, list(COMMANDS))

    def test_a_package_without_it_says_so(self):
        for command in COMMANDS:
            self.assertEqual(self.start(None, command), 2, command)

    def test_a_damaged_package_is_not_called_a_package_without_it(self):
        module = types.ModuleType('network_recovery')

        def main(_):
            raise ModuleNotFoundError("No module named 'leak_guard'", name='leak_guard')
        module.main = main
        with self.assertRaises(ModuleNotFoundError):
            self.start(module, '--recovery-run')

    def test_same_commands_on_both_sides(self):
        try:
            import network_recovery
        except ModuleNotFoundError as error:
            self.assertEqual(error.name, 'network_recovery')
            return
        self.assertEqual({*network_recovery.COMMANDS, *network_recovery.SETUP}, set(COMMANDS))

    def test_each_login_task_has_its_own_name_and_start(self):
        exe = Path('/app/Claude Haven.exe')
        record = dict(owner='S-1-5-21-1', nonce='a' * 32)
        seen = []
        with patch.object(machine_runtime.workbench_deploy, 'runtime_paths', return_value=(exe, exe)), \
                patch.object(machine_runtime.windows_haven, 'current_sid', return_value='S-1-5-21-1'), \
                patch.object(machine_runtime.workbench_deploy, 'arguments', side_effect=lambda _, start: start), \
                patch.object(machine_runtime, 'ps', side_effect=lambda script, **env: seen.append((script, env))):
            machine_runtime.task(exe, record, 'register')
            machine_runtime.task(exe, record, 'register', 'ClaudeHavenRecovery', '--recovery-run')
            with self.assertRaises(PermissionError):
                machine_runtime.task(exe, dict(record, owner='S-1-5-21-2'), 'remove', 'ClaudeHavenRecovery', '--recovery-run')
        self.assertEqual([(e['HAVEN_TASK'], e['HAVEN_ARGS']) for _, e in seen],
                         [('ClaudeHavenNetwork', '--network-start'), ('ClaudeHavenRecovery', '--recovery-run')])
        for script, _ in seen:
            self.assertIn('$name = $env:HAVEN_TASK', script)
            self.assertNotIn('ClaudeHavenNetwork', script)


if __name__ == '__main__':
    unittest.main()

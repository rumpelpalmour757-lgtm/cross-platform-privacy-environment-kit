"""Exercise Windows UI Automation against one disposable WPF test process."""
import os
from pathlib import Path
import queue
import subprocess
import sys
from threading import Thread
import unittest
from unittest.mock import patch

import v2rayn_recovery as rec


# MainWindowHandle needs an unowned, shown window. Keep it off screen and inactive.
_WINDOW = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework
$window = [Windows.Markup.XamlReader]::Parse(@'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        ShowActivated="False" Focusable="False" WindowStyle="ToolWindow"
        Left="-10000" Top="-10000" Width="180" Height="110">
  <StackPanel>
    <Menu><MenuItem x:Name="menuReload" Header="Reload"/></Menu>
    <ToggleButton x:Name="togEnableTun" IsChecked="True" Content="Tun"/>
  </StackPanel>
</Window>
'@)
$toggle = $window.FindName('togEnableTun')
$window.FindName('menuReload').Add_Click({
    $toggle.IsChecked = $false
    [Console]::Out.WriteLine('clicked')
})
$window.Add_ContentRendered({ [Console]::Out.WriteLine('ready') })
$timer = [Windows.Threading.DispatcherTimer]::new()
$timer.Interval = [TimeSpan]::FromSeconds(80)
$timer.Add_Tick({ $window.Close() })
$timer.Start()
$app = [Windows.Application]::new()
[void]$app.Run($window)
"""


@unittest.skipUnless(sys.platform == 'win32' and os.environ.get('GITHUB_ACTIONS') == 'true',
                     'disposable WPF window on Windows CI only')
class WindowsUiTests(unittest.TestCase):
    def test_automatic_reload_respects_toggle_and_manual_reload_still_works(self):
        root = rec.storage._trusted_windows_system_root()
        command = [rec.storage.windows_powershell(root), '-NoLogo', '-NoProfile',
                   '-NonInteractive', '-STA', '-Command', _WINDOW]
        with subprocess.Popen(command, cwd=Path(root) / 'System32', stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              creationflags=subprocess.CREATE_NO_WINDOW) as child:
            events = queue.Queue()

            def read_events():
                for line in child.stdout:
                    events.put(line.strip())
                events.put(b'exited')

            reader = Thread(target=read_events, daemon=True)
            try:
                reader.start()
                self.assertEqual(events.get(timeout=20), b'ready')
                selector = 'Get-Process -Name v2rayN'
                self.assertEqual(rec._RELOAD.count(selector), 1)
                script = rec._RELOAD.replace(selector, f'Get-Process -Id {child.pid}')
                self.assertNotIn('v2rayn', script.lower())
                with patch.object(rec, '_RELOAD', script):
                    for automatic, expected in [(True, 'requested'), (True, 'toggle'), (False, 'requested')]:
                        self.assertIsNone(child.poll())
                        self.assertEqual(rec.request_reload(child.pid, automatic), expected)
                        if expected == 'requested':
                            self.assertEqual(events.get(timeout=5), b'clicked')
                        with self.assertRaises(queue.Empty):
                            events.get(timeout=0.5)
            finally:
                child.kill()
                child.wait(timeout=5)
                reader.join(timeout=3)

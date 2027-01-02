"""Offline deployment tests. No network, administrator rights or real settings."""
import sys
import unittest
from unittest.mock import patch
import machine_setup as setup


class Setup(unittest.TestCase):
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

    def test_unpacked_sources_are_never_taken_for_the_installed_program(self):
        with patch.object(sys, 'frozen', False, create=True):
            self.assertRaises(PermissionError, setup._executable)

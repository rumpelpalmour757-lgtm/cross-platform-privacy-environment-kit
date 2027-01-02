"""Which network a Mac is on, from fixed command output."""
from __future__ import annotations

import unittest
from unittest.mock import patch

import macos_haven as mac

class UplinkTests(unittest.TestCase):
    V4 = b'Internet:\nDestination Gateway Flags Netif Expire\ndefault 192.0.2.1 UGScg en0\n'
    V6 = b'Internet6:\nDestination Gateway Flags Netif Expire\ndefault fe80::1%en0 UGcIg en0\n'
    CARD = (b'en0: flags=8863<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n'
            b'\tinet 192.0.2.7 netmask 0xffffff00\n\tinet6 2001:db8::2 prefixlen 64 secured\n'
            b'\tstatus: active\n')

    def token(self, routes, links):
        # Numeric local inventory only. No SSID read, DNS resolution or live connectivity test.
        data = {('/sbin/ifconfig', '-a'): links, ('/usr/sbin/netstat', '-rn'): routes}
        with patch.object(mac.sys, 'platform', 'darwin'), patch.object(
                mac, '_run', side_effect=lambda *args: data[args]) as run:
            result = mac.network_token()
            self.assertEqual({call.args for call in run.call_args_list}, set(data))
            return result

    def test_ethernet_wifi_usb_and_cellular_both_ip_families(self):
        for name in (b'en0', b'en12', b'pdp_ip0', b'wwan1'):
            for routes in (self.V4, self.V6, self.V4 + self.V6):
                token = self.token(routes.replace(b'en0', name), self.CARD.replace(b'en0', name))
                self.assertIsInstance(token, bytes)
                self.assertEqual(len(token), 16)
                self.assertNotIn(b'192.0.2.', token)
        mobile = b'pdp_ip0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n\tinet6 2001:db8::1 prefixlen 64\n'
        self.assertTrue(self.token(self.V6.replace(b'fe80::1%en0 UGcIg en0', b'link#3 UcIg pdp_ip0'), mobile))

    def test_unusable_addresses_down_links_and_virtual_only_are_offline(self):
        for name in (b'lo0', b'utun8', b'tun0', b'awdl0', b'bridge100', b'vmenet1', b'p2p0'):
            self.assertIsNone(self.token(self.V4.replace(b'en0', name), self.CARD.replace(b'en0', name)))
        for value in (b'0.0.0.0', b'127.0.0.1', b'169.254.1.1', b'224.0.0.1', b'garbage'):
            self.assertIsNone(self.token(self.V4, self.CARD.replace(b'192.0.2.7', value)))
        for value in (b'::', b'::1', b'fe80::1%en0', b'ff02::1', b'::ffff:127.0.0.1', b'not-v6'):
            self.assertIsNone(self.token(self.V6, self.CARD.replace(b'2001:db8::2', value)))
        for a, b in ((b'RUNNING', b''), (b'UP', b''), (b'active', b'inactive'), (b'secured', b'tentative')):
            self.assertIsNone(self.token(self.V6, self.CARD.replace(a, b)))

    def test_contradictory_inventory_and_on_link_non_cellular_gateway_are_inconclusive(self):
        self.assertIsNone(self.token(self.V4, self.CARD + self.CARD.replace(b'active', b'inactive')))
        self.assertIsNone(self.token(self.V4.replace(b'192.0.2.1', b'link#7'), self.CARD))
        self.assertIsNone(self.token(self.V4.replace(b'192.0.2.1', b'link#7').replace(b'en0', b'wwan1'),
                                     self.CARD.replace(b'en0', b'wwan1')))

    def test_link_must_have_a_matching_live_default_route(self):
        for routes in (b'', self.V4.replace(b'en0', b'en1'), self.V4.replace(b'default', b'0/1'),
                       self.V6.replace(b'%en0', b'%en7'), self.V4.replace(b'192.0.2.1', b'::1'),
                       self.V4.replace(b'192.0.2.1', b'0.0.0.0'), self.V4.replace(b'Netif', b'x'),
                       self.V4.replace(b'UGScg', b'UGR'), self.V6.replace(b'UGcIg', b'UGB'),
                       self.V4.replace(b'UGScg', b'Gc')):
            self.assertIsNone(self.token(routes, self.CARD))

    def test_reordering_counters_tunnel_and_ipv6_temporary_churn_do_not_restart_checks(self):
        both = self.V4 + self.V6
        key = self.token(both, self.CARD)
        self.assertTrue(key)
        legacy = self.V4.replace(b'Netif', b'Refs Use Netif').replace(b'UGScg', b'UGScg 8 349')
        self.assertEqual(key, self.token(self.V6 + legacy, self.CARD))
        for i in range(8):
            noisy = self.CARD + f'\tinet6 2001:db8::{i+4} prefixlen 64 temporary\n'.encode()
            noisy += self.CARD.replace(b'en0', f'utun{i}'.encode())
            self.assertEqual(key, self.token(both, noisy))
        self.assertNotEqual(key, self.token(both.replace(b'192.0.2.1', b'192.0.2.2'), self.CARD))
        self.assertNotEqual(key, self.token(both, self.CARD.replace(b'192.0.2.7', b'192.0.2.8')))
        self.assertNotEqual(key, self.token(both.replace(b'en0', b'en1'), self.CARD.replace(b'en0', b'en1')))

    def test_no_cached_network_after_read_failure_or_platform_change(self):
        with patch.object(mac.sys, 'platform', 'darwin'), patch.object(mac, '_run', side_effect=OSError()):
            self.assertIsNone(mac.network_token())
        with patch.object(mac.sys, 'platform', 'linux'), patch.object(mac, '_run') as run:
            self.assertIsNone(mac.network_token())
            run.assert_not_called()


if __name__ == '__main__':
    unittest.main()

"""Offline checks of the shared Windows calls. The native test is tools/ci/leak_live.py."""
import ctypes as C
import unittest
from unittest.mock import patch

import windows_haven as w


class SharedTypes(unittest.TestCase):
    @unittest.skipUnless(C.sizeof(C.c_void_p) == 8, '64-bit only')
    def test_sizes_match_windows(self):
        self.assertEqual((C.sizeof(w._Filter), C.sizeof(w._SubLayer), C.sizeof(w._Condition)), (200, 72, 40))


class NetworkTests(unittest.TestCase):
    def setUp(self):
        import wifi_observation as wifi
        self.row = wifi._InterfaceRow(index=5, luid=44, flags=5, oper_status=1)
        self.row.guid[0] = self.row.network_guid[0] = 1
        self.row.media_properties[1] = 6
        self.row.admin_and_media[:] = (1, 1)
        self.read = lambda i: self.row

    @staticmethod
    def route(gateway="192.168.7.1"):
        import ipaddress
        hop = ipaddress.ip_address(gateway)
        route = w._Route(index=5, luid=44, valid=1800)
        route.destination[0] = route.gateway[0] = 2 if hop.version == 4 else 23
        pos = 4 if hop.version == 4 else 8
        route.gateway[pos:pos + len(hop.packed)] = hop.packed
        return route

    def test_dual_stack_stable_across_reordering_and_lifetime_but_not_handoff(self):
        v4, v6 = self.route(), self.route("fe80::1")
        value = w._network_token([v4, v6], self.read)
        self.assertIsInstance(value, bytes)
        self.assertEqual(len(value), 16)
        v4.age, v6.valid = 113, 625
        self.assertEqual(value, w._network_token([v6, v4, v6], self.read))
        self.assertNotEqual(value, w._network_token([v6, self.route("192.168.7.2")], self.read))
        self.row.network_guid[0] += 1
        self.assertNotEqual(value, w._network_token([v6, v4], self.read))

    def test_ethernet_wifi_usb_wwan_and_recognized_hyperv_only(self):
        for kind in (6, 71, 160, 243, 244):
            self.row.media_properties[1] = kind
            for address in ("192.168.5.1", "fe80::abcd"):
                self.assertTrue(w._network_token([self.route(address)], self.read))
        self.row.media_properties[5] = 3
        self.assertTrue(w._network_token([self.route("::")], self.read))
        self.row.media_properties[1], self.row.flags = 6, 4
        self.assertIsNone(w._network_token([self.route()], self.read))
        name, description = "vEthernet (External)", "Hyper-V Virtual Ethernet Adapter #2"
        self.row.alias[:len(name)] = list(map(ord, name))
        self.assertIsNone(w._network_token([self.route()], self.read))
        self.row.description[:len(description)] = list(map(ord, description))
        self.assertTrue(w._network_token([self.route()], self.read))
        self.row.media_properties[2] = 1
        self.assertIsNone(w._network_token([self.route()], self.read))

    def test_no_tunnel_loopback_or_stale_default_can_authorize(self):
        for key, value in (("loopback", 1), ("prefix", 1), ("luid", 43), ("valid", 0), ("index", 8)):
            route = self.route()
            setattr(route, key, value)
            self.assertIsNone(w._network_token([route], self.read))
        for hop in ("127.0.0.1", "::1", "0.0.0.0", "::", "224.0.0.1", "ff02::1"):
            self.assertIsNone(w._network_token([self.route(hop)], self.read))
        for kind in (24, 131, 53, 23):
            self.row.media_properties[1] = kind
            self.assertIsNone(w._network_token([self.route()], self.read))
        self.row.media_properties[1] = 6
        for flags in (0, 3, 9, 17, 33, 65, 129):
            self.row.flags = flags
            self.assertIsNone(w._network_token([self.route()], self.read))
        self.row.flags, self.row.oper_status = 1, 2
        self.assertIsNone(w._network_token([self.route()], self.read))
        self.row.oper_status, self.row.admin_and_media[1] = 1, 2
        self.assertIsNone(w._network_token([self.route()], self.read))

    def test_native_table_is_freed_even_when_interface_query_fails(self):
        import wifi_observation as wifi
        self.assertEqual((C.sizeof(w._Route), w._Table.rows.offset, w._Route.gateway.offset), (104, 8, 44))
        table = w._Table(count=1)
        table.rows[0] = self.route()

        def populate(family, output):
            self.assertEqual(family, 0)
            C.cast(output, C.POINTER(C.POINTER(w._Table)))[0] = C.pointer(table)
            return 0

        with patch.object(w, "_dll") as dll, patch.object(wifi, "_entry_reader") as reader:
            api = dll.return_value
            api.GetIpForwardTable2.side_effect = populate
            reader.return_value.return_value = 1
            self.assertIsNone(w.network_token())
            api.FreeMibTable.assert_called_once()
            api.GetIpForwardTable2.side_effect = OSError("unavailable")
            self.assertIsNone(w.network_token())
            api.FreeMibTable.assert_called_once()

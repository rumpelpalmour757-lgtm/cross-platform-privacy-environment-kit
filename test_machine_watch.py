"""Host software tests. Nothing here installs a job or changes the network."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import machine_watch as app


class HostWatch(unittest.TestCase):
    def test_start_offline_then_wifi_mobile_and_resume(self):
        with patch.object(app, '_platform') as adapter, patch.object(app, 'routes') as routes, \
                patch.object(app.taipei_time, 'fixed', return_value=True), patch.object(app.time, 'monotonic') as now:
            tokens = [None, b'wifi', b'wifi', b'mobile', b'mobile', None, b'mobile', b'mobile']
            adapter.return_value.network_token.side_effect = tokens
            routes.side_effect = ['tun', 'mixed', 'direct', 'tun']
            monitor = app.Monitor()
            values = []
            for tick in [0, 5, 10, 15, 20, 25, 30, 200]:
                now.return_value = tick
                values.append(monitor.read())
            self.assertEqual([s[0] for s in values],
                             ['waiting','tun','tun','mixed','mixed','waiting','direct','tun'])
            self.assertEqual(routes.call_count, 4)
            self.assertNotIn('wifi', str(values))
            self.assertNotIn('mobile', str(values))

    def test_invalid_uplink_or_missing_route_never_reuses_an_old_result(self):
        with patch.object(app, '_platform') as adapter, patch.object(app, 'routes') as routes, \
                patch.object(app.taipei_time, 'fixed', side_effect=[True, False, OSError()]):
            adapter.return_value.network_token.side_effect = [b'a', OSError(), b'', 'bad', b'b', b'c']
            routes.side_effect = ['tun', OSError(), 'direct']
            monitor = app.Monitor()
            self.assertEqual(monitor.read(), ('tun', 'taipei'))
            for _ in range(3):
                self.assertEqual(monitor.read(), ('waiting', 'unknown'))
            self.assertEqual(monitor.read(), ('unknown', 'check'))
            self.assertEqual(monitor.read(), ('direct', 'unknown'))

    def test_exit_routes_are_local_lookups_without_probes(self):
        with patch.object(app.exit_check, 'path') as route, patch.object(app.exit_check, 'collect') as probe:
            for samples, expected in [
                    (['tunnel','tunnel','none','none'], 'tun'),
                    (['tunnel','tunnel','direct','direct'], 'mixed'),
                    (['direct','direct','none','none'], 'direct'),
                    (['tunnel','direct','none','none'], 'mixed'),
                    (['unknown','tunnel','none','none'], 'unknown'),
                    (['tunnel','none','none','none'], 'unknown'),
                    (['none'] * 4, 'unknown')]:
                route.side_effect = samples
                self.assertEqual(app.routes(), expected)
            probe.assert_not_called()

    def test_status_has_no_private_fields_or_history_and_expires(self):
        with tempfile.TemporaryDirectory() as d, patch.object(app.time, 'time', return_value=600) as clock, \
                patch.object(app.time, 'monotonic', return_value=21) as elapsed:
            status = Path(d).resolve() / 'status.json'
            with patch.object(app, 'status_file', return_value=status):
                self.assertIsNone(app.latest())
                app.publish(status, ('waiting','unknown'))
                app.publish(status, ('tun','taipei'))
                self.assertEqual(list(status.parent.iterdir()), [status])
                self.assertEqual(set(json.loads(status.read_bytes())), {'network','timezone','time','tick'})
                self.assertEqual(app.latest(), ('tun','taipei'))
                clock.return_value = 651
                self.assertIsNone(app.latest())
                clock.return_value = 600
                elapsed.return_value = 1
                self.assertIsNone(app.latest())
                elapsed.return_value = 21
                for change in ({'network': 'sensitive'}, {'timezone': []}, {'extra': 'secret'}, {'tick': True},
                               {'time': 59999999}, {'time': float('nan')}):
                    app.publish(status, ('direct','check'))
                    status.write_text(json.dumps(dict(json.loads(status.read_bytes()), **change)))
                    self.assertIsNone(app.latest())
                for data in (b'[]', b'bad json', b' ' * 1000):
                    status.write_bytes(data)
                    self.assertIsNone(app.latest())

    def test_redirected_status_cannot_be_read_or_followed_by_publisher(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d).resolve() / 'target'
            status = target.with_name('status.json')
            target.write_bytes(b'keep')
            try:
                status.symlink_to(target)
            except OSError:
                self.skipTest('symlink unavailable')
            with patch.object(app, 'status_file', return_value=status):
                self.assertIsNone(app.latest())
            with self.assertRaises((app.SnapshotError, OSError)):
                app.publish(status, ('waiting','unknown'))
            self.assertEqual(target.read_bytes(), b'keep')

    def test_nonservice_invocation_is_read_only(self):
        with patch.object(app, 'service_identity', return_value=False), patch.object(app, 'publish') as write, \
                patch.object(app, '_platform') as probe:
            self.assertNotEqual(app.run(), 0)
            write.assert_not_called()
            probe.assert_not_called()

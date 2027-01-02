"""Read-only host network observer. Only a small, expiring status survives a poll."""
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time

import exit_check
from config_snapshot import SnapshotError, check_ancestors, checked_stat
import taipei_time

NETWORK = {'waiting': '等待可用网络', 'tun': '抽查路由指向虚拟网卡',
           'mixed': '抽查路由同时有直连和虚拟网卡', 'direct': '抽查路由指向普通网卡',
           'unknown': '暂无法确认路由'}
ZONE = {'taipei': '已固定台北', 'check': '台北时区未确认', 'unknown': '时区待读取'}


def status_file():
    if sys.platform == 'win32':
        from haven_system import _known
        base = _known(0x26)
    elif sys.platform == 'darwin':
        base = Path('/Library/Application Support')
    else:
        raise OSError
    return base / 'Claude Haven' / 'state' / 'status.json'


def _platform():
    if sys.platform == 'win32':
        import windows_haven as rules
    elif sys.platform == 'darwin':
        import macos_haven as rules
    else:
        raise OSError
    return rules


def service_identity():
    if sys.platform == 'win32':
        return _platform().current_sid() == 'S-1-5-19'
    if sys.platform == 'darwin':
        import pwd
        return os.geteuid() != 0 and os.geteuid() == pwd.getpwnam('nobody').pw_uid
    return False


def routes():
    # path() only asks the local routing table. No DNS probe, packet or HTTP request.
    kinds = set()
    for addresses in exit_check.DESTINATIONS.values():
        pair = {exit_check.path(addr) for addr in addresses}
        if pair == {'none'}:
            continue
        if not pair <= {'direct', 'tunnel'}:
            return 'unknown'
        kinds.update(pair)
    if not kinds:
        return 'unknown'
    if len(kinds) == 2:
        return 'mixed'
    return 'tun' if 'tunnel' in kinds else 'direct'


class Monitor:
    def __init__(self):
        self.link = self.checked = None
        self.result = ('waiting', 'unknown')

    def read(self):
        try:
            link = _platform().network_token()
        except Exception:
            link = None
        if not isinstance(link, bytes) or not link:
            self.link = None
            self.result = ('waiting', 'unknown')
            return self.result
        now = time.monotonic()
        if self.link != link or self.checked is None or not 0 <= now - self.checked < 15:
            self.link, self.checked = link, now
            try:
                network = routes()
            except Exception:
                network = 'unknown'
            try:
                zone = 'taipei' if taipei_time.fixed() is True else 'check'
            except Exception:
                zone = 'unknown'
            self.result = (network, zone)
        return self.result


def publish(path, result):
    network, zone = result
    if network not in NETWORK or zone not in ZONE:
        raise ValueError
    check_ancestors(path.parent)
    try:
        if not stat.S_ISREG(checked_stat(path).st_mode):
            raise SnapshotError('Unexpected status file')
    except FileNotFoundError:
        pass
    data = dict(network=network, timezone=zone, time=int(time.time()), tick=int(time.monotonic()))
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.status-', delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write(json.dumps(data).encode('ascii'))
            if sys.platform == 'darwin':
                os.fchmod(output.fileno(), 0o644)
            output.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def latest():
    # This is only a display hint. It is never used to allow traffic.
    try:
        path = status_file()
        check_ancestors(path.parent)
        info = checked_stat(path)
        if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= 512:
            return None
        with path.open('rb') as source:
            data = json.loads(source.read(513))
        if not isinstance(data, dict) or data.keys() != {'network','timezone','time','tick'}:
            return None
        if data['network'] not in NETWORK or data['timezone'] not in ZONE:
            return None
        for stamp, current in [('time', time.time()), ('tick', time.monotonic())]:
            if type(data[stamp]) is not int or not 0 <= current - data[stamp] < 45:
                return None
        return data['network'], data['timezone']
    except (OSError, SnapshotError, TypeError, ValueError, OverflowError, RecursionError):
        return None


def run():
    if not service_identity():
        return 1
    path = status_file()
    monitor = Monitor()
    publish(path, monitor.result)
    last, published = monitor.result, time.monotonic()
    while True:
        monitor.read()
        now = time.monotonic()
        if last != monitor.result or not 0 <= now - published < 20:
            try:
                publish(path, monitor.result)
                last, published = monitor.result, now
            except PermissionError:
                # Windows readers may hold the last snapshot briefly.
                last = None
        time.sleep(4)

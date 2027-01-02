"""The fire drill on a hosted Windows runner with a real v2rayN and its real TUN. Never on a user's PC."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

from leak_live import BOXES, Service, cut, live, machine_runtime, no_window, web
from recovery_live import nr, ps, until
import leak_drill
import leak_guard

HOLD = """
import sys, time
sys.path.insert(0, sys.argv[1])
import leak_drill
with leak_drill.proxy_gone(sys.argv[2:]):
    print('cut', flush=True)
    time.sleep(600)
"""


def main():
    machine_runtime._box = no_window
    world = live.start([{'network': 'udp', 'action': 'reject'}])
    # A documentation address, so that Windows has an IPv6 attempt to refuse. The runner has no IPv6.
    ps(f"New-NetIPAddress -InterfaceAlias '{world.adapter}' -IPAddress 2001:db8:77::10 -PrefixLength 64 | Out-Null; "
       f"New-NetRoute -InterfaceAlias '{world.adapter}' -DestinationPrefix ::/0 -NextHop 2001:db8:77::1 | Out-Null")
    time.sleep(4)
    # The stand-in for the node runs on this computer, so the real cut has to include it.
    cores = leak_guard.core_files
    leak_guard.core_files = lambda paths: [*cores(paths), Path(world.server.args[0])]
    service = cage = None
    try:
        row = leak_drill.run()
        assert (row['result'], row['why'], row['cut']) == ('refused', 'off', 0) and web(), row
        print('PASS without protection the drill does not start and nothing is cut', flush=True)

        # The same drill with a protection that is only claimed. It has to notice.
        with patch.object(leak_guard, 'state', lambda: 'strict'):
            row = leak_drill.run()
        assert row['result'] == 'leaked' and row['seen']['direct'] == row['seen']['udp'] == 'out', row
        assert row['seen']['page'] == 'blocked' and row['back'] is not None, row
        print('PASS a protection that is not really there is found out', row, flush=True)

        service = Service('strict')
        until(lambda: leak_guard.state() == 'strict', 120, 'strict protection')
        until(web, 60, 'pages with protection')
        row = leak_drill.run()
        assert row['result'] == 'held' and set(row['seen'].values()) == {'blocked'}, row
        assert row['cut'] <= leak_drill.LIMIT and row['back'] is not None and leak_guard.state() == 'strict' and web(), row
        print('PASS strict protection holds, every way was tried and refused, back by itself', row, flush=True)

        # Only the name matters here. This is not Cage.
        name = Path(tempfile.mkdtemp()) / 'claude-cage.exe'
        shutil.copyfile(Path(os.environ['SystemRoot']) / 'System32/PING.EXE', name)
        cage = subprocess.Popen([name, '-t', '127.0.0.1'], stdout=subprocess.DEVNULL)
        row = leak_drill.run()
        assert (row['result'], row['why'], row['cut']) == ('refused', 'cage', 0) and cage.poll() is None and web(), row
        cage.kill()
        print('PASS refused while a program named like Cage runs, which is left alone', flush=True)

        paths = [str(p) for p in leak_guard.core_files([world.folder / 'bin/xray/xray.exe', world.folder / 'bin/sing_box/sing-box.exe'])]
        held = subprocess.Popen([sys.executable, '-c', HOLD, str(Path(leak_drill.__file__).parent), *paths],
                                stdout=subprocess.PIPE, text=True)
        assert held.stdout.readline().strip() == 'cut'
        time.sleep(1)
        assert cut(), 'The cut does not cut'
        held.kill()
        seconds = until(web, 60, 'network after the drill was killed')
        print(f'PASS drill killed in the middle: network back by itself after {seconds:.0f} s', flush=True)

        with patch.object(leak_drill, 'LIMIT', 6), leak_drill.proxy_gone(paths) as over:
            assert cut()
            assert over.wait(20)
            seconds = until(web, 60, 'network although the drill hangs')
        print(f'PASS a drill that hangs is ended by its own limit, network back {seconds:.0f} s later', flush=True)
        assert leak_guard.state() == 'strict' and nr.history() is not None and 'refused' not in BOXES
        service.end()
    finally:
        if cage:
            cage.kill()
        if service:
            service.stop.set()
        leak_guard.release()
        live.stop_all()
    print('NOT TESTED a real PC, Wi-Fi, a real IPv6 line, pulling the tunnel adapter out for real', flush=True)


if __name__ == '__main__':
    main()

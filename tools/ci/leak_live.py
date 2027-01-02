"""Try to leak past the real v2rayN TUN on a disposable GitHub Windows runner, layer by layer.

Each attempt binds to the physical adapter, as WebRTC and some programs do. The node refuses
UDP, so any STUN answer must have gone around the tunnel. Windows does not always report a
refused UDP packet to the program, so packets are also counted on the adapter itself. Only
words and counts are printed, never an address. Never run this on your own computer.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
from threading import Event, Thread
import time

import recovery_live as live
from recovery_live import FILES, nr, ps, until
import leak_guard
import machine_runtime

LOOKUP, STUN = ('208.67.222.222', 53), ('162.159.207.0', 3478)  # Nothing else on the runner uses these.

PAGE = b"""<!doctype html><meta charset=utf-8><script>(async () => {
  let found = [], note = '';
  try { await navigator.mediaDevices.getUserMedia({audio: true}); } catch (e) { note = e.name; }
  const pc = new RTCPeerConnection({iceServers: [{urls: ['stun:stun.l.google.com:19302', 'stun:stun.cloudflare.com:3478']}]});
  pc.onicecandidate = (e) => { if (e.candidate) found.push(e.candidate.type); };
  pc.createDataChannel('x'); await pc.setLocalDescription(await pc.createOffer());
  await new Promise((done) => setTimeout(done, 9000));
  await fetch('/done', {method: 'POST', body: JSON.stringify({found, note})});
})();</script>"""


def browser():
    """How many addresses a STUN server saw from a real Edge that may use every adapter."""
    answer = queue.Queue()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(PAGE)

        def do_POST(self):
            answer.put(json.loads(self.rfile.read(int(self.headers['Content-Length']))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_):
            pass

    site = HTTPServer(('127.0.0.1', 0), Handler)
    Thread(target=site.serve_forever, daemon=True).start()
    edge = Path(os.environ['ProgramFiles(x86)']) / 'Microsoft/Edge/Application/msedge.exe'
    child = subprocess.Popen([edge, '--headless=new', '--no-first-run', '--use-fake-ui-for-media-stream',
                              '--use-fake-device-for-media-stream', f'--user-data-dir={tempfile.mkdtemp()}',
                              f'http://127.0.0.1:{site.server_port}/'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        result = answer.get(timeout=60)
    finally:
        subprocess.run(['taskkill.exe', '/F', '/T', '/PID', str(child.pid)], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        site.shutdown()
    assert result['found'], ('The page gathered nothing at all', result['note'])
    return result['found'].count('srflx')


def attempt(work):
    """'out', 'stopped' (Windows refused it) or 'silent'."""
    try:
        work()
        return 'out'
    except OSError as error:
        return 'stopped' if getattr(error, 'winerror', None) == 10013 else 'silent'


def attempts(physical):
    def tcp():
        with socket.create_connection(('1.1.1.1', 443), 6, source_address=(physical, 0)):
            pass

    def udp(server, data):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(4)
            sock.bind((physical, 0))
            sock.sendto(data, server)
            assert sock.recv(2048)

    def six():
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.settimeout(4)
            sock.bind(('2001:db8:77::10', 0))
            sock.connect(('2606:4700:4700::1111', 443))

    query = secrets.token_bytes(2) + bytes.fromhex('01000001000000000000') + b'\x07example\x03com\x00\x00\x01\x00\x01'
    stun = bytes.fromhex('000100002112a442') + secrets.token_bytes(12)
    return {'direct connection': attempt(tcp), 'lookup at another server': attempt(lambda: udp(LOOKUP, query)),
            'direct UDP as WebRTC uses it': attempt(lambda: udp(STUN, stun)),
            'IPv6 over the physical adapter': attempt(six)}


def on_the_wire(data, server):
    """IPv4 packets to this server in a raw capture: the address, any source port, then its port."""
    return len(re.findall(re.escape(socket.inet_aton(server[0])) + b'..' + re.escape(server[1].to_bytes(2, 'big')),
                          data, re.DOTALL))


def counted(physical):
    """The attempts, and how many of their UDP packets really left through the physical adapter.

    Two independent counters, because a broken one reads 0 and looks like protection: Windows'
    own packet monitor below the filters, and a raw socket on the adapter's address.
    """
    def pktmon(*arguments, check=True):
        return subprocess.run(['pktmon.exe', *arguments], check=check, timeout=60, stdin=subprocess.DEVNULL,
                              capture_output=True).stdout
    folder = Path(tempfile.mkdtemp())
    etl, heard, done, broken = folder / 'p.etl', [], Event(), []
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    raw.bind((physical, 0))
    raw.settimeout(.5)
    raw.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)

    def listen():
        while not done.is_set():
            try:
                heard.append(raw.recv(65535)[:64])
            except TimeoutError:
                pass  # Nothing for half a second.
            except OSError as error:  # A counter that broke is not a quiet adapter.
                broken.append(getattr(error, 'winerror', None) or error.errno)
                return
    listener = Thread(target=listen, daemon=True)
    listener.start()
    pktmon('stop', check=False)
    pktmon('filter', 'remove', check=False)
    # Only adapters and only packets that moved on. Refused ones are recorded by Windows too.
    pktmon('start', '--capture', '--comp', 'nics', '--type', 'flow', '--pkt-size', '128', '--file-name', str(etl))
    try:
        result = attempts(physical)
        # The local network stays allowed at every level. These packets show that counting works now.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((physical, 0))
            for _ in range(5):
                sock.sendto(b'control', CONTROL[0])
                time.sleep(.2)
        time.sleep(1)
    finally:
        pktmon('stop')
        done.set()
        listener.join(timeout=5)
        raw.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        raw.close()
    assert not broken, ('The raw socket stopped counting', broken)
    pktmon('etl2pcap', str(etl), '--out', str(folder / 'p.pcapng'))
    seen = {'monitor': (folder / 'p.pcapng').read_bytes(), 'socket': b'\0\0\0\0'.join(heard)}
    return result, {f'{name} {source}': on_the_wire(data, server) for source, data in seen.items()
                    for name, server in (('lookup', LOOKUP), ('UDP', STUN), ('control', CONTROL[0]))} | {
                        'captured': {source: len(data) for source, data in seen.items()},
                        'mentioned': {source: data.count(socket.inet_aton(STUN[0])) for source, data in seen.items()}}


SOURCES = ('monitor', 'socket')


def working(packets, name):
    """The counters that did see this kind of packet."""
    return [source for source in SOURCES if packets[f'{name} {source}']]


def both(packets, name):
    """Two counters only check each other while both of them work."""
    return working(packets, name) == list(SOURCES)


def sealed(physical):
    result, packets = counted(physical)
    assert result['direct connection'] == result['IPv6 over the physical adapter'] == 'stopped', (result, packets)
    assert 'out' not in result.values() and not working(packets, 'lookup') + working(packets, 'UDP'), (result, packets)
    # A counter that stopped working would also read 0, so each must have seen the allowed packets.
    assert both(packets, 'control'), packets
    return result, packets


def web(url='https://www.iana.org/'):
    """A page really loads. An error page from the server is not a page."""
    return subprocess.run(['curl.exe', '--noproxy', '*', '-sf', '-m', '12', '-o', 'NUL', url], timeout=20).returncode == 0


def cut(url='https://www.iana.org/'):
    """Nothing came back at all. Any answer, an error page too, would mean that traffic got out."""
    done = subprocess.run(['curl.exe', '--noproxy', '*', '-s', '-m', '12', '-o', 'NUL', '-w', '%{http_code}', url],
                          timeout=20, capture_output=True)
    return done.returncode != 0 and done.stdout.strip() == b'000'


def as_ordinary_user():
    """The window has no administrator rights. What does it read about the same filters?"""
    folder = Path(tempfile.mkdtemp(dir=os.environ['RUNNER_TEMP']))
    (folder / 'plain.py').write_text(
        'import ctypes, sys\n'
        f'sys.path.insert(0, {str(Path(leak_guard.__file__).parent)!r})\n'
        'import leak_guard\n'
        'try:\n    now = leak_guard.state()\nexcept Exception as error:\n    now = repr(error)\n'
        f"open({str(folder / 'answer')!r}, 'w').write(f'{{ctypes.windll.shell32.IsUserAnAdmin()}} {{now}}')\n")
    ps(f"icacls '{folder}' /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null")
    subprocess.run(['runas.exe', '/trustlevel:0x20000', f'{sys.executable} {folder / "plain.py"}'], timeout=60,
                   stdin=subprocess.DEVNULL, capture_output=True)
    until((folder / 'answer').exists, 30, 'answer without administrator rights')
    time.sleep(1)
    return (folder / 'answer').read_text()


class Service:
    """The real background loop with one chosen protection."""

    def __init__(self, level):
        FILES.write('settings.json', {'mode': 'off', 'protect': level})
        self.stop = Event()
        self.thread = Thread(target=nr.run, args=(FILES, self.stop))
        self.thread.start()

    def end(self):
        self.stop.set()
        self.thread.join(timeout=40)


BOXES = []  # Questions shown.
CONTROL = []  # The router, on a port nobody uses.


def no_window(text, _):
    """Nobody is there to answer. Note which question it was, and answer No."""
    BOXES.append(next(name for name, words in [*nr._WARN.items(), ('unreadable', nr._UNREADABLE)] if words == text))
    return 7


def main():
    machine_runtime._box = no_window
    world = live.start([{'network': 'udp', 'action': 'reject'}])
    physical = ps(f"(Get-NetIPAddress -InterfaceAlias '{world.adapter}' -AddressFamily IPv4).IPAddress")
    # The runner has no IPv6. A documentation address is enough to see whether Windows refuses the attempt.
    ps(f"New-NetIPAddress -InterfaceAlias '{world.adapter}' -IPAddress 2001:db8:77::10 -PrefixLength 64 | Out-Null; "
       f"New-NetRoute -InterfaceAlias '{world.adapter}' -DestinationPrefix ::/0 -NextHop 2001:db8:77::1 | Out-Null")
    time.sleep(4)
    CONTROL.append((ps(f"(Get-NetRoute -InterfaceAlias '{world.adapter}' -DestinationPrefix 0.0.0.0/0).NextHop"), 9))
    assert ipaddress.ip_address(CONTROL[0][0]).is_private
    # A real node is another computer. Here it is a program on this one, so it has to be let out
    # beside the cores. Nothing else about the filters changes.
    cores = leak_guard.core_files
    leak_guard.core_files = lambda paths: [*cores(paths), Path(world.server.args[0])]
    service = None
    try:
        open_, packets = counted(physical)
        print('without protection', open_, packets, 'browser addresses seen outside', browser(), flush=True)
        assert open_['direct connection'] == 'out' and both(packets, 'UDP'), 'The test itself has no teeth'

        service = Service('normal')
        until(lambda: leak_guard.state() == 'normal', 90, 'normal protection')
        now = sealed(physical)
        seen = browser()
        assert seen == 0, seen
        pages = {url: web(url) for url in ('https://www.iana.org/', 'https://github.com/', 'https://www.baidu.com/')}
        assert all(pages.values()), pages
        print('PASS layers 1 to 3: nothing leaves around the tunnel, pages and direct sites work', now, flush=True)
        print('checks', leak_guard.checks(), flush=True)
        live.stop_all()
        seconds = until(lambda: leak_guard.state() == 'off', 60, 'normal protection ends with the tunnel')
        assert web()
        print(f'PASS tunnel gone: normal protection lets go after {seconds:.0f} s, no outage of its own', flush=True)
        service.end()
        # v2rayN refuses lookups and IPv6 by itself while it runs. Without it, both must get out here.
        bare, packets = counted(physical)
        assert both(packets, 'lookup') and both(packets, 'UDP') and bare['IPv6 over the physical adapter'] != 'stopped', (bare, packets)
        print('without protection and without v2rayN', bare, packets, flush=True)

        world.server = world.node()
        client = subprocess.Popen([world.exe], cwd=world.folder)
        # Only the name matters here. This is not Cage.
        name = Path(tempfile.mkdtemp()) / 'claude-cage.exe'
        shutil.copyfile(Path(os.environ['SystemRoot']) / 'System32/PING.EXE', name)
        cage = subprocess.Popen([name, '-t', '127.0.0.1'], stdout=subprocess.DEVNULL)
        service = Service('strict')
        until(lambda: nr.status(FILES)['hold'] == 'cage', 120, 'held back because of Cage')
        for _ in range(3):
            time.sleep(10)
            assert leak_guard.state() == 'off' and web()
        cage.kill()
        seconds = until(lambda: leak_guard.state() == 'strict', 120, 'strict protection')
        print(f'PASS layer 4 waits while a program named like Cage runs, on {seconds:.0f} s after it left', BOXES, flush=True)
        assert BOXES == ['hold'] and web()
        seen = as_ordinary_user()
        assert seen == '0 strict', seen
        print('PASS a program without administrator rights reads the same state', flush=True)
        assert leak_guard.covers([world.folder / 'bin/sing_box/sing-box.exe']) and not leak_guard.covers([name])

        cage = subprocess.Popen([name, '-t', '127.0.0.1'], stdout=subprocess.DEVNULL)
        until(lambda: BOXES == ['hold', 'conflict'], 60, 'asked about Cage')
        time.sleep(25)
        assert leak_guard.state() == 'strict' and len(BOXES) == 2 and cage.poll() is None
        print('PASS layer 4 in force: Cage started later is left alone, the user is asked once, nothing is lifted', flush=True)
        cage.kill()
        client.kill()
        # They often end with the client. Then there is nothing to stop, which is not an error.
        ps('Get-Process sing-box, xray -ErrorAction SilentlyContinue | Stop-Process -Force', check=False)
        time.sleep(5)
        assert not live.cores(world.folder), 'A core is still running, so this would prove nothing'
        for _ in range(3):
            assert cut(), 'Strict protection let a page through'
        now = sealed(physical)
        service.end()  # The background program is not needed for it to hold.
        assert leak_guard.state() == 'strict' and cut()
        print('PASS layer 4: proxy killed, nothing leaves, also without the background program', now, flush=True)
        (FILES.folder / 'settings.json').write_text('{')  # Damaged. That must not open anything.
        ended, now = nr.run(FILES, Event()), nr.status(FILES)
        assert (ended, now['mode'], now['protect'], now['state'], now['hold'], now['leak']) == (
            1, None, None, 'settings', 'settings', 'strict'), (ended, now)
        assert cut() and BOXES[-1] == 'unreadable'
        print('PASS damaged settings are named, and strict protection stays in force', flush=True)
        client = subprocess.Popen([world.exe], cwd=world.folder)
        seconds = until(web, 120, 'proxy back')
        print(f'PASS layer 4: proxy started again, back after {seconds:.0f} s without touching the protection', flush=True)

        leak_guard.strict([world.folder / 'bin/xray/xray.exe', world.folder / 'bin/sing_box/sing-box.exe'], gate=True)
        assert leak_guard.state() == 'closed' and cut()
        service = Service('gate')
        seconds = until(lambda: leak_guard.state() == 'open', 120, 'gate')
        assert web()
        print(f'PASS layer 5: closed until the checks passed, open after {seconds:.0f} s', flush=True)
        world.server.kill()  # A failing check later on must not close it again.
        time.sleep(25)
        assert leak_guard.state() == 'open'
        world.server = world.node()
        until(web, 60, 'line back')
        print('PASS layer 5: later failures do not close it', flush=True)
        service.end()
        live.stop_all()
        assert cut()
        leak_guard.release()
        assert leak_guard.state() == 'off'
        until(web, 20, 'network given back')
        print('PASS one step gives the network back', flush=True)
    finally:
        if service:
            service.stop.set()
        leak_guard.release()
        live.stop_all()
    print('NOT TESTED a restart of the computer, a real IPv6 line, Wi-Fi and mobile adapters', flush=True)


if __name__ == '__main__':
    main()

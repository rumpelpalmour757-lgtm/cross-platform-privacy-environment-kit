"""The real v2rayN, Clash Verge Rev and Clash Party on a disposable Windows runner, with a made-up line.

The line is a local SOCKS server that remembers which sites it was asked for. So "goes through the proxy"
and "goes out directly" are seen, not assumed.
"""
import base64
import ctypes
import hashlib
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
import winreg

ROOT = Path(__file__).resolve().parents[2]
WORK = Path(os.environ['RUNNER_TEMP']) / 'proxy-routing'
LOCAL, ROAMING = Path(os.environ['LOCALAPPDATA']), Path(os.environ['APPDATA'])
V2RAYN = LOCAL / 'Programs/v2rayN'
HOSTS = Path(os.environ['SystemRoot']) / 'System32/drivers/etc/hosts'
INTERNET = r'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
GROUP = '🚀 节点选择'
CLASH = 'https://github.com/clash-verge-rev/clash-verge-rev/releases/download/v2.6.0/Clash.Verge_2.6.0_x64-setup.exe'
PARTY = 'https://github.com/mihomo-party-org/clash-party/releases/download/v2.0.6/clash-party-windows-2.0.6-x64-setup.exe'
DIGESTS = {CLASH: '11c0acb973993910d49c85a6f8d3039372f4c88ddb64417005afc056656e93c0',
           PARTY: '6ae9dada62538ab3f0e2f71c937bc957def48f3c60d72867f500b4599bd804f1'}
# The person's own subscription: everything unmatched goes through one group, one site of their own goes out directly.
PROFILE = """mixed-port: 7890
proxies:
  - {name: "测试节点 A", type: socks5, server: 127.0.0.1, port: 1080, username: u, password: p}
proxy-groups:
  - {name: "%s", type: select, proxies: ["测试节点 A", DIRECT]}
  - {name: "🐟 漏网之鱼", type: select, proxies: ["%s", DIRECT]}
rules:
  - DOMAIN-SUFFIX,%%s,DIRECT
  - MATCH,🐟 漏网之鱼
""" % (GROUP, GROUP)

class Line:
    """SOCKS5 with a password, TCP only."""
    def __init__(self, port):
        self.asked, self.server = [], socket.create_server(('127.0.0.1', port))
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            threading.Thread(target=self.serve, args=(self.server.accept()[0],), daemon=True).start()

    def serve(self, client):
        def read(count):
            data = b''
            while len(data) < count:
                if not (more := client.recv(count - len(data))):
                    raise OSError
                data += more
            return data

        def copy(source, target):
            try:
                while data := source.recv(65536):
                    target.sendall(data)
                target.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        try:
            with client:
                client.settimeout(60)
                if 2 in read(read(2)[1]):
                    client.sendall(b'\5\2')
                    read(1), read(read(1)[0]), read(read(1)[0])
                    client.sendall(b'\1\0')
                else:
                    client.sendall(b'\5\0')
                _, command, _, kind = read(4)
                host = (socket.inet_ntoa(read(4)) if kind == 1 else read(read(1)[0]).decode() if kind == 3
                        else socket.inet_ntop(socket.AF_INET6, read(16)))
                port = int.from_bytes(read(2), 'big')
                self.asked.append(host)
                if command != 1:
                    client.sendall(b'\5\7\0\1' + bytes(6))
                    return
                with socket.create_connection((host, port), 15) as far:
                    client.sendall(b'\5\0\0\1' + bytes(6))
                    back = threading.Thread(target=copy, args=(far, client), daemon=True)
                    back.start()
                    copy(client, far)
                    back.join(60)
        except (OSError, IndexError):
            pass


class Shop(http.server.BaseHTTPRequestHandler):
    """The made-up subscription. `pages` can change, as a real one does."""
    pages = {}

    def do_GET(self):
        data = self.pages.get(self.path, b'')
        self.send_response(200 if data else 404)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


def system_proxy():
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET) as key:
        try:
            return winreg.QueryValueEx(key, 'ProxyEnable')[0], winreg.QueryValueEx(key, 'ProxyServer')[0]
        except FileNotFoundError:
            return 0, ''


def visit(port, site):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({'https': f'http://127.0.0.1:{port}'}))
    try:
        return opener.open(urllib.request.Request(f'https://{site}/', headers={'User-Agent': 'Mozilla/5.0'}), timeout=20).status
    except urllib.error.HTTPError as error:
        return error.code
    except OSError as error:
        return type(error).__name__


def ways(line, port, text):
    """Which of a Chinese, a Claude and another foreign site went through the line?"""
    line.asked.clear()
    answers = {site: visit(port, site) for site in ('www.baidu.com', 'claude.ai', 'example.com')}
    print(text, answers, sorted(set(line.asked)), flush=True)
    assert all(isinstance(a, int) for a in answers.values()), answers
    return tuple(site in line.asked for site in answers)


def picture(name):
    import io
    from PIL import ImageGrab
    small = io.BytesIO()
    ImageGrab.grab().convert('P', palette=1, colors=64).save(small, 'PNG', optimize=True)
    print(f'::group::screenshot {name}\n' + base64.encodebytes(small.getvalue()).decode() + '::endgroup::', flush=True)


def v2rayn(core, state, line):
    link = 'http://127.0.0.1:8931/private-link'
    Shop.pages['/private-link'] = base64.b64encode('\n'.join(
        f'socks://{base64.b64encode(b"u:p").decode()}@127.0.0.1:{port}#{name}' for port, name in ((1080, 'one'), (1081, 'two'))).encode())
    proxy, hosts = system_proxy(), HOSTS.read_bytes()
    HOSTS.write_bytes(hosts + b'\r\n127.0.0.1 github.com\r\n')
    try:
        answer = core.install_v2rayn(link, state)
    finally:
        HOSTS.write_bytes(hosts)
    assert not answer['done'] and not V2RAYN.exists() and system_proxy() == proxy, answer
    assert not [p.name for p in (LOCAL / 'Programs').glob('haven-*')]
    print('PASS v2rayN: no download, nothing left behind', flush=True)

    answer = core.install_v2rayn('http://127.0.0.1:8931/no-such-page', state)
    print(answer, flush=True)
    assert answer['done'] and '没有取到节点' in answer['text'] and system_proxy() == proxy, (answer, system_proxy())
    print('PASS v2rayN: a wrong link leaves the system proxy off', flush=True)
    subprocess.run(['taskkill', '/T', '/F', '/IM', 'v2rayN.exe'], check=True, capture_output=True)
    time.sleep(3)
    import shutil
    shutil.rmtree(V2RAYN)
    state.set(client=None)

    started = time.monotonic()
    answer = core.install_v2rayn(link, state)
    print(answer, f'{time.monotonic() - started:.0f} s', flush=True)
    picture('v2rayn')
    assert answer['done'] and '2 个节点' in answer['text'] and '已经连上' in answer['text'], answer
    assert system_proxy()[0] == 1 and '10808' in system_proxy()[1], system_proxy()
    assert ways(line, 10808, 'installed') == (False, True, True)
    assert 'private-link' not in state.path.read_text('utf-8')
    row, = [r for r in core.routing(state) if r['id'] == 'v2rayn']
    assert row['on'] and row['ours'] and row['running'], row
    print('PASS v2rayN: downloaded, routing in, subscription read, line in use, system proxy on', flush=True)

    answer = core.set_routing('v2rayn', None, state)
    print(answer, flush=True)
    picture('v2rayn-undone')
    assert answer['done'] and '已经用上了' in answer['text'], answer
    answer = core.set_routing('v2rayn', 'yes', state)
    print(answer, flush=True)
    assert answer['done'] and '已经用上了' in answer['text'], answer
    time.sleep(4)
    assert ways(line, 10808, 'put back while it runs') == (False, True, True)
    print('PASS v2rayN: out and in again while it runs', flush=True)
    subprocess.run(['taskkill', '/T', '/F', '/IM', 'v2rayN.exe'], check=True, capture_output=True)


def install(url, program):
    setup = WORK / url.rsplit('/', 1)[1]
    setup.write_bytes(urllib.request.urlopen(url, timeout=60).read())
    assert hashlib.sha256(setup.read_bytes()).hexdigest() == DIGESTS[url]
    subprocess.run([setup, '/S'], check=True, timeout=300)
    found = [p for base in (Path(os.environ['ProgramFiles']), LOCAL / 'Programs') for name in program for p in base.glob(f'*/{name}')]
    assert len(found) == 1, found
    return found[0]


def until(check, seconds, what):
    deadline = time.monotonic() + seconds
    while not (answer := check()):
        assert time.monotonic() < deadline, what
        time.sleep(1)
    return answer


def clash(core, state, line, key, exe, folder, running, seed):
    """In, still there after the subscription changed, and out again."""
    import proxy_routing
    exe = Path(exe)
    Shop.pages['/sub'] = (PROFILE % 'first.example').encode()

    def stop():
        subprocess.run(['taskkill', '/T', '/F', '/IM', exe.name], capture_output=True)
        subprocess.run(['taskkill', '/F', '/IM', 'verge-mihomo.exe'], capture_output=True)
        subprocess.run(['taskkill', '/F', '/IM', 'mihomo.exe'], capture_output=True)
        time.sleep(3)

    def start(word):
        subprocess.Popen([exe], cwd=exe.parent)
        until(lambda: word in ((folder / running).read_text('utf-8') if (folder / running).exists() else ''), 150, f'{key}: no {word}')
        time.sleep(8)
        picture(f'{key}-{word.split(".")[0]}')
    subprocess.Popen([exe], cwd=exe.parent)  # It makes its own folder first.
    time.sleep(25)
    picture(key + '-empty')
    stop()
    seed(folder)
    start('first.example')
    assert ways(line, 7890, key + ' as it was') == (True, True, True)
    row, = [r for r in core.routing(state) if r['id'] == key]
    print({k: v for k, v in row.items()}, flush=True)
    assert row['running'] and not row['ours'] and row['groups'][0] == GROUP, row
    if key == 'party':
        answer = core.set_routing(key, GROUP, state)
        assert not answer['done'] and '退出' in answer['text'], answer
        stop()
    answer = core.set_routing(key, GROUP, state)
    print(answer, flush=True)
    assert answer['done'], answer
    stop()
    Shop.pages['/sub'] = (PROFILE % 'second.example').encode()
    start('second.example')
    row, = [r for r in core.routing(state) if r['id'] == key]
    assert row['on'] and row['ours'], row
    assert ways(line, 7890, key + ' with the routing, after a changed subscription') == (False, True, True)
    print(f'PASS {row["name"]}: routing in, and still there after the subscription changed', flush=True)
    stop()
    assert core.set_routing(key, None, state)['done']
    start('second.example')
    until(lambda: 'claude.ai' not in (folder / running).read_text('utf-8'), 60, 'still there')
    assert ways(line, 7890, key + ' after undo') == (True, True, True)
    print(f'PASS {row["name"]}: out again, its own rules back', flush=True)
    stop()


def seed_verge(folder):
    (folder / 'profiles').mkdir(parents=True, exist_ok=True)
    (folder / 'profiles/r0.yaml').write_text('prepend: []\nappend: []\ndelete: []\n', 'utf-8')
    (folder / 'profiles/R0.yaml').write_text(PROFILE % 'first.example', 'utf-8')
    (folder / 'profiles.yaml').write_text(json.dumps({'current': 'R0', 'items': [
        {'uid': 'r0', 'type': 'rules', 'name': None, 'file': 'r0.yaml', 'updated': 1},
        {'uid': 'R0', 'type': 'remote', 'name': 'sub', 'file': 'R0.yaml', 'url': 'http://127.0.0.1:8931/sub', 'updated': 1,
         'option': {'rules': 'r0', 'allow_auto_update': True, 'update_interval': 1}}]}), 'utf-8')


def seed_party(folder):
    (folder / 'profiles').mkdir(parents=True, exist_ok=True)
    (folder / 'profiles/one.yaml').write_text(PROFILE % 'first.example', 'utf-8')
    (folder / 'profile.yaml').write_text(json.dumps({'current': 'one', 'items': [
        {'id': 'one', 'type': 'remote', 'name': 'sub', 'url': 'http://127.0.0.1:8931/sub', 'interval': 1, 'autoUpdate': True,
         'override': [], 'useProxy': False, 'updated': 1}]}), 'utf-8')


def main():
    sys.path.insert(0, str(ROOT))
    import haven_core as core
    WORK.mkdir()
    threading.Thread(target=http.server.ThreadingHTTPServer(('127.0.0.1', 8931), Shop).serve_forever, daemon=True).start()
    line = Line(1080)
    state = core.State(WORK / 'state/state.json')
    assert not [r for r in core.routing(state)], core.routing(state)
    failed = []
    for name, step in (
            ('v2rayn', lambda: v2rayn(core, state, line)),
            ('verge', lambda: clash(core, state, line, 'verge', install(CLASH, ('clash-verge.exe', 'Clash Verge.exe')),
                                    ROAMING / 'io.github.clash-verge-rev.clash-verge-rev', 'clash-verge.yaml', seed_verge)),
            ('party', lambda: clash(core, state, line, 'party', install(PARTY, ('Clash Party.exe', 'mihomo-party.exe')),
                                    ROAMING / 'mihomo-party', 'work/config.yaml', seed_party))):
        try:
            step()
        except Exception:
            failed.append(name)
            traceback.print_exc()
            picture(name + '-failed')
    assert not failed, failed


if __name__ == '__main__':
    if sys.platform != 'win32' or os.getenv('GITHUB_ACTIONS') != 'true' or os.getenv('RUNNER_ENVIRONMENT') != 'github-hosted':
        raise SystemExit('Disposable hosted Windows runner required')
    main()

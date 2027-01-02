"""Install v2rayNG on a disposable emulator, import this repository's code the way a person does, and use it.

The line is a small SOCKS server on the runner that writes down which sites were asked for, so the run
can tell what really went through the proxy. Nothing here touches a real phone, account or line.
"""
import base64
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
SDK = Path(os.environ['ANDROID_HOME'])
ADB = SDK / 'platform-tools/adb'
APP = 'com.v2ray.ang'
CODE = ROOT / 'mobile/android-v2rayng-claude-routing-qr.png'
RULES = [rule['remarks'] for rule in json.loads((ROOT / 'mobile/android-v2rayng-claude-routing.json').read_bytes())]
DNS = 'https://cloudflare-dns.com/dns-query'


def adb(*args, check=True):
    return subprocess.run([ADB, *args], check=check, timeout=90, capture_output=True).stdout.decode('utf-8', 'replace')


def shell(*args, check=True):
    return adb('shell', *args, check=check)


def rooted(deadline):
    """Root again. Right after a start the connection drops for a moment, so ask until the phone says so."""
    while True:
        result = subprocess.run([ADB, 'root'], timeout=90, capture_output=True, text=True)
        time.sleep(4)
        if shell('id', '-u', check=False).strip() == '0':
            return
        if time.monotonic() >= deadline:
            raise AssertionError(('No root', result.stdout, result.stderr, adb('devices', check=False)))


def setup(*args, expected=0):
    result = subprocess.run([sys.executable, '-B', ROOT / 'mobile/android_setup.py', '--adb', ADB, *args],
                            capture_output=True, text=True, timeout=420)
    print(result.stdout, result.stderr, flush=True)
    assert result.returncode == expected, result.returncode
    return result.stdout


def picture(name):
    image = subprocess.run([ADB, 'exec-out', 'screencap', '-p'], check=True, timeout=60, capture_output=True).stdout
    print(f'::group::screenshot {name}\n' + base64.encodebytes(image).decode() + '::endgroup::', flush=True)


# --- The screen, by the words on it ---

def nodes():
    for _ in range(5):
        shell('uiautomator', 'dump', '/sdcard/window.xml', check=False)
        try:
            seen = list(ET.fromstring(shell('cat', '/sdcard/window.xml')).iter('node'))
        except (ET.ParseError, subprocess.CalledProcessError):
            time.sleep(2)
            continue
        wait = [n for n in seen if n.get('text') == '等待']
        if not wait or not any('没有响应' in n.get('text') for n in seen):
            return seen
        left, top, right, bottom = box(wait[0])  # The emulator itself was slow. Not about v2rayNG.
        shell('input', 'tap', str((left + right) // 2), str((top + bottom) // 2))
        time.sleep(5)
    raise AssertionError('The screen could not be read')


def box(node):
    return [int(n) for n in re.findall(r'\d+', node.get('bounds'))]


def find(words, seconds=25):
    deadline = time.monotonic() + seconds
    while True:
        seen = nodes()
        for node in seen:
            if words in node.get('text') or words in node.get('content-desc'):
                return node
        if time.monotonic() > deadline:
            picture('stuck')
            raise AssertionError((words, [n.get('text') or n.get('content-desc') for n in seen
                                          if n.get('text') or n.get('content-desc')]))
        time.sleep(1)


def tap(words, seconds=25):
    left, top, right, bottom = box(find(words, seconds))
    shell('input', 'tap', str((left + right) // 2), str((top + bottom) // 2))
    time.sleep(2)


def swipe(up=True):
    a, b = ('1700', '900') if up else ('900', '1900')
    shell('input', 'swipe', '400', a, '400', b, '600')
    time.sleep(1.5)


def scroll_to(words):
    for _ in range(25):
        if any(words == n.get('text') for n in nodes()):
            return
        swipe()
    picture('not-found')
    raise AssertionError(words)


def open_rules():
    shell('am', 'start', '-n', f'{APP}/.ui.routing.RoutingSettingActivity')
    find('路由规则设置')


def rules():
    """Names in their order on the screen, and whether every switch is on."""
    for _ in range(5):
        swipe(up=False)
    names, on = [], []
    for _ in range(12):
        fresh = False
        rows = nodes()
        edits = [box(n) for n in rows if n.get('content-desc') == '编辑']
        switches = [(box(n), n.get('checked')) for n in rows if n.get('checkable') == 'true']
        for area in edits:
            # A row's name is the topmost text beside its edit button.
            beside = [n for n in rows if n.get('text') and abs(box(n)[1] - area[1]) < 90 and box(n)[2] <= area[0] + 20]
            under = [state for where, state in switches if 0 <= where[1] - area[1] < 260]
            if beside and under:
                name = min(beside, key=lambda n: box(n)[1]).get('text')
                if name not in names:
                    names.append(name)
                    on.append(under[0] == 'true')
                    fresh = True
        swipe()
        if not fresh and names:
            break
    return names, all(on)


def menu(words):
    tap('更多选项')
    tap(words)


def import_code():
    menu('从二维码导入规则集')
    tap('选择要扫描的图片')
    tap('拍摄于')  # The only picture on this phone.
    time.sleep(3)
    find('添加路由规则')  # Back on the page of the rules. It may have scrolled past its first line.


# --- The line ---

class Line:
    """SOCKS5 with a password, TCP only. Remembers the names and addresses it was asked for."""

    def __init__(self, port=1080):
        self.asked, self.port, self.server = [], port, None

    def start(self):
        self.server = socket.create_server(('0.0.0.0', self.port))
        threading.Thread(target=self.accept, args=(self.server,), daemon=True).start()

    def stop(self):
        self.server.shutdown(socket.SHUT_RDWR)
        self.server.close()

    def accept(self, server):
        while True:
            try:
                client = server.accept()[0]
            except OSError:
                return
            threading.Thread(target=self.serve, args=(client,), daemon=True).start()

    def serve(self, client):
        def read(count):
            data = b''
            while len(data) < count:
                more = client.recv(count - len(data))
                if not more:
                    raise OSError
                data += more
            return data
        try:
            with client:
                client.settimeout(60)
                methods = read(read(2)[1])
                if 2 in methods:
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
                    threading.Thread(target=self.pipe, args=(far, client), daemon=True).start()
                    self.pipe(client, far)
        except OSError:
            pass

    @staticmethod
    def pipe(a, b):
        try:
            while data := a.recv(65536):
                b.sendall(data)
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def visit(site):
    """One ordinary web request from inside the phone. The answer's status, or None. This system image has no curl."""
    ask = f"(printf 'GET / HTTP/1.1\\r\\nHost: {site}\\r\\nConnection: close\\r\\n\\r\\n'; sleep 8) | nc -4 -w 12 {site} 80 | head -n 1"
    answer = re.match(r'HTTP/1\.[01] (\d{3})', shell(ask, check=False))
    return answer and answer[1]


def vpn():
    """The tunnel's own adapter. The system's list of wishes also says VPN, without one being there."""
    return ' inet ' in shell('ip', '-4', 'addr', 'show', 'tun0', check=False)


def reboot():
    # The old system still answers for a moment. Only a new boot id proves that this is the next start.
    boot = ('cat', '/proc/sys/kernel/random/boot_id')
    before = shell(*boot).strip()
    adb('reboot')
    deadline = time.monotonic() + 300
    while shell(*boot, check=False).strip() in ('', before) or shell('getprop', 'sys.boot_completed', check=False).strip() != '1':
        assert time.monotonic() < deadline, 'The phone did not start'
        time.sleep(3)
    rooted(deadline)
    shell('settings', 'put', 'global', 'hide_error_dialogs', '1')
    time.sleep(25)
    shell('input', 'keyevent', '82')


def connect():
    shell('am', 'start', '-n', f'{APP}/.ui.main.MainActivity')
    tap('启动服务')
    deadline = time.monotonic() + 40
    while not vpn():
        assert time.monotonic() < deadline, 'No VPN'
        time.sleep(2)
    time.sleep(5)


def explain():
    """After a failure: what the phone itself says. Made-up node and names only, nothing of a person."""
    for command in ('id', 'toybox nslookup example.com', 'ping -c 1 -W 4 example.com',
                    'nc -z -4 -w 4 example.com 80; echo name $?', 'nc -z -w 4 1.1.1.1 80; echo address $?', 'nc -z -w 4 10.0.2.2 1080; echo line $?',
                    'ip rule', 'ip -4 route show table all | head -40',
                    'dumpsys connectivity | grep -i "vpn" | cut -c1-600 | head -8',
                    f'logcat -d --pid=$(pidof {APP}:RunSoLibV2RayDaemon) | tail -60', f'logcat -d --pid=$(pidof {APP}) | tail -30',
                    f'pidof {APP}; ps -A | grep v2ray'):
        print('$', command, '\n' + shell(command + ' 2>&1', check=False)[-5000:], flush=True)


def check(line, text):
    """A site on the China list goes out directly. Claude and every other site go through the line."""
    line.asked.clear()
    answers = {site: visit(site) for site in ('www.baidu.com', 'claude.ai', 'example.com')}
    print(text, answers, sorted(set(line.asked)), flush=True)
    if not all(answers.values()):
        tap('点击检查连接')
        time.sleep(12)
        picture('own-test')
    assert all(answers.values()), answers
    assert 'claude.ai' in line.asked and 'example.com' in line.asked and 'www.baidu.com' not in line.asked


def main():
    assert '可以安装' in setup()
    assert 'package:' not in shell('pm', 'path', APP, check=False)
    assert '已装好' in setup('--install')
    assert '没有改动' in setup('--install')
    print('PASS checked download, install and no change on the second run', flush=True)

    # The rest needs a rooted test image: private screens, and the two consents a person gives by hand.
    rooted(time.monotonic() + 60)
    shell('setprop', 'persist.sys.locale', 'zh-CN')
    reboot()
    for name in ('CAMERA', 'POST_NOTIFICATIONS'):
        shell('pm', 'grant', APP, 'android.permission.' + name)
    shell('appops', 'set', APP, 'ACTIVATE_VPN', 'allow')
    adb('push', str(CODE), '/sdcard/Download/rules-code.png')
    shell('am', 'broadcast', '-a', 'android.intent.action.MEDIA_SCANNER_SCAN_FILE', '-d', 'file:///sdcard/Download/rules-code.png')
    shell('am', 'start', '-n', f'{APP}/.ui.main.MainActivity')
    time.sleep(10)

    open_rules()
    own, _ = rules()
    print('A fresh v2rayNG has its own rules:', own, flush=True)
    picture('rules-before')
    assert own and not set(own) & set(RULES)
    menu('导出规则集至剪贴板')
    import_code()
    assert rules() == (RULES, True), rules()
    for _ in range(5):
        swipe(up=False)
    picture('rules-after')
    print('PASS the code replaces the built-in rules with exactly the eight from this repository', flush=True)
    menu('从剪贴板导入规则集')
    time.sleep(3)
    assert rules()[0] == own, rules()
    print('PASS the exported rules come back from the clipboard', flush=True)
    for _ in range(5):
        swipe(up=False)
    import_code()
    assert rules() == (RULES, True)

    shell('am', 'start', '-n', f'{APP}/.ui.settings.SettingsActivity')
    time.sleep(3)
    scroll_to('启用本地 DNS')
    tap('启用本地 DNS')
    scroll_to('远程 DNS（UDP/TCP/HTTPS/QUIC，可选）')
    tap('远程 DNS')
    field = next(n for n in nodes() if n.get('class') == 'android.widget.EditText')
    left, top, right, bottom = box(field)
    shell('input', 'tap', str(right - 20), str((top + bottom) // 2))
    shell('input', 'keyevent', 'KEYCODE_MOVE_END')
    shell('input', 'keyevent', *['67'] * 40)
    shell('input', 'text', DNS)
    picture('dns')
    tap('确定')

    line = Line()
    line.start()
    shell('am', 'start', '-a', 'android.intent.action.SEND', '-t', 'text/plain', '--es', 'android.intent.extra.TEXT',
          f"'socks://{base64.b64encode(b'u:p').decode().rstrip('=')}@10.0.2.2:{line.port}#haven-node'", '-n', f'{APP}/.ui.UrlSchemeActivity')
    time.sleep(5)
    # An open window does not show what was shared to the app until it starts again.
    shell('am', 'force-stop', APP)
    shell('am', 'start', '-n', f'{APP}/.ui.main.MainActivity')
    tap('haven-node')
    connect()
    picture('connected')
    check(line, 'first connection')
    print('PASS China sites go out directly, Claude and the rest through the line', flush=True)

    shell('svc', 'wifi', 'disable')
    time.sleep(12)
    check(line, 'on mobile data')
    shell('svc', 'wifi', 'enable')
    time.sleep(15)
    check(line, 'back on Wi-Fi')
    print('PASS the connection survives Wi-Fi to mobile data and back', flush=True)

    line.stop()
    time.sleep(3)
    broken = visit('example.com'), visit('claude.ai')
    assert broken == (None, None) and vpn(), broken
    line.start()
    time.sleep(3)
    check(line, 'after the line came back')
    print('PASS while the line is down nothing slips out directly, and it works again by itself', flush=True)

    reboot()
    print('VPN right after a restart, without the start-at-boot switch:', vpn(), flush=True)
    if not vpn():
        connect()
    check(line, 'after a restart')
    open_rules()
    assert rules() == (RULES, True)
    print('PASS the eight rules are still there after a restart, and the connection works', flush=True)


if __name__ == '__main__':
    if os.getenv('GITHUB_ACTIONS') != 'true' or os.getenv('RUNNER_ENVIRONMENT') != 'github-hosted':
        raise SystemExit('Disposable hosted runner required')
    try:
        main()
    except BaseException:
        explain()
        picture('failed')
        raise

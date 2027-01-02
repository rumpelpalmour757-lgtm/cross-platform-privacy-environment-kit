"""Install, fail, open and remove the real one-file Windows setup on a disposable GitHub runner."""
import base64
from contextlib import contextmanager
import ctypes as c
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import winreg
import zipfile
import zlib

HERE = Path(__file__).resolve().parent
PYTHON = sys.executable  # Parts of this test put the packaged program in its place.
OUTPUT = Path(os.environ['RUNNER_TEMP']) / 'haven-desktop'
SETUP = OUTPUT / 'Claude-Haven-Setup-windows-x64.exe'
HALF = OUTPUT / 'half.exe'
PROGRAMS = Path(os.environ['ProgramFiles'])
FOLDER = PROGRAMS / 'Claude Haven'
EXE = FOLDER / 'Claude Haven.exe'
STATUS = FOLDER / 'state/status.json'
LINKS = (Path(os.environ['ProgramData']) / 'Microsoft/Windows/Start Menu/Programs/Claude Haven.lnk',
         Path(os.environ['PUBLIC']) / 'Desktop/Claude Haven.lnk')
APPS = r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Claude Haven'
TITLE = 'Claude Haven'
LOCAL = Path(os.environ['LOCALAPPDATA'])
CLAUDE = Path.home() / '.local/bin/claude.exe'
HOSTS = Path(os.environ['SystemRoot']) / 'System32/drivers/etc/hosts'
TEST_PORT = r'SOFTWARE\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments'
OLD = ('https://github.com/rumpelpalmour757-lgtm/claude-haven/releases/download/v0.9.0/Claude-Haven-v0.9.0-windows-x64.zip',
       '51bbf9a7ed2d5e3416df5fcaa6b454b38c4585660ca2e234ec97e825269d9c3b')
RUN = r'Software\Microsoft\Windows\CurrentVersion\Run'


def powershell(script):
    # The workflow shell is PowerShell 7. Its module path breaks Windows PowerShell.
    env = {k: v for k, v in os.environ.items() if k.upper() != 'PSMODULEPATH'}
    return subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command',
                           "$ErrorActionPreference='Stop'; " + script], check=True, timeout=60, env=env,
                          stdout=subprocess.PIPE).stdout.decode('utf-8', 'replace').strip()


def run(exe, expected, says=''):
    """A success says nothing, unless something was left behind."""
    result = subprocess.run([exe, '--non-interactive'], capture_output=True, timeout=200)
    text = result.stderr.decode('utf-8', 'replace')
    assert result.returncode == expected, (exe.name, result.returncode, expected, text)
    assert says in text if says or expected else not text, (exe.name, text)


def listed():
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, APPS, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            return {name: winreg.QueryValueEx(key, name)[0] for name in ('UninstallString', 'DisplayVersion', 'DisplayName')}
    except FileNotFoundError:
        return None


def absent():
    assert not FOLDER.exists() and not any(link.exists() for link in LINKS) and listed() is None
    assert not powershell("Get-ScheduledTask | Where-Object { $_.TaskName -like 'ClaudeHaven*' } | ForEach-Object TaskName")
    leftovers = [p.name for p in PROGRAMS.iterdir() if p.name.startswith('Haven-')]
    for name in leftovers:  # Only the uninstaller that was running, queued for the next restart.
        assert name.endswith('.exe'), name
        pending = powershell(r"(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager')"
                             ".PendingFileRenameOperations -join '|'")
        assert name in pending, name
        (PROGRAMS / name).unlink()


def interrupted(expected):
    """Run setup while the new background check is stopped as soon as it starts, so it cannot be confirmed."""
    stop = threading.Event()

    def interfere():
        while not stop.wait(.2):
            subprocess.run(['taskkill', '/F', '/IM', EXE.name], capture_output=True)
    thread = threading.Thread(target=interfere)
    thread.start()
    try:
        run(SETUP, expected)
    finally:
        stop.set()
        thread.join()


def break_off(data, entry):
    """Keep the first half of one packed file valid, then end it with a block that no reader accepts.

    Random damage is not enough: it can still unpack to a full file with wrong contents."""
    start = entry.header_offset + 30 + sum(int.from_bytes(data[entry.header_offset + i:entry.header_offset + i + 2], 'little')
                                           for i in (26, 28))
    whole = zlib.decompress(data[start:start + entry.compress_size], -15)
    packer = zlib.compressobj(9, zlib.DEFLATED, -15)
    half = packer.compress(whole[:len(whole) // 2]) + packer.flush(zlib.Z_FULL_FLUSH) + b'\x07'
    assert len(whole) == entry.file_size and len(half) <= entry.compress_size
    data[start:start + entry.compress_size] = half.ljust(entry.compress_size, b'\xff')


def half_setup():
    """The same setup, but its largest program file breaks off halfway through the copy, as on a full disk."""
    data = bytearray(SETUP.read_bytes())
    end = data.rfind(b'PK\x05\x06') + 22
    with zipfile.ZipFile(io.BytesIO(data[:end])) as package:
        entry = max((i for i in package.infolist() if i.compress_type == zipfile.ZIP_DEFLATED), key=lambda i: i.compress_size)
    break_off(data, entry)
    HALF.write_bytes(data)
    print(f'{entry.filename} breaks off after about {entry.file_size // 2} bytes', flush=True)


def program():
    return {str(p.relative_to(FOLDER)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in FOLDER.rglob('*') if p.is_file() and p.parent != STATUS.parent}


def half_copied():
    """An update that stops in the middle of a file leaves the old version whole, startable and with its task."""
    before, entry = program(), listed()
    result = subprocess.run([HALF, '--non-interactive'], capture_output=True, timeout=200)
    print('half a file: code', result.returncode, 'left', sorted(p.name for p in PROGRAMS.iterdir() if 'Haven' in p.name), flush=True)
    assert result.returncode == 22 and program() == before and listed() == entry and LINKS[0].exists()
    assert not [p.name for p in PROGRAMS.iterdir() if p.name.startswith('Haven-')]
    powershell('Start-ScheduledTask -TaskName ClaudeHavenMachineWatch')
    time.sleep(10)
    first = fresh_status()
    time.sleep(28)
    assert fresh_status() > first


def update():
    """The same file again: a failure puts the old program back, success keeps the person's choices."""
    choices = LOCAL / 'Claude Haven/state.json'
    choices.parent.mkdir(exist_ok=True)
    choices.write_text('{"ready": true, "remind": false}')
    marker = EXE.stat().st_ino
    interrupted(25)
    assert EXE.stat().st_ino == marker and listed() and LINKS[0].exists()
    powershell('Start-ScheduledTask -TaskName ClaudeHavenMachineWatch')
    time.sleep(10)
    fresh_status()
    half_copied()
    assert json.loads(choices.read_text()) == {'ready': True, 'remind': False}
    LINKS[1].unlink()
    (FOLDER / 'kept.txt').write_text('x')
    (FOLDER / 'kept.txt').chmod(0o444)  # Windows does not delete a read-only file.
    run(SETUP, 0, '旧版的文件没有删干净')
    assert EXE.stat().st_ino != marker and listed() and LINKS[0].exists() and not LINKS[1].exists()
    assert json.loads(choices.read_text())['remind'] is False
    aside, = [p for p in PROGRAMS.iterdir() if p.name.startswith('Haven-')]
    (aside / 'kept.txt').chmod(0o666)
    shutil.rmtree(aside)
    print('PASS update in place keeps choices, and a failed update puts the old version back', flush=True)
    choices.chmod(0o444)
    run(FOLDER / '卸载.exe', 0, '选择记录没有删掉')
    absent()
    choices.chmod(0o666)
    shutil.rmtree(choices.parent)
    print('PASS files that could not be deleted are named, by the update and by the uninstaller', flush=True)
    run(SETUP, 0)


def guards_running():
    return powershell("Get-ScheduledTask | Where-Object TaskName -eq 'ClaudeHavenAccountGuard' | ForEach-Object TaskName")


@contextmanager
def old_guard(toolkit):
    """The dedicated account guard, set up by the published v0.9.0's own code. Yields a way to ask that code."""
    def ask(code):
        return subprocess.run([PYTHON, '-I', '-B', '-c', f"import sys; sys.path.insert(0, {str(toolkit)!r}); sys.frozen = True\n"
                               "import machine_setup as setup\npolicy = setup.platform_filter()\n" + code],
                              check=True, capture_output=True, text=True, timeout=120).stdout.strip()
    powershell(r"""
$bytes = [byte[]]::new(32)
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$secret = ConvertTo-SecureString ('a9Z!' + [Convert]::ToBase64String($bytes)) -AsPlainText -Force
$user = New-LocalUser -Name HavenProtected -Password $secret -Description 'Claude Haven dedicated account'
$group = Get-LocalGroup -SID 'S-1-5-32-545'
if ($user.SID.Value -notin @(Get-LocalGroupMember -Group $group | ForEach-Object { $_.SID.Value })) {
    Add-LocalGroupMember -Group $group -Member $user
}
""")
    try:
        with socket.socket() as offline:  # A local proxy that never answers, so the guard stays closed.
            offline.bind(('127.0.0.1', 0))
            ask(f"from pathlib import Path\nsetup.provision(Path({str(EXE)!r}), {offline.getsockname()[1]}, '8.8.8.8')")
            yield ask
        assert powershell("(Get-LocalUser -Name HavenProtected).Enabled") == 'True'
    finally:
        powershell('Remove-LocalUser -Name HavenProtected')


def update_from_release():
    """v0.9.0 as published: a failure brings it back, success replaces it without its original archive."""
    data = urllib.request.urlopen(OLD[0], timeout=60).read()
    assert hashlib.sha256(data).hexdigest() == OLD[1]
    folder = OUTPUT / 'v0.9.0'
    zipfile.ZipFile(io.BytesIO(data)).extractall(folder)
    installer, = folder.rglob('安装.exe')
    run(installer, 0)
    marker = EXE.stat().st_ino
    interrupted(25)
    assert EXE.stat().st_ino == marker and listed() is None and LINKS[0].exists()
    powershell('Start-ScheduledTask -TaskName ClaudeHavenMachineWatch')
    time.sleep(10)
    fresh_status()
    half_copied()
    toolkit, = folder.rglob('Toolkit')
    with old_guard(toolkit) as guard:
        assert guard('print(policy.verify())') == 'True' and 'ClaudeHavenAccountGuard' in guards_running()
        run(SETUP, 0, '专用账户保护已经撤掉')
        assert guard('print(policy.verify())') == 'False' and not guards_running()
        assert not (PROGRAMS / 'ClaudeHavenAccountGuard').exists() and not (FOLDER / '专用保护.exe').exists()
        print('PASS the update takes back the account guard of v0.9.0 first, and keeps the account', flush=True)
    assert EXE.stat().st_ino != marker and listed() and all(link.exists() for link in LINKS)
    fresh_status()
    run(FOLDER / '卸载.exe', 0)
    absent()
    print('PASS update from the published v0.9.0, and back to it after a failure', flush=True)


def failed_install_undoes_itself():
    interrupted(25)
    absent()
    half_setup()
    run(HALF, 22)
    absent()
    print('PASS a failed installation removes everything it added', flush=True)


def fresh_status():
    data = json.loads(STATUS.read_bytes())
    assert data.keys() == {'network', 'tick', 'time', 'timezone'}
    return data['tick']


def screen(name):
    from PIL import ImageGrab
    folder = OUTPUT / 'screens'
    folder.mkdir(exist_ok=True)
    image = ImageGrab.grab()
    image.save(folder / (name + '.png'))
    # Also in the log, for reviewers who cannot open artifacts. A fresh runner shows no personal data.
    small = io.BytesIO()
    image.convert('P', palette=1, colors=64).save(small, 'PNG', optimize=True)
    print(f'::group::screenshot {name}\n' + base64.encodebytes(small.getvalue()).decode() + '::endgroup::', flush=True)


def window():
    # Open it the way a person does: through the desktop shortcut.
    user = c.WinDLL('user32.dll')
    user.FindWindowW.restype = c.c_void_p
    os.startfile(LINKS[1])
    deadline = time.monotonic() + 60
    while not (hwnd := user.FindWindowW(None, TITLE)):
        assert time.monotonic() < deadline, 'The workbench did not open'
        time.sleep(.5)
    user.SetForegroundWindow(c.c_void_p(hwnd))
    time.sleep(20)  # Let the first local reading finish.
    screen('window')
    user.ShowWindow(c.c_void_p(hwnd), 6)  # Minimized: the desktop and taskbar icons stay in view.
    time.sleep(2)
    screen('desktop')
    run(FOLDER / '卸载.exe', 42)  # Never removes files while the window is open.
    user.PostMessageW(c.c_void_p(hwnd), 0x10, 0, 0)
    while user.FindWindowW(None, TITLE):
        assert time.monotonic() < deadline + 60, 'The workbench did not close'
        time.sleep(.5)
    print('PASS desktop shortcut opens the window', flush=True)


def tour(name, **options):
    # The same installed program and a person's own clicks, sent through the web view's test port.
    # An elevated program, as everything on this runner is, takes it from the machine policy only.
    with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, TEST_PORT) as key:
        winreg.SetValueEx(key, EXE.name, 0, winreg.REG_SZ, '--remote-debugging-port=9333')
    app = subprocess.Popen([EXE])
    try:
        result = subprocess.run(['node', HERE / 'desktop_tour.mjs', name, OUTPUT / 'screens', json.dumps(options)],
                                timeout=900, stdout=subprocess.PIPE, encoding='utf-8')
        print(result.stdout, flush=True)
        if result.returncode:
            screen('tour-failed')
            print(powershell("Get-CimInstance Win32_Process -Filter \"Name='msedgewebview2.exe'\" | "
                             "ForEach-Object CommandLine | Select-Object -First 2"), flush=True)
            raise AssertionError(name)
        return json.loads(result.stdout.splitlines()[-1])
    finally:
        user = c.WinDLL('user32.dll')
        user.FindWindowW.restype = c.c_void_p
        if hwnd := user.FindWindowW(None, TITLE):
            user.PostMessageW(c.c_void_p(hwnd), 0x10, 0, 0)
        app.wait(60)
        winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, TEST_PORT)


def startup():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN) as key:
            return winreg.QueryValueEx(key, 'Claude Haven')[0]
    except FileNotFoundError:
        return None


def first_run():
    """A computer with nothing on it: v2rayN with the repository's routing, the automatic recovery, Claude Code.

    Claude Code cannot be downloaded the first time. That leaves nothing of it, and keeps what did succeed."""
    import network_recovery
    import proxy_routing
    v2rayn, said = LOCAL / 'Programs/v2rayN', []
    assert not v2rayn.exists() and network_recovery.status()['mode'] == 'off'
    assert not CLAUDE.exists() and not (LOCAL / 'Claude Haven').exists()
    before = HOSTS.read_bytes()
    HOSTS.write_bytes(before + b'\r\n127.0.0.1 claude.ai\r\n')
    try:
        threading.Thread(target=press, args=(6, 'recovery-question', said), daemon=True).start()
        seen = tour('install')
    finally:
        HOSTS.write_bytes(before)
    text = seen['toast']
    assert 'v2rayN 装好了' in text and '自动恢复已经打开' in text and len(said) == 1 and '不换节点' in said[0], (text, said)
    assert dict(map(tuple, seen['rows'])) == {'系统': 'ok', '运行环境': 'ok', '代理软件': 'ok', '生态分流': 'ok', 'Claude Code': 'add',
                                              '掉线自动恢复': 'ok', '旧版本': 'ok'}, seen
    row = {'id': 'v2rayn', 'name': 'v2rayN', 'running': True, 'folder': v2rayn / 'guiConfigs', 'can': 'put'}
    assert proxy_routing.state(row)['on'], proxy_routing.state(row)
    assert network_recovery.status()['mode'] == 'recover'
    print('PASS the first run installs v2rayN with the routing of this repository, and the automatic recovery', flush=True)
    assert 'Claude Code 没装上' in text and not CLAUDE.exists() and not (Path.home() / '.local/share/claude').exists(), text
    print('PASS a failed Claude Code installation leaves nothing behind', flush=True)
    text = tour('install')['toast']
    assert text.startswith('Claude Code 装好了'), text
    version = subprocess.run([CLAUDE, '--version'], capture_output=True, check=True, timeout=60).stdout.decode()
    assert str(CLAUDE.parent).casefold() in powershell("[Environment]::GetEnvironmentVariable('Path','User')").casefold()
    print('PASS Claude Code installed from the official source:', version.strip(), flush=True)
    seen = tour('recovery')
    assert seen['toast'] == '自动恢复已经关了。' and network_recovery.status()['mode'] == 'off', seen
    print('PASS the switch turns the automatic recovery off again', flush=True)
    subprocess.run(['taskkill', '/T', '/F', '/IM', 'v2rayN.exe'], check=True, capture_output=True)
    time.sleep(2)
    shutil.rmtree(v2rayn)
    (Path(os.environ['APPDATA']) / 'Microsoft/Windows/Start Menu/Programs/v2rayN.lnk').unlink()
    shutil.rmtree(network_recovery.home(), ignore_errors=True)  # Only there when it has seen a break meanwhile.


def guards():
    """Both guards with the names and marks of the real ones, but blocking only an address nobody uses."""
    names = ['IPv4OtherAddresses', 'IPv6', 'UpstreamOtherTransport', 'UpstreamOtherPorts'] + [
        'ExceptionProto' + n for n in ('ICMPv4', 'IGMP', 'IPv4Encap', 'IPv6Encap', 'GRE', 'ESP', 'AH', 'SCTP')]
    powershell("$rule = @{ Direction = 'Outbound'; Action = 'Block'; RemoteAddress = '203.0.113.77' }\n"
               f"foreach ($name in '{"','".join(names)}') {{ New-NetFirewallRule @rule -Name \"CPPEK-KillSwitch-v1-$name\" "
               "-DisplayName $name -Group 'CPPEK-KillSwitch-v1' "
               "-Description 'Cross-platform privacy environment kit: managed uplink guard v1' | Out-Null }\n"
               "New-NetFirewallRule @rule -Name HavenNamesRule -DisplayName HavenNamesRule -Group 'CPPEK-LanDnsGuard-v1' | Out-Null")


def enabled():
    """(kill switch rules that are on, all of them, the router DNS rule)"""
    rows = json.loads(powershell("ConvertTo-Json @(Get-NetFirewallRule -Group 'CPPEK-KillSwitch-v1' | "
                                 "ForEach-Object { [string]$_.Enabled })"))
    return rows.count('True'), len(rows), powershell('[string](Get-NetFirewallRule -Name HavenNamesRule).Enabled')


def pages():
    settings = LOCAL / 'v2rayN/guiConfigs'
    settings.mkdir(parents=True)
    (settings / 'guiNConfig.json').write_text('{"made": "for this test"}')
    guards()
    try:
        seen = tour('pages')
        assert seen['guard'] == ['开着', '已暂停'], seen
        assert '已经解除' in seen['release'] and '局域网 DNS 防护是另一项' in seen['release'], seen
        assert enabled() == (0, 12, 'True'), enabled()
        # This shell is PowerShell 7. The window hands on its environment, module path included.
        assert 'PSMODULEPATH' in {k.upper() for k in os.environ}
        text = tour('resume')['toast']
        assert text == '断线保护已恢复。' and enabled() == (12, 12, 'True'), (text, enabled())
        powershell("Get-NetFirewallRule -Group 'CPPEK-KillSwitch-v1' | Disable-NetFirewallRule; "
                   "Remove-NetFirewallRule -Name 'CPPEK-KillSwitch-v1-IPv6'")
        text = tour('resume')['toast']
        assert '没有恢复成功' in text and enabled() == (0, 11, 'True'), (text, enabled())
        print('PASS each protection switch changes only its own rules, and a failure is not called success', flush=True)
        assert startup() == f'"{EXE}" --boot-check', startup()
        assert seen['title'] and '正在' not in seen['title'], seen
        assert '备好了' in seen['backup'] or '已经备份' in seen['backup'], seen
        assert '全局路由' in seen['phone'] and '导出同一套分流规则' in seen['phone'], seen
        assert seen['whole'][0] == '没设置' and '整机分流' in seen['whole'][1] and '旧版工具' not in seen['settings'], seen
        (settings / 'guiNConfig.json').write_text('{"made": "damaged"}')
        text = tour('restore')['toast']
        assert '已经还原' in text and 'for this test' in (settings / 'guiNConfig.json').read_text(), text
    finally:
        powershell("Get-NetFirewallRule -Group 'CPPEK-*' | Remove-NetFirewallRule")
    subprocess.run([EXE, '--boot-check'], check=True, timeout=120)
    print('PASS every page, protection release, startup entry, backup and restore', flush=True)


class Steady:
    """One connection that must survive, and the settings that carry it. Setup may touch neither."""
    SETTINGS = r'''
Get-NetRoute | Where-Object { $_.State -ne 'Dead' } | Sort-Object InterfaceIndex,DestinationPrefix,NextHop | ForEach-Object { "$($_.InterfaceIndex) $($_.DestinationPrefix) $($_.NextHop) $($_.RouteMetric)" }
Get-DnsClientServerAddress | ForEach-Object { "$($_.InterfaceIndex) $($_.AddressFamily) $($_.ServerAddresses)" }
Get-NetFirewallRule | Where-Object { [string]$_.Action -eq 'Block' -and [string]$_.Enabled -eq 'True' } | Sort-Object Name | ForEach-Object Name
(Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings').ProxyEnable
(Get-TimeZone).Id'''

    def __enter__(self):
        self.before, self.stop, self.count, self.error = powershell(self.SETTINGS), threading.Event(), 0, None
        self.link = http.client.HTTPSConnection('example.com', timeout=10)
        self.link.connect()
        self.socket = self.link.sock
        self.thread = threading.Thread(target=self.talk)
        self.thread.start()
        return self

    def talk(self):
        try:
            while not self.stop.wait(1):
                self.link.request('HEAD', '/', headers={'Connection': 'keep-alive'})
                self.link.getresponse().read()
                assert self.link.sock is self.socket, 'closed'
                self.count += 1
        except Exception as error:
            self.error = repr(error)

    def __exit__(self, kind, *_):
        self.stop.set()
        self.thread.join()
        self.link.close()
        if kind is None:
            assert self.error is None and self.count > 5, (self.error, self.count)
            after = powershell(self.SETTINGS)
            assert after == self.before, (self.before, after)
            print(f'PASS one connection stayed open over {self.count} exchanges, settings unchanged', flush=True)


def online():
    """Does a page open from an ordinary program, outside any proxy?"""
    try:
        with urllib.request.urlopen('https://example.com/', timeout=8) as page:
            return page.status == 200 and b'Example Domain' in page.read()
    except OSError:
        return False


def press(button, name, seen):
    """The person's own click in a box of the background protection, once its words could be read.

    6 is Yes. A box that only informs is closed like with its OK: button None."""
    user = c.WinDLL('user32')
    user.FindWindowW.restype = user.GetDlgItem.restype = c.c_void_p
    for _ in range(360):
        if box := user.FindWindowW('#32770', TITLE):
            screen(name)
            words = c.create_unicode_buffer(2000)
            user.GetWindowTextW(c.c_void_p(user.GetDlgItem(c.c_void_p(box), 0xFFFF)), words, len(words))
            seen.append(words.value)
            user.PostMessageW(c.c_void_p(box), 0x111 if button else 0x10, button or 0, 0)
            time.sleep(1)
            assert not user.IsWindow(c.c_void_p(box)), ('The box is still open', words.value)
            return
        time.sleep(.25)


class Kept:
    """The protection in force, read several times a second while something else happens."""
    def __enter__(self):
        import leak_guard
        self.seen, self.done = set(), threading.Event()

        def look():
            while not self.done.wait(.2):
                self.seen.add(leak_guard.state())
        self.thread = threading.Thread(target=look)
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.done.set()
        self.thread.join()


def signed_in(folder):
    """A second person really signs in to this computer, and Windows starts their two login tasks.

    Nothing here starts a task. The session comes from a remote desktop connection of the computer to itself."""
    import secrets
    name, word = 'haven-person', 'Aa1!' + secrets.token_hex(5)
    print('::add-mask::' + word, flush=True)
    script, done = Path(os.environ['PUBLIC']) / 'register.py', Path(os.environ['PUBLIC']) / 'registered.txt'
    script.write_text(f"""import sys
sys.path[:0] = [{str(HERE.parents[1])!r}]
sys.frozen, sys.executable, exe = True, {str(EXE)!r}, __import__('pathlib').Path({str(EXE)!r})
import traceback
try:
    import machine_runtime as runtime
    record = dict(owner=runtime.windows_haven.current_sid(), nonce=runtime.identity(exe))
    runtime.task(exe, record, 'register')
    runtime.task(exe, record, 'register', 'ClaudeHavenRecovery', '--recovery-run')
    answer = 'ok'
except BaseException:
    answer = traceback.format_exc()
open({str(done)!r}, 'w').write(answer)
""", encoding='utf-8')
    subprocess.run(['net', 'user', name, word, '/add'], check=True, stdout=subprocess.DEVNULL)
    client = None
    try:
        subprocess.run(['net', 'localgroup', 'Administrators', name, '/add'], check=True, stdout=subprocess.DEVNULL)
        powershell(f"Register-ScheduledTask -TaskName HavenTestRegister -User {name} -Password '{word}' -RunLevel Highest "
                   f"-Action (New-ScheduledTaskAction -Execute '{PYTHON}' -Argument '-I -B \"{script}\"') | Out-Null; "
                   "Start-ScheduledTask -TaskName HavenTestRegister")
        for _ in range(90):
            answer = done.read_text() if done.exists() else ''
            if answer:
                break
            time.sleep(1)
        assert answer == 'ok', (answer, powershell('Get-ScheduledTask HavenTestRegister | Get-ScheduledTaskInfo | Format-List | Out-String; '
                                                   '(Get-ScheduledTask HavenTestRegister).State'))
        began = time.time()
        powershell("Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' fDenyTSConnections 0; "
                   "Start-Service TermService; $k = 'HKCU:\\Software\\Microsoft\\Terminal Server Client'; "
                   "New-Item $k -Force | Out-Null; Set-ItemProperty $k AuthenticationLevelOverride 0 -Type DWord")
        subprocess.run(['cmdkey', '/generic:TERMSRV/127.0.0.2', f'/user:{os.environ["COMPUTERNAME"]}\\{name}', f'/pass:{word}'],
                       check=True, stdout=subprocess.DEVNULL)
        client = subprocess.Popen(['mstsc.exe', '/v:127.0.0.2', '/w:1024', '/h:768'])
        for _ in range(50):
            rows = json.loads(powershell("ConvertTo-Json @(Get-CimInstance Win32_Process -Filter \"Name='Claude Haven.exe'\" | "
                                         "Where-Object { $_.CommandLine -like '*--recovery-run*' } | ForEach-Object { "
                                         "@{user=[string](Invoke-CimMethod $_ -MethodName GetOwner).User; session=$_.SessionId} })") or '[]')
            try:
                fresh = json.loads((folder / 'state.json').read_bytes())['time'] >= began
            except (OSError, ValueError):
                fresh = False
            if rows and fresh:
                break
            time.sleep(2)
        screen('second-person-signed-in')
        times = {login: powershell(f"[DateTimeOffset]::new((Get-ScheduledTaskInfo {login}).LastRunTime).ToUnixTimeSeconds()")
                 for login in ('ClaudeHavenRecovery', 'ClaudeHavenNetwork')}
        print('after the sign-in', rows, times, int(began), powershell('quser; exit 0'), flush=True)
        here = c.c_uint32()
        c.WinDLL('kernel32').ProcessIdToSessionId(os.getpid(), c.byref(here))
        assert len(rows) == 1 and rows[0]['user'] == name and rows[0]['session'] != here.value and fresh, rows
        assert all(int(at) >= began - 1 for at in times.values()), times
    finally:
        (folder / 'stop').write_bytes(b'stop')
        for login in ('HavenTestRegister', 'ClaudeHavenRecovery', 'ClaudeHavenNetwork'):
            subprocess.run(['schtasks', '/end', '/tn', login], capture_output=True)
            subprocess.run(['schtasks', '/delete', '/f', '/tn', login], capture_output=True)
        powershell(f"quser 2>$null | Select-String '{name}' | ForEach-Object {{ logoff (($_ -split '\\s+') -match '^\\d+$')[0] }}; exit 0")
        if client:
            client.kill()
        subprocess.run(['cmdkey', '/delete:TERMSRV/127.0.0.2'], capture_output=True)
        powershell("Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' fDenyTSConnections 1")
        subprocess.run(['net', 'user', name, '/delete'], capture_output=True)
        for left in (script, done, folder / 'stop', folder / 'state.json'):
            left.unlink(missing_ok=True)
    print('PASS a real sign-in starts both login tasks by itself, in the session of the person who signed in', flush=True)


def recovery():
    """Background recovery across updates and removal, with the packaged program's own commands and the real scheduler.

    A version packaged without it can neither pause nor remove the task, so it must refuse and change nothing."""
    from unittest.mock import patch
    import machine_runtime as runtime
    included = (HERE.parents[1] / 'network_recovery.py').exists()
    name, start, folder = 'ClaudeHavenRecovery', '--recovery-run', PROGRAMS / 'Claude Haven Recovery'
    settings = b'{"mode": "watch", "protect": "off"}'
    past = {'start': 5, 'cause': 'dns', 'action': 'none', 'seconds': 1, 'result': 'self', 'steps': []}

    def command(argument):
        return subprocess.run([EXE, argument], timeout=90).returncode

    def tasks():
        return powershell("Get-ScheduledTask | Where-Object { $_.TaskName -like 'ClaudeHaven*' } | "
                          "Sort-Object TaskName | ForEach-Object TaskName").split()

    def found():
        """Names and login task without the installation number, and the person's own files."""
        xml = re.sub('[0-9a-f]{32}', 'id', powershell(f'Export-ScheduledTask -TaskName {name}'))
        return tasks(), xml, (folder / 'settings.json').read_bytes(), json.loads((folder / 'history.json').read_bytes())[0]

    def runs():
        for _ in range(30):
            if (task('active') == b'yes' and (folder / 'state.json').exists()
                    and time.time() - json.loads((folder / 'state.json').read_bytes())['time'] < 40):
                break
            time.sleep(1)
        else:
            raise AssertionError('The recovery task does not run')
        assert powershell("@(Get-CimInstance Win32_Process -Filter \"Name='Claude Haven.exe'\" | "
                          "Where-Object { $_.CommandLine -like '*--recovery-run*' }).Count") == '1'

    with patch.object(sys, 'frozen', True, create=True), patch.object(sys, 'executable', str(EXE)):
        def task(action):
            record = dict(owner=runtime.windows_haven.current_sid(), nonce=runtime.identity(EXE))
            return runtime.task(EXE, record, action, name, start)
        task('absent')
        folder.mkdir()
        (folder / 'settings.json').write_bytes(settings)
        (folder / 'history.json').write_text(json.dumps([past]))
        try:
            if not included:
                assert command('--recovery-pause') == command('--recovery-remove') == 2
                task('register')
                before, files = found(), program()
                assert before[0] == ['ClaudeHavenMachineWatch', name]
                run(SETUP, 55)
                run(FOLDER / '卸载.exe', 46)
                assert found() == before and program() == files and listed()
                print('PASS an unknown recovery task stops the update and the removal, nothing changed', flush=True)
                return
            assert command('--recovery-resume') == 0
            runs()
            before = found()
            # Both login tasks side by side: each starts this program at sign-in, with its own single argument.
            record = dict(owner=runtime.windows_haven.current_sid(), nonce=runtime.identity(EXE))
            runtime.task(EXE, record, 'register')
            try:
                for login, argument in ((name, start), ('ClaudeHavenNetwork', '--network-start')):
                    xml = powershell(f'Export-ScheduledTask -TaskName {login}')
                    assert '<LogonTrigger>' in xml and f'<Arguments>{argument}</Arguments>' in xml and str(EXE) in xml, xml
                assert tasks() == ['ClaudeHavenMachineWatch', 'ClaudeHavenNetwork', name]
            finally:
                runtime.task(EXE, record, 'remove')
            runs()
            assert command('--recovery-pause') == 0
            signed_in(folder)
            assert command('--recovery-resume') == 0
            runs()
            assert found() == before
            print('PASS both login tasks start the installed program with their own argument, and do not touch each other', flush=True)
            # The tunnel's own task is another one, and is not there.
            assert before[0] == ['ClaudeHavenMachineWatch', name] and before[2:] == (settings, past), before
            for setup, code in ((HALF, 22), (SETUP, 0), (SETUP, 0)):
                files = program()
                run(setup, code)
                runs()
                assert found() == before and (code == 0 or program() == files), code
            print('PASS updates, a failed one included, keep the recovery task, settings and history, once', flush=True)
            import leak_guard
            core = OUTPUT / 'sing-box.exe'
            shutil.copyfile(Path(os.environ['SystemRoot']) / 'System32/where.exe', core)
            # The runner's own agent stands in for a second proxy core, so that the job itself stays connected.
            agent = powershell("Get-Process Runner.Listener, Runner.Worker | ForEach-Object Path").split('\r\n')
            strict = b'{"mode": "watch", "protect": "strict"}'

            def arm():
                assert command('--recovery-pause') == 0
                folder.mkdir(exist_ok=True)
                (folder / 'settings.json').write_bytes(strict)
                assert online()
                leak_guard.strict([str(core), *agent])
                assert command('--recovery-resume') == 0
                runs()
                assert leak_guard.state() == 'strict' and not online()
            untouched = powershell(Steady.SETTINGS)
            try:
                arm()
                before = found()
                for setup, code in ((HALF, 22), (SETUP, 0)):
                    files = program()
                    with Kept() as kept:
                        run(setup, code)
                        runs()
                    assert kept.seen == {'strict'} and found() == before and not online(), (code, kept.seen)
                    assert code == 0 or program() == files
                print('PASS a broken and a good update never open the protected network for a moment', flush=True)
                said = []

                def answers():  # Yes, and then the OK under the result.
                    press(6, 'drill-question', said)
                    time.sleep(2)
                    press(None, 'drill-result', said)
                threading.Thread(target=answers, daemon=True).start()
                seen = tour('drill')
                assert len(said) == 2 and '开始断网演练' in said[0] and '没有开始演练' in said[1], said
                assert seen['toast'] == '没有演练，网络没有断过。' and leak_guard.state() == 'strict', seen
                print('PASS the drill is asked and explained, and without a proxy it does not start', flush=True)
                seen = tour('release')
                assert seen['guard'] == ['开着', '没开'] and '已经解除' in seen['toast'], seen
                assert leak_guard.state() == 'off' and online()
                assert json.loads((folder / 'settings.json').read_bytes()) == {'mode': 'watch', 'protect': 'off'}
                runs()
                print('PASS the release button opens the network, and the page shows what Windows reports', flush=True)
                # No proxy runs here, so switching on must hold back, and say why instead of calling it done.
                threading.Thread(target=press, args=(6, 'background-question', said := []), daemon=True).start()
                seen = tour('protect')
                assert seen['guard'] == ['没开', '还没生效'] and '原因：' in seen['toast'] and '代理' in seen['shown'], seen
                assert '已经打开' not in seen['toast'] and leak_guard.state() == 'off' and online(), seen
                print('PASS a protection that is not in force is not called on, and its reason is shown', flush=True)
                (folder / 'settings.json').write_text('{')
                seen = tour('state')
                assert seen['guard'] == '待核实' and seen['shown'].count('设置文件读不出来') == 2, seen
                # It also says in a box that the other choices are lost. The window waits for the OK.
                threading.Thread(target=press, args=(None, 'background-lost', said := []), daemon=True).start()
                seen = tour('release')
                assert '已经解除' in seen['toast'] and seen['guard'] == ['待核实', '没开'] and '设置文件' not in seen['shown'], seen
                assert len(said) == 1 and '原来的设置文件读不出来' in said[0] and '实际状态：没有开启' in said[0], said
                print('PASS damaged settings are shown as unread, not as switched off, and the release button clears them', flush=True)
                arm()
                run(FOLDER / '卸载.exe', 0)
                assert leak_guard.state() == 'off' and online()
                left = powershell(Steady.SETTINGS)
                assert left == untouched, (untouched, left)  # Routes, DNS servers, blocking rules, system proxy, time zone.
            finally:
                leak_guard.release()
            assert not folder.exists()
            absent()
            print('PASS with the strict protection on, the uninstaller opens the network, a page loads, and nothing is left', flush=True)
            run(SETUP, 0)
        finally:
            if folder.exists():
                (folder / 'stop').write_bytes(b'stop')
                task('remove')
                shutil.rmtree(folder)


def settings_tools():
    """Time zone, looking for updates and the report, each from the page and only on a press."""
    zone = "(Get-TimeZone).Id; (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\tzautoupdate').Start"
    before = powershell(zone).split('\r\n')
    assert before[0] != 'Taipei Standard Time', before
    try:
        seen = tour('settings')
        assert powershell(zone).split('\r\n') == ['Taipei Standard Time', '4'], powershell(zone)
        assert '不符' in seen['zone'][0] and '已确认台北时区' in seen['zone'][1] and seen['toast'] == seen['zone'][1], seen
    finally:
        powershell(f"Set-TimeZone -Id '{before[0]}'; Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\tzautoupdate' Start {before[1]}")
    assert seen['drill'] and ('已经是最新的' in seen['updates'] or '有新版本' in seen['updates']), seen
    for words in ('诊断报告', '系统：Windows', '虚拟网卡：', '后台的断网保护：没开', '掉线自动恢复：', '今天的记录'):
        assert words in seen['report'], (words, seen['report'])
    for secret in (os.environ['USERNAME'], os.environ['COMPUTERNAME'], str(Path.home()), 'C:\\'):
        assert secret.casefold() not in seen['report'].casefold(), seen['report']
    assert not re.search(r'\d+\.\d+\.\d+\.\d+', seen['report']), seen['report']
    print('PASS time zone, updates and the report work from the settings page, and only on a press', flush=True)


def network():
    """Production profile code against the installed copy, without touching runner traffic."""
    from unittest.mock import patch
    import machine_runtime as runtime
    import workbench_deploy
    import workbench_live
    with patch.object(sys, 'frozen', True, create=True), patch.object(sys, 'executable', str(EXE)):
        assert workbench_deploy.runtime_paths() == (EXE, EXE)
        workbench_live.network(EXE)
        runtime.provision(EXE, None, True, None, lambda _: None)
        try:
            run(FOLDER / '卸载.exe', 45)
            assert EXE.exists() and runtime.home().exists()
        finally:
            runtime.remove(EXE)
    print('PASS the uninstaller keeps the program while its network profile is active', flush=True)


def main():
    sys.path[:0] = [str(HERE.parents[1]), str(HERE)]
    absent()
    failed_install_undoes_itself()
    update_from_release()
    with Steady():
        started = time.monotonic()
        run(SETUP, 0)
        window()
        run(FOLDER / '卸载.exe', 0)
    absent()
    started = time.monotonic()
    run(SETUP, 0)
    print(f'PASS installed in {time.monotonic() - started:.0f} s from one {SETUP.stat().st_size / 2**20:.0f} MiB file', flush=True)
    try:
        assert all(link.exists() for link in LINKS)
        entry = listed()
        assert entry['UninstallString'] == f'"{FOLDER / "卸载.exe"}"' and entry['DisplayName'] == 'Claude Haven', entry
        before = fresh_status()
        time.sleep(28)
        assert fresh_status() > before
        print('PASS Settings entry and background check', flush=True)
        update()
        first_run()
        pages()
        settings_tools()
        network()
        recovery()
    finally:
        run(FOLDER / '卸载.exe', 0)
    absent()
    assert startup() is None and not (LOCAL / 'Claude Haven').exists()
    print('PASS one-step removal leaves nothing behind', flush=True)
    LINKS[1].write_bytes(b'another icon')
    run(SETUP, 0)
    run(FOLDER / '卸载.exe', 0)
    assert LINKS[1].read_bytes() == b'another icon'
    LINKS[1].unlink()
    absent()
    print("PASS reinstall, and someone else's desktop icon of the same name is kept", flush=True)


if __name__ == '__main__':
    if (sys.platform != 'win32' or not sys.flags.isolated or not __debug__ or
            os.getenv('GITHUB_ACTIONS') != 'true' or os.getenv('RUNNER_ENVIRONMENT') != 'github-hosted'):
        raise SystemExit('Disposable hosted Windows runner required')
    main()

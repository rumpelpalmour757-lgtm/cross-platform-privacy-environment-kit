"""Privileged Windows operations for the optional, privately owned network profile."""
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import time

import workbench_deploy

from config_snapshot import check_ancestors, checked_stat
import haven_service as service
import machine_inventory
import machine_tunnel as tunnel
import taipei_time as zone
import windows_haven


def home():
    return service._known(0x26) / 'Claude Haven Network'


def _options():
    system = service._system()
    return dict(env={'SystemRoot': str(system.parent), 'WINDIR': str(system.parent),
                     'TEMP': str(system.parent / 'Temp'), 'TMP': str(system.parent / 'Temp'),
                     'PATH': str(system), 'PSModulePath': str(system / 'WindowsPowerShell/v1.0/Modules')},
                creationflags=subprocess.CREATE_NO_WINDOW, stderr=subprocess.DEVNULL)


def ps(script, **values):
    system = service._system()
    opt = _options()
    opt['env'].update(values)
    prefix = ("$ErrorActionPreference='Stop'; $ProgressPreference=$WarningPreference='SilentlyContinue'; "
              "$env:PSModulePath=$PSHOME+'\\Modules'; ")
    result = subprocess.run([system / 'WindowsPowerShell/v1.0/powershell.exe', '-NoLogo', '-NoProfile',
                             '-NonInteractive', '-Command', prefix + script], **opt,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, cwd=system, timeout=35, check=True)
    return result.stdout.strip()


def _protect(data, decrypt=False):
    # Windows DPAPI, CurrentUser. No plaintext profile or credentials on disk,
    # in task XML, in CLI arguments, or in child process environment variables.
    class Blob(c.Structure):
        _fields_ = [('size', c.c_uint32), ('data', c.c_void_p)]
    buffer = c.create_string_buffer(data)
    source, target = Blob(len(data), c.addressof(buffer)), Blob()
    lib = c.WinDLL('crypt32', use_last_error=True)
    fn = lib.CryptUnprotectData if decrypt else lib.CryptProtectData
    if not fn(c.byref(source), None, None, None, None, 1, c.byref(target)):
        raise PermissionError
    try:
        return c.string_at(target.data, target.size)
    finally:
        c.memset(target.data, 0, target.size)
        c.WinDLL('kernel32').LocalFree(c.c_void_p(target.data))


def _read(path, limit=65536):
    check_ancestors(path.parent)
    info = checked_stat(path)
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
        raise ValueError
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    if len(data) != info.st_size:
        raise ValueError
    return data


def _write(path, data):
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def identity(exe):
    if workbench_deploy.runtime_paths()[1] != exe:
        raise PermissionError
    token = _read(exe.parent / '.haven-install', 32).decode('ascii')
    if not re.fullmatch('[0-9a-f]{32}', token):
        raise ValueError
    return token


def receipt(exe):
    record = json.loads(_read(home() / 'receipt.json'))
    if (record['id'] != identity(exe) or record['schema'] != 1
            or record['owner'] != windows_haven.current_sid()
            or type(record['tunnel']) is not bool or not re.fullmatch('[0-9a-f]{32}', record['nonce'])):
        raise ValueError
    return record


def _zone_state():
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, zone._AUTO_KEY) as key:
        start, kind = winreg.QueryValueEx(key, 'Start')
    if kind != winreg.REG_DWORD or start not in (2, 3, 4):
        raise ValueError
    # tzutil /g includes the optional _dstoff suffix.
    name = zone._run(service._system() / 'tzutil.exe', '/g')
    if not re.fullmatch(r"[A-Za-z0-9._ +()'-]{1,160}", name):
        raise ValueError
    return {'name': name, 'start': start}


def restore_zone(before):
    if not before:
        return
    import winreg
    current = _zone_state()
    # Restore only values still at our target. Preserve intervening user changes.
    if current['name'] == zone.WINDOWS_ZONE and current['name'] != before['name']:
        zone._run(service._system() / 'tzutil.exe', '/s', before['name'])
        if _zone_state()['name'] != before['name']:
            raise OSError
    if current['start'] == 4 and before['start'] in (2, 3):
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, zone._AUTO_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, 'Start', 0, winreg.REG_DWORD, before['start'])
        if _zone_state()['start'] != before['start']:
            raise OSError


# The scheduler has precisely one action. No credentials or client paths in XML.
_TASK = r"""
$service = New-Object -ComObject Schedule.Service
$service.Connect()
$root = $service.GetFolder('\')
$name = $env:HAVEN_TASK
$desc = 'Claude Haven network v1 ' + $env:HAVEN_ID
$account = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function Find-ManagedTask {
    try { $item = $root.GetTask($name) }
    catch {
        if ($_.Exception.GetBaseException().HResult -eq -2147024894) { return }
        throw
    }
    $def = $item.Definition
    $action = $def.Actions.Item(1)
    $principal = $def.Principal.UserId
    if ($principal -notmatch '^S-1-') {
        $principal = ([Security.Principal.NTAccount]::new($principal)).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    if ($principal -ne $account -or $def.Principal.RunLevel -ne 1 -or
        $def.RegistrationInfo.Description -cne $desc -or $def.Actions.Count -ne 1 -or
        $action.Path -ne $env:HAVEN_BIN -or $action.Arguments -cne $env:HAVEN_ARGS -or
        $action.WorkingDirectory -ne $env:HAVEN_DIR -or $def.Principal.LogonType -ne 3) { throw 'Ownership' }
    return $item
}
$task = Find-ManagedTask
switch ($env:HAVEN_ACTION) {
    'absent' { if ($task) { throw 'Already registered' } }
    'register' {
        if ($task) { throw 'Already registered' }
        $d = $service.NewTask(0)
        $d.RegistrationInfo.Description = $desc
        $d.Principal.UserId = $account
        $d.Principal.LogonType = 3
        $d.Principal.RunLevel = 1
        $d.Settings.MultipleInstances = 2
        $d.Settings.DisallowStartIfOnBatteries = $false
        $d.Settings.StopIfGoingOnBatteries = $false
        $d.Settings.ExecutionTimeLimit = 'PT0S'
        $t = $d.Triggers.Create(9)
        $t.UserId = $account
        $t.Delay = 'PT15S'
        $a = $d.Actions.Create(0)
        $a.Path = $env:HAVEN_BIN
        $a.Arguments = $env:HAVEN_ARGS
        $a.WorkingDirectory = $env:HAVEN_DIR
        $null = $root.RegisterTaskDefinition($name,$d,2,$account,$null,3,$null)
        if (!(Find-ManagedTask)) { throw 'Missing' }
    }
    'run' {
        if (!$task -or $task.State -ne 3) { throw 'Not ready' }
        $null = $task.Run($null)
    }
    'remove' {
        if ($task) {
            $task.Enabled = $false
            for ($n=0; $n -lt 60 -and $task.State -in @(2,4); $n++) { Start-Sleep -Milliseconds 250 }
            if ($task.State -in @(2,4)) { throw 'Still busy' }
            if (Find-ManagedTask) { $root.DeleteTask($name,0) }
        }
    }
    'active' { if ($task -and $task.State -eq 4) { Write-Output 'yes' } }
}
"""


def task(exe, record, action, name='ClaudeHavenNetwork', start='--network-start'):
    """One login task per name. The tunnel and the background recovery each keep their own."""
    python, script = workbench_deploy.runtime_paths()
    if exe != script or record['owner'] != windows_haven.current_sid():
        raise PermissionError
    return ps(_TASK, HAVEN_BIN=str(python), HAVEN_DIR=str(script.parent),
              HAVEN_ARGS=workbench_deploy.arguments(script, start),
              HAVEN_TASK=name, HAVEN_ID=record['nonce'], HAVEN_ACTION=action)


def check_paths():
    # Refuse a name collision or a pre-existing interface on our allocated networks.
    ps(r"""
if (Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -eq 'Haven-TUN' }) { throw 'Adapter' }
if (Get-NetIPAddress | Where-Object { $_.IPAddress -match '^(172\.29\.249\.[0-3]$|fd92:35e1:72df:)' }) {
    throw 'Address'
}
""")


def connected():
    return ps(r"""
$nic = Get-NetAdapter -Name 'Haven-TUN'
if ($nic.Status -ne 'Up') { exit 1 }
foreach ($addr in '1.1.1.1','2606:4700:4700::1111') {
    $route = @(Find-NetRoute -RemoteIPAddress $addr | Where-Object { $_.DestinationPrefix })
    if ($route.Count -ne 1 -or $route[0].InterfaceIndex -ne $nic.ifIndex) { exit 1 }
}
if (!@(Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex |
       ForEach-Object { $_.ServerAddresses } | Where-Object { $_ -in @('172.29.249.2','fd92:35e1:72df::2') }).Count) {
    exit 1
}
Write-Output 'yes'
""") == b'yes'


def eligible(data, profile):
    if not data['known'] or data['conflict'] or data['tun_count']:
        return False
    port = profile['port']
    if port is None:
        return not (data['clients'] or data['core'] or data['proxy'])
    return (data['port'] == port and bool(data['core_path'])
            and data['core_path'] == profile['core'] and data['parent_path'] == profile['parent'])


def command(folder, action):
    return [folder / 'sing-box.exe', action, '-c', 'stdin']


def check(folder, config):
    subprocess.run(command(folder, 'check'), input=config, check=True, timeout=25,
                   cwd=folder, stdout=subprocess.DEVNULL, **_options())


def _verify_files(folder, record, complete):
    check_ancestors(folder)
    expected = record['files']
    if set(expected) not in (set(), set(tunnel.FILES) | {'profile.bin'}):
        raise ValueError
    actual = {p.name for p in folder.iterdir()}
    if not actual <= set(expected) | {'receipt.json', 'stop'}:
        raise ValueError
    if complete and actual != set(expected) | {'receipt.json'}:
        raise ValueError
    if 'stop' in actual and _read(folder / 'stop') != b'stop':
        raise ValueError
    for name, digest in expected.items():
        if name in actual:
            data = _read(folder / name, 160 * 1024 * 1024)
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError


def remove(exe):
    folder = home()
    if not os.path.lexists(folder):
        return
    record = receipt(exe)
    _verify_files(folder, record, False)
    if record['tunnel']:
        stop = folder / 'stop'
        if not stop.exists():
            _write(stop, b'stop')
        task(exe, record, 'remove')
        # Only the worker owns the child handle. Never stop by process name or PID.
        ps(r"""
if (Get-CimInstance Win32_Process -Filter "Name='sing-box.exe'" |
    Where-Object { $_.ExecutablePath -eq $env:HAVEN_ENGINE }) { throw 'Engine busy' }
""", HAVEN_ENGINE=str(folder / 'sing-box.exe'))
    restore_zone(record['before'])
    _verify_files(folder, record, False)
    for name in [*record['files'], 'stop', 'receipt.json']:
        (folder / name).unlink(missing_ok=True)
    folder.rmdir()


def _start_worker(exe):
    folder = home()
    record = receipt(exe)
    if not record['tunnel'] or record['owner'] != windows_haven.current_sid():
        return 1
    _verify_files(folder, record, True)
    profile = json.loads(_protect(_read(folder / 'profile.bin'), True))
    stop = folder / 'stop'
    # One initial startup window after logon. Never restart a stopped core,
    # change servers, or repair a network after the child has started.
    deadline = time.monotonic() + 95
    while not stop.exists():
        data = machine_inventory.inspect_machine(profile['port'], managed=True)
        if eligible(data, profile):
            break
        if data['legacy'] or data['cage'] or data['tun_count'] or time.monotonic() >= deadline:
            return 1
        for _ in range(10):
            if stop.exists():
                return 0
            time.sleep(.5)
    if stop.exists():
        return 0
    check_paths()
    config = tunnel.encode(tunnel.configuration(profile['proxy'], profile['core']))
    check(folder, config)
    if stop.exists():
        return 0
    with subprocess.Popen(command(folder, 'run'), stdin=subprocess.PIPE, cwd=folder,
                          stdout=subprocess.DEVNULL, **_options()) as child:
        try:
            child.stdin.write(config)
            child.stdin.close()
            while not stop.exists():
                if child.poll() is not None:
                    return 1
                time.sleep(.5)
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=10)
    return 0


def worker(exe):
    # The scheduler also ignores duplicate instances. A held exclusive file
    # lock prevents a second manual invocation from racing initial startup.
    import msvcrt
    path = home() / 'profile.bin'
    checked_stat(path)
    with path.open('r+b') as stream:
        # Lock a byte past EOF so reads of the protected blob are unaffected.
        stream.seek(65537)
        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        return _start_worker(exe)


def activate(exe, record):
    task(exe, record, 'run')
    try:
        _wait_for_route(exe, record)
    except BaseException:
        # Stop only our newly started worker. Keep the previous profile on a
        # manual restart. A first install will subsequently remove it as well.
        stop = home() / 'stop'
        _write(stop, b'stop')
        for _ in range(20):
            if task(exe, record, 'active') != b'yes':
                stop.unlink()
                break
            time.sleep(.5)
        raise


def _wait_for_route(exe, record):
    deadline = time.monotonic() + 110
    while time.monotonic() < deadline:
        time.sleep(2)
        if task(exe, record, 'active') != b'yes':
            raise RuntimeError('Task did not start')
        try:
            if connected():
                return
        except subprocess.CalledProcessError:
            pass
    raise TimeoutError


def provision(exe, profile, change_zone, verify, step):
    folder = home()
    if os.path.lexists(folder):
        raise FileExistsError
    ident = identity(exe)
    payload = {}
    if profile:
        step('正在下载固定版本的内核和分流规则，核对完整性…')
        for name in tunnel.FILES:
            payload[name] = tunnel.fetch(name, profile['port'])
        payload['profile.bin'] = _protect(tunnel.encode(profile))
        step('正在重新确认代理归属和网络状态…')
        data = machine_inventory.inspect_machine(profile['port'])
        if not eligible(data, profile):
            raise PermissionError
        check_paths()
    before = _zone_state() if change_zone else None
    record = dict(schema=1, id=ident, owner=windows_haven.current_sid(), before=before,
                  nonce=secrets.token_hex(16), tunnel=bool(profile),
                  files={key: hashlib.sha256(data).hexdigest() for key, data in payload.items()})
    if profile:
        task(exe, record, 'absent')
    check_ancestors(folder.parent)
    folder.mkdir()
    ready = False
    written = []
    try:
        service._run(service._system() / 'icacls.exe', folder, '/inheritance:r', '/grant:r',
                     '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
        for name, data in [*payload.items(), ('receipt.json', tunnel.encode(record))]:
            written.append(name)
            _write(folder / name, data)
        _verify_files(folder, record, True)
        ready = True
        if profile:
            step('正在验证配置并启动整机隧道…')
            check(folder, tunnel.encode(tunnel.configuration(profile['proxy'], profile['core'])))
            task(exe, record, 'register')
            activate(exe, record)
            step('正在复核实际出口和路由…')
            verify()
            if not connected():
                raise OSError
        if change_zone:
            step('正在固定台北时区并验证…')
            if before != _zone_state() or not zone.apply()['matched']:
                raise OSError
    except BaseException:
        try:
            step('设置未完成，正在撤销本次更改…')
        except Exception:
            pass  # A broken progress display must not prevent rollback.
        if ready:
            remove(exe)
        else:
            for name in written:
                (folder / name).unlink(missing_ok=True)
            folder.rmdir()
        raise

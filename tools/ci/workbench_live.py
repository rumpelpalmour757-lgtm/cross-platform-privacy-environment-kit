"""Exercise the deployed source tree and real Tk controls on disposable GitHub Windows only."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
import traceback


def hosted():
    if (sys.platform != 'win32' or not sys.flags.isolated or not sys.flags.no_site or not __debug__ or
            os.getenv('GITHUB_ACTIONS') != 'true' or os.getenv('RUNNER_ENVIRONMENT') != 'github-hosted'):
        raise SystemExit('Hosted Windows runner required')


def prepare():
    # The runner interpreter is in the writable tool cache. Use a fresh, protected
    # stdlib-only copy on this disposable runner, never weaken the product checks.
    source = Path(sys.base_prefix)
    target = Path(os.environ['ProgramFiles']) / 'Haven CI CPython'
    target.mkdir()
    for p in source.iterdir():
        if p.name in ('Lib', 'DLLs', 'tcl'):
            shutil.copytree(p, target / p.name, ignore=shutil.ignore_patterns('site-packages', '__pycache__'))
        elif p.suffix.lower() in ('.dll', '.exe'):
            shutil.copyfile(p, target / p.name)
    subprocess.run([target / 'python.exe', '-I', '-S', '-B', '-X', 'utf8', __file__, 'exercise'],
                   cwd=Path(__file__).resolve().parents[2], check=True, timeout=1500)


def exercise():
    import tkinter as tk
    driver = Path.cwd() / 'workbench_deploy.py'
    def deploy(*args, expected=0):
        result = subprocess.run([sys.executable, '-I', '-S', '-B', '-X', 'utf8', driver, *args], timeout=75)
        assert result.returncode == expected, ('Deployment status', result.returncode, expected)
    deploy()
    deploy('--apply')
    deploy('--apply', expected=1)
    deploy()
    folder = Path(sys.executable).parent.parent / 'Claude Haven Workbench'
    sys.path.insert(0, str(folder))
    sys.argv[:] = [str(folder / 'workbench.py')]
    import workbench_deploy
    import desktop_home
    import machine_inventory
    import machine_runtime
    import workbench_events
    import workbench_guard
    import review_window
    import guard_window
    import haven_start
    python, entry = workbench_deploy.runtime_paths()
    link = workbench_deploy._known(0x19) / 'Claude Haven.lnk'
    assert link.is_file()
    assert not machine_runtime.home().exists()
    assert not haven_start.dedicated_login()
    print('PASS deployment, protected manifest, shortcut and duplicate refusal', flush=True)
    root = tk.Tk()
    errors = []
    root.report_callback_exception = lambda *args: errors.append(args[0].__name__)
    app = desktop_home.Home(root)
    def until(test, seconds=60):
        deadline = time.monotonic() + seconds
        while not test():
            root.update()
            if errors or time.monotonic() > deadline:
                raise AssertionError(('Tk callback or timeout', errors))
            time.sleep(.08)
    try:
        until(lambda: not app.busy)
        assert app.brand_logo.width() >= 48 and app.brand_mark.winfo_ismapped()
        assert app.brand_mark['text'] == 'Claude Haven' and app.brand_mark['image']
        import ctypes as c
        hwnd = c.c_void_p(int(root.frame(), 0))
        user = c.WinDLL('user32.dll', winmode=0x800)
        assert user.SendMessageW(hwnd, 0x7f, 1, 0)  # WM_GETICON, ICON_BIG
        print('PASS Claude Haven desktop name, window icon and visible logo', flush=True)
        assert '台北' in app.updated['text'] and len(app.tables['home'].get_children()) >= 5
        for key in app.PAGES:
            app.nav[key].invoke()
            root.update()
            assert app.active == key and app.pages[key].winfo_ismapped()
        print('PASS local inventory and tabs', flush=True)
        app.select('events')
        app.events()
        until(lambda: not app.busy)
        assert '48' in app.timeline.get('1.0', 'end')
        print('PASS event controls', flush=True)
        app.select('observe')
        app.toggle.invoke()
        until(lambda: app.recording is not None and len(app.recording.changes) > 0, 30)
        app.toggle.invoke()
        until(lambda: app.recording is None)
        assert app.report and '自动恢复' in app.report
        app.unsaved = False
        assert not errors
    finally:
        if app.recording is not None:
            app.recording.stop.set()
        root.destroy()
    print('PASS interactive tabs, local event timeline and passive observation', flush=True)
    assert not machine_runtime.home().exists()
    desktop(python, entry)
    snapshots()
    network(entry)
    machine_tunnel_live(entry)
    account(python, entry)
    # Windows refuses to unlink a file still open without delete sharing.
    # The deployment can be removed safely on retry, even without the shortcut.
    with entry.open('rb'):
        deploy('--remove', expected=1)
        assert (folder / workbench_deploy.PENDING).exists()
    deploy('--remove')
    assert not folder.exists() and not link.exists()
    print('PASS protected workbench removal', flush=True)


def snapshots():
    import workbench_actions as actions
    for client, dirname, name in (('v2rayN', 'guiConfigs', 'guiNConfig.json'),
                                  ('Claude Code', '.claude', 'settings.json')):
        folder = Path(os.environ['RUNNER_TEMP']) / ('workbench-' + dirname)
        source, backup, recover = (folder / d for d in (dirname, 'backup', 'recover'))
        for f in (source, backup, recover):
            f.mkdir(parents=True)
        (source / name).write_bytes(b'{}')
        actions.snapshot(client, 'backup', str(source), str(backup))
        (saved,) = backup.iterdir()
        actions.snapshot(client, 'verify', str(saved), None)
        (source / name).write_bytes(b'{"changed":true}')
        actions.snapshot(client, 'recover', str(saved), str(recover))
        (restored,) = recover.rglob(name)
        assert restored.read_bytes() == b'{}' and (source / name).read_bytes() == b'{"changed":true}'
    print('PASS verified snapshots extracted without replacing active files', flush=True)


def desktop(python, entry):
    # Match the window by title and child PID. A service session may have no .NET MainWindow.
    import ctypes as c
    user = c.WinDLL('user32.dll', winmode=0x800)
    user.FindWindowW.restype = c.c_void_p
    process = subprocess.Popen([python, '-I', '-S', '-B', entry], cwd=entry.parent)
    try:
        deadline = time.monotonic() + 65
        seen = False
        while process.poll() is None and time.monotonic() < deadline:
            hwnd = user.FindWindowW(None, 'Claude Haven  ·  本地工作台')
            if hwnd:
                pid = c.c_uint32()
                user.GetWindowThreadProcessId(c.c_void_p(hwnd), c.byref(pid))
                if pid.value == process.pid:
                    seen = True
                    user.PostMessageW(c.c_void_p(hwnd), 0x10, 0, 0)
            time.sleep(.7)
        assert seen and process.poll() == 0, ('Window open/close', seen, process.poll())
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
    print('PASS actual pythonw desktop startup and normal close', flush=True)


def account(python, entry):
    import workbench_deploy as deployment
    deployment._powershell(r"""
if (Get-LocalUser -Name HavenProtected -ErrorAction SilentlyContinue) { throw 'Account present' }
$bytes = [byte[]]::new(32)
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
$secret = ConvertTo-SecureString ('x8G!' + [Convert]::ToBase64String($bytes)) -AsPlainText -Force
$user = New-LocalUser -Name HavenProtected -Password $secret -Description 'Claude Haven dedicated account'
$group = Get-LocalGroup -SID 'S-1-5-32-545'
if ($user.SID.Value -notin @(Get-LocalGroupMember -Group $group | ForEach-Object { $_.SID.Value })) {
    Add-LocalGroupMember -Group $group -Member $user
}
""")
    try:
        # Use pythonw just like the approved wizard. The local upstream has no listener.
        # Only replace the interactive questions. Use the production WFP rules and service.
        result = subprocess.run([python, '-I', '-S', '-B', __file__, 'account', entry], timeout=130)
        if result.returncode:
            report = Path(os.environ['RUNNER_TEMP']) / 'workbench-account-error.txt'
            raise AssertionError(report.read_text('ascii') if report.exists() else 'Account worker exited')
    finally:
        deployment._powershell("Remove-LocalUser -Name HavenProtected")
    print('PASS dedicated account rules, startup service, closed upstream and owned removal', flush=True)


def account_worker(entry):
    import socket
    from unittest.mock import patch
    sys.path.insert(0, str(entry.parent))
    sys.argv[:] = [str(entry)]
    import workbench_guard as guard
    import haven_start
    python, receipt = guard._identity()
    with socket.socket() as reserved:
        reserved.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        reserved.bind(('127.0.0.1', 0))

        # Exercise the actual wizard rejection path before staging any filters.
        # A bound but non-listening loopback port cannot reach an external service.
        from tkinter import messagebox, simpledialog
        with (patch.object(guard, '_dialog', return_value=True),
              patch.object(guard.machine_setup, 'local_port', return_value=None),
              patch.object(simpledialog, 'askinteger', return_value=reserved.getsockname()[1]),
              patch.object(messagebox, 'askyesno', return_value=True),
              patch.object(messagebox, 'showerror') as error):
            assert guard.main(guard.INSTALL) == 1
            assert error.called and '出口' in error.call_args.args[1]
        assert not guard.service.home().exists() and not guard.rules.verify()
        guard._absent_task()

        def confirmed(interpreter):
            guard.machine_setup.provision(interpreter, reserved.getsockname()[1], '8.8.8.8')
            return 0

        with patch.object(guard.machine_setup, '_wizard', confirmed):
            assert guard._install(python, receipt) == 0
        try:
            assert guard.rules.verify()
            assert not haven_start.contact((guard.service.home() / 'launch.key').read_bytes())
        finally:
            guard._remove(python, receipt)
    assert not guard.rules.verify() and not guard.service.home().exists()


def network(exe):
    import machine_inventory as inventory
    import machine_runtime as runtime
    import machine_tunnel as tunnel
    assert exe.is_file() and not runtime.home().exists()
    data = inventory.inspect_machine()
    if not data['known']:
        raise AssertionError(('Inventory failed', [k for k in inventory._FLAGS if data.get(k) is None]))
    assert runtime._protect(runtime._protect(b'test'), True) == b'test'
    before = runtime._zone_state()
    def broken_progress(_):
        raise RuntimeError('simulated UI failure')
    try:
        runtime.provision(exe, None, True, None, broken_progress)
    except RuntimeError as err:
        assert str(err) == 'simulated UI failure'
    else:
        raise AssertionError('Missing UI failure')
    assert not runtime.home().exists() and runtime._zone_state() == before
    try:
        runtime.provision(exe, None, True, None, lambda _: None)
        assert runtime.zone.check()['matched']
        r = runtime.receipt(exe)
        runtime.task(exe, r, 'register')
        try:
            assert runtime.task(exe, r, 'active') != b'yes'
        finally:
            runtime.task(exe, r, 'remove')
    finally:
        runtime.remove(exe)
    assert runtime._zone_state() == before and not runtime.home().exists()
    print('PASS Workbench profile rollback and login task ownership')
    folder = Path(os.environ['RUNNER_TEMP']) / 'haven-network-check'
    folder.mkdir()
    for name in tunnel.FILES:
        (folder / name).write_bytes(tunnel.fetch(name))
    proxy = tunnel.upstream('127.0.0.1', 3128)
    config = tunnel.configuration(proxy, str(exe))
    runtime.check(folder, tunnel.encode(config))
    runtime.check(folder, tunnel.encode(tunnel.configuration(tunnel.upstream('1.1.1.1', 443, 'proxy.example'))))
    print('PASS Both production configurations accepted by pinned Windows engine')
    # Exercise the real driver and both address families without redirecting
    # runner control traffic, credentials or DNS through a test interface.
    config['inbounds'][0].update(auto_route=False, strict_route=False, dns_mode='disabled')
    config['log'] = {'level': 'error', 'timestamp': False}
    options = runtime._options()
    options['stderr'] = subprocess.PIPE
    with subprocess.Popen(runtime.command(folder, 'run'), stdin=subprocess.PIPE,
                          cwd=folder, stdout=subprocess.DEVNULL, **options) as child:
        try:
            child.stdin.write(tunnel.encode(config))
            child.stdin.close()
            for _ in range(15):
                time.sleep(1)
                if child.poll() is not None:
                    # This process has only static CI input, no user profiles.
                    raise AssertionError('TUN engine exited: ' + ascii(child.stderr.read(1024)))
                if runtime.ps(r"""
$nic = Get-NetAdapter | Where-Object { $_.Name -eq 'Haven-TUN' -and $_.Status -eq 'Up' }
if ($nic) {
    $addresses = @(Get-NetIPAddress -InterfaceIndex $nic.ifIndex | ForEach-Object { $_.IPAddress })
    if ('172.29.249.1' -in $addresses -and 'fd92:35e1:72df::1' -in $addresses) { Write-Output 'ready' }
}
""") == b'ready':
                    print('PASS Live dual-stack Wintun adapter')
                    break
            else:
                raise TimeoutError('Missing TUN addresses')
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=10)
    runtime.check_paths()


def reach(url='https://example.com/', say=False):
    """An ordinary terminal request. No proxy settings, so only the tunnel can carry it elsewhere."""
    done = subprocess.run(['curl.exe', '--noproxy', '*', '-sS', '-m', '20', '-o', 'NUL', url],
                          stdin=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30)
    if say and done.returncode:
        print('NOTE', done.stderr.decode('ascii', 'replace').strip(), flush=True)
    return done.returncode == 0


def until(test, seconds, what):
    begin = time.monotonic()
    while time.monotonic() - begin < seconds:
        try:
            if test():
                return time.monotonic() - begin
        except subprocess.CalledProcessError:
            pass
        time.sleep(1)
    raise AssertionError(('Timeout', what))


_CLIENT = r"""
Add-Type -OutputAssembly $env:OUT -OutputType ConsoleApplication -TypeDefinition @'
using System.Diagnostics;
class Client {
    static void Main(string[] a) {
        while (true) {
            var s = new ProcessStartInfo(a[0], "run -c \"" + a[1] + "\"");
            s.UseShellExecute = false;
            using (var p = Process.Start(s)) { p.WaitForExit(); }
            System.Threading.Thread.Sleep(15000);
        }
    }
}
'@
"""


def machine_tunnel_live(exe):
    """Start the whole-computer tunnel for real, through the login task, and try to break it.

    The stand-in client is named v2rayN.exe and owns a real sing-box listener that leaves the
    runner directly. This proves the tunnel, not v2rayN and not a real line.
    """
    import json
    from contextlib import ExitStack
    from unittest.mock import patch
    import machine_inventory as inventory
    import machine_runtime as runtime
    import machine_tunnel as tunnel
    port = 23128
    stack = ExitStack()
    folder = Path(os.environ['RUNNER_TEMP']) / 'haven-client'
    folder.mkdir()
    shutil.copyfile(Path(os.environ['RUNNER_TEMP']) / 'haven-network-check' / 'sing-box.exe', folder / 'sing-box.exe')
    (folder / 'core.json').write_text(json.dumps({
        'log': {'disabled': True},
        'dns': {'servers': [{'type': 'local', 'tag': 'system'}]},
        'inbounds': [{'type': 'mixed', 'listen': '127.0.0.1', 'listen_port': port}],
        'outbounds': [{'type': 'direct', 'tag': 'direct'}],
        'route': {'default_domain_resolver': 'system'}}), encoding='utf-8')
    runtime.ps(_CLIENT, OUT=str(folder / 'v2rayN.exe'))

    def engines(path):
        return runtime.ps("""Get-CimInstance Win32_Process -Filter "Name='sing-box.exe'" |
            Where-Object { $_.ExecutablePath -eq $env:ENGINE } | ForEach-Object { $_.ProcessId }""",
                          ENGINE=str(path)).split()

    def end(path):
        for pid in engines(path):
            subprocess.run(['taskkill.exe', '/F', '/PID', pid.decode()], check=True, stdout=subprocess.DEVNULL)

    ours = runtime.home() / 'sing-box.exe'
    rule = 'CPPEK-KillSwitch-v1-ci'
    client = subprocess.Popen([folder / 'v2rayN.exe', folder / 'sing-box.exe', folder / 'core.json'],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        until(lambda: engines(folder / 'sing-box.exe'), 20, 'client core')
        time.sleep(2)
        data = inventory.inspect_machine(port)
        profile = dict(proxy=tunnel.upstream('127.0.0.1', port), core=data['core_path'],
                       parent=data['parent_path'], port=port)
        if not runtime.eligible(data, profile):
            raise AssertionError(('Not eligible', {k: data.get(k) for k in (
                'known', 'conflict', 'legacy', 'ambiguous', 'guard', 'cage', 'cores', 'clients', 'v2rayn',
                'tun_count', 'routed', 'uplink', 'proxy', 'network_state')}))

        def verify():
            begin = time.monotonic()
            try:
                waited = until(lambda: reach(say=True), 30, 'traffic through the new tunnel')
                print(f'NOTE first page after {waited:.1f} s', flush=True)
            except AssertionError:
                print('NOTE no traffic for', round(time.monotonic() - begin), 's', flush=True)
                for args in (['-4', '--noproxy', '*', 'https://example.com/'], ['-6', '--noproxy', '*', 'https://example.com/'],
                             ['--noproxy', '*', 'https://1.1.1.1/'], ['-x', f'http://127.0.0.1:{port}', 'https://1.1.1.1/'],
                             ['-x', f'http://127.0.0.1:{port}', 'https://example.com/']):
                    result = subprocess.run(['curl.exe', '-sS', '-m', '10', '-o', 'NUL', '-w', '%{http_code} %{time_total}', *args],
                                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                    print('NOTE', *args, result.stdout.decode('ascii', 'replace'), flush=True)
                print(runtime.ps('''
Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses } | ForEach-Object { "NOTE dns $($_.InterfaceAlias) $($_.ServerAddresses)" }
foreach ($server in '172.29.249.2', '1.1.1.1') {
    $a = Resolve-DnsName example.com -Server $server -Type A -QuickTimeout -ErrorAction SilentlyContinue -ErrorVariable e
    "NOTE ask $server : $(@($a).Count) answers $e"
}
''').decode('ascii', 'replace'), flush=True)
                raise

        def step(message):
            print('  ', message, flush=True)

        # The login task needs a signed-in desktop, which a hosted runner may not have. Say so, then
        # start the very same program without the scheduler instead of skipping the real tunnel.
        normal_wait, normal_task, workers = runtime._wait_for_route, runtime.task, []

        def explained(*args):
            try:
                normal_wait(*args)
            except RuntimeError:
                print('NOTE login task:', runtime.ps(r'''
$t = Get-ScheduledTask -TaskPath '\' -TaskName ClaudeHavenNetwork; $i = $t | Get-ScheduledTaskInfo
"state $($t.State) result $($i.LastTaskResult) session $([Diagnostics.Process]::GetCurrentProcess().SessionId) desktop $([Environment]::UserInteractive)"
''').decode('ascii', 'replace'), flush=True)
                # The worker ends without a word. Run it once in here to see why.
                def loudly():
                    try:
                        print('NOTE worker returned', runtime.worker(exe), flush=True)
                    except BaseException:
                        traceback.print_exc()
                trial = threading.Thread(target=loudly, daemon=True)
                trial.start()
                trial.join(20)
                raise

        def direct(target, record, action, *rest):
            if action == 'run':
                workers.append(subprocess.Popen([sys.executable, '-I', '-S', '-B', str(exe), '--network-start'],
                                                stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW))
                return b''
            if action == 'active':
                return b'yes' if workers and workers[-1].poll() is None else b''
            if action == 'remove' and workers:
                workers[-1].wait(timeout=20)
            return normal_task(target, record, action, *rest)

        try:
            with patch.object(runtime, '_wait_for_route', explained):
                runtime.provision(exe, profile, False, verify, step)
            print('PASS started by the login task itself', flush=True)
        except RuntimeError:
            print('NOTE the login task did not get there, starting the worker directly', flush=True)
            stack.enter_context(patch.object(runtime, 'task', direct))
            runtime.provision(exe, profile, False, verify, step)
            print('PASS started without the scheduler, login start itself not proven here', flush=True)
        record = runtime.receipt(exe)
        assert runtime.connected() and len(engines(ours)) == 1
        print('PASS whole-computer tunnel really running, both address families routed', flush=True)

        assert reach('https://www.iana.org/') and reach('https://github.com/')
        subprocess.run(['git.exe', 'ls-remote', '--heads', 'https://github.com/git/git', 'maint'],
                       check=True, timeout=60, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        size = subprocess.run(['curl.exe', '--noproxy', '*', '-sSL', '-m', '240', '-o', 'NUL', '-w', '%{size_download}',
                               'https://github.com/git-for-windows/git/releases/download/v2.47.1.windows.1/'
                               'MinGit-2.47.1-64-bit.zip'],
                              check=True, timeout=260, stdout=subprocess.PIPE).stdout
        assert int(size) > 20_000_000, size
        print('PASS web pages, git and a long download through the tunnel', flush=True)

        end(ours)
        seconds = until(lambda: engines(ours) and runtime.connected() and reach(), 90, 'core restarted')
        print(f'PASS tunnel core killed, network back by itself after {seconds:.0f} s', flush=True)

        before = engines(ours)
        end(folder / 'sing-box.exe')
        assert not reach(), 'Traffic went around the tunnel while the proxy was down'
        seconds = until(reach, 90, 'proxy back')
        assert engines(ours) == before
        print(f'PASS proxy down blocks instead of going direct, back {seconds:.0f} s later, tunnel untouched', flush=True)

        # Old rules next to the installed tunnel, then a restart of the login task. The rule only
        # covers a documentation address, so the runner itself stays online.
        runtime.ps("New-NetFirewallRule -Name $env:RULE -DisplayName $env:RULE -Group 'CPPEK-KillSwitch-v1' "
                   "-Direction Outbound -Action Block -RemoteAddress 203.0.113.1 | Out-Null", RULE=rule)
        stop = runtime.home() / 'stop'
        runtime._write(stop, b'stop')
        until(lambda: runtime.task(exe, record, 'active') != b'yes', 30, 'task ended')
        stop.unlink()
        assert not engines(ours)
        seconds = until(lambda: not inventory.inspect_machine(port, managed=True)['tun_count'], 30, 'adapter gone')
        runtime.activate(exe, record)
        assert reach()
        print('PASS tunnel starts again after a restart with old rules present', flush=True)
        answers = []
        with (patch.object(runtime, '_box', lambda text, _: answers.append(text) or 6),
              patch.object(runtime.net_probe, 'probe', side_effect=['connect'] * 4 + ['ok']),
              patch.object(runtime, '_pause', lambda *_: None)):
            runtime.old_rules_notice(stop)
        assert len(answers) == 2 and '可以上网了' in answers[1]
        assert runtime.ps('(Get-NetFirewallRule -Name $env:RULE).Enabled', RULE=rule) == b'False'
        print('PASS one click lifts the old rules (the offline reading is simulated)', flush=True)

        # A copy where only administrators can write, or the scripts refuse for that reason first.
        # PowerShell 7 started this, and its module path breaks Windows PowerShell.
        old = Path(os.environ['ProgramFiles']) / 'Haven CI old scripts'
        old.mkdir()
        plain = {key: value for key, value in os.environ.items() if key.upper() != 'PSMODULEPATH'}
        for script, more in (('Manage-WindowsKillSwitch.ps1',
                              ['-UpstreamAddress', '192.0.2.1', '-UpstreamPort', '443']),
                             ('Manage-WindowsLanDnsGuard.ps1', [])):
            shutil.copyfile(script, old / script)
            result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                                     '-File', old / script, '-Action', 'Install', '-IncludeAllPhysicalAdapters', *more],
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=60, env=plain)
            words = b''.join(result.stderr.split())  # Windows PowerShell breaks lines inside words.
            assert result.returncode and b'whole-computertunnel' in words, (script, ascii(words[-600:]))
        shutil.rmtree(old)
        print('PASS old scripts refuse to install next to the tunnel', flush=True)
    finally:
        try:
            runtime.ps("Get-NetFirewallRule | Where-Object Name -eq $env:RULE | Remove-NetFirewallRule", RULE=rule)
            if runtime.home().exists():
                runtime.remove(exe)
        finally:
            stack.close()
            client.kill()
            client.wait(timeout=10)
            end(folder / 'sing-box.exe')
    assert not runtime.home().exists()
    until(reach, 30, 'direct network')
    print('PASS tunnel undone, direct network back', flush=True)


if __name__ == '__main__':
    hosted()
    if len(sys.argv) == 3 and sys.argv[1] == 'account':
        try:
            account_worker(Path(sys.argv[2]))
        except Exception as exc:
            import traceback
            report = Path(os.environ['RUNNER_TEMP']) / 'workbench-account-error.txt'
            frames = [f'{Path(f.filename).name} {f.lineno}' for f in traceback.extract_tb(exc.__traceback__)]
            report.write_text(type(exc).__name__ + ' ' + ' / '.join(frames), encoding='ascii')
            raise SystemExit(1) from None
    elif sys.argv[1:] == ['exercise']:
        exercise()
    else:
        prepare()

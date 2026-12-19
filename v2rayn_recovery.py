"""Opt-in Windows recovery. No account, network policy or configuration edits."""
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from queue import Empty, Queue
import subprocess
import sys
from threading import Event, Thread
import time

import config_snapshot as storage
import live_network
import v2rayn_watch as watch

# Use only v2rayN's own control in the visible foreground user's application.
# Never synthesize global keys, launch arbitrary programs or try to elevate.
_RELOAD = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
function Request-Reload {
    if ([System.Environment]::OSVersion.Platform -ne 'Win32NT') { return 'unavailable' }
    $self = [Diagnostics.Process]::GetCurrentProcess()
    $list = @(Get-Process -Name v2rayN -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $self.SessionId })
    if ($list.Count -ne 1 -or $list[0].Id -ne $expected) { return 'changed' }
    $app = $list[0]
    $instance = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId=' + $expected)
    $who = Invoke-CimMethod -InputObject $instance -MethodName GetOwnerSid
    if ($who.ReturnValue -ne 0 -or $who.Sid -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { return 'owner' }
    if ($app.MainWindowHandle -eq [IntPtr]::Zero) { return 'hidden' }
    Add-Type -AssemblyName UIAutomationClient
    Add-Type -AssemblyName UIAutomationTypes
    $window = [Windows.Automation.AutomationElement]::FromHandle($app.MainWindowHandle)
    if ($null -eq $window -or $window.Current.ProcessId -ne $expected) { return 'changed' }
    function Find-Exact([string]$key) {
        $prop = [Windows.Automation.AutomationElement]::AutomationIdProperty
        $cond = [Windows.Automation.PropertyCondition]::new($prop,$key)
        $items = $window.FindAll([Windows.Automation.TreeScope]::Descendants,$cond)
        if ($items.Count -ne 1) { return $null }
        $item = $items[0]
        if ($item.Current.ProcessId -ne $expected -or -not $item.Current.IsEnabled) { return $null }
        return $item
    }
    $menu = Find-Exact 'menuReload'
    if ($null -eq $menu -or $menu.Current.ControlType -ne [Windows.Automation.ControlType]::MenuItem) { return 'unsupported' }
    $invoke = $menu.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern)
    if ($automatic) {
        $toggle = Find-Exact 'togEnableTun'
        if ($null -eq $toggle) { return 'toggle' }
        $pattern = $toggle.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern)
        if ($pattern.Current.ToggleState -ne [Windows.Automation.ToggleState]::On) { return 'toggle' }
    }
    if ($app.HasExited -or $menu.Current.ProcessId -ne $expected) { return 'changed' }
    $invoke.Invoke()
    return 'requested'
}
try { [Console]::Out.WriteLine([string](Request-Reload)) } catch { [Console]::Out.WriteLine('unavailable') }
"""
_FLUSH = r"""
$ErrorActionPreference = 'Stop'
try { Clear-DnsClientCache -ErrorAction Stop; [Console]::Out.WriteLine('cleared') }
catch { [Console]::Out.WriteLine('unavailable') }
"""

def _powershell(code):
    if sys.platform != 'win32':
        return 'unavailable'
    try:
        root = storage._trusted_windows_system_root()
        if not root:
            return 'unavailable'
        p = subprocess.run([storage.windows_powershell(root), '-NoLogo', '-NoProfile',
                            '-NonInteractive', '-STA', '-Command', code],
                           stdin=subprocess.DEVNULL, capture_output=True, check=True,
                           cwd=Path(root) / 'System32', timeout=15,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        result = p.stdout.decode('ascii').strip()
        if result in {'cleared','requested','changed','hidden','toggle','owner','unsupported'}:
            return result
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return 'unavailable'


def request_reload(pid, automatic):
    if type(pid) is not int or not 0 < pid < 2**31 or type(automatic) is not bool:
        return 'unavailable'
    flag = '$true' if automatic else '$false'
    return _powershell(f'$expected={pid}\n$automatic={flag}\n' + _RELOAD)


def single_client(data):
    pids = data.get('sessionApps')
    if not isinstance(pids,list) or len(pids) != 1 or type(pids[0]) is not int or pids[0] <= 0:
        return None
    return pids[0]


@contextmanager
def recovery_lock(pid):
    """One holder per client and logon session. A process exit closes the handle."""
    import ctypes
    from ctypes import wintypes
    handle = None
    available = False
    try:
        kernel = ctypes.WinDLL('kernel32.dll', use_last_error=True)
        create = kernel.CreateMutexW
        create.argtypes = (ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR)
        create.restype = wintypes.HANDLE
        close = kernel.CloseHandle
        close.argtypes = (wintypes.HANDLE,)
        close.restype = wintypes.BOOL
        ctypes.set_last_error(0)
        handle = create(None, False, rf'Local\CPPEK-v2rayN-Recovery-{pid}')
        available = bool(handle) and ctypes.get_last_error() == 0
    except (AttributeError, OSError):
        pass
    try:
        yield available
    finally:
        if handle:
            close(handle)


def routed_families(data):
    ids = [n['id'] for n in data.get('cards') or () if n['state']=='Up'
           and n['kind']=='tun' and n.get('target') is True]
    if len(ids) != 1:
        return set()
    routes = {r['route'] for r in data.get('routes') or () if r['id']==ids[0]}
    families = set()
    if 'v4' in routes or {'lo4','hi4'} <= routes:
        families.add('ipv4')
    if routes & {'v6','g6'} or {'lo6','hi6'} <= routes:
        families.add('ipv6')
    return families


def classify(data):
    """Read only local evidence. 'ready' never means a successful internet check."""
    if not isinstance(data, dict) or not single_client(data):
        return 'client'
    if not all(isinstance(data.get(k), list) for k in ('cards','routes','apps','sessionCores')):
        return 'unknown'
    if any(p['name'] in ('clash','clash-verge','verge-mihomo','tailscaled') for p in data['apps']):
        return 'multiple'
    paths = {}
    for route in data['routes']:
        paths.setdefault(route['id'],set()).add(route['route'])
    active = [n for n in data['cards'] if n['state'] == 'Up']
    if not any(n['kind']=='physical' and paths.get(n['id'],set()) & {'v4','v6'} for n in active):
        return 'uplink'
    candidates = [n for n in active if n['kind']=='tun']
    if len(candidates)>1 or any(n.get('target') is not True for n in candidates):
        return 'multiple'
    if not candidates and any(n['kind']=='other' and paths.get(n['id'],set()) for n in active):
        return 'multiple'
    if not data['sessionCores']:
        return 'core'
    if not candidates:
        return 'tunnel'
    if not routed_families(data):
        return 'route'
    if data.get('proxy') == 'missing':
        return 'proxy'
    return 'ready'


STATUS = {
    'client':'当前桌面没有唯一的 v2rayN，请只打开要恢复的那一份。',
    'unknown':'系统数据不全，暂不判断掉线。',
    'multiple':'有其他代理或未能确认归属的隧道，自动恢复暂停。',
    'uplink':'未看到物理网卡的默认路由。请先确认 Wi-Fi 或网线已连上。',
    'core':'没看到常见的代理内核进程。',
    'tunnel':'没看到已连接的目标虚拟网卡。请确认 v2rayN 的「启用 Tun」开关。',
    'route':'目标虚拟网卡已连接，没看到完整的常用隧道路由。',
    'partial':'原先可用的部分隧道路由消失，暂不自动重启。',
    'proxy':'系统代理指向本机，指定端口未见监听。请核对浏览器和 v2rayN 的代理端口。',
    'ready':'本机已看到内核、目标网卡和候选路由。网页是否可用还需复测。',
}


@dataclass
class RecoveryPolicy:
    """Opt in for one running GUI. A prolonged fault gets at most one attempt."""
    pid: int
    last: float | None = None
    good: int = 0
    armed: bool = False
    bad_since: float | None = None
    last_attempt: float | None = None
    attempts: int = 0
    families: frozenset[str] = frozenset()

    def state(self, data):
        state = classify(data)
        if state == 'ready' and self.armed and not self.families <= routed_families(data):
            return 'partial'
        return state

    def observe(self, now, data, *, confirmed=False):
        if single_client(data) != self.pid:
            return 'stop'
        if self.last is not None and (now-self.last > 15 or now < self.last):
            self.good = 0
            self.bad_since = None
        self.last = now
        state = self.state(data)
        if state == 'ready':
            if not self.armed:
                current = frozenset(routed_families(data))
                if current != self.families:
                    self.good = 0
                    self.families = current
            self.good += 1
            if self.good >= 3:
                self.armed = True
            self.bad_since = None
            return 'wait'
        self.good = 0
        if state in ('unknown','multiple'):
            self.armed = False
        if state not in ('core', 'tunnel', 'route') or not self.armed:
            self.bad_since = None
            return 'wait'
        if self.bad_since is None:
            self.bad_since = now
        if now - self.bad_since < 20:
            return 'wait'
        if self.last_attempt is not None and now-self.last_attempt < 300:
            return 'wait'
        if self.attempts >= 2:
            return 'stop'
        # The extra read can return healthy, go stale, or show a different client.
        # Only a still-eligible second observation consumes a retry.
        if not confirmed:
            return 'confirm'
        self.last_attempt = now
        self.attempts += 1
        self.armed = False
        self.bad_since = None
        return 'request'


@contextmanager
def fast_samples():
    # Reuse a single read-only worker. Discard old samples after long pauses.
    q, stop = Queue(), Event()
    worker = Thread(target=watch.start_worker,args=(watch.FAST,'fast',q,stop,4))
    worker.start()

    def read():
        try:
            record = q.get(timeout=22)
            while not q.empty():
                record = q.get_nowait()
            return record[1] or {}
        except Empty:
            return {}
    try:
        yield read
    finally:
        stop.set()
        worker.join(timeout=3)


def read_fast():
    with fast_samples() as read:
        return read()


def verify_request(pid, automatic):
    result = request_reload(pid, automatic)
    if result != 'requested':
        if result == 'toggle':
            print('未能确认 Tun 开关仍开启，已停止自动恢复。')
        elif result == 'changed':
            print('客户端已变化，已停止。')
        else:
            print('无法确认重启请求是否送达。请打开 v2rayN 主窗口，查看日志。')
            print('若尚未重启，请在 v2rayN 里手动点一次「重启服务」。')
        return False
    print('已请求 v2rayN 重启服务，等待 15 秒再检查。')
    time.sleep(15)
    after = read_fast()
    if single_client(after) != pid:
        print('客户端已变化或无法核实，请手动检查。')
        return False
    print(STATUS[classify(after)])
    return True


def supervise(pid):
    policy = RecoveryPolicy(pid)
    print('请保留窗口。先观察三次正常状态，再监控异常。按 Ctrl+C 退出。')
    previous = None
    deadline = time.monotonic()+7200
    with fast_samples() as read:
        while time.monotonic() < deadline:
            data = read()
            now = time.monotonic()
            if now >= deadline:
                break
            action = policy.observe(now,data)
            if action == 'stop':
                print('客户端变化、读数丢失或达到重试上限，自动恢复已停止。')
                return
            state = policy.state(data)
            missing = policy.families - routed_families(data) if state == 'partial' else frozenset()
            status = (state,policy.armed,missing)
            if status != previous:
                if missing:
                    family = 'IPv4' if 'ipv4' in missing else 'IPv6'
                    print(f'原先可用的 {family} 隧道路由消失，暂不自动重启。请检查 v2rayN 的日志。')
                else:
                    print(STATUS[state],'自动恢复已就绪。' if policy.armed else '等待稳定状态。')
                previous = status
            if action == 'confirm':
                # Confirm immediately before requesting a reload, including after sleep.
                fresh = read_fast()
                now = time.monotonic()
                if now >= deadline:
                    break
                action = policy.observe(now,fresh,confirmed=True)
                if action == 'stop':
                    print('目标客户端已变化，结束自动恢复。')
                    return
                if action != 'request':
                    print('复核未确认持续异常，取消本次重启。', STATUS[policy.state(fresh)])
                    previous = None
                    continue
                if not verify_request(pid,True):
                    return
    print('两小时已到，自动恢复结束。')


def probe():
    before = read_fast()
    if classify(before) != 'ready':
        print('本地隧道状态无法确认，跳过联网测试。')
        return
    addresses = live_network._resolve()
    if addresses.get('dns_timeout'):
        print('域名解析超时，未发起连接。')
        return
    targets = routed_families(before)
    for family in live_network.FAMILIES:
        if family not in targets:
            print(family,'缺少对应隧道路由，跳过。')
            continue
        current = read_fast()
        if (classify(current) != 'ready' or single_client(current) != single_client(before)
                or family not in routed_families(current)):
            print('本地状态变化，停止联网测试。')
            return
        code = live_network._connect(addresses[family]) if family in addresses else 'no_address'
        print(family, {'tls':'已建立加密连接','dns_timeout':'域名解析超时','no_address':'无可测地址',
                       'denied':'本机拒绝','timeout':'连接超时','unverified':'证书验证失败'}.get(code,'连接未完成'))
    print('只代表这个测试站点，不能确认浏览器所用线路。')


def main():
    if sys.platform != 'win32':
        print('这个恢复入口只支持 Windows。')
        return 2
    print('Windows 11  ·  v2rayN 恢复    请在本机使用，先展开 v2rayN 主窗口。')
    print('重启服务会短暂中断连接，并可能触发客户端自己的联网测速。请先暂停敏感业务。')
    print('工具不关防火墙、不卸载网卡、不替换配置。')
    while True:
        print('\n1  重启一次服务并复查     2  启用两小时自动恢复')
        print('3  清除全机 DNS 缓存     4  只查看本机状态')
        print('5  联网测试 example.com（系统解析和连接可能直连，站点可见来源 IP）    Q  退出')
        choice = input('输入选项后按回车  ').strip().lower()
        if choice in ('q',''):
            return 0
        if choice == '3':
            if input('此操作会清除所有账户共用的系统解析缓存，不更换 DNS 服务器。输入 Y 继续  ').strip().lower() == 'y':
                print('DNS 缓存已清除，请刷新网页。' if _powershell(_FLUSH)=='cleared' else '未确认清除成功，请检查权限。')
        elif choice == '5':
            probe()
        elif choice in ('1','2','4'):
            data = read_fast()
            print(STATUS[classify(data)])
            pid = single_client(data)
            if choice == '4':
                print(watch.Redactor().format('fast',data))
            elif not pid:
                print('请确认 v2rayN 已运行，再试一次。')
            else:
                with recovery_lock(pid) as available:
                    if not available:
                        print('已有恢复窗口在处理此客户端，或无法取得独占权限。本次不重启。')
                    elif choice == '1':
                        verify_request(pid,False)
                    else:
                        print('仅当原先正常的内核、网卡或路由持续异常 20 秒，且 Tun 仍开，才请求重启。')
                        print('每次故障最多一次，两次至少相隔 5 分钟，本次监控最多两次。')
                        if input('输入 Y 开始监控  ').strip().lower() == 'y':
                            supervise(pid)


if __name__ == '__main__':
    sys.stdout.reconfigure(errors='replace')
    try:
        sys.exit(main())
    except (EOFError,KeyboardInterrupt):
        print('\n已退出，不再监控。')

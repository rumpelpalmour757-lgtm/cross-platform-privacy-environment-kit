"""Opt-in Windows recovery. No account, network policy or configuration edits."""
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from itertools import chain
from pathlib import Path
from queue import Empty, Queue
import re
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
    $instance = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId=' + $expected) -OperationTimeoutSec 3
    $who = Invoke-CimMethod -InputObject $instance -MethodName GetOwnerSid
    if ($who.ReturnValue -ne 0 -or $who.Sid -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { return 'owner' }
    $shown = $false
    if ($app.MainWindowHandle -eq [IntPtr]::Zero) {
        # It sits in the tray. Starting the client a second time shows the window by setting this
        # event, named after the MD5 of its own path. Set the event, start nothing.
        $hash = [Security.Cryptography.MD5]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes([string]$instance.ExecutablePath))
        $key = -join ($hash | ForEach-Object { $_.ToString('x2') })
        try { $signal = [Threading.EventWaitHandle]::OpenExisting($key); [void]$signal.Set(); $signal.Dispose() } catch { return 'hidden' }
        for ($n = 0; $n -lt 24 -and $app.MainWindowHandle -eq [IntPtr]::Zero; $n++) { Start-Sleep -Milliseconds 250; $app.Refresh() }
        if ($app.MainWindowHandle -eq [IntPtr]::Zero) { return 'hidden' }
        $shown = $true
        Start-Sleep -Milliseconds 500
    }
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
    function Wait-Exact([string]$key) {
        # A window that was just drawn or just shown again lists its controls a moment later. One
        # early look would read as an unknown version, or as a tunnel that the user switched off.
        for ($n = 0; $n -lt 10; $n++) {
            if ($n) { Start-Sleep -Milliseconds 300 }
            $item = Find-Exact $key
            if ($null -ne $item) { return $item }
        }
        return $null
    }
    $menu = Wait-Exact 'menuReload'
    if ($null -eq $menu -or $menu.Current.ControlType -ne [Windows.Automation.ControlType]::MenuItem) { return 'unsupported' }
    $invoke = $menu.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern)
    if ($automatic) {
        $toggle = Wait-Exact 'togEnableTun'
        if ($null -eq $toggle) { return 'toggle' }
        $pattern = $toggle.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern)
        if ($pattern.Current.ToggleState -ne [Windows.Automation.ToggleState]::On) { return 'toggle' }
    }
    if ($app.HasExited -or $menu.Current.ProcessId -ne $expected) { return 'changed' }
    $invoke.Invoke()
    if ($shown) {
        # Minimise, never close: closing could end some versions.
        try { $window.GetCurrentPattern([Windows.Automation.WindowPattern]::Pattern).SetWindowVisualState('Minimized') } catch {}
    }
    return 'requested'
}
try { [Console]::Out.WriteLine([string](Request-Reload)) } catch { [Console]::Out.WriteLine('unavailable') }
"""
_FLUSH = r"""
$ErrorActionPreference = 'Stop'
try { Clear-DnsClientCache -ErrorAction Stop; [Console]::Out.WriteLine('cleared') }
catch { [Console]::Out.WriteLine('unavailable') }
"""
_GUARD = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    $on = @(Get-NetFirewallRule -PolicyStore ActiveStore | Where-Object {
        $_.Group -in @('CPPEK-LanDnsGuard-v1','CPPEK-KillSwitch-v1') -and [string]$_.Enabled -eq 'True' -and [string]$_.Action -eq 'Block' })
    $dns = @($on | Where-Object { $_.Group -eq 'CPPEK-LanDnsGuard-v1' }).Count
    [Console]::Out.WriteLine(('guard {0} {1}' -f $dns, ($on.Count - $dns)))
} catch { [Console]::Out.WriteLine('unavailable') }
"""
# Works without the kit folder and in any elevated PowerShell, whatever the execution policy.
UNLOCK = "Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Group -like 'CPPEK-*' | Disable-NetFirewallRule"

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
                           cwd=Path(root) / 'System32', timeout=25,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        result = p.stdout.decode('ascii').strip()
        if result in {'cleared','requested','changed','hidden','toggle','owner','unsupported'} \
                or re.fullmatch(r'guard [0-9]{1,5} [0-9]{1,5}', result):
            return result
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return 'unavailable'


def request_reload(pid, automatic):
    if type(pid) is not int or not 0 < pid < 2**31 or type(automatic) is not bool:
        return 'unavailable'
    flag = '$true' if automatic else '$false'
    return _powershell(f'$expected={pid}\n$automatic={flag}\n' + _RELOAD)


def guard_notice(result=None):
    """Say whether this kit's own firewall rules are what blocks the network."""
    result = _powershell(_GUARD) if result is None else result
    if not result.startswith('guard '):
        return '没读到环境包的断网规则，无法判断是不是它在拦。'
    dns, kill = map(int, result.split()[1:])
    if not dns and not kill:
        return '环境包的断网规则没有在起作用。现在打不开网页，不是它拦的。'
    lines = []
    if kill:
        lines.append(f'环境包的断网开关正开着（{kill} 条规则）。代理一断，或者换了节点地址，全机都会断网。这是保护在拦，不是网络坏了。')
    if dns:
        lines.append(f'环境包的局域网 DNS 防护正开着（{dns} 条规则）。代理没连上，或者节点要靠路由器解析域名时，网页会全部打不开。')
        if not kill:
            lines.append('它只防 DNS，不是断线保护。代理断了，程序仍会直接走本机网络。')
    lines += ['要临时解除：右键点开始菜单，打开「终端管理员」，粘贴下面这一行再按回车。',
              '  ' + UNLOCK,
              '解除后，代理没开时流量会直接走本机网络，网站能看到真实 IP。敏感的程序请先关掉。']
    return '\n'.join(lines)


def single_client(data):
    if not isinstance(data,dict):
        return None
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


_DEFAULTS = {'v4', 'v6'}
_OTHER_CLIENTS = {'clash', 'clash-verge', 'verge-mihomo', 'tailscaled'}


def _families(routes):
    families = set()
    if 'v4' in routes or {'lo4','hi4'} <= routes:
        families.add('ipv4')
    if routes & {'v6','g6'} or {'lo6','hi6'} <= routes:
        families.add('ipv6')
    return families


def routed_families(data):
    ids = [n['id'] for n in data.get('cards') or () if n['state']=='Up'
           and n['kind']=='tun' and n.get('target') is True]
    if len(ids) != 1:
        return set()
    return _families({r['route'] for r in data.get('routes') or () if r['id']==ids[0]})


def core_profile(data):
    """Compare the kinds and counts of cores, not short-lived process IDs."""
    # Old snapshots contain only session-wide IDs. Never substitute other
    # session processes for an explicit failed ownership check.
    ids = data.get('ownedCores', data['sessionCores'])
    names = {app.get('id'): app['name'] for app in data['apps']}
    return tuple(sorted(names.get(pid, '?') for pid in ids))


def _valid_id(value):
    return type(value) is int and value > 0


# Windows 可能把这个状态写成 LowerLayerDown 或 Lower Layer Down，两种都认。
_TUN_DOWN = {'Disabled', 'Disconnected', 'Down', 'Not Present', 'LowerLayerDown', 'Lower Layer Down'}


def _paths(rows):
    """Unreadable tables pause timing. Contradictory routes invalidate the baseline."""
    if not isinstance(rows, list):
        return 'unknown', None
    paths = {}
    for row in rows:
        if (not isinstance(row, dict) or not _valid_id(row.get('id'))
                or not isinstance(row.get('route'), str)):
            return 'unknown', None
        if row['id'] > 0xffffffff or row['route'] not in watch.ROUTES:
            return 'multiple', None
        paths.setdefault(row['id'], set()).add(row['route'])
    return None, paths


def _valid_apps(apps):
    # Older snapshots contain names only.
    return isinstance(apps, list) and all(
        isinstance(app, dict) and isinstance(app.get('name'), str)
        and ('id' not in app or _valid_id(app['id'])) for app in apps)


def _owner_error(data):
    """Cross-check two views of the same session, including duplicate core names."""
    session, owned = data['sessionCores'], data.get('ownedCores', data['sessionCores'])
    if not isinstance(owned, list) or not all(map(_valid_id, session + owned)) or not set(owned) <= set(session):
        return 'ownerUnknown'
    apps = data['apps']
    if 'ownedCores' in data and any('id' in app for app in apps):
        gui = [p.get('id') for p in apps if p['name'] == 'v2rayn']
        cores = [p.get('id') for p in apps if p['name'] != 'v2rayn']
        if gui != data['sessionApps'] or Counter(cores) != Counter(session):
            return 'ownerUnknown'
    if session and not owned:
        return 'multiple'
    return None


def _cards(cards, routed=()):
    """Adapters by index. Windows sometimes lists two unrelated adapters under one index. That says
    nothing about the tunnel, unless one of the two is a tunnel or a route uses this index."""
    if not isinstance(cards, list):
        return 'unknown', None
    by_id, shared = {}, set()
    for card in cards:
        if (not isinstance(card, dict) or not _valid_id(card.get('id'))
                or not isinstance(card.get('kind'), str) or not isinstance(card.get('state'), str)):
            return 'unknown', None
        if card['id'] in by_id:
            shared.add(card['id'])
        by_id.setdefault(card['id'], card)
    if max(by_id, default=0) > 0xffffffff or any(
            c['id'] in shared and (c['kind'] == 'tun' or c['id'] in routed) for c in cards):
        # Which adapter is the tunnel cannot be told. Two of them, or a foreign one, still can.
        tunnels = {i: c for i, c in by_id.items() if c['kind'] == 'tun' and c['state'] == 'Up' and i not in shared}
        rivals = len(tunnels) > 1 or any(c.get('target') is not True for c in tunnels.values())
        return ('multiple' if rivals else 'cards'), None
    return None, by_id


def _link(cards, paths, last_tun_id):
    """Identify a unique active tunnel without learning from a skewed adapter table."""
    error, by_id = _cards(cards, paths or ())
    if error:
        return error, None
    active = {i: n for i, n in by_id.items() if n['state'] == 'Up'}
    tunnels = [i for i, n in active.items() if n['kind'] == 'tun']
    if len(tunnels) > 1 or any(active[i].get('target') is not True for i in tunnels):
        return 'multiple', None
    if paths is None:
        return 'unknown', None
    # A positively identified external Hyper-V switch may own the host default.
    uplinks = {i for i, n in active.items() if n['kind'] == 'physical'
               or (n['kind'] == 'other' and n.get('virtualUplink') is True)}
    if not any(paths.get(i, set()) & _DEFAULTS for i in uplinks):
        return 'uplink', None
    for i, card in active.items():
        if card['kind'] == 'other' and paths.get(i, set()) - (_DEFAULTS if i in uplinks else set()):
            return 'multiple', None
    unmatched = paths.keys() - active.keys()
    # A vanished target may leave routes behind, but a reused ID cannot be trusted.
    if not tunnels and last_tun_id is not None:
        if last_tun_id not in by_id or by_id[last_tun_id].get('target') is True:
            unmatched.discard(last_tun_id)
    if unmatched and (tunnels or last_tun_id is not None):
        return 'routeOwner', None
    return None, tunnels[0] if tunnels else None


def _inspect(data, last_tun_id=None, expected_pid=None):
    """Return state and, only for a complete reading, its immutable baseline."""
    # A missing inventory interrupts timing. An empty worker sentinel stops the session.
    if not isinstance(data, dict):
        return 'client', None
    if data.get('samplingGap'):
        return 'unknown', None
    pid = single_client(data)
    client_unknown = data.get('sessionApps', ()) is None
    if not client_unknown and (not pid or (expected_pid is not None and pid != expected_pid)):
        return 'client', None
    # The inventories come from independent Windows queries. A failed read in
    # one must not hide a confirmed conflict in another and leave recovery armed.
    route_error, paths = _paths(data.get('routes'))
    link_error, index = _link(data.get('cards'), paths, last_tun_id)
    apps = data.get('apps')
    valid_apps = _valid_apps(apps)
    if valid_apps and any(p['name'] in _OTHER_CLIENTS for p in apps):
        return 'multiple', None
    if client_unknown or not valid_apps or not isinstance(data.get('sessionCores'), list):
        owner_error = 'unknown'
    else:
        owner_error = _owner_error(data)
    if 'multiple' in (route_error, link_error, owner_error):
        return 'multiple', None
    if owner_error == 'unknown':
        return 'unknown', None
    error = route_error or link_error or owner_error
    if error:
        return error, None
    if not data['sessionCores']:
        return 'core', None
    if index is None:
        if any(n['kind'] == 'tun' and n.get('target') is True and n['state'] not in _TUN_DOWN
               for n in data['cards']):
            return 'unknown', None
        return 'tunnel', None
    families = _families(paths.get(index, set()))
    if not families:
        return 'route', None
    if data.get('proxy') == 'missing':
        return 'proxy', None
    return 'ready', (frozenset(families), core_profile(data), index)


def classify(data, *, last_tun_id=None):
    """Read only local evidence. 'ready' never means a successful internet check."""
    return _inspect(data, last_tun_id)[0]


STATUS = {
    'client':'当前桌面没有唯一的 v2rayN，请只打开要恢复的那一份。',
    'unknown':'暂时读不到完整的系统状态，本次不重启。',
    'ownerUnknown':'暂时无法核实代理进程是否属于当前客户端，本次不重启。',
    'routeOwner':'有路由指向未列出或未连接的网卡，等待 Windows 更新状态，暂不重启。',
    'multiple':'有其他代理或未能确认归属的隧道，自动恢复暂停。',
    'cards':'Windows 的网卡列表有编号重复，分不清哪张是虚拟网卡，重新读取后再判断，本次不重启。',
    'uplink':'未看到物理网卡或可识别的 Hyper-V 主机网卡的默认路由。请检查 Wi-Fi 或网线。',
    'core':'没看到常见的代理内核进程。',
    'corePartial':'原先的代理进程有一部分消失。请查看 v2rayN 日志，暂不自动重启。',
    'tunnel':'没看到已连接的目标虚拟网卡。请确认 v2rayN 的「启用 Tun」开关。',
    'route':'目标虚拟网卡已连接，没看到完整的常用隧道路由。',
    'partial':'原先可用的部分隧道路由消失，暂不自动重启。',
    'proxy':'系统代理指向本机，指定端口未见监听。请核对浏览器和 v2rayN 的代理端口。',
    'ready':'本机已看到内核、目标网卡和候选路由。网页是否可用还需复测。',
}


MAX_SAMPLE_GAP = 15
RECOVERABLE = ('core', 'tunnel', 'route')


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
    cores: tuple[str,...] = ()
    last_tun_id: int | None = None
    candidate: tuple | None = None

    def _reading(self, data, expected_pid=None):
        state, current = _inspect(data, self.last_tun_id if self.armed else None, expected_pid)
        # Disarming revokes permission to restart, not the last known good
        # profile. A partial return must not become the new normal.
        if self.families and (current or state in ('tunnel', 'route')):
            # Losing one of several cores can also remove its adapter and routes.
            # Treat that outage as partial only when a baseline core survives.
            cores = current[1] if current else core_profile(data)
            if Counter(self.cores) - Counter(cores) and (current or not set(self.cores).isdisjoint(cores)):
                return 'corePartial', current
            if current and not self.families <= current[0]:
                return 'partial', current
        return state, current

    def state(self, data):
        return self._reading(data)[0]

    def observe(self, now, data, *, confirmed=False):
        return self._step(now, data, confirmed)[0]

    def _step(self, now, data, confirmed=False, interrupted=None):
        state, current = self._reading(data, self.pid)
        if state == 'client':
            return 'stop', state, None
        # This read may predate the interruption. It cannot start the next
        # fault timer or count toward a new sequence of healthy readings.
        if interrupted and (state in RECOVERABLE or state == 'ready'):
            if state == 'ready':
                self.bad_since = None
            return 'wait', interrupted, None
        if self.last is not None and not 0 <= now-self.last <= MAX_SAMPLE_GAP:
            self.good = 0
            self.bad_since = None
        self.last = now
        return self._transition(now, state, current, confirmed), state, current

    def _transition(self, now, state, current, confirmed):
        if state == 'ready':
            if current != self.candidate:
                self.good = 0
                self.candidate = current
            self.good += 1
            if self.good >= 3:
                # Learn later additions only after three consistent readings.
                # Never silently shrink the baseline on a partial failure.
                self.families, self.cores, self.last_tun_id = current
                self.armed = True
            self.bad_since = None
            return 'wait'
        self.good = 0
        # A gap interrupts the fault timer but does not erase a previously
        # healthy baseline. The same client must pass a fresh 20 s check.
        if state in ('multiple', 'cards'):
            self.armed = False
        if state not in RECOVERABLE or not self.armed:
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

    def recheck(self, fresh, pending, deadline):
        """Reconcile the independent read with the live stream before spending a retry."""
        trigger = self.last
        interrupted = None
        for when, data in pending:
            action, state, _ = self._step(when, data)
            if action == 'stop':
                return 'stop', None
            if action != 'confirm' and interrupted is None:
                interrupted = state
        now = time.monotonic()
        if now >= deadline:
            return 'expired', None
        # New faults in the queue cannot extend the independent read's lifetime.
        if not 0 <= now-trigger <= MAX_SAMPLE_GAP:
            self.observe(now,{'samplingGap':True})
            interrupted = 'unknown'
        action, state, _ = self._step(now, fresh, confirmed=interrupted is None, interrupted=interrupted)
        return action, state


class _FastStream:
    """Keep producer times and every interruption, even if the consumer stalls."""

    def __init__(self):
        self.queue = Queue()
        self.stop = Event()
        self.worker = Thread(target=watch.start_worker,args=(watch.FAST,'fast',self,self.stop,4))

    def put(self, item):
        self.queue.put((*item, time.monotonic()))

    def __call__(self, block=True):
        try:
            _, data, *timestamp = self.queue.get(timeout=25) if block else self.queue.get_nowait()
        except Empty:
            if not block:
                return None
            self.received_at = time.monotonic()
            return {'samplingGap': True} if self.worker.is_alive() else {}
        self.received_at = timestamp[0] if timestamp else time.monotonic()
        return data or {}

    def pending(self):
        while (data := self(block=False)) is not None:
            yield self.received_at, data


@contextmanager
def fast_samples():
    stream = _FastStream()
    stream.worker.start()
    try:
        yield stream
    finally:
        stream.stop.set()
        stream.worker.join(timeout=3)


def read_fast():
    with fast_samples() as read:
        return read()


# These results are returned before anything is clicked. Only 'unavailable' leaves that open.
NOT_SENT = {
    'hidden': 'v2rayN 主窗口没有打开，没有发出重启请求。请点托盘图标展开主窗口，再试一次。',
    'owner': '这份 v2rayN 由另一个 Windows 账户运行，没有发出重启请求。请在那个账户里操作。',
    'unsupported': '没能操作 v2rayN 里的「重启服务」，没有发出请求。v2rayN 以管理员身份运行时可能这样。',
}


def verify_request(pid, automatic):
    """Return whether to keep monitoring. A sent request is not proof of recovery."""
    result = request_reload(pid, automatic)
    if result != 'requested':
        if result == 'toggle':
            print('未能确认 Tun 开关仍开启，已停止自动恢复。')
        elif result == 'changed':
            print('客户端已变化，已停止。')
        elif result in NOT_SENT:
            print(NOT_SENT[result])
            print('也可以在 v2rayN 里手动点一次「重启服务」。')
        else:
            print('无法确认重启请求是否送达。请打开 v2rayN 主窗口，查看日志。')
            print('若尚未重启，请在 v2rayN 里手动点一次「重启服务」。')
        return False
    print('已请求 v2rayN 重启服务，等待 15 秒再检查。')
    time.sleep(15)
    after = read_fast()
    state = classify(after)
    if automatic and state == 'unknown' and single_client(after) in (None,pid):
        print('复查读数暂时中断，尚未确认恢复。将继续观察，不重复请求。')
        return True
    if single_client(after) != pid:
        print('客户端已变化或无法核实，请手动检查。')
        return False
    print(STATUS[state])
    if state != 'ready':
        print('尚未确认本机恢复。请查看 v2rayN 日志。')
    return True


def _show_status(policy, data, previous, *, reading=None):
    # Replay tools supply a raw sample. The live loop already classified it
    # before updating the baseline, so reuse that exact decision.
    state, current = policy._reading(data, policy.pid) if reading is None else reading
    missing = policy.families - current[0] if state == 'partial' else frozenset()
    status = (state,policy.armed,missing)
    if status == previous:
        return status
    if missing:
        family = 'IPv4' if 'ipv4' in missing else 'IPv6'
        print(f'原先可用的 {family} 隧道路由消失，暂不自动重启。请检查 v2rayN 的日志。')
    elif state in ('unknown','ownerUnknown','routeOwner','corePartial','multiple','cards','uplink','proxy'):
        print(STATUS[state],'继续观察。')
    else:
        print(STATUS[state],'自动恢复已就绪。' if policy.armed else '等待稳定状态。')
    return status


def supervise(pid):
    policy = RecoveryPolicy(pid)
    print('请保留窗口。先观察三次正常状态，再监控异常。按 Ctrl+C 退出。')
    previous = None
    deadline = time.monotonic()+7200
    with fast_samples() as read:
        pending = getattr(read,'pending',lambda: ())
        while time.monotonic() < deadline:
            data = read()
            now = time.monotonic()
            if now >= deadline:
                break
            # Replay the full backlog in order, but only the most recent
            # observation can start an independent confirmation.
            first = (getattr(read,'received_at',now),data)
            action = 'wait'
            for when, data in chain((first,),pending()):
                # The producer keeps running through reload and verification.
                # Only a client change or stream termination still applies.
                if policy.last_attempt is not None and when <= policy.last_attempt:
                    if policy._reading(data, pid)[0] != 'client':
                        continue
                action, state, current = policy._step(when, data)
                if action == 'stop':
                    print('客户端变化、读数丢失或达到重试上限，自动恢复已停止。')
                    return
                previous = _show_status(policy, data, previous, reading=(state, current))
            if action == 'confirm':
                now = time.monotonic()
                if now >= deadline:
                    break
                if not 0 <= now-policy.last <= MAX_SAMPLE_GAP:
                    policy.observe(now,{'samplingGap':True})
                    continue
                action, state = policy.recheck(read_fast(),pending(),deadline)
                if action == 'expired':
                    break
                if action == 'stop':
                    print('目标客户端已变化，结束自动恢复。')
                    return
                if action != 'request':
                    print('复核未确认持续异常，取消本次重启。', STATUS[state])
                    previous = None
                    continue
                if not verify_request(pid,True):
                    return
                # Delivery can itself take seconds. Start the full cooldown
                # and accept new baseline samples only after the postcheck.
                policy.last_attempt = time.monotonic()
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
    print(guard_notice())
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
                print(guard_notice())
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
                        print('监控期间请保持 v2rayN 主窗口打开。关到托盘后，工具就没法替你重启服务。')
                        if input('输入 Y 开始监控  ').strip().lower() == 'y':
                            supervise(pid)


if __name__ == '__main__':
    sys.stdout.reconfigure(errors='replace')
    try:
        sys.exit(main())
    except (EOFError,KeyboardInterrupt):
        print('\n已退出，不再监控。')

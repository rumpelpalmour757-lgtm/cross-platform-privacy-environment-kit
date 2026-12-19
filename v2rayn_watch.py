"""CPPEK / v2rayN. Local, read-only Windows 11 diagnostics. Python 3.10+, stdlib only."""
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import threading
import time

import config_snapshot

# The worker outputs only fixed categories, counts and temporary numeric keys.
# It never reads v2rayN data files or sends requests to any address.
COMMON = r"""
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false) } catch {}
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
function Emit($obj) {
    $text = ConvertTo-Json -InputObject $obj -Depth 5 -Compress
    [Console]::Out.WriteLine($text)
    [Console]::Out.Flush()
}
"""
FAST = COMMON + r"""
$cores = @('sing-box','sing_box','singbox','xray','v2ray','mihomo','verge-mihomo','clash','hysteria','hysteria2','tuic-client','naive','naiveproxy','juicity')
$known = $cores + @('v2rayN','clash-verge','tailscaled')
$targetPattern = '(?i)(?:^|[\s_.-])(?:sing[-_]?box|xray|v2rayn)[0-9]*(?:$|[\s_.-])'
$pattern = '(?i)^meta(?:[-_]tun)?[0-9]*$|(?:^|[\s_.-])(?:u?tun|wintun|tap|ppp|wg|ipsec|wireguard|tailscale|sing[-_]?box|mihomo|clash|xray|v2rayn)[0-9]*(?:$|[\s_.-])'
$prefix = @{'0.0.0.0/0'='v4';'0.0.0.0/1'='lo4';'128.0.0.0/1'='hi4';'::/0'='v6';'::/1'='lo6';'8000::/1'='hi6';'2000::/3'='g6'}
function ProxyState {
    $cfg = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    if ($cfg.ProxyEnable -ne 1) {
        if ($cfg.AutoConfigURL) { return 'pac' }
        return 'off'
    }
    $psv = ([string]$cfg.ProxyServer).Trim()
    if (-not ($psv -match '^(?:(?:http|socks[45]?)://)?(127\.0\.0\.1|localhost|\[::1\]):([0-9]{1,5})/?$')) { return 'other' }
    $hostpart = $Matches[1]
    $port = [int]$Matches[2]
    if ($port -lt 1 -or $port -gt 65535) { return 'other' }
    $ip = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    foreach ($ep in $ip.GetActiveTcpListeners()) {
        if ($ep.Port -ne $port) { continue }
        $addr = $ep.Address.ToString()
        if ($hostpart -ne '[::1]' -and $addr -in @('127.0.0.1','0.0.0.0')) { return 'listening' }
        if ($hostpart -ne '127.0.0.1' -and $addr -in @('::1','::')) { return 'listening' }
        if ($addr -eq '::') { return 'uncertain' }
    }
    return 'missing'
}
while ([Console]::In.ReadLine() -eq 'tick') {
    $d = @{apps=$null;sessionApps=$null;sessionCores=$null;cards=$null;routes=$null;proxy='unknown'}
    try {
        $session = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
        $visible = @(foreach ($p in (Get-Process)) {
            if ($p.ProcessName -notin $known) { continue }
            if ($null -eq $p.SessionId) { throw 'Unknown session' }
            if ($p.SessionId -eq $session) {
                @{name=$p.ProcessName.ToLowerInvariant();id=[int]$p.Id}
            }
        })
        $d.apps = $visible
        $d.sessionApps = @(foreach ($p in $visible) { if ($p.name -eq 'v2rayn') { $p.id } })
        $d.sessionCores = @(foreach ($p in $visible) { if ($p.name -in $cores) { $p.id } })
    } catch {
        $d.apps=$null
        $d.sessionApps=$null
        $d.sessionCores=$null
    }
    try {
        $d.cards = @(foreach ($n in (Get-NetAdapter -IncludeHidden)) {
            $type = 'other'
            if ($n.HardwareInterface -eq $true) { $type='physical' }
            elseif ($n.Name -match $pattern -or $n.InterfaceDescription -match $pattern) { $type='tun' }
            $idx = [int]$n.ifIndex
            if ($idx -gt 0 -and ($type -ne 'other' -or $n.Status -eq 'Up')) {
                $target = $type -eq 'tun' -and $n.HardwareInterface -eq $false -and
                    ($n.Name -match $targetPattern -or $n.InterfaceDescription -match $targetPattern)
                @{id=$idx;kind=$type;state=[string]$n.Status;target=[bool]$target}
            }
        })
    } catch { $d.cards=$null }
    try {
        $d.routes = @(foreach ($r in (Get-NetRoute -PolicyStore ActiveStore)) {
            $k = $prefix[[string]$r.DestinationPrefix]
            if ($k -and [string]$r.State -ne 'Dead') { @{id=[int]$r.InterfaceIndex;route=$k} }
        })
    } catch { $d.routes=$null }
    try { $d.proxy = ProxyState } catch { $d.proxy='unknown' }
    Emit $d
}
"""
SLOW = COMMON + r"""
while ([Console]::In.ReadLine() -eq 'tick') {
    $out = @{dns=$null;kill=$null;events=$null}
    try {
        $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore)
        if ($rules.Count -gt 0) {
            $blocks = $rules.Where({ $_.Group -in @('CPPEK-LanDnsGuard-v1','CPPEK-KillSwitch-v1') -and [string]$_.Enabled -eq 'True' -and [string]$_.Direction -eq 'Outbound' -and [string]$_.Action -eq 'Block' })
            $out.dns = @($blocks | Where-Object { $_.Group -eq 'CPPEK-LanDnsGuard-v1' }).Count
            $out.kill = @($blocks | Where-Object { $_.Group -eq 'CPPEK-KillSwitch-v1' }).Count
        }
    } catch {}
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-DNS-Client';Id=1014;StartTime=(Get-Date).AddMinutes(-2)} -MaxEvents 100)
        $out.events = $ev.Count
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $out.events=0 }
    }
    Emit $out
}
"""

APPS = set("v2rayn sing-box sing_box singbox xray v2ray mihomo verge-mihomo clash clash-verge tailscaled hysteria hysteria2 tuic-client naive naiveproxy juicity".split())
KINDS = {'physical':'物理','tun':'隧道候选','other':'其他'}
STATES = {'Up':'已连','Disabled':'禁用','Disconnected':'断开','Down':'断开','Not Present':'不在场','Dormant':'休眠','LowerLayerDown':'下层断开'}
ROUTES = {'v4':'IPv4默认','lo4':'IPv4前半','hi4':'IPv4后半','v6':'IPv6默认','lo6':'IPv6前半','hi6':'IPv6后半','g6':'IPv6公网段'}
PROXY = {'off':'未开手动代理','pac':'自动配置脚本','other':'其他或分协议配置','listening':'本机端口有监听','missing':'本机端口未见监听','uncertain':'双栈待核实'}
UNKNOWN = '未读到'

class Redactor:
    def __init__(self):
        self.apps = {}
        self.nics = {}

    @staticmethod
    def label(book, key):
        if type(key) is not int or not 0 < key <= 4294967295:
            return '?'
        return str(book.setdefault(key, len(book)+1))

    def format(self, kind, data):
        if not isinstance(data,dict):
            data = {}
        def count(k):
            n = data.get(k)
            return str(n) if type(n) is int and 0 <= n <= 99999 else UNKNOWN
        if kind == 'slow':
            return (f"CPPEK 启用的出站阻止规则数  局域网 DNS {count('dns')}  严格断网 {count('kill')}"
                    f"  |  近两分钟 DNS 事件 1014（最多 100） {count('events')}")
        def render(k, f):
            rows = data.get(k)
            if not isinstance(rows, list):
                return UNKNOWN
            return '、'.join(sorted(set(f(r) for r in rows if isinstance(r,dict)))) or '未见'
        def nic(r):
            return '#' + self.label(self.nics, r.get('id'))
        def app(r):
            name = r.get('name')
            return (name if name in APPS else '其他') + '#' + self.label(self.apps, r.get('id'))
        return '  |  '.join((
            '进程 ' + render('apps', app),
            '网卡 ' + render('cards', lambda r: KINDS.get(r.get('kind'),'?') + nic(r) + ' ' + STATES.get(r.get('state'),'?')),
            '路由 ' + render('routes', lambda r: nic(r) + ' ' + ROUTES.get(r.get('route'),'?')),
            '系统代理 ' + PROXY.get(data.get('proxy'),UNKNOWN)
        ))

def start_worker(code, name, outbox, stopped, interval):
    root = config_snapshot._trusted_windows_system_root() or ''
    if not re.fullmatch(r'[a-zA-Z]:\\[^:]+',root):
        outbox.put((name,None))
        return
    system = Path(root) / 'System32'
    exe = config_snapshot.windows_powershell(root)
    child = None
    try:
        child = subprocess.Popen([str(exe),'-NoLogo','-NoProfile','-NonInteractive','-Command',code],
            cwd=system,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        lines = queue.Queue()
        def reader():
            try:
                while True:
                    raw = child.stdout.readline(65536)
                    if not raw:
                        break
                    lines.put(raw)
            except OSError:
                pass
            finally:
                child.stdout.close()
                lines.put(b'')
        threading.Thread(target=reader, daemon=True).start()
        while not stopped.is_set():
            t = time.monotonic()
            child.stdin.write(b'tick\r\n')
            child.stdin.flush()
            deadline = t + (20 if name == 'fast' else 35)
            line = b''
            while not stopped.is_set() and time.monotonic() < deadline:
                try:
                    line = lines.get(timeout=.25)
                    break
                except queue.Empty:
                    continue
            if not line:
                break
            record = json.loads(line)
            if not isinstance(record, dict):
                break
            outbox.put((name, record))
            stopped.wait(max(0.15,interval-(time.monotonic()-t)))
    except (OSError,ValueError):
        pass
    finally:
        if child:
            try:
                child.stdin.close()
                child.wait(timeout=1)
            except (OSError,subprocess.TimeoutExpired):
                try:
                    child.terminate()
                    child.wait(timeout=1)
                except (OSError,subprocess.TimeoutExpired):
                    pass
        if not stopped.is_set():
            outbox.put((name,None))

def capture(out, inbox, mark, stop, duration=7200):
    fmt = Redactor()
    begin = time.monotonic()
    until = begin + duration
    previous, last, seen = {}, {}, {}
    marked = False
    def log(msg):
        line = f"+{time.monotonic()-begin:07.1f}秒  {msg}"
        print(line, file=out, flush=True)
        print(line, flush=True)
    log('Windows 11 · v2rayN 掉线记录，时间从启动算起。# 为本次临时代号。')
    log('只记录变化和每分钟摘要。网卡和路由仅表示系统状态，不能证明网页可用。')
    try:
        while time.monotonic() < until:
            now = time.monotonic()
            if not marked and mark.is_set():
                marked = True
                until = min(until, now+20)
                log('用户标记网页加载异常，再记录 20 秒后结束。')
                previous.clear()
            for k,limit,title in [('fast',6,'网卡与进程'),('slow',28,'规则与事件')]:
                if now - seen.get(k,begin) > limit and previous.get(k) != 'gap':
                    log(title+'采样间隔过长，这段时间无法判断。')
                    previous[k] = 'gap'
            try:
                k,value = inbox.get(timeout=.25)
            except queue.Empty:
                continue
            seen[k] = time.monotonic()
            if value is None:
                log(('网卡与进程' if k == 'fast' else '规则与事件')+'读取中断。')
                if k == 'fast':
                    break
                continue
            msg = fmt.format(k,value)
            if msg != previous.get(k) or seen[k] - last.get(k,0) >= 60:
                log(msg)
                previous[k] = msg
                last[k] = seen[k]
    except KeyboardInterrupt:
        log('手动停止。')
    finally:
        stop.set()
        log('记录结束。')

def main():
    if os.name != 'nt':
        print('此工具供 Windows 11 使用。')
        return
    import secrets
    out = Path(__file__).resolve().with_name('TUN-report-'+secrets.token_hex(3)+'.txt')
    inbox,stop,mark = queue.Queue(), threading.Event(),threading.Event()
    print('请保留窗口，正常用电脑。网页卡住时回到这里按一次回车。')
    print('20 秒后自动结束。最长记录 2 小时，按 Ctrl+C 可提前结束。')
    print('结果保存在解压目录的 '+out.name)
    with out.open('x', encoding='utf-8-sig') as f:
        for code,k,period in [(FAST,'fast',1),(SLOW,'slow',12)]:
            threading.Thread(target=start_worker,args=(code,k,inbox,stop,period),daemon=False).start()
        # On Windows the console is polled without a blocking input thread.
        def keyboard():
            import msvcrt
            while not stop.wait(.12):
                if msvcrt.kbhit() and msvcrt.getwch() == '\r':
                    mark.set()
                    return
        threading.Thread(target=keyboard,daemon=True).start()
        try:
            capture(f,inbox,mark,stop)
        finally:
            stop.set()
    print('请只分享 '+out.name+'，不要发送订阅、节点或原始日志。')

if __name__ == '__main__':
    import sys
    if hasattr(sys.stdout,'reconfigure'):
        sys.stdout.reconfigure(errors='replace')
    try:
        main()
    except OSError:
        print('请解压到本机可写目录，再重新启动。')

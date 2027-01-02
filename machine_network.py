"""Windows desktop setup. Only an explicit workbench wizard may apply a plan."""
from __future__ import annotations

import ctypes
import http.client
import os
import queue
import ssl
import sys
import threading
import time

import haven_guard
import machine_inventory
import machine_runtime as runtime
import workbench_deploy
import machine_setup
import machine_tunnel as tunnel

TITLE = 'Claude Haven · 整机环境'
INSTALL = '--network-install'
UNDO = '--network-undo'
RECOVERY = ('--recovery-on', '--recovery-watch', '--recovery-off',
            '--protect-normal', '--protect-strict', '--protect-gate', '--protect-off')


def launch(command):
    if sys.platform != 'win32' or command not in (INSTALL, UNDO, '--guard-install', '--guard-remove', *RECOVERY):
        return False
    python, exe = workbench_deploy.runtime_paths()
    api = ctypes.WinDLL('shell32').ShellExecuteW
    api.restype = ctypes.c_void_p
    arguments = workbench_deploy.arguments(exe, command)
    if workbench_deploy._frozen() and command == '--guard-install':
        # The packaged helper also offers to create the dedicated account first.
        python, arguments = exe.with_name('专用保护.exe'), None
    return (api(None, 'runas', str(python), arguments, str(exe.parent), 1) or 0) > 32


def uninstall():
    """Open the packaged uninstaller. It asks again before removing anything."""
    if sys.platform != 'win32' or not workbench_deploy._frozen():
        return False
    exe = workbench_deploy.runtime_paths()[1]
    api = ctypes.WinDLL('shell32').ShellExecuteW
    api.restype = ctypes.c_void_p
    return (api(None, 'runas', str(exe.with_name('卸载.exe')), None, None, 1) or 0) > 32


def describe(data):
    if not data['known']:
        return '未能完整读取网卡、任务或防火墙。请用管理员向导复核，暂不更改网络。'
    details = [
        '代理    ' + ('v2rayN 正在运行' if data['v2rayn'] else
                      '检测到代理内核' if data['core'] else '未发现受支持的运行中客户端')
        + ('，已识别本机端口' if data['port'] else '，尚未确认本机端口'),
        f"隧道    {data['tun_count']} 个活动接口，"
        + ('有 IPv4 路由' if data['routed'] else '未确认 IPv4 路由')
        + ('，有 IPv6 路由' if data['ipv6_routed'] else '，未确认 IPv6 路由'),
        '时区    ' + ('台北，自动时区已关' if data['zone'] else '未确认固定台北'),
        '保护    ' + ('发现专用账户任务' if data['guard'] else '未发现专用账户任务')
        + ('，检测到既有 DNS 阻断规则' if data['dns_guard'] else '，未确认旧版 DNS 规则'),
    ]
    if data['pressure']:
        details.append('资源    物理或提交内存余量低于一成，单次读数无法判断泄漏。')
    if data['legacy'] or data['cage']:
        details.append('已有旧守护或独立隔离环境。请保留现有设置，避免并行接管。')
    elif data['conflict']:
        details.append('归属、网络条件或现有保护有冲突，不能再配置一套隧道。')
    elif data['tun_count']:
        details.append('保留现有隧道及分流。显示连接不能证明出口正常。')
    return '\n'.join(details)


def profile_status():
    head = '当前权限下未见整机配置记录。如已有设置，请在管理员向导中核对。'
    try:
        if os.path.lexists(runtime.home()):
            status = runtime.ps(r"""
$t = Get-ScheduledTask -TaskPath '\' | Where-Object { $_.TaskName -eq 'ClaudeHavenNetwork' }
if ($t.State -eq 'Running') { Write-Output 'active' }
elseif ($t) { Write-Output 'idle' }
""")
            if status == b'active':
                try:
                    live = runtime.connected()
                except Exception:
                    live = False
                head = ('整机任务运行中，双栈抽查路由和隧道 DNS 已就位。出口需另行核对。' if live else
                        '整机任务运行中，尚未确认网络就绪。')
            elif status == b'idle':
                head = '整机任务已配置，当前未运行。可打开配置向导手动启动。'
            else:
                head = '有整机设置记录，未确认托管隧道。可在向导里查看。'
            return head
    except Exception:
        head = '整机设置状态待读取，请在管理员向导中核对。'
    return head


def _exit():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    conn = http.client.HTTPSConnection(haven_guard.PROBE_HOST, timeout=12, context=context)
    try:
        conn.request('GET', '/', headers={'Connection': 'close'})
        with conn.getresponse() as response:
            if response.status != 200:
                raise OSError
            return haven_guard._public_v4(response.read(65).decode('ascii').strip())
    finally:
        conn.close()


def _settled(read, seconds=30):
    """One unanswered request right after the start must not undo a good tunnel."""
    end = time.monotonic() + seconds
    while True:
        try:
            return read()
        except (OSError, http.client.HTTPException):
            if time.monotonic() >= end:
                raise
        time.sleep(1)


def _apply(exe, data, proxy, change_zone, step):
    profile, expected = None, None
    if proxy:
        profile = dict(proxy=proxy, core=data['core_path'], parent=data['parent_path'], port=data['port'])
        if not runtime.eligible(data, profile):
            raise ValueError
        if data['port']:
            step('正在核对本机代理出口…')
            expected = haven_guard._read_exit(data['port'])

    def verify():
        observed = _settled(_exit)
        if expected is not None and observed != expected:
            raise ValueError

    runtime.provision(exe, profile, change_zone, verify, step)


def _wait(root, label, work):
    """Keep the progress dialog responsive without calling Tk from a worker."""
    import tkinter as tk
    updates = queue.SimpleQueue()

    def run():
        try:
            result = work(lambda message: updates.put(('step', message)))
            updates.put(('done', result))
        except Exception:
            updates.put(('failed', None))

    root.deiconify()
    label.configure(text='正在处理，请稍候…')
    finished = tk.BooleanVar(root)
    result = []

    def tick():
        while not updates.empty():
            kind, value = updates.get()
            if kind == 'step':
                label.configure(text=value)
            else:
                result.append((kind, value))
                finished.set(True)
                return
        root.after(120, tick)

    threading.Thread(target=run).start()
    root.after(100, tick)
    root.wait_variable(finished)
    root.withdraw()
    kind, value = result[0]
    if kind == 'failed':
        raise RuntimeError
    return value


def _remote(parent):
    from tkinter import simpledialog as ask
    address = ask.askstring(TITLE, '没有本机代理。可使用自己的 HTTPS CONNECT 线路。\n'
                             '请输入服务商提供的公网 IPv4 地址。没有此类线路可取消，改用本机代理客户端。',
                             parent=parent)
    if not address:
        return
    name = ask.askstring(TITLE, '服务器的 TLS 证书域名（必填）', parent=parent)
    if not name:
        return
    port = ask.askinteger(TITLE, '服务器端口', initialvalue=443, minvalue=1, maxvalue=65535, parent=parent)
    if not port:
        return
    user = ask.askstring(TITLE, '代理用户名，无需认证则留空。\n线路资料将由 Windows 在本机加密保存。',
                         show='*', parent=parent)
    if user is None:
        return
    password = ask.askstring(TITLE, '代理密码', show='*', parent=parent) if user else ''
    if password is None:
        return
    proxy = tunnel.upstream(address.strip(), port, name.strip(), user, password)
    if not proxy.get('tls'):
        raise ValueError
    return proxy


def _wizard(root, exe, command):
    from tkinter import messagebox as box, simpledialog, ttk

    label = ttk.Label(root, text='正在读取网络状态…', padding=26, wraplength=440)
    label.pack()
    root.protocol('WM_DELETE_WINDOW', lambda: None)

    def wait(work):
        return _wait(root, label, work)

    def confirm(prompt):
        return box.askyesno(TITLE, prompt, default='no', parent=root)

    def info(message):
        box.showinfo(TITLE, message, parent=root)

    if command == UNDO:
        if not os.path.lexists(runtime.home()):
            info('未发现本应用的整机配置，无需撤销。')
            return 0
        if not confirm('停止本应用管理的整机隧道并撤销其设置？网络可能短暂中断。'
                       '启用了专用账户保护时，请先注销该账户。'):
            return 2
        wait(lambda _: runtime.remove(exe))
        info('本应用的整机配置已撤销。已有代理、专用账户保留。')
        return 0

    if os.path.lexists(runtime.home()):
        record = runtime.receipt(exe)
        if not record['tunnel']:
            info('此前只配置过时区。若要重新配置，请先撤销本应用的设置。')
            return 2
        if runtime.task(exe, record, 'active') == b'yes':
            info('整机任务正在运行。不会重复启动，可在首页查看运行状态。')
            return 2
        if confirm('此前已配置整机隧道。现在手动启动？所有账户网络都会受影响。'
                   '请确认当前没有其他虚拟网卡、独立隔离环境或第三方守护。'):
            wait(lambda _: runtime.activate(exe, record))
            info('隧道路由和 DNS 已就位。可从高级工具核对出口。')
            return 0
        return 2

    data = wait(lambda _: machine_inventory.inspect_machine())
    if not data['known'] or data['conflict']:
        info(describe(data) + '\n\n已保留原设置。没有安装第二套网络守护。')
        return 2
    use_existing = data['tun_count'] > 0
    proxy = None
    if use_existing:
        info(describe(data) + '\n\n继续使用当前隧道。Haven 仅查看状态，不覆盖原有 DNS、分流或防火墙。')
    else:
        if not confirm(describe(data) + '\n\n要为全部账户准备整机隧道吗？下一步将确认线路和改动范围。'
                       '选否保留当前网络。'):
            return 2
        if data['core'] or data['clients']:
            if data['port'] is None:
                port = simpledialog.askinteger(TITLE, '已有本机代理。请填入 HTTP 或混合监听端口。',
                                               minvalue=1, maxvalue=65535, parent=root)
                if not port:
                    return 2
                data = wait(lambda _: machine_inventory.inspect_machine(port))
            if not data['port'] or data['conflict'] or data['tun_count']:
                info('无法唯一确认本机端口和代理内核的归属。已保留原设置。')
                return 2
            proxy = tunnel.upstream(haven_guard.LOOPBACK, data['port'])
        else:
            try:
                proxy = _remote(root)
            except ValueError:
                info('无法确认 HTTPS CONNECT 线路资料。请核对地址、端口和证书域名。')
                return 2
            if not proxy:
                return 2
    change_zone = not data['zone'] and confirm('同时把整台电脑的时区固定为台北并关闭自动时区？'
                                               '会影响所有用户的本地时间显示。选否保留当前时区。')
    if not proxy and not change_zone:
        return 2
    lines = []
    if proxy:
        lines += [
            '• 从 GitHub 下载并校验 sing-box 和国内分流规则。配置资料用 Windows 加密保存。',
            '• 新建双栈虚拟网卡，启用隧道 DNS 和运行期间的防火墙 DNS 限制。'
            '解析经代理发往 Cloudflare，通过 api.ipify.org 检查出口。',
            '• 局域网和国内规则命中时直连，其他 TCP 使用上游。外网 UDP、部分游戏和虚拟机可能受影响。',
            '• 影响所有账户。当前管理员登录后启动，内核退出后系统可能恢复直连。不会自动重启或切换线路。',
        ]
        if data['port']:
            lines.append('• 继续使用已识别的本机代理。保留现有系统代理，使用它的应用仍由原客户端分流。')
    if change_zone:
        lines.append('• 保存原时区设置，固定台北并关闭自动时区。')
    if not confirm('确认应用以下改动？\n\n' + '\n'.join(lines) + '\n\n配置失败会尝试回退。'):
        return 2
    wait(lambda step: _apply(exe, data, proxy, change_zone, step))
    info(('已确认整机隧道的抽查路由、DNS 设置及出口响应。' if proxy else '已保留原有网络。')
         + ('已固定台北时区。' if change_zone else '') + '可在首页查看或撤销整机设置。')
    return 0


def main(command):
    root = None
    try:
        if sys.platform != 'win32' or not machine_setup._admin():
            return 1
        python, exe = workbench_deploy.runtime_paths()
        runtime.identity(exe)
        if command == '--network-start':
            return runtime.worker(exe)
        if command not in (INSTALL, UNDO):
            return 1
        import tkinter as tk
        from tkinter import messagebox
        root = tk.Tk()
        root.withdraw()
        root.title(TITLE)
        return _wizard(root, exe, command)
    except Exception:
        if root is not None:
            messagebox.showerror(TITLE, '未完成设置。请核对本机权限、已有保护、线路和 GitHub 下载条件。'
                                 + ('仍有配置记录，请从首页检查或撤销，保留工作台。'
                                    if os.path.lexists(runtime.home()) else '未留下托管配置。'), parent=root)
        return 1
    finally:
        if root is not None:
            root.destroy()

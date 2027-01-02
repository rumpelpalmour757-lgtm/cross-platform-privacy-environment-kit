"""One-time setup for the installed desktop app's optional Claude guard."""
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time

import config_snapshot
import haven_guard
import haven_service as service
from haven_session import platform_filter, fixed_taipei


def _local(value):
    match = re.fullmatch(r'(?:http://)?(?:127\.0\.0\.1|localhost):([1-9][0-9]{0,4})', value, re.I)
    if match and int(match[1]) <= 65535 and int(match[1]) != haven_guard.DEFAULT_PORT:
        return int(match[1])


def windows_port(text):
    values = set()
    for field in text.strip().strip(';').split(';'):
        name, sep, value = field.strip().partition('=')
        if sep and name.lower() in ('socks', 'ftp'):
            continue
        if sep and name.lower() not in ('http', 'https'):
            return None
        values.add(_local(value if sep else name))
    return values.pop() if len(values) == 1 else None


def mac_port(text):
    fields = {}
    for key, value in re.findall(r'(?m)^[ \t]*(HTTPS?(?:Enable|Port|Proxy))[ \t]*:[ \t]*(\S+)', text):
        if key in fields:
            return None
        fields[key] = value
    values = {_local(fields.get(name + 'Proxy', '') + ':' + fields.get(name + 'Port', ''))
              for name in ('HTTP', 'HTTPS') if fields.get(name + 'Enable') == '1'}
    return values.pop() if len(values) == 1 else None


def local_port():
    """One configured loopback HTTP proxy only. Never scan, read credentials or run PAC."""
    try:
        if sys.platform == 'win32':
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r'Software\Microsoft\Windows\CurrentVersion\Internet Settings') as key:
                if winreg.QueryValueEx(key, 'ProxyEnable') == (1, winreg.REG_DWORD):
                    text, kind = winreg.QueryValueEx(key, 'ProxyServer')
                    if kind == winreg.REG_SZ:
                        return windows_port(text)
        elif sys.platform == 'darwin':
            reply = subprocess.run(['/usr/sbin/scutil', '--proxy'], cwd='/', check=True, timeout=5,
                                   env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C'},
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            return mac_port(reply.stdout.decode('utf-8', errors='replace'))
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _executable():
    if not service._frozen():
        raise PermissionError
    if sys.platform == 'win32':
        expected = service._known(0x26) / 'Claude Haven' / 'Claude Haven.exe'
    elif sys.platform == 'darwin':
        expected = Path('/Applications/Claude Haven.app/Contents/MacOS/Claude Haven')
    else:
        raise PermissionError
    if Path(sys.executable) != expected or expected.resolve(strict=True) != expected:
        raise PermissionError
    config_snapshot.check_ancestors(expected.parent)
    config_snapshot.checked_stat(expected)
    return expected


def _admin():
    if sys.platform == 'win32':
        import ctypes
        return bool(ctypes.WinDLL('shell32').IsUserAnAdmin())
    return sys.platform == 'darwin' and os.geteuid() == 0


def _rules(install):
    rules = platform_filter()
    if sys.platform == 'win32':
        rules._update(install, exclusive=True)
    elif sys.platform == 'darwin':
        rules._stage(install)
    else:
        raise PermissionError


def provision(executable, port, expected):
    service.SessionGuard(bytes(32), proxy_port=port, expected_ip=expected)
    if os.path.lexists(service.home()):
        raise FileExistsError
    _rules(True)
    try:
        # macOS stages PF for boot. The broker independently checks the live
        # rules before every approval, including the first one after reboot.
        service._stage(port, expected, executable)
    except BaseException:
        _rules(False)
        raise


def _remove(executable):
    folder = service.home()
    config_snapshot.check_ancestors(folder)
    pending = folder / 'remove.pending'
    expected = {'desktop.install', 'launch.key', 'broker.json'}
    if os.path.lexists(pending):
        expected.add(pending.name)
    if {item.name for item in folder.iterdir()} != expected or not all(
            stat.S_ISREG(config_snapshot.checked_stat(folder / name).st_mode) for name in expected):
        raise PermissionError
    marker = folder / 'desktop.install'
    if config_snapshot.checked_stat(marker).st_size != len(service.MARKER) or marker.read_bytes() != service.MARKER:
        raise PermissionError
    # Keep the receipt if a partial uninstall needs to be resumed.
    if pending.name not in expected:
        service._stop(executable, folder)
        pending.touch(exist_ok=False)
    elif config_snapshot.checked_stat(pending).st_size != 0:
        raise PermissionError
    if sys.platform == 'win32':
        # EndTask can return before the windowed process releases its socket
        # and working directory. Keep the rules and receipt until it exits.
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            try:
                with socket.create_connection((haven_guard.LOOPBACK, haven_guard.DEFAULT_PORT), timeout=3):
                    pass
            except ConnectionRefusedError:
                break
            except TimeoutError:  # Windows retries on loopback before it refuses. Silence is not an answer yet.
                pass
            time.sleep(.25)
        else:
            raise TimeoutError
    _rules(False)
    pending.unlink()
    service._clean(folder)


def _success_message():
    try:
        ready = fixed_taipei()
    except Exception:
        ready = False
    info = '已安装专用保护。'
    if sys.platform == 'darwin':
        info += '请重启电脑使账户规则生效。'
    if not ready:
        info += '\n系统尚未确认固定台北。请在系统设置中选择台北并关闭自动时区，之前将保持阻断。'
    return info + '\n用 Claude 时，在专用账户中打开 Claude Haven。客户端放行前仍会复核。'


def _wizard(executable):
    import tkinter as tk
    from tkinter import messagebox, simpledialog
    root = tk.Tk()
    root.withdraw()
    title = 'Claude Haven · 专用保护'
    try:
        rules = platform_filter()
        if sys.platform == 'win32':
            rules.account_sid()
        else:
            uid = rules._uid()
            try:
                rules._edit(rules._read(rules.CONF), uid, True)
            except (OSError, ValueError):
                messagebox.showerror(title, '无法确认是系统默认的 PF 防火墙配置，已保留原规则。'
                                     '普通模式仍可使用。', parent=root)
                return 1
        port = local_port()
        if port is None:
            port = simpledialog.askinteger(title, '没有识别到唯一的本机 HTTP 代理。请填写现有代理的 HTTP 端口。'
                                            '\n没有可用代理时点取消，原网络和体检仍可用。',
                                            minvalue=1, maxvalue=65535, parent=root)
        if port is None:
            return 2
        if port == haven_guard.DEFAULT_PORT or os.path.lexists(service.home()):
            raise ValueError
        if not messagebox.askyesno(title, f'使用本机 HTTP 代理端口 {port}，将它当前的出口固定为预期值？\n\n'
                '请先确认代理已连接到可信的固定线路。将通过它向 api.ipify.org 核对出口，'
                '测试站会看到代理出口。开机联网后也会定期核对。'
                '如果代理要等你登录后才启动，守护也会等到那时才放行。\n\n'
                '专用账户里的其他程序也会受限。请先注销该账户。日常账户的分流和时区不变。', default='no', parent=root):
            return 2
        try:
            expected = haven_guard._read_exit(port)
        except Exception:
            messagebox.showerror(title, '无法通过本机代理核对出口，尚未安装保护。请确认代理正在运行后重试。', parent=root)
            return 1
        provision(executable, port, expected)
        # The Windows source workbench has one more durable ownership receipt to
        # commit and verify. Only its caller may announce success in that mode.
        if sys.platform != 'win32' or service._frozen():
            messagebox.showinfo(title, _success_message(), parent=root)
        return 0
    except Exception:
        messagebox.showerror(title, '未能完成设置。请核对专用标准账户、现有安装、系统规则和管理员权限。'
                             '不要在未确认保护前启动专用客户端。', parent=root)
        return 1
    finally:
        root.destroy()


def main(command):
    try:
        executable = _executable()
        if command == '--guard-listen':
            service._listen()
        elif command == '--guard-supervise' and sys.platform == 'darwin':
            service._mac_parent()
        elif command == '--guard-install' and _admin():
            return _wizard(executable)
        elif command == '--guard-remove' and _admin():
            _remove(executable)
            return 0
    except Exception:
        pass
    return 1

"""The installed program's own path, and the one local proxy that the system settings name."""
import os
from pathlib import Path
import re
import subprocess
import sys

import config_snapshot
import haven_guard
import haven_system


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
    if not haven_system._frozen():
        raise PermissionError
    if sys.platform == 'win32':
        expected = haven_system._known(0x26) / 'Claude Haven' / 'Claude Haven.exe'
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

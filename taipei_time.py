#!/usr/bin/env python3
"""Read the system time zone. Only explicit --apply can request a change to Taipei."""

import argparse
from pathlib import Path
import platform
import subprocess
from typing import NamedTuple

from config_snapshot import tolerate_unencodable_output


ZONE = "Asia/Taipei"
WINDOWS_ZONE = "Taipei Standard Time"
_AUTO_KEY = r"SYSTEM\CurrentControlSet\Services\tzautoupdate"


class _State(NamedTuple):
    taipei: bool
    plus_eight: bool
    automatic: bool | None


def _run(program, *args):
    # Do not inherit a per-process TZ override, PATH lookup or pager configuration.
    exe = Path(program)
    if not exe.is_absolute():
        raise ValueError("Expected a system executable")
    if platform.system() == "Windows":
        env = {"SystemRoot": str(exe.parent.parent), "PATH": str(exe.parent)}
    else:
        env = {"LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
    result = subprocess.run(
        [str(exe), *args], cwd=str(exe.parent), env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, shell=False, timeout=6, check=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    return result.stdout.decode("utf-8", errors="replace").strip()


def _windows_zone():
    # Read the current key and effective offset together from Windows, independent
    # of Python's cached local time or the localized display name.
    import ctypes

    class ZoneInfo(ctypes.Structure):
        _fields_ = [
            ("bias", ctypes.c_long), ("standard_name", ctypes.c_wchar * 32),
            ("standard_date", ctypes.c_ushort * 8), ("standard_bias", ctypes.c_long),
            ("daylight_name", ctypes.c_wchar * 32), ("daylight_date", ctypes.c_ushort * 8),
            ("daylight_bias", ctypes.c_long), ("key", ctypes.c_wchar * 128),
            ("dynamic_disabled", ctypes.c_ubyte),
        ]

    info = ZoneInfo()
    mode = ctypes.WinDLL("kernel32").GetDynamicTimeZoneInformation(ctypes.byref(info))
    if mode not in (0, 1, 2):
        raise OSError
    correction = (0, info.standard_bias, info.daylight_bias)[mode]
    return info.key, -(info.bias + correction)


def _windows_automatic():
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _AUTO_KEY) as key:
            value, kind = winreg.QueryValueEx(key, "Start")
    except OSError:
        return None
    if kind == winreg.REG_DWORD and value in (2, 3, 4):
        return value != 4
    return None


def _disable_windows_automatic():
    import winreg

    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _AUTO_KEY, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "Start", 0, winreg.REG_DWORD, 4)


def _set_windows_zone():
    import ctypes

    path = ctypes.create_unicode_buffer(32768)
    size = ctypes.WinDLL("kernel32").GetSystemDirectoryW(path, len(path))
    if not 0 < size < len(path):
        raise OSError
    _run(Path(path.value) / "tzutil.exe", "/s", WINDOWS_ZONE)


def _timedatectl():
    for path in ("/usr/bin/timedatectl", "/bin/timedatectl"):
        if Path(path).is_file():
            return path
    raise OSError


def _macos_link_zone():
    """Read only an explicit zoneinfo symlink when systemsetup needs admin rights."""
    target = Path("/etc/localtime").readlink()
    for directory in ("/var/db/timezone/zoneinfo", "/private/var/db/timezone/zoneinfo", "/usr/share/zoneinfo"):
        root = Path(directory)
        if not target.is_relative_to(root):
            continue
        name = target.relative_to(root)
        if ".." in name.parts or not target.is_file():
            break
        # /var and the zoneinfo root itself may be system links. Check the
        # resolved destination as well, preserving the actual zone name.
        if target.resolve(strict=True) == root.resolve(strict=True) / name:
            return name.as_posix()
        break
    raise OSError


def _macos_zone():
    try:
        line = _run("/usr/sbin/systemsetup", "-gettimezone")
    except (OSError, subprocess.SubprocessError):
        line = ""
    label, _, name = line.partition(":")
    if label == "Time Zone" and name.strip():
        return name.strip()
    return _macos_link_zone()


def _observe(system):
    if system == "Windows":
        name, minutes = _windows_zone()
        return _State(name == WINDOWS_ZONE, minutes == 480, _windows_automatic())
    if system == "Darwin":
        name = _macos_zone()
        try:
            value = _run("/usr/bin/defaults", "read", "/Library/Preferences/com.apple.timezone.auto", "Active")
        except (OSError, subprocess.SubprocessError):
            value = ""
        automatic = {"0": False, "1": True}.get(value)
        return _State(name == ZONE, _run("/bin/date", "+%z") == "+0800", automatic)
    if system == "Linux":
        name = _run(_timedatectl(), "--no-ask-password", "show", "--property=Timezone", "--value")
        return _State(name == ZONE, _run("/bin/date", "+%z") == "+0800", None)
    raise OSError


def _result(system, state):
    if not (state.taipei and state.plus_eight):
        message = "系统时区名称或当前偏移与台北不符，请核对 Asia/Taipei 和 UTC+8。"
        if state.automatic is None:
            message += "无法核实自动时区开关，请手动确认它已关闭。"
        elif state.automatic:
            message += "自动时区仍开启。"
        return {"matched": False, "message": message}
    if state.automatic is True:
        return {"matched": False, "message": "当前为台北时间，但自动时区仍开启，可能随位置改变。请关闭自动设置时区后复查。"}
    if state.automatic is None:
        return {"matched": system != "Windows",
                "message": "当前为 Asia/Taipei（UTC+8），未确认锁定。无法核实自动时区开关，请在系统设置中确认它已关闭。"}
    return {"matched": True, "message": "已确认台北时区 Asia/Taipei（UTC+8），自动时区已关闭。"}


def check():
    """Read only. Do not expose native errors, paths or the user's current zone."""
    try:
        system = platform.system()
        return _result(system, _observe(system))
    except Exception:
        return {"matched": False, "message": "无法读取系统时区。请检查系统工具及读取权限，手动核对台北时区与自动时区开关。"}


def fixed():
    """True only when Taipei is confirmed and the computer will not change it by itself."""
    system = platform.system()
    if system not in ("Windows", "Darwin"):
        return False
    state = _observe(system)
    return state.taipei is True and state.plus_eight is True and state.automatic is False


def apply():
    """Called only after explicit confirmation. Never change the clock or time sync."""
    try:
        system = platform.system()
        before = _observe(system)
    except Exception:
        return {"matched": False, "message": "无法读取系统时区，未尝试变更。请检查系统工具及权限。"}
    current = _result(system, before)
    if current["matched"]:
        return current
    if system == "Windows" and before.automatic is None:
        return {"matched": False, "message": "无法确认自动时区开关，未尝试变更。请在系统设置中关闭自动设置时区并选择台北。"}
    try:
        if system == "Windows":
            if before.automatic:
                _disable_windows_automatic()
            if not (before.taipei and before.plus_eight):
                _set_windows_zone()
        elif system == "Darwin":
            if before.automatic:
                return {"matched": False, "message": "请先在系统设置中关闭根据位置自动设置时区，再应用台北时区。"}
            _run("/usr/sbin/systemsetup", "-settimezone", ZONE)
        elif system == "Linux":
            _run(_timedatectl(), "--no-ask-password", "set-timezone", ZONE)
    except Exception:
        result = check()
        if not result["matched"]:
            result["message"] = "时区设置未能全部完成，请检查权限。" + result["message"]
        return result
    return check()


def main(argv=None):
    tolerate_unencodable_output()
    parser = argparse.ArgumentParser(description="只读检查台北时区和当前偏移。", allow_abbrev=False)
    parser.add_argument("--apply", action="store_true",
                        help="明确应用台北时区并复查。Windows 同时关闭自动时区，不修改时钟同步。")
    args = parser.parse_args(argv)
    result = apply() if args.apply else check()
    print(result["message"])
    return 0 if result["matched"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

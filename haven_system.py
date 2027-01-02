"""The few questions about this computer that several parts share."""
from pathlib import Path
import subprocess
import sys


def _frozen():
    return getattr(sys, "frozen", False) is True


def _known(code):
    import ctypes
    path = ctypes.create_unicode_buffer(260)
    if ctypes.WinDLL("shell32").SHGetFolderPathW(None, code, None, 0, path) or not Path(path.value).is_absolute():
        raise PermissionError
    return Path(path.value)


def _system():
    import ctypes
    path = ctypes.create_unicode_buffer(32768)
    if not 0 < ctypes.WinDLL("kernel32").GetSystemDirectoryW(path, len(path)) < len(path):
        raise PermissionError
    return Path(path.value)


def _run(*args, env=None):
    subprocess.run(args, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=30, env=env, cwd=Path(args[0]).parent)

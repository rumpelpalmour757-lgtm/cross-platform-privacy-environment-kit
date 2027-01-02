"""Local v2rayN data snapshots. Use Python 3.10 or later."""

import argparse
from datetime import datetime
import hashlib
import json
import ntpath
import os
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import types
from uuid import uuid4


CONFIG_NAME = "guiNConfig.json"
MANIFEST_NAME = "manifest.json"
PAYLOAD_NAME = "data"
FIRST_AID_NAME = "断网急救.txt"
LEGACY_LAUNCHER_FILES = ("restore.py", "config_snapshot.py")
LAUNCHER_FILES = (*LEGACY_LAUNCHER_FILES, FIRST_AID_NAME)
DEFAULT_BACKUP_DIR_NAME = "clash-guard-backup"
MAX_MANIFEST_BYTES = 64 * 1024 * 1024
NETWORK_FS_TYPES = {
    "nfs", "nfs4", "cifs", "smb3", "smbfs", "ncpfs", "afs", "9p",
    "fuse.sshfs", "fuse.rclone", "davfs", "webdav",
    # Cluster, object-store, desktop-share and VM host-share filesystems.
    "ceph", "fuse.ceph-fuse", "glusterfs", "fuse.glusterfs", "lustre", "gpfs", "beegfs",
    "fuse.s3fs", "fuse.gvfsd-fuse", "virtiofs", "vboxsf", "vmhgfs", "fuse.vmhgfs-fuse", "prl_fs",
}
WINDOWS_SYNC_ENV_VARS = ("OneDrive", "OneDriveConsumer", "OneDriveCommercial")
PROXY_PROCESS_NAMES = (
    "v2rayN", "xray", "sing-box", "sing_box", "singbox", "v2ray", "mihomo", "verge-mihomo", "clash",
    "hysteria", "hysteria2", "tuic-client", "naive", "naiveproxy", "juicity",
    "nekoray", "hiddify", "flclash",
)


class SnapshotError(Exception):
    """Snapshot or recovery precondition failed."""


# What to do next, for the messages a user can run into. Matched on how the message starts.
HINTS_ZH = (
    ("The data directory must contain", "这个目录里没有 guiNConfig.json。请选 v2rayN 文件夹里的 guiConfigs 目录。"),
    ("This path is on a network", "这个位置在网络盘或共享文件夹里。请换成本机磁盘上的目录。"),
    ("This path is in a cloud-synced", "这个位置会同步到云端。快照里有明文口令，请换成不同步的本机目录。"),
    ("Use a local drive-letter path", "请填本机盘符开头的路径，例如 D:\\备份，不能用网络路径。"),
    ("Use a verified local drive", "这个盘是网络盘，或者没有连接。请换成本机磁盘。"),
    ("Cannot verify persistent Windows", "这个盘不能限制只有自己可以读取。请换成 NTFS 格式的本机盘。"),
    ("The path contains a symbolic link", "路径或目录里有链接（快捷跳转的文件夹）。请改用实际所在的目录。"),
    ("The snapshot and data directory must not", "备份位置和配置目录不能互相包含。请另选一个目录。"),
    ("The source tree changed", "复制期间配置有变化。请退出 v2rayN 后再试一次。"),
    ("The source or copy changed", "复制期间配置有变化。请退出 v2rayN 后再试一次。"),
    ("The data directory changed", "复制期间配置有变化。请退出 v2rayN 后再试一次。"),
    ("The snapshot directory contains unexpected", "快照目录里有多余的文件。请确认选对了目录，把多出来的文件移走再试。"),
    ("The snapshot restore launcher", "快照和它的清单对不上，文件可能损坏或被改过。请不要使用，换另一份快照。"),
    ("The backup does not match", "快照和它的清单对不上，文件可能损坏或被改过。请不要使用，换另一份快照。"),
    ("The snapshot manifest", "快照的清单缺失或损坏。请确认选对了目录，或换另一份快照。"),
    ("The snapshot format or source", "快照的清单缺失或损坏。请确认选对了目录，或换另一份快照。"),
    ("Choose a recovery directory", "新目录不能放在快照或原配置里面。请另选一个目录。"),
    ("The target does not match", "这份快照不是从这个目录备份的，没有替换。请用 recover 提取到新目录。"),
    ("Close the GUI", "还没有替换。请先退出 v2rayN 和代理内核，再加上 --apply --client-stopped。"),
    ("v2rayN or its proxy core is running", "v2rayN 或代理内核还在运行，或无法确认已退出。请从托盘退出后再试。"),
    ("Applying a restore requires Windows", "只有 Windows 能直接替换。请用 recover 提取到新目录，关闭客户端后自己替换。"),
    ("Promotion or verification failed", "替换没有成功。如果原来有配置，它还在原来的位置。"),
    ("Automatic recovery failed", "替换失败，也没能自动撤回。先不要启动客户端，也不要重试。请保留原配置目录和旁边的 .v2rayn-restore 目录。"),
)


def hint_zh(message):
    return next((hint for start, hint in HINTS_ZH if message.startswith(start)), None)


def default_backup_root():
    # Resolved on use: computing it at import time made every importer fail
    # when the process has no home directory.
    return Path.home() / DEFAULT_BACKUP_DIR_NAME


def tolerate_unencodable_output():
    """Print characters the output encoding lacks as \\uXXXX instead of failing.

    Redirected or piped output on Windows uses the ANSI code page (cp950 on Traditional
    Chinese Windows), which has no simplified Chinese characters. Printing such a path
    after a finished backup used to fail and report the backup as stopped.
    """
    try:
        sys.stdout.reconfigure(errors="backslashreplace")
    except (AttributeError, ValueError, OSError):
        pass


def describe_names(names, limit=5):
    """List a few entry names for an error message; repr() escapes control characters."""
    ordered = sorted(names)
    text = ", ".join(repr(name) for name in ordered[:limit])
    if len(ordered) > limit:
        text += f" and {len(ordered) - limit} more"
    return text


def _remove_readonly(func, path, exc):
    error = exc[1] if isinstance(exc, tuple) else exc
    if not isinstance(error, PermissionError) or func not in (os.unlink, os.rmdir):
        raise error

    candidate = Path(path)
    check_ancestors(candidate.parent)
    entry = checked_stat(candidate)
    if not (stat.S_ISDIR(entry.st_mode) or (stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1)):
        raise error
    os.chmod(candidate, stat.S_IMODE(entry.st_mode) | stat.S_IWUSR)
    func(path)


def safe_rmtree(path):
    if not os.path.lexists(path):
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_remove_readonly)
    else:
        shutil.rmtree(path, onerror=_remove_readonly)


def _windows_drive_type(root):
    import ctypes

    get_drive_type = ctypes.WinDLL("kernel32.dll").GetDriveTypeW
    get_drive_type.argtypes = [ctypes.c_wchar_p]
    get_drive_type.restype = ctypes.c_uint
    return get_drive_type(root)


def _windows_volume_supports_acls(root):
    import ctypes
    import ctypes.wintypes as wt

    kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    get_vol_info = kernel32.GetVolumeInformationW
    get_vol_info.argtypes = [
        wt.LPCWSTR, wt.LPWSTR, wt.DWORD, ctypes.POINTER(wt.DWORD),
        ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.DWORD), wt.LPWSTR, wt.DWORD,
    ]
    get_vol_info.restype = wt.BOOL
    flags = wt.DWORD(0)
    if not get_vol_info(root, None, 0, None, None, ctypes.byref(flags), None, 0):
        return False
    # FS_PERSISTENT_ACLS = 0x00000008
    return bool(flags.value & 0x00000008)


def _windows_current_user_sid():
    import ctypes
    import ctypes.wintypes as wt

    advapi32 = ctypes.WinDLL("advapi32.dll", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)

    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wt.HANDLE
    kernel32.CloseHandle.argtypes = [wt.HANDLE]
    kernel32.CloseHandle.restype = wt.BOOL
    kernel32.LocalFree.argtypes = [wt.HLOCAL]
    kernel32.LocalFree.restype = wt.HLOCAL

    advapi32.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
    advapi32.OpenProcessToken.restype = wt.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD, ctypes.POINTER(wt.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wt.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [wt.LPVOID, ctypes.POINTER(wt.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wt.BOOL

    class _SidAndAttributes(ctypes.Structure):
        _fields_ = [("Sid", wt.LPVOID), ("Attributes", wt.DWORD)]

    token = wt.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
        raise OSError(ctypes.get_last_error(), "OpenProcessToken failed")
    try:
        needed = wt.DWORD(0)
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(token, 1, buf, needed.value, ctypes.byref(needed)):
            raise OSError(ctypes.get_last_error(), "GetTokenInformation failed")
        sid_attr = ctypes.cast(buf, ctypes.POINTER(_SidAndAttributes)).contents
        sid_str = wt.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(sid_attr.Sid, ctypes.byref(sid_str)):
            raise OSError(ctypes.get_last_error(), "ConvertSidToStringSidW failed")
        try:
            return sid_str.value
        finally:
            kernel32.LocalFree(sid_str)
    finally:
        kernel32.CloseHandle(token)


def _require_private_windows_volume(target):
    root = ntpath.splitdrive(os.fspath(target))[0] + "\\"
    if not _windows_volume_supports_acls(root):
        raise SnapshotError("Cannot verify persistent Windows access controls. Choose a private local NTFS volume.")


def restrict_private_permissions(path, *, is_dir=False):
    """Restrict newly created snapshot directories/files to the current user."""
    target = Path(path)
    if os.name == "posix":
        os.chmod(target, 0o700 if is_dir else 0o600)
        return
    if sys.platform != "win32" or not isinstance(os, types.ModuleType):
        return
    _require_private_windows_volume(target)

    import ctypes
    import ctypes.wintypes as wt

    advapi32 = ctypes.WinDLL("advapi32.dll", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    kernel32.LocalFree.argtypes = [wt.HLOCAL]
    kernel32.LocalFree.restype = wt.HLOCAL
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wt.LPCWSTR, wt.DWORD, ctypes.POINTER(wt.LPVOID), ctypes.POINTER(wt.ULONG),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wt.BOOL
    advapi32.GetSecurityDescriptorDacl.argtypes = [
        wt.LPVOID, ctypes.POINTER(wt.BOOL), ctypes.POINTER(wt.LPVOID), ctypes.POINTER(wt.BOOL),
    ]
    advapi32.GetSecurityDescriptorDacl.restype = wt.BOOL
    advapi32.SetNamedSecurityInfoW.argtypes = [
        wt.LPWSTR, ctypes.c_int, wt.DWORD, wt.LPVOID, wt.LPVOID, wt.LPVOID, wt.LPVOID,
    ]
    advapi32.SetNamedSecurityInfoW.restype = wt.DWORD

    sid = _windows_current_user_sid()
    if is_dir:
        sddl = f"D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})"
    else:
        sddl = f"D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})"

    sd = wt.LPVOID()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(sd), None
    ):
        raise SnapshotError("Could not build a private Windows security descriptor.")
    try:
        dacl = wt.LPVOID()
        present = wt.BOOL()
        defaulted = wt.BOOL()
        if not advapi32.GetSecurityDescriptorDacl(
            sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)
        ):
            raise SnapshotError("Could not read the private Windows security descriptor.")
        # SE_FILE_OBJECT = 1, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
        rc = advapi32.SetNamedSecurityInfoW(
            os.fspath(target), 1, 0x00000004 | 0x80000000, None, None, dacl, None
        )
        if rc != 0:
            raise SnapshotError("Could not apply private NTFS permissions to the snapshot path.")
    finally:
        kernel32.LocalFree(sd)


def _windows_long_path_if_exists(path_str):
    if sys.platform != "win32" or not isinstance(os, types.ModuleType):
        return path_str
    import ctypes
    import ctypes.wintypes as wt

    kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    get_long = kernel32.GetLongPathNameW
    get_long.argtypes = [wt.LPCWSTR, wt.LPWSTR, wt.DWORD]
    get_long.restype = wt.DWORD

    # Resolve longest existing prefix so short 8.3 parent components cannot mask overlap.
    current = path_str
    suffix_parts = []
    while current:
        needed = get_long(current, None, 0)
        if needed > 0:
            buf = ctypes.create_unicode_buffer(needed)
            if get_long(current, buf, needed) > 0:
                resolved = buf.value
                for part in reversed(suffix_parts):
                    resolved = ntpath.join(resolved, part)
                return resolved
            break
        parent, leaf = ntpath.split(current)
        if not leaf or parent == current:
            break
        suffix_parts.append(leaf)
        current = parent
    return path_str


def _read_proc_mounts():
    try:
        return os.fsdecode(Path("/proc/mounts").read_bytes())
    except OSError:
        return None


def _unescape_mount_field(value):
    # The kernel writes space, tab, newline and backslash as three-digit octal escapes.
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), value)


def _unix_storage_problem(path):
    if sys.platform == "darwin":
        home = Path.home()
        for cloud_dir in (home / "Library" / "Mobile Documents", home / "Library" / "CloudStorage"):
            p_fold = PurePath(os.fspath(path).casefold())
            c_fold = PurePath(os.fspath(cloud_dir).casefold())
            if p_fold == c_fold or p_fold.is_relative_to(c_fold):
                return "This path is in a cloud-synced folder. Use a local folder that is not synced."
    elif sys.platform.startswith("linux"):
        mounts_text = _read_proc_mounts()
        if mounts_text is None:
            return None
        best_mount = ""
        best_fstype = ""
        target_str = os.fspath(path)
        # Only LF and ASCII separator bytes delimit fields. Other whitespace
        # (including full-width spaces) can be part of the path or device.
        for line in mounts_text.split("\n"):
            parts = re.split(r"[ \t]+", line.strip(" \t"), maxsplit=3)
            if len(parts) < 3:
                continue
            mount_point = _unescape_mount_field(parts[1])
            fstype = parts[2].lower()
            if (target_str == mount_point or target_str.startswith(mount_point.rstrip("/") + "/") or mount_point == "/"):
                # A later line for the same mount point is mounted on top of the earlier one.
                if len(mount_point) >= len(best_mount):
                    best_mount = mount_point
                    best_fstype = fstype
        if best_fstype in NETWORK_FS_TYPES:
            return "This path is on a network or shared filesystem. Use a path on a local disk."
    return None


def recorded_path(value):
    """Normalize a path without requiring its drive to be connected."""
    if sys.platform != "win32":
        return Path(os.path.abspath(Path(value).expanduser()))

    expanded = ntpath.expanduser(os.fspath(value)).replace("/", "\\")
    if expanded.casefold().startswith(("\\\\", "\\??\\", "\\device\\", "\\global??\\")):
        raise SnapshotError("Use a local drive-letter path, not a network or device path.")
    drive, tail = ntpath.splitdrive(expanded)
    # An absolute path saved in a manifest is metadata. Do not touch its drive.
    absolute = ntpath.normpath(expanded) if drive and tail.startswith("\\") else ntpath.abspath(expanded)
    drive, tail = ntpath.splitdrive(absolute)
    if not (len(drive) == 2 and drive[0].isascii() and drive[0].isalpha()
            and drive[1] == ":" and tail.startswith("\\")):
        raise SnapshotError("Use a local drive-letter path, not a network or device path.")
    return Path(absolute)


def _windows_synced_storage_problem(path):
    path_parts = PureWindowsPath(os.fspath(path).replace("/", "\\").casefold()).parts
    for env_name in WINDOWS_SYNC_ENV_VARS:
        raw = (os.environ.get(env_name) or "").strip()
        if not raw:
            continue
        expanded = ntpath.expanduser(raw).replace("/", "\\")
        drive, tail = ntpath.splitdrive(expanded)
        if not (len(drive) == 2 and drive[0].isascii() and drive[0].isalpha()
                and drive[1] == ":" and tail.startswith("\\")):
            continue
        normalized = ntpath.normpath(expanded)
        if ntpath.splitdrive(normalized)[1] in ("", "\\"):
            continue
        cloud_parts = PureWindowsPath(normalized.casefold()).parts
        if len(path_parts) >= len(cloud_parts) and path_parts[:len(cloud_parts)] == cloud_parts:
            return "This path is in a cloud-synced folder. Use a local folder that is not synced."
    return None


def storage_problem(path):
    """Return why a normalized path is not on verified local storage, or None."""
    if sys.platform == "win32":
        root = ntpath.splitdrive(os.fspath(path))[0] + "\\"
        try:
            drive_type = _windows_drive_type(root)
        except (AttributeError, OSError):
            return "Cannot verify that the selected drive is local."
        # GetDriveTypeW: removable, fixed, optical and RAM drives are local.
        if drive_type not in {2, 3, 5, 6}:
            return "Use a verified local drive. Network or unavailable drives are unsupported."
        return _windows_synced_storage_problem(path)
    return _unix_storage_problem(path)


def local_path(value):
    path = recorded_path(value)
    problem = storage_problem(path)
    if problem:
        raise SnapshotError(problem)
    return path


def checked_stat(path):
    entry = path.lstat()
    reparse_point = getattr(entry, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    if stat.S_ISLNK(entry.st_mode) or reparse_point:
        raise SnapshotError("The path contains a symbolic link or reparse point.")
    if stat.S_ISREG(entry.st_mode) and getattr(entry, "st_nlink", 1) > 1:
        raise SnapshotError("The path contains a hard-linked file.")
    return entry


def read_checked_file(path, info, limit):
    """Read at most limit + 1 bytes of the file that checked_stat described in info, so the caller sees a file
    that is too large or grew. Return None if it is not a regular file, or if something else is there now."""
    if not stat.S_ISREG(info.st_mode):
        return None
    flags = os.O_RDONLY
    for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY", "O_CLOEXEC"):  # O_NONBLOCK: never wait on a named pipe
        flags |= getattr(os, name, 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        # Both checks: a pipe can get the number of a file that was just deleted.
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
            return None
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read(limit + 1)
    finally:
        os.close(fd)


def read_named_file(value, limit, problem, *, strict=False):
    """Read a file named by the user. Its folder may be a link, the file itself may not. ValueError(problem) if refused.

    strict=False keeps Windows drives working that cannot tell the final name of a folder.
    """
    path = local_path(value)
    checked_stat(path)
    path = local_path(path.parent.resolve(strict=strict)) / path.name
    info = checked_stat(path)
    if info.st_size > limit or (data := read_checked_file(path, info, limit)) is None or len(data) > limit:
        raise ValueError(problem)
    return data


def check_ancestors(path, *, allow_missing=False):
    for ancestor in (*reversed(path.parents), path):
        try:
            mode = checked_stat(ancestor).st_mode
        except FileNotFoundError:
            if allow_missing:
                return
            raise
        if not stat.S_ISDIR(mode):
            raise SnapshotError("A directory path contains a non-directory entry.")


def require_data_directory(path):
    check_ancestors(path)
    try:
        if stat.S_ISREG(checked_stat(path / CONFIG_NAME).st_mode):
            return
    except FileNotFoundError:
        pass
    raise SnapshotError(f"The data directory must contain a regular {CONFIG_NAME} file.")


def hash_regular_file(path):
    info = checked_stat(path)
    if not stat.S_ISREG(info.st_mode):
        raise SnapshotError("The tree contains a non-regular file.")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or getattr(opened, "st_nlink", 1) > 1
            or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
        ):
            raise SnapshotError("The file changed or is not an unlinked regular file.")
        digest = hashlib.sha256()
        size = 0
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            while block := stream.read(1024 * 1024):
                size += len(block)
                digest.update(block)
    finally:
        if fd >= 0:
            os.close(fd)
    return {"size": size, "sha256": digest.hexdigest()}


def inventory(directory):
    check_ancestors(directory)
    folders = []
    files = {}

    def visit(folder):
        for entry in sorted(folder.iterdir(), key=lambda item: item.name):
            name = entry.relative_to(directory).as_posix()
            mode = checked_stat(entry).st_mode
            if stat.S_ISDIR(mode):
                folders.append(name)
                visit(entry)
            elif stat.S_ISREG(mode):
                files[name] = hash_regular_file(entry)
            else:
                raise SnapshotError("The tree contains a non-regular file.")

    visit(directory)
    return {"directories": folders, "files": files}


def copy_tree(source, destination, expected, *, preserve_metadata=True):
    # Read paths discovered in the source itself, never paths from a snapshot manifest.
    observed = inventory(source)
    if observed != expected:
        raise SnapshotError("The source tree changed before copying.")
    destination.mkdir(mode=0o700)
    restrict_private_permissions(destination, is_dir=True)
    for folder in observed["directories"]:
        sub = destination / folder
        sub.mkdir(mode=0o700)
    copy_file = shutil.copy2 if preserve_metadata else shutil.copyfile
    for name in observed["files"]:
        origin = source / name
        check_ancestors(origin.parent)
        info = checked_stat(origin)
        if not stat.S_ISREG(info.st_mode):
            raise SnapshotError("A source file changed type during the copy.")
        copy_file(origin, destination / name, follow_symlinks=False)
        if os.name == "posix" and not preserve_metadata:
            os.chmod(destination / name, 0o600)
    if inventory(destination) != expected or inventory(source) != expected:
        raise SnapshotError("The source or copy changed during the operation.")


def _comparable_path(path):
    raw = os.fspath(path)
    if sys.platform == "win32":
        raw = _windows_long_path_if_exists(raw)
    if os.name == "nt" or sys.platform == "darwin":
        return PurePath(raw.casefold())
    return PurePath(raw)


def path_is_within(candidate, root):
    if candidate.is_relative_to(root):
        return True
    c_cand, c_root = _comparable_path(candidate), _comparable_path(root)
    if c_cand == c_root or c_cand.is_relative_to(c_root):
        return True
    if isinstance(os, types.ModuleType):
        try:
            if os.path.exists(candidate) and os.path.exists(root) and os.path.samefile(candidate, root):
                return True
        except OSError:
            pass
    return False


def paths_overlap(left, right):
    return path_is_within(left, right) or path_is_within(right, left)


def ensure_distinct(left, right):
    if paths_overlap(left, right):
        raise SnapshotError("The snapshot and data directory must not overlap.")


def first_aid_text():
    """Fixed offline instructions. Never interpolate a user path, config or credential."""
    return """断网急救 · v2rayN 配置快照

先暂停联网任务，确认主账户是否也受影响。在本机处理，避免通过远程桌面操作。
本工具只恢复配置文件，不修改系统代理、DNS、路由或防火墙，也不会自动启动客户端。
若系统有独立的网络限制，请由原管理工具的负责人核对。不要清空全机规则。

一、先核对备份
选择发生故障前已知正常的那一份。本目录包含 data、manifest.json、
config_snapshot.py、restore.py 和断网急救.txt。快照是明文，可能含口令，勿上传或转发。
只用自己生成、保存在可信本机目录里的快照。校验值无法证明来源，怀疑被改动时不要运行。
在这份快照目录打开普通权限的终端，使用本机可信的 Python 3.10 或更高版本。

二、Windows 先校验，再预览
py -3 -I -B config_snapshot.py verify .
py -3 -I -B restore.py

确认第一条显示的原目录确实是要恢复的目录，且第二条显示 Restore preview validated。
退出 v2rayN、托盘程序与代理内核。确认要替换原目录才运行下面这条。
py -3 -I -B restore.py --apply --client-stopped

三、缺少原目录标记或只想提取副本
上一级目录必须是可信的本机私有目录。下列命令只创建新副本，原目录保持不动。
Windows
py -3 -I -B config_snapshot.py recover . --destination ..
macOS / Linux 仅提取副本
python3 -I -B config_snapshot.py recover . --destination ..

四、确认结果
看到 Config-only restore completed 才表示原位恢复并通过文件复核。手动重开客户端，
分别复查两个账户的联网情况。文件一致不保证网络恢复。
如有旧目录，成功时会提示保留路径。替换或复核出错时程序会尝试回滚。
如提示 Automatic recovery failed 或中途断电，停止重试，勿启动客户端。保留快照、
原配置目录及其旁边的 .v2rayn-restore-* 目录。previous 是原配置，failed 是待检查的
替换副本（如有）。请管理员先核对本机文件，再决定如何处理。
"""


def write_restore_launcher(stage, original_source):
    # A packaged program carries this file as data, because its own modules are not files.
    shutil.copyfile(Path(__file__).resolve().with_suffix(".py"), stage / "config_snapshot.py")
    helper_record = hash_regular_file(stage / "config_snapshot.py")
    (stage / FIRST_AID_NAME).write_text(first_aid_text(), encoding="utf-8")
    launcher = f'''"""Offline, config-only restore for this snapshot."""
import hashlib
from pathlib import Path
import stat
import sys

sys.dont_write_bytecode = True
SNAPSHOT_DIR = Path(__file__).absolute().parent
ALLOWED_ENTRIES = {(*LAUNCHER_FILES, PAYLOAD_NAME, MANIFEST_NAME)!r}
unexpected = sorted(entry.name for entry in SNAPSHOT_DIR.iterdir() if entry.name not in ALLOWED_ENTRIES)
if unexpected:
    sys.exit("Refusing to run: unexpected files are present in the snapshot directory: "
             + ", ".join(repr(name) for name in unexpected[:5]) + ". Remove them and retry.")
helper = SNAPSHOT_DIR / "config_snapshot.py"
info = helper.lstat()
if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or info.st_size != {helper_record["size"]!r}
        or hashlib.sha256(helper.read_bytes()).hexdigest() != {helper_record["sha256"]!r}):
    sys.exit("Refusing to run: local restore helper changed.")
sys.path.insert(0, str(SNAPSHOT_DIR))
from config_snapshot import main

flags = sys.argv[1:]
if any(flag not in {{"--apply", "--client-stopped", "--help", "-h"}} for flag in flags):
    sys.exit("Supported options: --apply --client-stopped, or --help.")
args = ["restore", str(SNAPSHOT_DIR), "--config-dir", {str(original_source)!r}]
raise SystemExit(main([*args, *flags]))
'''
    (stage / "restore.py").write_text(launcher, encoding="utf-8")
    return {name: hash_regular_file(stage / name) for name in LAUNCHER_FILES}


def create_snapshot(source, backup_root=None):
    if backup_root is None:
        backup_root = default_backup_root()
    source, backup_root = local_path(source), local_path(backup_root)
    require_data_directory(source)
    ensure_distinct(source, backup_root)
    check_ancestors(backup_root, allow_missing=True)
    created_root = not backup_root.exists()
    backup_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if created_root:
        restrict_private_permissions(backup_root, is_dir=True)
    check_ancestors(backup_root)
    expected = inventory(source)
    if CONFIG_NAME not in expected["files"]:
        raise SnapshotError("The data directory changed during the backup.")
    stage = Path(tempfile.mkdtemp(prefix=".v2rayn-backup-", dir=backup_root))
    try:
        restrict_private_permissions(stage, is_dir=True)
        copy_tree(source, stage / PAYLOAD_NAME, expected)
        launcher_hashes = write_restore_launcher(stage, source)
        manifest = {
            "version": 1,
            "source": str(source),
            "inventory": expected,
            "launcher": launcher_hashes,
        }
        (stage / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        verify_snapshot(stage)
        label = datetime.now().strftime("%Y%m%d-%H%M%S")
        snapshot = backup_root / f"{label}-{uuid4().hex[:8]}"
        stage.rename(snapshot)
        return snapshot
    finally:
        safe_rmtree(stage)


def _recorded_source(value):
    """Return the original directory a manifest names, or None if it is not an absolute path.

    A snapshot can be checked and extracted on another system, for example a Windows one on a
    Mac while the Windows computer is broken. Such a path is only displayed, never opened.
    """
    if Path(value).is_absolute():
        return recorded_path(value)
    if sys.platform == "win32":
        foreign = PurePosixPath(value)
        return foreign if foreign.is_absolute() else None
    foreign = PureWindowsPath(value)
    return foreign if re.fullmatch(r"[a-zA-Z]:", foreign.drive) and foreign.root else None


def _manifest_object(pairs):
    # This module also runs on its own inside a recovery folder.
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("duplicate manifest field")
    # File sizes, like the format version, must not alias booleans or floats.
    if isinstance(record.get("sha256"), str) and type(record.get("size")) is not int:
        raise ValueError("invalid file size")
    return record


def verify_snapshot(snapshot):
    snapshot = local_path(snapshot)
    check_ancestors(snapshot)
    allowed_entries = {PAYLOAD_NAME, MANIFEST_NAME, *LAUNCHER_FILES}
    present_entries = {entry.name for entry in snapshot.iterdir()}
    if not present_entries <= allowed_entries:
        raise SnapshotError(
            "The snapshot directory contains unexpected files: "
            f"{describe_names(present_entries - allowed_entries)}. Remove them and retry."
        )
    manifest_path = snapshot / MANIFEST_NAME
    manifest_stat = checked_stat(manifest_path)
    if not stat.S_ISREG(manifest_stat.st_mode) or manifest_stat.st_size > MAX_MANIFEST_BYTES:
        raise SnapshotError("The snapshot manifest must be a regular file.")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"), object_pairs_hook=_manifest_object)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise SnapshotError("The snapshot manifest is invalid.") from exc
    if (
        not isinstance(manifest, dict)
        or type(manifest.get("version")) is not int
        or manifest["version"] != 1
        or not isinstance(manifest.get("source"), str)
        or (original_source := _recorded_source(manifest["source"])) is None
    ):
        raise SnapshotError("The snapshot format or source path is invalid.")
    launcher_record = manifest.get("launcher")
    has_launcher_files = bool(present_entries & set(LAUNCHER_FILES))
    if launcher_record is not None or has_launcher_files:
        required = LAUNCHER_FILES if FIRST_AID_NAME in present_entries else LEGACY_LAUNCHER_FILES
        if (
            not isinstance(launcher_record, dict)
            or set(launcher_record.keys()) != set(required)
            or not set(required) <= present_entries
        ):
            raise SnapshotError("The snapshot restore launcher metadata is missing or incomplete.")
        actual_launcher = {name: hash_regular_file(snapshot / name) for name in required}
        if actual_launcher != launcher_record:
            raise SnapshotError("The snapshot restore launcher does not match its manifest.")
    payload = snapshot / PAYLOAD_NAME
    require_data_directory(payload)
    verified = inventory(payload)
    if verified != manifest.get("inventory"):
        raise SnapshotError("The backup does not match its manifest.")
    # A verified backup can be inspected or recovered after its original drive is removed.
    return original_source, verified


def recover_snapshot(snapshot, destination):
    snapshot, destination = local_path(snapshot), local_path(destination)
    original_source, expected = verify_snapshot(snapshot)
    check_ancestors(destination)
    if path_is_within(destination, snapshot) or (
            isinstance(original_source, Path) and path_is_within(destination, original_source)):
        raise SnapshotError("Choose a recovery directory outside the snapshot and the original data.")

    # Reserve the name atomically. Only publish guiConfigs once its full inventory matches.
    folder = Path(tempfile.mkdtemp(prefix="v2rayn-recovery-", dir=destination))
    prepared = folder / ".prepared"
    recovered = folder / "guiConfigs"
    try:
        restrict_private_permissions(folder, is_dir=True)
        copy_tree(snapshot / PAYLOAD_NAME, prepared, expected)
        prepared.rename(recovered)
    except BaseException:
        safe_rmtree(folder)
        raise
    return recovered


def _trusted_windows_system_root():
    if sys.platform == "win32" and isinstance(os, types.ModuleType):
        import ctypes
        import ctypes.wintypes as wt

        kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        get_sys_win = kernel32.GetSystemWindowsDirectoryW
        get_sys_win.argtypes = [wt.LPWSTR, wt.UINT]
        get_sys_win.restype = wt.UINT
        buf = ctypes.create_unicode_buffer(512)
        length = get_sys_win(buf, len(buf))
        if 0 < length < len(buf):
            return buf.value
    return (os.environ.get("SystemRoot") or "").strip()


def windows_powershell(system_root):
    """Return the native PowerShell executable under the supplied Windows directory."""
    root = Path(system_root)
    powershell_path = Path("WindowsPowerShell") / "v1.0" / "powershell.exe"
    if os.environ.get("PROCESSOR_ARCHITEW6432"):
        # WOW64 redirects System32. Its Sysnative alias reaches 64-bit PowerShell.
        sysnative = root / "Sysnative" / powershell_path
        if sysnative.is_file():
            return str(sysnative)
    return str(root / "System32" / powershell_path)


def ensure_v2rayn_stopped():
    if os.name != "nt":
        raise SnapshotError(
            "Applying a restore requires Windows. Elsewhere, use recover and replace the "
            "data directory yourself while the client is closed."
        )
    system_root = _trusted_windows_system_root()
    if not system_root:
        raise SnapshotError("Could not locate Windows PowerShell.")
    quoted_names = ", ".join(f"'{name}'" for name in PROXY_PROCESS_NAMES)
    result = subprocess.run(
        [
            windows_powershell(system_root),
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"@(Get-Process -ErrorAction Stop | Where-Object {{ $_.ProcessName -in @({quoted_names}) }}).Count",
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=20,
        check=True,
    )
    if result.stdout.decode("utf-8-sig", errors="replace").strip() != "0":
        raise SnapshotError("v2rayN or its proxy core is running, or its state could not be confirmed.")


def _directory_id(path):
    """Track directories across renames. Unreadable is never treated as absent."""
    check_ancestors(path.parent)
    try:
        entry = checked_stat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(entry.st_mode) or not entry.st_ino:
        raise SnapshotError("Could not establish a stable directory identity for restore.")
    return entry.st_dev, entry.st_ino


def _rollback_restore(target, stage, old_id, old_inventory, new_id):
    # A rename can finish even if the caller gets interrupted. Inspect actual
    # directory identities rather than guessing how far promotion got.
    previous, failed = stage / "previous", stage / "failed"
    current = _directory_id(target)
    if current not in (None, old_id, new_id):
        raise SnapshotError("An unrelated directory appeared at the target.")
    if old_id is not None and current != old_id:
        if _directory_id(previous) != old_id or inventory(previous) != old_inventory:
            raise SnapshotError("The prior directory could not be verified.")
    if current == new_id:
        if _directory_id(failed) is not None or _directory_id(target) != new_id:
            raise SnapshotError("The failed promotion cannot be safely set aside.")
        target.rename(failed)  # Preserve even unexpected data in a failed publication.
    if old_id is not None and current != old_id:
        if _directory_id(target) is not None or _directory_id(previous) != old_id:
            raise SnapshotError("The rollback destination or source changed.")
        previous.rename(target)
    if _directory_id(target) != old_id or (old_id is not None and inventory(target) != old_inventory):
        raise SnapshotError("Could not verify recovery of the original state.")


def restore_snapshot(snapshot, target, *, apply=False, client_stopped=False):
    snapshot, target = local_path(snapshot), local_path(target)
    original_source, expected = verify_snapshot(snapshot)
    if not isinstance(original_source, Path) or _comparable_path(original_source) != _comparable_path(target):
        raise SnapshotError("The target does not match the data directory recorded in the snapshot.")
    ensure_distinct(snapshot, target)
    check_ancestors(target.parent)
    old_id = _directory_id(target)
    old_inventory = None
    if old_id is not None:
        require_data_directory(target)
        old_inventory = inventory(target)
    if not apply:
        return None
    if not client_stopped:
        raise SnapshotError("Close the GUI and its core, then use --apply --client-stopped.")

    ensure_v2rayn_stopped()
    stage = Path(tempfile.mkdtemp(prefix=".v2rayn-restore-", dir=target.parent))
    prepared = stage / "prepared"
    previous = stage / "previous"
    stage_id, new_id = _directory_id(stage), None
    try:
        restrict_private_permissions(stage, is_dir=True)
        copy_tree(snapshot / PAYLOAD_NAME, prepared, expected)
        new_id = _directory_id(prepared)
        if new_id is None or new_id == old_id:
            raise SnapshotError("Could not confirm the prepared directory.")
        ensure_v2rayn_stopped()
        if old_id is not None and inventory(target) != old_inventory:
            raise SnapshotError("The original files changed during preparation.")
        if _directory_id(stage) != stage_id or _directory_id(prepared) != new_id or _directory_id(target) != old_id:
            raise SnapshotError("A directory changed during preparation.")
        if _directory_id(previous) is not None:
            raise SnapshotError("The prior data destination is already occupied.")
        try:
            if old_id is not None:
                target.rename(previous)
                if _directory_id(previous) != old_id:
                    raise SnapshotError("The original directory changed during promotion.")
            if _directory_id(target) is not None:
                raise SnapshotError("Restore destination appeared during promotion.")
            prepared.rename(target)
            if _directory_id(target) != new_id or inventory(target) != expected:
                raise SnapshotError("The installed configuration did not verify.")
        except (Exception, KeyboardInterrupt) as primary_error:
            try:
                if _directory_id(stage) != stage_id:
                    raise SnapshotError("The restore staging directory changed.")
                _rollback_restore(target, stage, old_id, old_inventory, new_id)
            except (Exception, KeyboardInterrupt) as rollback_error:
                raise SnapshotError(
                    f"Automatic recovery failed. Keep the target and {stage.name} beside it. "
                    "Check the previous and failed subdirectories before retrying."
                ) from rollback_error
            raise SnapshotError(
                "Promotion or verification failed. The prior data remains at its original path if it existed. "
                f"Check {stage.name}/failed beside the target if present."
            ) from primary_error
        return previous if old_id is not None else None
    finally:
        # The live configuration, previous, failed and any unknown entries must
        # never be recursively removed, including during failed rollback.
        try:
            if stage_id is not None and _directory_id(stage) == stage_id:
                if new_id and _directory_id(prepared) == new_id and inventory(prepared) == expected:
                    safe_rmtree(prepared)
                stage.rmdir()  # Empty directories only.
        except (OSError, RuntimeError, SnapshotError):
            pass  # A partial or externally changed staging area requires manual review.


def _missing_hint(args):
    """Name the option whose directory is missing. Never echo the path itself."""
    named = (("snapshot", "快照目录"), ("destination", " --destination 指定的目录"),
             ("config_dir", " --config-dir 指定的目录"))
    missing = [label for name, label in named
               if getattr(args, name, None) and not os.path.lexists(os.path.expanduser(getattr(args, name)))]
    if missing:
        return "找不到" + "、".join(missing) + "。请核对路径有没有写错。"
    return "目录里缺少需要的文件，或操作期间有文件被移走。请核对路径后重试。"


def main(argv=None):
    tolerate_unencodable_output()
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    backup = commands.add_parser("backup", help="Create a local, verified data-directory snapshot")
    backup.add_argument("--config-dir", required=True)
    backup.add_argument(
        "--backup-root", help=f"Local parent folder for snapshots. Defaults to ~/{DEFAULT_BACKUP_DIR_NAME}.",
    )

    verify = commands.add_parser("verify", help="Verify a snapshot before use")
    verify.add_argument("snapshot")

    recover = commands.add_parser("recover", help="Recover a verified copy in a new folder")
    recover.add_argument("snapshot")
    recover.add_argument("--destination", required=True, help="Existing local parent for the new recovery folder")

    restore = commands.add_parser("restore", help="Preview or apply a config-only restore")
    restore.add_argument("snapshot")
    restore.add_argument("--config-dir", required=True)
    restore.add_argument("--apply", action="store_true")
    restore.add_argument("--client-stopped", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.command == "backup":
            snapshot = create_snapshot(args.config_dir, args.backup_root)
            print("备份完成，已逐个文件核对。里面有明文口令，不要上传或转发。")
            print(f"Verified snapshot: {snapshot}")
        elif args.command == "verify":
            source, checked = verify_snapshot(args.snapshot)
            print("快照完整，可以使用。")
            print(f"Snapshot verified ({len(checked['files'])} files). Original directory: {source}")
        elif args.command == "recover":
            recovered = recover_snapshot(args.snapshot, args.destination)
            print("已提取到新目录，原来的配置没有改动。")
            print(f"Verified recovery copy: {recovered}")
        else:
            previous = restore_snapshot(args.snapshot, args.config_dir,
                                        apply=args.apply, client_stopped=args.client_stopped)
            if args.apply:
                print("配置已恢复，并核对过文件。请手动打开客户端，检查能否联网。")
                print("Config-only restore completed.")
                if previous is not None:
                    print(f"Prior config retained at: {previous}")
            else:
                print("预览通过，还没有改动任何文件。")
                print("Restore preview validated. No files changed.")
    except SnapshotError as error:
        if hint := hint_zh(str(error)):
            print(hint, file=sys.stderr)
        print(f"Snapshot operation stopped: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        # Avoid displaying exception contents that could contain local data.
        # RuntimeError covers RecursionError and an unresolvable "~user" path.
        if isinstance(error, FileNotFoundError):
            print(_missing_hint(args), file=sys.stderr)
        elif isinstance(error, PermissionError):
            print("没有读写权限，或文件正被其他程序占用。请退出 v2rayN，并选一个自己能读写的目录。", file=sys.stderr)
        print(f"Snapshot operation stopped ({type(error).__name__}).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

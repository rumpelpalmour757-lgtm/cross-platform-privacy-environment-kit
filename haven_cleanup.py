"""清理: look first, back up everything, ask once, then move a fixed list aside. Plain data, no screen code.

Nothing here runs on import. Results hold fixed words, counts and the names of the person's own skills,
plugins and tools, never a path. No file is erased: what is cleaned moves into the dated backup folder and
can be inspected there. Undo never reinstates login data from a full Desktop cleanup.
Where things are and what may go: https://code.claude.com/docs/en/claude-directory
"""
from datetime import datetime
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time
from threading import Event
from uuid import uuid4

import claude_local_data
import config_snapshot
import haven_core as core
import haven_cleanup_result
import haven_cleanup_scope as local_scope
import haven_opening_audit
import haven_device_id
import haven_mac_keychain
from config_snapshot import SnapshotError

# Original Haven list for older clients. The Windows and Mac UI uses local_scope instead.
# Left out on purpose: statsig and telemetry (may hold an identifier), pasted text and pictures (part of the
# chats), and the organisation's cached rules.
CACHES = {
    "debug": ("运行日志", "出错时查原因用的，平时用不上"),
    "logs": ("旧版日志", "现在的版本不再写它"),
    "child-logs": ("远程控制日志", "远程控制留下的运行记录"),
    "shell-snapshots": ("终端环境快照", "每次打开都会重新生成"),
    "cache/changelog.md": ("更新说明缓存", "会自己重新下载"),
}
FOLDER = re.compile(r"claude-full-(\d{8}-\d{6})-[0-9a-f]{8}")
PAYLOAD, ACCOUNT, REMOVED, MANIFEST, RECORD = "claude", "claude.json", "removed", "manifest.json", "cleanup.json"
LISTED = 1536  # Claude Code cuts a skill's description here.
SPARE = 200 * 1024 * 1024
FULL = {errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC)}
LINK_TAGS = {0xA000000C, 0xA0000003}  # Symbolic link and junction.
README = """这是 Claude Haven 清理之前做的完整备份，只存在这台电脑。

claude 文件夹：原来的 .claude 文件夹
claude.json：原来的 .claude.json
removed 文件夹：清理时移走的文件，在软件的备份页里可以撤回

里面有聊天记录，Windows 和 Linux 上通常还有 Claude Code 的登录信息。别发给别人，也别放进公开仓库。
用几天没问题，不再需要了，可以自己删掉这个文件夹。
"""


class Refused(Exception):
    """Stopped on purpose. The message is for the person."""


def _io(path):
    """Windows opens paths over 260 characters only in this form. Project names reach that easily."""
    text = os.fspath(path)
    return "\\\\?\\" + text if core.WINDOWS and not text.startswith("\\\\") else text


def _full(error):
    return error.errno in FULL or getattr(error, "winerror", None) in (39, 112)


def _kind(info):
    """dir, file, link or other. A link is never followed."""
    if stat.S_ISLNK(info.st_mode):
        return "link"
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return "link" if info.st_reparse_tag in LINK_TAGS else "other"
    return "dir" if stat.S_ISDIR(info.st_mode) else "file" if stat.S_ISREG(info.st_mode) else "other"


def _walk(root, start="", descend=None):
    """(name below root with forward slashes, kind, lstat) for everything below root/start, itself included."""
    waiting = [start]
    while waiting:
        name = waiting.pop()
        path = root / name if name else root
        try:
            info = os.lstat(_io(path))
        except FileNotFoundError:
            continue
        kind = _kind(info)
        if name:
            yield name, kind, info
        if kind == "dir" and (not name or descend is None or descend(name)):
            with os.scandir(_io(path)) as rows:
                waiting += sorted((f"{name}/{row.name}" if name else row.name for row in rows), reverse=True)


def _same(info, seen):
    return [info.st_size, info.st_mtime_ns] == list(seen[:2])


# --- What is there -----------------------------------------------------------------------------------

def places():
    """Claude Code's folder and its one file beside it."""
    try:
        config = claude_local_data.selected_config()
    except SnapshotError:
        raise Refused("Claude 的文件夹在网络盘或会同步到云端的位置，这里不处理。") from None
    account = config if claude_local_data._configured_env_dir() else Path.home()
    try:
        kind = _kind(os.lstat(config))
    except FileNotFoundError:
        raise Refused("这台电脑上还没有 Claude Code 的文件。") from None
    if kind != "dir":
        raise Refused("Claude 的文件夹是一个链接，真正的文件在别处。为了不动错地方，这里不处理。")
    return config, account / ".claude.json"


def running(config):
    """What must be closed first. Nothing is ever closed for the person."""
    try:
        rows = core.process_rows()
        owners = {int(m[1]) for name in (os.listdir(config / "sessions") if (config / "sessions").is_dir() else ())
                  if (m := re.match(r"(\d+)\.", name))}
    except (OSError, ValueError, subprocess.SubprocessError):
        raise Refused("没读出来 Claude 是不是还开着，所以先不动。请再试一次。") from None
    return any(name in ("claude", "claude-desktop") or name.startswith("claude helper")  # Code and Desktop share the first.
               or pid in owners and re.fullmatch(r"node|bun|\d+\.\d+\.\d+\S*", name)  # Its own file is named by version.
               for name, pid in rows)


def _closed(config):
    if running(config):
        raise Refused("Claude 还开着。请先自己关掉所有 Claude Code 窗口，再从菜单里退出 Claude 桌面版，然后再来。")


def caches(config):
    rows = []
    for name, (title, note) in CACHES.items():
        files, linked = {}, False
        for parent in Path(name).parents:
            if str(parent) != "." and os.path.lexists(config / parent):
                linked |= _kind(os.lstat(config / parent)) != "dir"
        for found, kind, info in () if linked else _walk(config, name):
            if kind == "file" and info.st_nlink == 1:
                files[found] = [info.st_size, info.st_mtime_ns]
        if files:
            rows.append({"id": name, "title": title, "note": note, "files": files})
    return rows


# --- Claude Desktop ----------------------------------------------------------------------------------

# What stays where it is when the desktop data is cleared. Seen in the real app: without the cookies or ant-did
# this computer would get a new identifier, and the cookies are locked with a key in Local State.
DESKTOP_STAYS = {"ant-did", "ant-device-registry.json", "cookies", "cookies-journal", "network", "local state",
                 "local storage", "crashpad", "claude_desktop_config.json",
                 "claude-code-worktrees", "git-worktrees.json"}  # Project folders of the person, and where they are.
PART = ".haven-part-"
MOVED = ".user-data-left"  # The app's own note that its data is in Claude-Data by now.
FAMILY = "Claude_pzs8sxrjxfjjc"
MAC_APP = "com.anthropic.claudefordesktop"


def desktop_places():
    """{slot: folder} where this system's Claude Desktop keeps its data, whether or not it is there."""
    home = Path.home()
    roaming = Path(os.environ.get("APPDATA") or home / "AppData/Roaming")
    local = Path(os.environ.get("LOCALAPPDATA") or home / "AppData/Local")
    if core.WINDOWS:  # Plain installer, packaged app before and since it got Claude-Data, and the logs of both.
        rows = [roaming / "Claude", local / "Packages" / FAMILY / "LocalCache/Roaming/Claude",
                local / "Claude-Data" / FAMILY.lower(), local / "Claude/logs"]
    elif core.MAC:
        rows = [home / "Library/Application Support/Claude", home / "Library/Logs/Claude"]
    else:
        rows = [Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config") / "Claude"]
    return {f"desktop-{number}": path for number, path in enumerate(rows, 1)}


def desktop_data():
    found = {slot: path for slot, path in desktop_places().items() if os.path.lexists(path)}
    if any(_kind(os.lstat(path)) != "dir" for path in found.values()):
        raise Refused("桌面版的数据文件夹是一个链接，真正的文件在别处，这里不处理。")
    return found


def _goes(name):
    first = name.split("/", 1)[0].casefold()
    return first not in DESKTOP_STAYS and not first.startswith(MOVED)


def _goes_along(app):
    """Windows deletes this folder together with the packaged app. Newer versions keep their data elsewhere."""
    path = desktop_places().get("desktop-2")
    return bool(app and app[0] == "msix" and path.is_dir() and any(k == "file" and _goes(n) for n, k, _ in _walk(path)))


def desktop_app():
    """How the app was installed: msix, exe, mac or deb, and where. None when it is not here."""
    if core.WINDOWS:
        try:
            name = core.powershell(f"(Get-AppxPackage | Where-Object PackageFamilyName -eq '{FAMILY}').PackageFullName")
        except (OSError, subprocess.SubprocessError):
            name = None
        if name and re.fullmatch(r"[\w.]+", name):
            return "msix", name
        root = desktop_places()["desktop-4"].parents[1] / "AnthropicClaude"  # After its removal a part of the folder stays.
        if (root / "claude.exe").is_file() and not (root / ".dead").exists():
            return "exe", root / "Update.exe"
        if name is None:
            raise Refused("没读出来桌面版装没装。")
        return None
    if core.MAC:
        import plistlib
        for path in (Path("/Applications/Claude.app"), Path.home() / "Applications/Claude.app"):
            try:
                if _kind(os.lstat(path)) == "dir" and plistlib.loads(
                        (path / "Contents/Info.plist").read_bytes()).get("CFBundleIdentifier") == MAC_APP:
                    return "mac", path
            except (OSError, ValueError, plistlib.InvalidFileException):
                continue
        return None
    try:
        answer = subprocess.run(["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status}", "claude-desktop"],
                                capture_output=True, timeout=20)
    except FileNotFoundError:  # Not a system with .deb packages.
        return None
    except (OSError, subprocess.SubprocessError):
        raise Refused("没读出来桌面版装没装。") from None
    return ("deb", None) if answer.stdout == b"installed" else None


def remove_app(kind, where, folder):
    """The system's own way. Returns what to say and whether the app is gone."""
    gone = "应用已经移除。要再用，到 claude.com/download 重新下载安装。"
    try:
        if kind == "mac":
            _parents(folder / REMOVED / "app", "Claude.app")
            os.rename(where, folder / REMOVED / "app" / "Claude.app")
            return "应用移到了备份文件夹，可以撤回。", True
        if kind == "msix":
            core.powershell(f"Remove-AppxPackage -Package '{where}' -ErrorAction Stop", timeout=300)
        elif kind == "exe":  # The command that Windows itself has on record for this app.
            subprocess.run([str(where), "--uninstall", "-s"], check=True, stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=300, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        elif kind == "deb":
            subprocess.run(["/usr/bin/pkexec", "/usr/bin/apt-get", "remove", "-y", "claude-desktop"], check=True,
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=600)
    except (OSError, subprocess.SubprocessError):
        if kind == "mac":  # A missing source is not evidence of a successful move.
            return "没有移走桌面版应用。请保留备份，核对应用是否还在。", False
    try:
        if desktop_app() is None:
            return gone, True
    except Refused:
        return "没法确认有没有移除，请自己到系统的应用列表里看一眼。", False
    if kind == "deb":
        return "没有移除，可能没给密码。请在系统的软件管理里移除 claude-desktop。", False
    return "没有移除。请到 Windows 的「设置 > 应用 > 已安装的应用」里卸载 Claude。", False


# --- What takes room when a session starts -----------------------------------------------------------

def _text(path, limit=256 * 1024):
    try:
        with open(_io(path), "rb") as stream:
            return stream.read(limit).decode("utf-8", "replace").lstrip("\ufeff").replace("\r\n", "\n")
    except OSError:
        return ""


def _front(text):
    """The few plain fields needed here from the block at the top of a skill, and the text after it."""
    match = re.match(r"---[ \t]*\n(.*?)\n---[ \t]*(?:\n|$)", text, re.S)
    if not match:
        return {}, text
    fields, name = {}, None
    for line in match[1].split("\n"):
        if top := re.match(r"([A-Za-z_-]+):(?:[ \t]+(.*))?$", line):
            name = top[1]
            value = (top[2] or "").strip()
            fields[name] = "" if re.fullmatch(r"[|>][+-]?\d?", value) else value
        elif name and line[:1] in (" ", "\t"):
            fields[name] = f"{fields[name]} {line.strip()}".strip()
    return {k: v[1:-1] if len(v) > 1 and v[0] == v[-1] and v[0] in "'\"" else v for k, v in fields.items()}, text[match.end():]


def _listing(path, name):
    """Characters that this skill, command or agent adds to every session, or None when Claude never lists it."""
    fields, body = _front(_text(path))
    if fields.get("disable-model-invocation", "").lower() == "true":
        return None
    words = fields.get("description") or next((line.strip() for line in body.split("\n") if line.strip()), "")
    return len(name) + min(LISTED, len(words) + len(fields.get("when_to_use", "")))


def _object(pairs):
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("duplicate key")
    return found


def _json(path):
    """A JSON object, {} when there is no such file. ValueError when it is not plain JSON."""
    try:
        data = Path(_io(path)).read_bytes()
    except FileNotFoundError:
        return {}
    found = json.loads(data.decode("utf-8-sig") or "{}", object_pairs_hook=_object)
    if not isinstance(found, dict):
        raise ValueError("not an object")
    return found


def _part(document, key, kind):
    found = document.get(key, kind())
    if not isinstance(found, kind):
        raise ValueError(key)
    return found


def _is_on(settings, item):
    what, name = item
    if what == "skill":
        return _part(settings, "skillOverrides", dict).get(name) not in ("user-invocable-only", "off")
    if what == "plugin":
        return _part(settings, "enabledPlugins", dict).get(name) is not False
    return {"serverName": name} not in _part(settings, "deniedMcpServers", list)


def _plugin_size(config, identity, records):
    """The descriptions inside an installed plugin. None when its files are not where plugins belong."""
    root = (config / "plugins").resolve()
    for record in records.get(identity) or ():
        place = record.get("installPath") if isinstance(record, dict) else None
        if not isinstance(place, str) or not os.path.isdir(place) or not Path(place).resolve().is_relative_to(root):
            continue
        found = [(p, p.parent.name) for p in Path(place).glob("skills/*/SKILL.md")]
        found += [(p, p.stem) for folder in ("commands", "agents") for p in Path(place).glob(f"{folder}/*.md")]
        sizes = [size for path, name in found if (size := _listing(path, name)) is not None]
        return sum(sizes), len(sizes)
    return None


def opening(config, account):
    """Skills, plugins and tool servers that the person can switch, largest first."""
    settings, rows = _json(config / "settings.json"), []

    def add(what, name, title, note, size):
        rows.append({"id": f"{what}:{name}", "kind": what, "title": title, "note": note, "size": size,
                     "on": _is_on(settings, (what, name))})
    try:
        records = _json(config / "plugins/installed_plugins.json").get("plugins")
    except ValueError:
        records = None
    records = records if isinstance(records, dict) else {}
    for identity, value in _part(settings, "enabledPlugins", dict).items():
        if type(value) is bool:
            size = _plugin_size(config, identity, records)
            add("plugin", identity, identity.rsplit("@", 1)[0],
                f"{size[1]} 段说明，每次打开都会读" if size else "装了什么没读出来", size and size[0])
    for path in sorted((config / "skills").glob("*/SKILL.md")) if (config / "skills").is_dir() else ():
        name, fields = path.parent.name, _front(_text(path))[0]
        # Claude Code matches by name, and a skill may be named differently from its folder.
        if (size := _listing(path, name)) is not None and fields.get("name", name) == name:
            add("skill", name, name, "关掉后 Claude 不会自己用它，你打 / 加名字还能用", size)
    try:
        servers = _json(account).get("mcpServers")  # Only the names are kept.
    except ValueError:
        servers = None
    for name in servers if isinstance(servers, dict) else ():
        if name and name == name.strip():
            add("server", name, name, "一般用到才加载，占多少这里量不出来", None)
    rows.sort(key=lambda r: -(r["size"] or 0))
    notes = [config / "CLAUDE.md", *((config / "rules").glob("**/*.md") if (config / "rules").is_dir() else ())]
    own = sum(len(text) for p in notes if not _front(text := _text(p))[0].get("paths"))
    return rows, own, haven_opening_audit.audit(settings, rows, own)


# --- The backup --------------------------------------------------------------------------------------

def _copy(source, target, seen, tick=lambda count: None, settle=False):
    """Copy, then read the copy again. Returns the checksum of both, or raises when they differ."""
    digest = hashlib.sha256()
    with open(_io(source), "rb") as stream:
        handle = os.open(_io(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(handle, "wb") as out:
            while block := stream.read(1024 * 1024):
                digest.update(block)
                out.write(block)
                tick(len(block))
            if settle:  # The source goes away next. For a backup this would take minutes and win nothing.
                out.flush()
                os.fsync(out.fileno())
    info = os.lstat(_io(source))
    if not _same(info, seen):
        raise Refused("备份的时候有文件变了，可能还有 Claude 在运行。什么都没动，关掉它再试一次。")
    os.chmod(_io(target), stat.S_IMODE(info.st_mode) & 0o700 | 0o600)
    os.utime(_io(target), ns=(info.st_atime_ns, info.st_mtime_ns))
    if _checksum(target) != digest.hexdigest():
        raise Refused("备份和原来的文件对不上，所以什么都没动。这块磁盘可能有问题。")
    return digest.hexdigest()


def _checksum(path):
    digest = hashlib.sha256()
    with open(_io(path), "rb") as stream:
        while block := stream.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def _write(path, document):
    """Whole or not at all, readable only by this person."""
    handle, name = tempfile.mkstemp(dir=_io(path.parent), prefix=".haven-")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(document if isinstance(document, bytes) else
                         json.dumps(document, indent=2).encode() + b"\n")  # Names that are not UTF-8 survive only so.
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, _io(path))
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


def _scan(config):
    """All files with size and time, folders, and where each link points. Any gap is an error."""
    files, folders, links = {}, [], {}
    for name, kind, info in _walk(config):
        if kind == "file":
            files[name] = [info.st_size, info.st_mtime_ns]
        elif kind == "dir":
            folders.append(name)
        elif kind == "link":
            links[name] = os.readlink(_io(config / name))
        elif not stat.S_ISSOCK(info.st_mode) and not stat.S_ISFIFO(info.st_mode):
            raise Refused("有文件读不了，没法做完整备份，所以什么都没动。")
    return {"files": files, "folders": folders, "links": links}


def back_up(config, account, others=None, cancel=None, progress=None, scope=None):
    """A full, compared copy in a new dated folder. Returns that folder, its list and how much it holds."""
    cancel, progress = cancel or Event(), progress if progress is not None else {}
    root, sources = config_snapshot.default_backup_root(), {PAYLOAD: config, **(others or {})}
    try:
        root = config_snapshot.local_path(root)
        for source in sources.values():
            config_snapshot.ensure_distinct(source, root)
        if not root.exists():
            root.mkdir(mode=0o700)
            config_snapshot.restrict_private_permissions(root, is_dir=True)
    except SnapshotError:
        raise Refused("备份位置不合适：要在这台电脑自己的磁盘上，不能在网络盘或会同步的文件夹里。") from None
    _closed(config)
    for entry in root.glob(".claude-full-*"):  # Left by a run that was killed. It can be large and holds the sign-in.
        if _kind(info := os.lstat(_io(entry))) == "dir" and time.time() - info.st_mtime > 86400:
            shutil.rmtree(_io(entry), ignore_errors=True)
    stage = None
    try:
        def inventory(slot):
            # Never recursively scan a shared parent such as Library or AppData.
            if scope and slot in scope.sources:
                return scope.parts[slot].part()
            return _scan(sources[slot])
        roots, beside = {slot: {"source": str(source), **inventory(slot)} for slot, source in sources.items()}, {}
        if os.path.lexists(account):
            info = os.lstat(_io(account))
            if _kind(info) != "file":
                raise Refused("Claude 的账号文件是一个链接，没法完整备份，所以什么都没动。")
            if account.parent != config:
                beside = {ACCOUNT: [info.st_size, info.st_mtime_ns]}
        total = sum(size for part in (*(r["files"] for r in roots.values()), beside) for size, _ in part.values())
        progress.update(done=0, total=total)
        if shutil.disk_usage(root).free < total + SPARE:
            raise Refused(f"磁盘空间不够。完整备份要 {size_words(total)}，再加一点余量。什么都没动。")
        stage = Path(tempfile.mkdtemp(prefix=".claude-full-", dir=root))
        config_snapshot.restrict_private_permissions(stage, is_dir=True)

        def tick(count):
            progress["done"] += count
            if cancel.is_set():
                raise Refused("已经停下。没做完的备份收掉了，原来的文件都没动。")
        for slot, part in roots.items():
            for name in ("", *part["folders"]):
                os.mkdir(_io(stage / slot / name), 0o700)
            for name, seen in part["files"].items():
                tick(0)
                seen.append(_copy(sources[slot] / name, stage / slot / name, seen, tick))
        for name, seen in beside.items():
            seen.append(_copy(account, stage / name, seen, tick))
        if scope:
            scope.check()
        for slot, part in roots.items():
            if {k: v[:2] for k, v in part["files"].items()} != inventory(slot)["files"]:
                raise Refused("备份的时候有文件变了，可能还有 Claude 在运行。什么都没动，关掉它再试一次。")
        manifest = {"version": 1, "roots": roots, "beside": beside}
        _write(stage / MANIFEST, manifest)
        _write(stage / "看这里.txt", README.encode("utf-8-sig"))
        folder = root / f"claude-full-{datetime.now():%Y%m%d-%H%M%S}-{uuid4().hex[:8]}"
        stage.rename(folder)
        stage = None
        return folder, manifest, total
    except OSError as error:
        raise Refused("磁盘满了，备份没做完，已经收掉。原来的文件都没动。" if _full(error) else
                      "有文件读不了或正在用，没法做完整备份，所以什么都没动。") from None
    except SnapshotError:
        raise Refused("这块磁盘没法把备份设成只给你自己看，所以没有备份，什么都没动。") from None
    finally:
        if stage is not None:  # Only our own unfinished copy.
            shutil.rmtree(_io(stage), ignore_errors=True)


def size_words(count):
    for unit, step in (("GB", 1 << 30), ("MB", 1 << 20)):
        if count >= step:
            return f"{count / step:.1f} {unit}"
    return f"{max(1, round(count / 1024))} KB" if count else "0 KB"


# --- Changing something ------------------------------------------------------------------------------

def _parents(root, name):
    """Make the folders above root/name. False when one of them is a link or a file."""
    current = root
    for part in ("", *Path(name).parent.parts):
        current = current / part
        try:
            os.makedirs(_io(current), 0o700)  # Above the root only what the system itself had there.
        except FileExistsError:
            if _kind(os.lstat(_io(current))) != "dir":
                return False
    return True


def _move(source, target):
    """Never over something that is there. Across disks: copy, compare, and only then remove the source."""
    if os.path.lexists(_io(target)):
        raise FileExistsError(errno.EEXIST, "exists")
    try:
        os.rename(_io(source), _io(target))
    except OSError as error:
        if error.errno != errno.EXDEV and getattr(error, "winerror", None) != 17:
            raise
        info = os.lstat(_io(source))
        _place(source, target, [info.st_size, info.st_mtime_ns])
        os.unlink(_io(source))


def _place(source, target, seen):
    """A copy that has its real name only once it is whole."""
    part = target.with_name(PART + uuid4().hex[:8])
    try:
        _copy(source, part, seen, settle=True)
        os.rename(_io(part), _io(target))
    finally:
        Path(_io(part)).unlink(missing_ok=True)


def _matches_content(path, record):
    """Use the SHA-256 kept in memory at backup time, never a manifest read back from disk."""
    if not record or len(record) != 3:
        return False
    path = Path(_io(path))
    try:
        config_snapshot.check_ancestors(path.parent)
        return config_snapshot.hash_regular_file(path) == {"size": record[0], "sha256": record[2]}
    except (OSError, SnapshotError):
        return False


def _check_copies(folder, roots, choice):
    """Catch pre-existing damage before even the first change. Later moves still check their own copy."""
    for slot, part in roots.items():
        if slot == PAYLOAD:
            names = choice.get("cache_files", ())
        elif choice["data"] and slot.startswith("desktop-"):
            goes = local_scope.data_item if choice.get("scope") else _goes
            names = (name for name in part["files"] if goes(name))
        else:
            continue
        for name in names:
            if not _matches_content(folder / slot / name, part["files"].get(name)):
                raise Refused("备份副本内容不符或无法读取，已停止清理。原文件都没动，请重新备份。")


def put_away(source, target, files, known, backup, total=None):
    """Check each pair immediately before the move. Only undo's newer files have no prior backup."""
    if total is None:
        total = haven_cleanup_result.Moves()
    for name, seen in files.items():
        # Only a file that the backup holds exactly as it is now.
        if name not in known or known[name][:2] != seen:
            total.left += 1
            continue
        try:
            if not _parents(target, name):
                raise OSError(errno.ENOTDIR, "not a folder")
            if backup is not None:
                if not _matches_content(backup / name, known[name]):
                    total.backup_failed = True
                    break
                if not _matches_content(source / name, known[name]):
                    total.unverified += 1
                    continue
            info = os.lstat(_io(source / name))
            if _kind(info) != "file" or not _same(info, seen):
                total.left += 1
                continue
            _move(source / name, target / name)
            total.moved += 1
            total.size += seen[0]
        except (OSError, Refused) as error:
            total.left += 1
            if isinstance(error, OSError) and _full(error):
                total.full = True
                break
    return total


_ABSENT = {"absent": True}


def _slot(settings, item, value=None, write=False):
    """Read or write the one entry for an item, and nothing else in the file."""
    what, name = item
    if what == "server":
        rows, entry = _part(settings, "deniedMcpServers", list), {"serverName": name}
        if write:
            rows = [r for r in rows if r != entry] + ([entry] if value is True else [])
            settings.pop("deniedMcpServers", None) if not rows else settings.update(deniedMcpServers=rows)
        return entry in rows
    key = {"skill": "skillOverrides", "plugin": "enabledPlugins"}[what]
    part = _part(settings, key, dict)
    if write:
        part.pop(name, None) if value == _ABSENT else part.update({name: value})
        settings.pop(key, None) if not part else settings.update({key: part})
    return part.get(name, _ABSENT)


def _edit(config, work):
    """Let `work` change what settings.json holds, write it back whole. Refuses what it cannot keep intact."""
    path = config / "settings.json"
    try:
        before = Path(_io(path)).read_bytes() if os.path.lexists(_io(path)) else None
        if before is not None and _kind(os.lstat(_io(path))) != "file":
            raise Refused("设置文件是一个链接，没有改它。")
        document = _json(path)
        result = work(document)
        data = json.dumps(document, ensure_ascii=False, indent=2).encode() + b"\n"
        mode = stat.S_IMODE(os.lstat(_io(path)).st_mode) if before is not None else 0o600
        if before is not None and Path(_io(path)).read_bytes() != before:
            raise Refused("设置文件刚刚变了，没有改它。")
        _write(path, data)
        os.chmod(_io(path), mode)
        if _json(path) != document:
            raise Refused("设置写完读回来不一样，请用备份里的那一份。")
        return result
    except ValueError:  # Comments, a trailing comma or doubled keys would be lost by writing it back.
        raise Refused("设置文件的写法不标准，改了可能丢内容，所以没有改它。") from None
    except OSError as error:
        raise Refused("磁盘满了，设置没有改。" if _full(error) else "设置文件现在写不了，没有改它。") from None


def switch(config, wanted, remember):
    """{item: on or off}. `remember` gets what each entry was and will be, before the file changes."""
    def work(settings):
        rows = []
        for item, on in wanted.items():
            value = {"skill": _ABSENT if on else "user-invocable-only", "plugin": bool(on), "server": not on}[item[0]]
            rows.append([*item, _slot(settings, item), value])
            _slot(settings, item, value, write=True)
        remember(rows)
    _edit(config, work)


def sign_out():
    """Claude Code's own way out. Its words are searched for one sentence and then dropped."""
    program = core.claude_program()
    if not program:
        return "没找到 Claude Code 程序，没有退出。"
    quiet = {"stdin": subprocess.DEVNULL, "stderr": subprocess.STDOUT, "timeout": 90, **core.HIDDEN}
    try:
        said = subprocess.run([program, "auth", "logout"], stdout=subprocess.PIPE, **quiet)
        signed_in = subprocess.run([program, "auth", "status"], stdout=subprocess.DEVNULL, **quiet).returncode
    except (OSError, subprocess.SubprocessError):
        return "退出没有完成。请打开 Claude Code，自己输入 /logout。"
    if said.returncode or signed_in == 0:
        return "没有退出成功，可能还在用密钥登录。请打开 Claude Code，输入 /status 看一下。"
    if signed_in != 1:
        return "执行了退出，结果没读出来，待核实。打开 Claude Code 看一下。"
    if b"confirm the login was revoked" in said.stdout:
        return "这台电脑已经退出。Claude 那边没确认旧登录作废，联网后到 claude.ai 的设置里把它移除。"
    return "这台电脑已经退出，下次要重新登录。"


def _logout(config, lines):
    text = sign_out()
    ok = text.startswith("这台电脑已经退出")
    lines.append(["退出登录", text, ok])
    if core.MAC and ok:
        lines.append(["Mac 钥匙串", *haven_mac_keychain.check_after_logout(config)])
    return ok


def clean(config, folder, manifest, choice, cancel=None):
    result = _execute(config, folder, manifest, choice, cancel)
    if scope := choice.get("scope"):
        ok = scope.intact(folder, manifest["roots"])
        result["lines"].append(["遥测和保护目录", "4 个遥测开关保持原样，受保护路径都在。" if ok else
                                "设置或受保护路径无法核实，请保留备份。", ok])
    return result


def _execute(config, folder, manifest, choice, cancel=None):
    """After the person's one yes, in the order of the page."""
    roots = manifest["roots"]
    scope = choice.get("scope")
    if scope:
        scope.verify(folder, roots)
    _check_copies(folder, roots, choice)
    # Reading a large backup can take time. Recheck before touching any of the originals.
    _closed(config)
    if cancel is not None and cancel.is_set():
        raise Refused("已取消，没有清理。")
    record, lines = {"version": 1, "sources": {slot: part["source"] for slot, part in roots.items()}, "settings": []}, []
    result = {"lines": lines, "moved": False}
    reset = choice.get("reset_id")
    if reset and places() != (reset.config, reset.account):
        raise Refused("Claude Code 的配置目录变了，请重新查看清单。")
    clearing = reset and reset.clear_account_cache
    if clearing and not reset.prepare_logout(folder, manifest):
        raise Refused("退出前无法核对账号配置和备份，尚未退出或清理。请重新检查。")
    if scope:
        record["standard"] = True
        record["sources"] = {s: v for s, v in record["sources"].items() if not s.startswith(local_scope.FULL)}
    if any(choice[k] for k in ("caches", "switches", "data", "app")) or (
            scope and any(k in scope.parts for k in (PAYLOAD, local_scope.SYSTEM))):
        _write(folder / RECORD, record)  # Record reversible work before making any changes.
    if clearing:
        if not _logout(config, lines):
            return result
        try:
            _closed(config)
            if places() != (reset.config, reset.account) or (cancel and cancel.is_set()) or not scope.intact(folder, roots):
                raise Refused("退出时已取消或配置有变化。")
        except (OSError, Refused):
            lines.append(["账号缓存", "退出后无法确认环境未变或已取消，未继续修改配置。", False])
            return result
    if reset:
        text, ok = reset.apply(folder, manifest)
        title = ("本地设备 ID 和账号缓存" if reset.reset_id else "账号缓存") if clearing else "本地设备 ID"
        lines.append([title, text, ok])
        if not ok:
            return result
    if scope and not scope.move(folder, roots, result):
        return result
    if choice["caches"]:
        files, changed = haven_cleanup_result.confirmed_caches(caches(config), choice)
        counts = put_away(config, folder / REMOVED / PAYLOAD, files, roots[PAYLOAD]["files"], folder / PAYLOAD)
        counts.left += changed
        counts.report(result, "缓存和日志", size_words)
        if counts.stopped:
            return result
    if choice["switches"]:
        try:
            switch(config, choice["switches"], lambda rows: _write(folder / RECORD, {**record, "settings": rows}))
            off = sum(not on for on in choice["switches"].values())
            on = len(choice["switches"]) - off
            lines.append(["关掉用不上的工具", "，".join(filter(None, [off and f"关掉 {off} 样", on and f"打开 {on} 样", "下次打开 Claude Code 生效"])), True])
        except Refused as error:  # Undo touches only an entry that holds the new value, so the note may stay.
            lines.append(["关掉用不上的工具", str(error), False])
            if scope:
                return result
    if choice["sign_out"] and not clearing:
        ok = _logout(config, lines)
        if reset and not reset.still_current():
            lines[0] = ["本地设备 ID", "退出后无法核实新 ID，已保留最新配置。请重新检查。", False]
        if scope and (not ok or not lines[0][2]):
            return result
    if choice["data"]:
        total = haven_cleanup_result.Moves()
        try:
            paths, goes = (local_scope.data_paths, local_scope.data_item) if scope else (desktop_data, _goes)
            for slot, path, files in haven_cleanup_result.desktop_batches(roots, paths, _scan, goes):
                put_away(path, folder / REMOVED / slot, files, roots[slot]["files"], folder / slot, total)
                if total.left or total.unverified or total.stopped:
                    break
            total.report(result, "桌面版数据", size_words)
        except (OSError, Refused, haven_cleanup_result.DesktopChanged):
            result["moved"] |= total.moved > 0
            lines.append(["桌面版数据", f"已移走 {total.moved} 个文件。数据有变化或无法读取，请保留备份，重新查看清单。", False])
    if choice["app"]:
        if scope and scope.full and not scope.can_remove(choice["app"]):
            lines.append(["桌面版应用", "仍有受保护的数据或应用状态变了，已保留应用。", False])
            return result
        if (choice["data"] and not lines[-1][2]) or _goes_along(choice["app"]):
            lines.append(["桌面版应用", "数据没有全部移走，所以没有移除应用。", False])
            return result
        text, done = remove_app(*choice["app"], folder)
        result["moved"] |= done and choice["app"][0] == "mac"
        if done and choice["app"][0] == "msix":
            try:
                _keep_after_removal(folder, roots)
            except (OSError, Refused):
                text, done = text + "留着不动的几个文件没放回去，它们在备份里。", False
        lines.append(["桌面版应用", text, done])
    return result


def _keep_after_removal(folder, roots):
    """Windows deletes a packaged app's own folder with it. What was to stay goes where the app finds it again."""
    real = desktop_places()["desktop-1"]
    for name in roots.get("desktop-2", {}).get("files", ()):
        if not _goes(name) and not name.startswith(MOVED) and not os.path.lexists(real / name) and _parents(real, name):
            _place(folder / "desktop-2" / name, real / name, roots["desktop-2"]["files"][name])


def undo(folder):
    """Put back what one cleaning moved and switched. A newer file or a later choice of the person stays."""
    config, _ = places()
    _closed(config)
    record = _json(folder / RECORD)
    sources, now = record.get("sources") or {}, {PAYLOAD: str(config), **{k: str(v) for k, v in desktop_places().items()}}
    if local_scope.SYSTEM in sources and local_scope.SYSTEM in local_scope.locations():
        now[local_scope.SYSTEM] = str(local_scope.locations()[local_scope.SYSTEM][0])
    if any(now.get(slot) != path for slot, path in sources.items()):
        raise Refused("这份备份不是从现在这个 Claude 文件夹来的，没有放回。")
    back = kept = aside = 0
    cleared = record.setdefault("cleared", [])  # Where the newer data is aside already. What is there now was put back.
    for slot in sources:
        source, target, place = folder / REMOVED / slot, Path(now[slot]), slot
        names = [name for name, kind, _ in _walk(source) if kind == "file" and not Path(name).name.startswith(PART)]
        private = core.WINDOWS and slot == "desktop-2"  # The packaged app's own folder. On a Mac this slot is the logs.
        if private and "desktop-3" not in sources and Path(now["desktop-3"]).is_dir():
            target, place = Path(now["desktop-3"]), "desktop-3"  # The app was updated and has moved its data.
        elif private and not target.parents[2].is_dir():
            target, place = Path(now["desktop-1"]), "desktop-1"  # The app was removed. Here it looks when it is new.
            try:
                _keep_after_removal(folder, _json(folder / MANIFEST)["roots"])
            except (OSError, Refused):
                kept += 1
        if names and slot not in (PAYLOAD, local_scope.SYSTEM) and place not in cleared:
            # Half old and half new would confuse the app, so what it wrote since then steps aside as a whole.
            away = folder / f"newer-{datetime.now():%Y%m%d-%H%M%S}-{uuid4().hex[:4]}" / place
            try:
                goes = local_scope.data_item if record.get("standard") else _goes
                newer = {name: seen for name, seen in _scan(target)["files"].items() if goes(name)} if target.is_dir() else {}
                left = put_away(target, away, newer, newer, None).left
            except (OSError, Refused):
                newer, left = {}, 1
            if left:  # Then all of the new stays, and nothing old goes back.
                for name in newer:
                    try:
                        _move(away / name, target / name)
                    except (OSError, Refused):
                        continue  # Not moved before, or it is safe in the folder of the backup.
                kept += len(names)
                continue
            aside += len(newer)
            cleared.append(place)
            _write(folder / RECORD, record)
        for name in names:
            try:
                if slot == local_scope.SYSTEM and not local_scope.system_restore(slot, name):
                    raise Refused("路径不在缓存清单里。")
                if not _parents(target, name):
                    raise OSError(errno.ENOTDIR, "not a folder")
                _move(source / name, target / name)
                back += 1
            except (OSError, Refused):
                kept += 1
    text = f"放回了 {back} 个文件。" + (f"{kept} 个没放回，原位置已经有新的，或者现在写不进去，它们还在备份里。" if kept else "")
    text += "桌面版后来新写的数据先移到了备份文件夹。" if aside else ""
    app = folder / REMOVED / "app/Claude.app"
    if core.MAC and app.is_dir():
        try:
            if os.path.lexists("/Applications/Claude.app"):
                raise FileExistsError
            os.rename(app, "/Applications/Claude.app")
            text += "桌面版应用也放回了。"
        except OSError:
            kept += 1
            text += "桌面版应用没放回，它在备份文件夹里，可以自己拖回「应用程序」。"
    rows = record.get("settings") or []
    if rows:
        def work(settings):
            changed = [row for row in rows if _slot(settings, (row[0], row[1])) == row[3]]
            for what, name, before, _ in changed:
                _slot(settings, (what, name), before, write=True)
            return len(changed)
        try:
            count = _edit(config, work)
            text += f"{count} 个开关改回了原样。" + ("其余的你后来改过，没有动。" if count < len(rows) else "")
            record["settings"] = []
        except Refused as error:
            kept += 1
            text += f"开关没改回：{error}"
    if not kept:
        record["undone"] = True
    _write(folder / RECORD, record)
    return text


def copies():
    """The full copies, newest first, and whether one of them still has something to put back."""
    root, rows = config_snapshot.default_backup_root(), []
    for entry in root.iterdir() if root.is_dir() else ():
        if (match := FOLDER.fullmatch(entry.name)) and entry.is_dir() and not entry.is_symlink():
            try:
                record = _json(entry / RECORD)
            except (OSError, ValueError):
                record = {}
            rows.append({"id": entry.name, "kind": "full", "at": int(datetime.strptime(match[1], "%Y%m%d-%H%M%S").timestamp()),
                         "undo": bool(record) and record.get("undone") is not True})
    return sorted(rows, key=lambda r: (r["at"], r["id"]), reverse=True)


class Cleanup:
    """One visit to the page: look, choose, back up, one yes, clean. Out of that order nothing happens."""

    def __init__(self):
        self._plan = self._ready = None
        self._cancel, self._progress = Event(), {}

    def _answer(self, action, *args):
        try:
            return {"done": True, **action(*args)}
        except Refused as error:
            return {"done": False, "text": str(error)}
        except OSError as error:
            name = Path(error.filename).name if isinstance(error.filename, str) else ""
            return {"done": False, "text": f"有文件读不了或写不了，多半是权限不够{name and '：' + name}。"}

    def look(self):
        return self._answer(self._look)

    def _look(self):
        self._plan = self._ready = None
        config, account = places()
        rows = caches(config)
        try:
            switches, own, tips, note = *opening(config, account), ""
        except (OSError, ValueError, UnicodeError):
            switches, own, tips, note = [], 0, [], "设置文件没读懂，这一块先不显示。"
        try:
            app = desktop_app()
        except Refused:
            app = ("unknown", None)
        try:
            held = [(name, info.st_size) for path in desktop_data().values() for name, kind, info in _walk(path)
                    if kind == "file" and _goes(name)]
            data = {"count": len(held), "bytes": sum(size for _, size in held)}
        except (OSError, Refused):
            data = {"count": 0, "bytes": 0}
        self._plan = {"caches": {r["id"] for r in rows}, "switches": {r["id"]: r["on"] for r in switches},
                      "data": data["count"] > 0, "app": app if app and app[0] != "unknown" else None, "along": _goes_along(app)}
        self._plan["reset"] = haven_device_id.available(config, account)
        standard = None
        if core.MAC or core.WINDOWS:
            standard, self._plan["groups"] = local_scope.catalog(config)
            self._plan["profile"] = (config, account)
            self._plan["local_data"] = bool(standard["data"]["count"])
        return {"standard": standard, "tips": tips, "open": running(config), "reset_available": bool(self._plan["reset"]), "own": own, "note": note, "switches": switches,
                "caches": [{"id": r["id"], "title": r["title"], "note": r["note"], "count": len(r["files"]),
                            "bytes": sum(s for s, _ in r["files"].values())} for r in rows],
                "program": bool(core.claude_program()), "data": data, "app": app and app[0], "along": self._plan["along"]}

    def prepare(self, choice):
        """The backup. Afterwards the page asks the one question."""
        return self._answer(self._prepare, choice)

    def _prepare(self, choice):
        if self._plan is None:
            raise Refused("先看一遍清单。")
        self._ready = None
        requested = choice.get("caches", [])
        if not isinstance(requested, list) or not all(isinstance(k, str) for k in requested):
            raise Refused("缓存选择无效，请重新查看清单。")
        picked = {"caches": [c for c in choice.get("caches", ()) if c in self._plan["caches"]],
                  "switches": {tuple(k.split(":", 1)): bool(on) for k, on in choice.get("switches", {}).items()
                               if k in self._plan["switches"] and bool(on) != self._plan["switches"][k]},
                  "sign_out": choice.get("sign_out") is True, "data": choice.get("data") is True and self._plan["data"],
                  "app": self._plan["app"] if choice.get("app") is True else None}
        config, account = places()
        clear = choice.get("clear_account_cache") is True
        if clear and (not picked["sign_out"] or not core.claude_program()):
            raise Refused("清理账号缓存需要同时选择官方退出，并能找到 Claude Code 程序。")
        if choice.get("reset_id") is True or clear:
            paths = self._plan["reset"]
            if not paths or paths != haven_device_id.available(config, account):
                raise Refused("没有找到可安全重置的 Claude Code 配置，请重新查看清单。")
            picked["reset_id"] = haven_device_id.Reset(config, account, paths, reset_id=choice.get("reset_id") is True,
                                                        clear_account_cache=clear)
        full = choice.get("full_desktop") is True
        picked["data"] |= bool(not full and picked["app"] and self._plan["along"])
        scope = None
        if choice.get("standard") is True or full or clear:
            if "groups" not in self._plan:
                raise Refused("这个系统不支持所选清理方式。")
            if self._plan["profile"] != (config, account):
                raise Refused("Claude Code 配置位置变了，请重新查看清单。")
            if picked["data"] and not self._plan["local_data"]:
                raise Refused("桌面版数据无法单独安全移走，请保留应用并重新查看清单。")
            picked["caches"] = []
            scope = local_scope.Scope(config, self._plan["groups"], choice, picked["data"])
        if not any(picked.values()) and not (scope and scope.parts):
            raise Refused("什么都没选，所以没有备份，也没有清理。")
        data_paths = local_scope.data_paths if scope else desktop_data
        others = data_paths() if picked["data"] or (picked["app"] and not full) else {}
        if scope:
            picked["scope"] = scope
            others.update(scope.sources)
        self._cancel.clear()
        self._progress = {"done": 0, "total": 0}
        folder, manifest, total = back_up(config, account, others, self._cancel, self._progress, scope)
        if picked["caches"]:
            picked["cache_files"] = set(haven_cleanup_result.selected_cache_files(caches(config), picked["caches"]))
        listed = [f"移走 {len(picked['cache_files'])} 个缓存和日志文件"] if picked["caches"] else []
        off = sum(not on for on in picked["switches"].values())
        listed += [f"关掉 {off} 样用不上的工具"] * bool(off) + [f"重新打开 {len(picked['switches']) - off} 样"] * (off < len(picked["switches"]))
        if scope:
            listed += ["移走 " + path for path in scope.listed]
        if clear:
            listed.insert(0, "官方退出成功后，从当前配置和对应的自动备份清除 22 项名单内的账号缓存。撤回不会恢复这些字段")
        if (reset := picked.get("reset_id")) and reset.reset_id:
            listed.insert(0, f"重置 Claude Code 本地设备 ID，核对 {len(reset.paths) - 1} 份自动备份。撤回清理不会恢复旧 ID")
        if picked["sign_out"]:
            listed.insert(0 if clear else len(listed), "退出 Claude Code 的登录，之后要重新登录")
        else:
            listed.append("保留 Claude Code 登录" if scope else "不退出登录")
        if full:
            listed.append("移走桌面版本机登录状态、会话列表、未选文件夹时写的文件、Cowork 会话和虚拟机等数据。需要重新登录，这部分不随撤回自动恢复")
        if picked["data"]:
            listed.append("移走桌面版数据，包括 Code 会话列表、没选文件夹时写的文件、Cowork 的会话和记忆，保留本机登录")
        if picked["app"]:
            listed.append("移除桌面版应用" + ("，这个能撤回" if picked["app"][0] == "mac" else "，这一步撤不回，要用得重新安装"))
        parts = manifest["roots"]
        self._ready = (config, folder, manifest, picked)
        return {"size": size_words(total), "list": listed, "links": sum(len(p["links"]) for p in parts.values()),
                "login": ".credentials.json" in parts[PAYLOAD]["files"] or len(parts) > 1}

    def progress(self):
        total = self._progress.get("total")
        return min(99, self._progress["done"] * 100 // total) if total else 0

    def cancel(self):
        self._cancel.set()

    def apply(self):
        """Used once, right after the person agreed."""
        if self._ready is None or self._cancel.is_set():
            return {"done": False, "text": "还没有备份，先不动。"}
        closed = self._answer(lambda: _closed(self._ready[0]) or {})
        if not closed["done"]:  # The backup is still good for another try.
            return {**closed, "again": True}
        if self._cancel.is_set():
            return {"done": False, "text": "已取消，没有清理。"}
        ready, self._ready, self._plan = self._ready, None, None
        return self._answer(lambda: {**clean(*ready, cancel=self._cancel), "id": ready[1].name,
                                     "undo": (ready[1] / RECORD).is_file()})

    def undo(self, identity):
        if identity not in {row["id"] for row in copies() if row["undo"]}:
            return {"done": False, "text": "这一份没有可以撤回的。"}
        return self._answer(lambda: {"text": undo(config_snapshot.default_backup_root() / identity)})

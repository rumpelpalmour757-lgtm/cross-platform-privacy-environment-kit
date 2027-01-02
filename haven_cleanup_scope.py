"""Allowlisted cleanup for the two desktop platforms. Paths never come from the web view."""
from dataclasses import dataclass
from fnmatch import fnmatchcase
import os
from pathlib import Path

import config_snapshot as snapshot
import haven_core as core
import haven_cleanup as h
from haven_cleanup_result import Moves
import haven_telemetry_check as telemetry

# Each name is relative to the already selected Claude Code folder. Only two exact
# root-level usage logs are eligible. Never infer that a JSONL is a cache by extension.
CLI = {
    'cli-cache': ('cache', '可再生缓存'),
    'stats': ('stats-cache.json', '统计缓存'),
    'telemetry': ('telemetry', '待发送的遥测缓存'),
    'usage': ('usage.jsonl', '用量日志'),
    'usage-fix': ('usage.with-fix.jsonl', '修订用量日志'),
}
PROTECTED = frozenset('''CLAUDE.md agents backups commands debug file-history history.jsonl hooks
    mcp-servers plans plugins projects scheduled-tasks scripts session-env sessions settings.json
    settings.local.json skills tasks todos usage-data'''.split())
KEEP = {p.casefold() for p in PROTECTED} | {
    '.git', '.codex', '.claude', '.claude.json', 'claude-code-worktrees', 'git-worktrees.json', 'skill.md',
}
SYSTEM = 'system-cache'
FULL = 'desktop-local'
MAC = 'com.anthropic.claudefordesktop'
MAC_LOGS = ('Caches/claude-cli-nodejs', 'Caches/' + MAC + '*', 'Logs/Claude',
            'Logs/DiagnosticReports/Claude*', 'Application Support/CrashReporter/Claude*')
MAC_DATA = ('Application Support/Claude', 'Application Support/Claude-3p', 'Application Support/' + MAC,
            'HTTPStorages/' + MAC, 'Preferences/' + MAC + '.plist', 'Preferences/ByHost/' + MAC + '*.plist',
            'Saved Application State/' + MAC + '.savedState', 'WebKit/' + MAC)
PACKAGES = ('Claude_pzs8sxrjxfjjc', 'AnthropicPBC.Claude_fnn82j28hfe8t')
WIN_DATA = ('Claude-3p', 'Claude-Data/' + PACKAGES[0].lower(),
            *(f'Packages/{p}/LocalCache/Roaming/Claude' for p in PACKAGES))
WIN_LOGS = ('Claude/logs',)
CHANGED = '清单中的文件或目录发生变化，请重新查看清单。'


def locations():
    home = Path.home()
    if core.WINDOWS:
        local = Path(os.environ.get('LOCALAPPDATA') or home / 'AppData/Local')
        roaming = Path(os.environ.get('APPDATA') or home / 'AppData/Roaming')
        return {SYSTEM: (local, WIN_LOGS), FULL: (local, WIN_DATA), FULL + '-roaming': (roaming, ('Claude', 'Claude-3p'))}
    if core.MAC:
        return {SYSTEM: (home / 'Library', MAC_LOGS), FULL: (home / 'Library', MAC_DATA)}
    return {}


def _eligible(name):
    parts = Path(name).parts
    return (not name.casefold().endswith('.jsonl') and not any(p.casefold() in KEEP for p in parts)
            and not any(p.startswith('.user-data-left') for p in parts))


def _matches(name, patterns):
    parts = Path(name).parts
    if '..' in parts or Path(name).is_absolute() or not _eligible(name):
        return False
    return any(len(parts) >= len(Path(pattern).parts) and all(
        fnmatchcase(p, rule) for p, rule in zip(parts, Path(pattern).parts)) for pattern in patterns)


def data_paths():
    """Logs are part of the system option. Never process them a second time."""
    logs = 'desktop-4' if core.WINDOWS else 'desktop-2'
    paths = h.desktop_data()
    paths.pop(logs, None)
    for path in paths.values():
        try:
            snapshot.check_ancestors(path)
            snapshot.ensure_distinct(h.places()[0], path)
        except snapshot.SnapshotError:
            raise h.Refused('桌面版数据与受保护路径重合或含链接。') from None
    return paths


def data_item(name):
    return h._goes(name) and _eligible(name)


def system_restore(slot, name):
    """Re-derive both the root and the whitelist. Never trust a path in a saved record."""
    if slot == SYSTEM and slot in locations():
        base, patterns = locations()[slot]
        if not _matches(name, patterns):
            return False
        try:
            snapshot.check_ancestors((snapshot.local_path(base) / name).parent, allow_missing=True)
            return True
        except (snapshot.SnapshotError, OSError):
            return False
    return False


def _targets(base, patterns):
    """Expand only a leaf wildcard after validating every ancestor."""
    snapshot.check_ancestors(base, allow_missing=True)
    for pattern in patterns:
        path = base / pattern
        snapshot.check_ancestors(path.parent, allow_missing=True)
        if '*' not in pattern:
            yield path
        elif path.parent.is_dir():
            yield from sorted(p for p in path.parent.iterdir() if fnmatchcase(p.name, path.name))


@dataclass
class Group:
    base: Path
    files: dict
    targets: list

    def part(self):
        parents = {p.as_posix() for name in self.files for p in Path(name).parents if p != Path('.')}
        return {'files': {n: list(v) for n, v in self.files.items()}, 'folders': sorted(parents), 'links': {}}


def _collect(config, base, patterns, *, cli=False):
    if not base.is_absolute():
        raise snapshot.SnapshotError('absolute paths only')
    base = snapshot.local_path(base)
    group = Group(base, {}, [])
    for path in _targets(base, patterns):
        if not os.path.lexists(path):
            continue
        if not cli:
            snapshot.ensure_distinct(config, path)
            snapshot.ensure_distinct(snapshot.default_backup_root(), path)
        relative = path.relative_to(base).as_posix()
        kind = h._kind(os.lstat(h._io(path)))
        if cli and kind != ('dir' if relative in ('cache', 'telemetry') else 'file'):
            raise snapshot.SnapshotError('unexpected cache type')
        if relative.endswith('.plist') and kind != 'file':
            raise snapshot.SnapshotError('unexpected preference type')
        if kind not in ('dir', 'file'):
            raise snapshot.SnapshotError('unexpected item')
        count = len(group.files)
        for name, kind, info in h._walk(base, relative, descend=_eligible):
            if not _eligible(name) and not (cli and name in ('usage.jsonl', 'usage.with-fix.jsonl')):
                continue
            if kind == 'dir':
                if os.path.lexists(base / name / '.git'):
                    raise snapshot.SnapshotError('project')
                continue
            if kind != 'file' or info.st_nlink != 1:
                raise snapshot.SnapshotError('not a regular file')
            group.files[name] = (info.st_size, info.st_mtime_ns)
        if len(group.files) != count:
            group.targets.append(relative)
    return group


def _groups(config, key):
    if key in CLI:
        return {h.PAYLOAD: _collect(config, config, (CLI[key][0],), cli=True)}
    result = {}
    for slot, (base, patterns) in locations().items():
        if (key == 'system') != (slot == SYSTEM):
            continue
        result[slot] = _collect(config, base, patterns)
    return result


def catalog(config):
    rows, desktop, warnings, groups = [], None, [], {}
    for key in (*CLI, 'system', 'full'):
        title = CLI[key][1] if key in CLI else '系统里的 Claude 日志和缓存' if key == 'system' else '桌面版本机数据'
        try:
            group = _groups(config, key)
            files = [v for g in group.values() for v in g.files.values()]
        except (OSError, snapshot.SnapshotError):
            warnings.append(title + '含链接、项目或无法安全检查，已跳过。')
            continue
        if files:
            groups[key] = group
            row = {'id': key, 'title': title, 'count': len(files), 'bytes': sum(size for size, _ in files)}
            if key == 'full':
                desktop = row
            else:
                note = '只处理两份指定用量日志中的这一份，保留聊天记录' if key.startswith('usage') else '只移走清单里的文件'
                rows.append({**row, 'note': note})
    if os.environ.get('CLAUDE_USER_DATA_DIR'):
        warnings.append('只核对固定安装位置，未处理自选的桌面版数据路径。')
    data = {'bytes': 0, 'count': 0}
    if desktop:
        try:
            for path in data_paths().values():
                for name, kind, info in h._walk(path, descend=_eligible):
                    if kind == 'file' and data_item(name):
                        data['count'] += 1
                        data['bytes'] += info.st_size
        except (OSError, h.Refused):
            data = {'bytes': 0, 'count': 0}
    return {'caches': rows, 'desktop': desktop, 'data': data, 'warnings': warnings}, groups


class Scope:
    """Bind preview, backup, confirmation and move to the same roots and inventory."""
    def __init__(self, config, groups, choice, data):
        self.config = config
        requested = choice.get('caches', ())
        self.full = choice.get('full_desktop') is True
        if self.full and (data or choice.get('data') is True or 'full' not in groups):
            raise h.Refused('请只选择一种桌面版清理方式，并重新核对清单。')
        self.keys = [k for k in groups if k != 'full' and k in requested] + (['full'] if self.full else [])
        self.parts = {}
        self.listed = []
        for key in self.keys:
            for slot, group in groups[key].items():
                if not group.files:
                    continue
                self.parts.setdefault(slot, Group(group.base, {}, [])).files.update(group.files)
                prefix = ('Claude Code/' if slot == h.PAYLOAD else 'Library/' if core.MAC else
                          'AppData/Roaming/' if slot.endswith('-roaming') else 'AppData/Local/')
                self.listed.extend(prefix + name for name in group.targets)
        self.sources = {s: g.base for s, g in self.parts.items() if s != h.PAYLOAD}
        self.check()
        self.protected = {p for p in PROTECTED if os.path.lexists(config / p)}

    def _read(self, key):
        try:
            return _groups(self.config, key)
        except (OSError, snapshot.SnapshotError):
            raise h.Refused(CHANGED) from None

    def check(self, moved=False):
        current = {}
        for key in self.keys:
            for slot, group in self._read(key).items():
                if group.files:
                    current.setdefault(slot, Group(group.base, {}, [])).files.update(group.files)
        if current != ({} if moved else self.parts):
            raise h.Refused(CHANGED)

    def intact(self, folder, roots):
        record = roots[h.PAYLOAD]['files'].get('settings.json')
        backup = folder / h.PAYLOAD
        if record and not h._matches_content(backup / 'settings.json', record):
            return False
        return (telemetry.compare(backup, self.config) is True
                and all(os.path.lexists(self.config / n) for n in self.protected))

    def verify(self, folder, roots):
        if h.places()[0] != self.config or not self.intact(folder, roots):
            raise h.Refused('遥测设置、配置目录或受保护路径无法核对，没有清理。')
        self.check()
        for slot, group in self.parts.items():
            for name in group.files:
                record = roots[slot]['files'].get(name)
                if not h._matches_content(folder / slot / name, record) or not h._matches_content(group.base / name, record):
                    raise h.Refused('原文件或备份副本内容不符，已停止清理。')

    def move(self, folder, roots, result):
        try:
            self.check()
            h._closed(self.config)
            for full, title in ((False, '缓存和日志'), (True, '桌面版本机数据和登录状态')):
                counts = Moves()
                for slot, group in self.parts.items():
                    if slot.startswith(FULL) != full:
                        continue
                    h.put_away(group.base, folder / h.REMOVED / slot, group.part()['files'],
                               roots[slot]['files'], folder / slot, counts)
                    if counts.left or counts.unverified or counts.stopped:
                        counts.report(result, title, h.size_words)
                        return False
                if counts.moved:
                    counts.report(result, title, h.size_words)
            self.check(moved=True)
        except (h.Refused, OSError):
            result['lines'].append(['清理复核', '文件有变化或 Claude 已打开，后续步骤已停止。请保留备份。', False])
            return False
        return True

    def can_remove(self, app):
        """Windows may delete the entire package folder, including protected work."""
        try:
            self.check(moved=True)
            h._closed(self.config)
            if h.desktop_app() != app:
                return False
            if app[0] != 'msix':
                return True
            package = h.desktop_places()['desktop-2'].parents[2]
            snapshot.check_ancestors(package, allow_missing=True)
            return not any(kind != 'dir' for _, kind, _ in h._walk(package))
        except (h.Refused, OSError, snapshot.SnapshotError):
            return False

"""Separate opt-ins for local Claude Code IDs and account metadata. No Desktop or OS identifiers."""
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile

import config_snapshot as snapshot
import haven_account_cache as cache
import haven_core as core

_SPACE = re.compile(r'\s*')
_KEYS = ('userID', 'machineID')
_AUTO = re.compile(r'\.claude\.json\.backup\.[0-9]+')
_LIMIT = 16 * 1024 * 1024
_ERRORS = (InvalidOperation, OSError, ValueError, OverflowError, RecursionError, snapshot.SnapshotError)


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _read(path):
    snapshot.check_ancestors(path.parent)
    info = snapshot.checked_stat(path)
    if info.st_size > _LIMIT:
        raise ValueError
    data = snapshot.read_checked_file(path, info, _LIMIT)
    if data is None or len(data) != info.st_size:
        raise ValueError
    return data


def _targets(config, account):
    """Only the current account file and Claude Code's own timestamped copies."""
    snapshot.check_ancestors(config)
    snapshot.check_ancestors(account.parent)
    snapshot.check_ancestors(snapshot.local_path(snapshot.default_backup_root()), allow_missing=True)
    backups = config / 'backups'
    paths = []
    if os.path.lexists(backups):
        snapshot.check_ancestors(backups)
        paths = sorted(p for p in backups.iterdir() if _AUTO.fullmatch(p.name))
    paths.append(account)  # Replace the active file last.
    total = 0
    for path in paths:
        info = snapshot.checked_stat(path)
        total += info.st_size
        if not stat.S_ISREG(info.st_mode) or info.st_size > _LIMIT or total > 4 * _LIMIT:
            raise ValueError
    return tuple(paths)


def available(config, account):
    """Keep paths inside Python. No config or identifier is sent to the web view."""
    if core.WINDOWS or core.MAC:
        try:
            return _targets(config, account)
        except _ERRORS:
            pass
    return ()


def _invalid(_value):
    raise ValueError


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def _document(raw):
    encoding = 'utf-8-sig' if raw.startswith(b'\xef\xbb\xbf') else 'utf-8'
    text = raw.decode(encoding)
    decoder = json.JSONDecoder(object_pairs_hook=_unique, parse_constant=_invalid, parse_float=Decimal)
    data = decoder.decode(text)
    if not isinstance(data, dict):
        raise ValueError
    return data, text, encoding, decoder


def _check_ids(data):
    if not (data.keys() & _KEYS) or any(not isinstance(data[k], str) for k in _KEYS if k in data):
        raise ValueError


def _updated(raw, ids, clear_account_cache=False):
    """Edit only selected top-level fields. Preserve unrelated bytes, nested keys and numeric precision."""
    data, text, encoding, decoder = _document(raw)
    if ids:
        _check_ids(data)
    if clear_account_cache:
        text = cache.without_cache(text, decoder, data)
        data = {k: v for k, v in data.items() if k not in cache.ACCOUNT_CACHE_KEYS}
    # JSON is already validated. Skip whole nested values instead of matching field names inside them.
    changes = []
    pos = text.index('{') + 1
    for key in data if ids else ():
        start = text.index('"', pos)
        _, end = decoder.raw_decode(text, start)
        start = text.index(':', end) + 1
        start = _SPACE.match(text, start).end()
        _, pos = decoder.raw_decode(text, start)
        if key in ids:
            changes.append((start, pos, json.dumps(ids[key])))
    missing = [f'"{k}": "{v}"' for k, v in ids.items() if k not in data]
    if missing:
        changes.append((pos, pos, ', ' + ', '.join(missing)))
    for start, end, value in reversed(changes):
        text = text[:start] + value + text[end:]
    if decoder.decode(text) != {**data, **ids}:
        raise ValueError
    return text.encode(encoding)


def _replace(path, before, after):
    """Stage privately on the same volume. Never overwrite a file that has changed since validation."""
    snapshot.check_ancestors(path.parent)
    handle, name = tempfile.mkstemp(dir=path.parent, prefix='.haven-id-')
    try:
        with os.fdopen(handle, 'wb') as stream:
            snapshot.restrict_private_permissions(Path(name))
            stream.write(after)
            stream.flush()
            os.fsync(stream.fileno())
        if _read(Path(name)) != after or _read(path) != before:
            raise ValueError
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


@dataclass
class Reset:
    config: Path
    account: Path
    paths: tuple[Path, ...]
    reset_id: bool = True
    clear_account_cache: bool = False
    _prepared: object = field(default=None, init=False, repr=False)
    _without_ids: set = field(default_factory=set, init=False, repr=False)
    _expected: dict = field(default_factory=dict, init=False, repr=False)

    def prepare_logout(self, folder, manifest):
        """Before logout, require a verified byte-for-byte backup and supported documents."""
        self._prepared = None
        self._without_ids.clear()
        if not self.clear_account_cache:
            return False
        try:
            for path, raw in self.verify(folder, manifest):
                data = _document(raw)[0]
                if self.reset_id:
                    if path != self.account and not (data.keys() & _KEYS):
                        self._without_ids.add(path)
                    else:
                        _check_ids(data)
        except _ERRORS:
            return False
        self._prepared = manifest
        return True

    def still_current(self):
        """The official logout may have rewritten the file. Never overwrite its newer data."""
        try:
            current = available(self.config, self.account)
            if not current or current != self.paths or not self._expected:
                return False
            for path in current:
                data = _document(_read(path))[0]
                if self.clear_account_cache and data.keys() & cache.ACCOUNT_CACHE_KEYS:
                    return False
                if any(data.get(k) != v for k, v in self._expected[path].items()):
                    return False
            return True
        except _ERRORS:
            return False

    def verify(self, folder, manifest, after_logout=False):
        """Check both the source and the sealed copy using #52's in-memory backup manifest."""
        if not self.paths or self.paths != available(self.config, self.account):
            raise ValueError
        for path in self.paths:
            if path.is_relative_to(self.config):
                name = path.relative_to(self.config).as_posix()
                record = manifest['roots']['claude']['files'].get(name)
                saved = folder / 'claude' / name
            else:
                record = manifest['beside'].get('claude.json')
                saved = folder / 'claude.json'
            raw = _read(path)
            original = _read(saved)
            if not record or record[2] != _digest(original):
                raise ValueError
            if original != raw:
                if not after_logout or path != self.account:
                    raise ValueError
                if not cache.only_cache_removed(_document(original)[0], _document(raw)[0]):
                    raise ValueError
            yield path, raw

    def apply(self, folder, manifest):
        if not self.reset_id and not self.clear_account_cache:
            return '没有选择要修改的配置。', False
        if self.clear_account_cache and (self._prepared is None or self._prepared is not manifest):
            return '未核对退出前的配置，没有清理账号缓存。', False
        self._prepared = None
        self._expected.clear()
        written = []
        try:
            ids = {key: secrets.token_hex(32) for key in _KEYS} if self.reset_id else {}
            expected = {p: {} if p in self._without_ids else ids for p in self.paths}
            batch = [(p, raw, _updated(raw, expected[p], self.clear_account_cache))
                     for p, raw in self.verify(folder, manifest, self.clear_account_cache)]
            for path, before, after in batch:
                if before == after:
                    continue
                _replace(path, before, after)
                written.append((path, before, after))
            if self.paths != available(self.config, self.account) or any(_read(path) != after for path, _, after in batch):
                raise ValueError
        except _ERRORS:
            restored = True
            for path, before, after in reversed(written):
                try:
                    _replace(path, after, before)
                    if _read(path) != before:
                        restored = False
                except _ERRORS:
                    restored = False
            if not restored:
                return '写入中断，部分配置未能恢复。先不要启动 Claude，请核对这次完整备份。', False
            return ('写入中断，已恢复本次改过的配置。' if written else
                    '配置或备份无法核对，没有写入。请退出 Claude 后重新检查。'), False
        self._expected = expected
        if self.clear_account_cache:
            text = f'已核对 {len(batch)} 份配置，未发现所列账号缓存残留。'
            if self.reset_id:
                text += f'已重置 {len(batch) - len(self._without_ids)} 份配置中的 Claude Code 本地设备 ID。'
            return text + '撤回清理不会恢复这些字段。', True
        return f'已重置 Claude Code 本地设备 ID，核对了 {len(written)} 份配置。撤回清理不会恢复旧 ID。', True

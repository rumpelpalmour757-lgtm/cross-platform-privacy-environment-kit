#!/usr/bin/env python3
"""Offline, redacted audit of Claude account export archives and JSON files.

Reads local ZIP archives or JSON files from an official Claude account export
(manifest, light_metadata, reflections, frames, conversations) without making
any network request or writing raw identifiers (emails, names, UUIDs, IP
addresses, download tokens, or conversation text) to output.
"""

import argparse
from collections import Counter
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
import ipaddress
from itertools import islice, takewhile
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import warnings
import zipfile
import zlib

from build_routing import unique_json_object
from config_snapshot import (
    SnapshotError,
    check_ancestors,
    checked_stat,
    local_path,
    tolerate_unencodable_output,
)


SCHEMA_VERSION = 1
# Archives are read from disk member by member, so their size bounds disk reads, not memory.
MAX_ZIP_BYTES = 512 * 1024 * 1024
MAX_ZIP_ENTRIES = 10_000
# Largest single read zipfile may ask for. This also caps the central directory it loads at once.
MAX_ZIP_READ_BYTES = 4 * 1024 * 1024
# One JSON document is parsed in memory.
MAX_MEMBER_BYTES = 16 * 1024 * 1024
# Decompressed JSON per run: recognized names, and separately all other names, so that
# unrelated files cannot use up the budget of the files the checks need.
MAX_TOTAL_JSON_BYTES = 256 * 1024 * 1024
MAX_OTHER_JSON_BYTES = 64 * 1024 * 1024
MAX_DIR_FILES = 256
MAX_DIR_DEPTH = 4
MAX_LOGIN_EVENTS = 5_000
MAX_TIME_SPENT_ROWS = 20_000
MAX_DAY_SECONDS = 1_000_000
MAX_TEXT_CHARS = 100
READ_CHUNK_BYTES = 1024 * 1024
BURST_WINDOW_MINUTES = 60
BURST_MIN_LOGINS = 3

# No civil time zone is further ahead of UTC than this.
MAX_UTC_OFFSET_HOURS = 14.0

# Broad standard/DST UTC offset bounds (hours) for common countries where an
# ahead-of-UTC local date clearly conflicts with observed login countries.
WESTERN_HEMISPHERE_COUNTRIES = frozenset({
    "US", "CA", "MX", "BR", "AR", "CL", "CO", "PE", "EC", "UY", "VE", "CR", "PA",
})
COUNTRY_MAX_UTC_OFFSET_HOURS = {
    "US": -4.0,
    "CA": -2.5,
    "MX": -5.0,
    "BR": -2.0,
    "AR": -3.0,
    "CL": -3.0,
    "CO": -5.0,
    "PE": -5.0,
    "GB": 1.0,
    "IE": 1.0,
    "PT": 1.0,
    "DE": 2.0,
    "FR": 2.0,
    "NL": 2.0,
    "ES": 2.0,
    "IT": 2.0,
    "CH": 2.0,
    "SE": 2.0,
    "NO": 2.0,
    "SG": 8.0,
    "JP": 9.0,
    "KR": 9.0,
    "AU": 11.0,
    "NZ": 13.0,
}

MOBILE_OS_LABELS = frozenset({"iOS", "Android"})
MOBILE_BROWSER_LABELS = frozenset({"Claude", "Aibo", "Android"})

# Values from the export are printed only when they are on these lists.
OTHER_LABEL = "其他"
UNKNOWN_LABEL = "unknown"
UNKNOWN_VALUES = frozenset({"", "unknown", "other"})
# Filler text that says nothing about the system or browser.
PLACEHOLDER_VALUES = UNKNOWN_VALUES | {"n/a", "none", "null", "undefined", "redacted"}


def _label_map(*labels, **aliases):
    known = {label.lower(): label for label in labels}
    known.update({alias.replace("_", " "): label for alias, label in aliases.items()})
    return known


OS_LABELS = _label_map(
    "Windows", "Mac OS X", "Linux", "iOS", "Android", "Chrome OS",
    macos="Mac OS X", mac_os="Mac OS X", ipados="iOS", chromeos="Chrome OS",
    ubuntu="Linux", debian="Linux", fedora="Linux", arch_linux="Linux", red_hat="Linux",
)
BROWSER_LABELS = _label_map(
    "Chrome", "Chrome Mobile", "Chrome Mobile iOS", "Chrome Mobile WebView", "Chromium",
    "Safari", "Mobile Safari", "Mobile Safari UI/WKWebView", "Firefox", "Firefox Mobile",
    "Firefox iOS", "Edge", "Edge Mobile", "Opera", "Opera Mobile", "Samsung Internet",
    "Brave", "Vivaldi", "Electron", "Claude", "Aibo", "Android",
)
METHOD_LABELS = {name: name for name in (
    "magic_link", "google", "google_oauth", "apple", "apple_oauth", "microsoft", "microsoft_oauth",
    "sso", "saml", "oidc", "oauth", "password", "passkey", "email", "email_code", "phone", "sms",
)}
ARTIFACT_TYPE_LABELS = {name: name for name in (
    "code", "html", "react", "svg", "mermaid", "markdown", "text", "document", "image",
    "text/html", "text/markdown", "text/plain", "image/svg+xml",
    "application/vnd.ant.code", "application/vnd.ant.react", "application/vnd.ant.mermaid",
)}

# What a skipped file is called in the report. File names may hold personal data and are never printed.
KIND_LABELS = {
    "login_history": "登录历史",
    "time_spent": "使用时长",
    "users": "账号资料",
    "conversations": "对话列表",
    "artifacts": "作品列表",
    "manifest": "导出清单",
}
ALL_KINDS = tuple(KIND_LABELS)
# A second copy or part, such as "login_history (1).json", still belongs to its kind.
KNOWN_JSON_NAME = re.compile(
    r"(login_history|time_spent|users|conversations|artifacts)(?:[\s\d()_.-]|copy|副本)*\.json", re.ASCII)
OTHER_JSON = "其他 JSON 文件"
ARCHIVE = "压缩包"
NESTED_ARCHIVE = "压缩包内的压缩包"
SUBDIRECTORY = "子目录"
ARCHIVE_NAME = re.compile(r"(light_metadata|reflections|conversations|frames)(?:[-_]\d+)?\.zip", re.ASCII)
ARCHIVE_KINDS = {
    "light_metadata": ("users", "login_history"),
    "reflections": ("time_spent",),
    "conversations": ("conversations",),
    "frames": ("artifacts",),
}

TOO_LARGE = "超过大小上限"
TOO_MANY = "超过数量上限"
EMPTY = "空文件"
UNREADABLE = "无法读取或格式损坏"
WRONG_SHAPE = "结构与预期不符"
BAD_ROWS = "含无效条目"
UNRECOGNIZED = "内容未识别"
UNSAFE = "链接、特殊文件或不安全路径"
TOO_DEEP = "目录层级过深"
NOT_EXPANDED = "不会再次解压"


class ExportAuditError(ValueError):
    """Raised when an export file cannot be safely read or parsed."""


class _Skipped(ExportAuditError):
    """One file or archive member is left out; the rest of the audit goes on."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class _NotChecked:
    """Counts of what was left out, by generic category, and which data kinds that affects."""

    def __init__(self):
        self.counts = Counter()
        self.kinds = set()

    def add(self, category, reason, kinds=(), count=1):
        self.counts[(category, reason, tuple(kinds))] += count
        self.kinds.update(kinds)

    def add_json(self, name, reason):
        # Nothing was read that could settle it, so any mention of a known name counts.
        kinds = _kinds_mentioned(name)
        self.add(KIND_LABELS[kinds[0]] if kinds else OTHER_JSON, reason, kinds)

    def add_archive(self, name, reason, category=ARCHIVE):
        match = ARCHIVE_NAME.fullmatch(name.lower())
        self.add(category, reason, ARCHIVE_KINDS[match.group(1)] if match else ALL_KINDS)

    def add_file(self, name, reason):
        (self.add_archive if name.lower().endswith(".zip") else self.add_json)(name, reason)

    def report(self):
        return [
            {"category": category, "reason": reason, "count": count,
             "affects": [KIND_LABELS[kind] for kind in kinds]}
            for (category, reason, kinds), count in sorted(self.counts.items())
        ]


def _label(value, known):
    """Return (printable label, key for counting distinct values).

    The key is UNKNOWN_LABEL when the value cannot be compared with another one.
    """
    if value is None:
        return UNKNOWN_LABEL, UNKNOWN_LABEL
    if not isinstance(value, str):
        return OTHER_LABEL, UNKNOWN_LABEL
    text = " ".join(value.split()).lower()
    if text in PLACEHOLDER_VALUES:
        return UNKNOWN_LABEL, UNKNOWN_LABEL
    if text in known:
        return known[text], known[text]
    return OTHER_LABEL, f"{OTHER_LABEL}:{text}"


def _os_label(value):
    # Windows Phone and Windows Mobile are not desktop systems.
    if isinstance(value, str) and re.match(
            r"\s*windows\b(?!\s+(?:phone|mobile)\b)", value, re.IGNORECASE | re.ASCII):
        return "Windows", "Windows"
    return _label(value, OS_LABELS)


def _country_label(value):
    if value is None or (isinstance(value, str) and value.strip().lower() in UNKNOWN_VALUES):
        return "UNKNOWN"
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z]{2}", value.strip()):
        return value.strip().upper()
    return OTHER_LABEL


# Stands for a value that is present but not a short text or an ordinary number.
UNUSABLE = object()


def _scalar(value):
    """Keep only what a check can use, so that no part of a large document stays in memory."""
    if value is None or (isinstance(value, str) and len(value) <= MAX_TEXT_CHARS):
        return value
    if type(value) in (int, float) and abs(value) <= MAX_DAY_SECONDS:
        return value
    return UNUSABLE


def _login_row(row):
    client = row.get("user_agent") if isinstance(row.get("user_agent"), dict) else {}
    place = row.get("location_info") if isinstance(row.get("location_info"), dict) else {}
    return tuple(_scalar(value) for value in (
        row.get("timestamp"), row.get("ip_address"), row.get("method"),
        client.get("os_family"), client.get("browser_family"), place.get("country"),
    ))


def _usage_row(row):
    return tuple(_scalar(row.get(key)) for key in ("date", "seconds", "unfocused_seconds"))


def _parse_iso_utc(value, require_offset=False):
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            if require_offset:
                return None
            parsed = parsed.replace(tzinfo=timezone.utc)
        parsed = parsed.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        return None
    return parsed if 2000 <= parsed.year <= 2100 else None


def _parse_iso_date(value):
    if not isinstance(value, str) or len(value.strip()) != 10:
        return None
    try:
        parsed = date.fromisoformat(value.strip())
    except ValueError:
        return None
    return parsed if 2000 <= parsed.year <= 2100 else None


def _ip_address(raw_ip):
    """The parsed address, or None for anything that does not name one, such as "redacted" or 0.0.0.0."""
    if not isinstance(raw_ip, str):
        return None
    try:
        addr = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return None
    return None if addr.is_unspecified else addr


def _subnet_key(addr):
    prefix = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network((addr.packed, prefix), strict=False))


@contextmanager
def _open_regular(path: Path, max_bytes: int):
    """Open a regular, unlinked local file for reading, or raise _Skipped."""
    fd = -1
    try:
        path = local_path(path)
        check_ancestors(path.parent)
        info = checked_stat(path)
        if not stat.S_ISREG(info.st_mode):
            raise _Skipped(UNSAFE)
        if info.st_size <= 0:
            raise _Skipped(EMPTY)
        if info.st_size > max_bytes:
            raise _Skipped(TOO_LARGE)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        opened_stat = os.fstat(fd)
        if not stat.S_ISREG(opened_stat.st_mode) or not os.path.samestat(info, opened_stat):
            raise _Skipped(UNSAFE)
        stream = os.fdopen(fd, "rb")
        fd = -1
    except _Skipped:
        raise
    except SnapshotError:
        raise _Skipped(UNSAFE) from None
    except (OSError, RuntimeError, ValueError):
        raise _Skipped(UNREADABLE) from None
    finally:
        if fd >= 0:
            os.close(fd)
    with stream:
        yield stream


def _read_bounded(stream, max_bytes: int):
    chunks = []
    total = 0
    while chunk := stream.read(READ_CHUNK_BYTES):
        total += len(chunk)
        if total > max_bytes:
            raise _Skipped(TOO_LARGE)
        chunks.append(chunk)
    return b"".join(chunks)


class _BoundedZipSource:
    """File object for zipfile that refuses a read larger than MAX_ZIP_READ_BYTES.

    zipfile loads the whole central directory with one read of a size taken from the archive.
    """

    def __init__(self, stream, size):
        self._stream = stream
        self._size = size

    def read(self, size=-1):
        if size is None or size < 0:
            size = max(0, self._size - self._stream.tell())
        if size > MAX_ZIP_READ_BYTES:
            raise _Skipped(TOO_LARGE)
        return self._stream.read(size)

    def seek(self, offset, whence=os.SEEK_SET):
        return self._stream.seek(offset, whence)

    def tell(self):
        return self._stream.tell()

    def seekable(self):
        return True


def _parse_json_bytes(raw: bytes):
    if not raw.strip():
        raise _Skipped(EMPTY)
    try:
        return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_json_object)
    except (MemoryError, RecursionError, ValueError):
        raise _Skipped(UNREADABLE) from None


def _posix_member(member_name: str):
    return PurePosixPath(member_name.replace("\\", "/"))


def _kind_from_name(member_name: str):
    base = _posix_member(member_name).name.lower()
    if base.startswith("manifest") and base.endswith(".json"):
        return "manifest"
    match = KNOWN_JSON_NAME.fullmatch(base)
    return match.group(1) if match else None


def _kinds_mentioned(member_name: str):
    """Known kinds whose name appears anywhere in the file name, whatever the separators or letter case."""
    base = re.sub(r"[\W_]+", "", _posix_member(member_name).name.lower())
    return tuple(kind for kind in ALL_KINDS if kind.replace("_", "") in base)


def _read_order(name: str):
    """Sort key: likely export data first, so that other files cannot use up a count limit."""
    if name.lower().endswith(".zip") or _kind_from_name(name):
        return 0
    return 1 if _kinds_mentioned(name) else 2


def _kind_from_payload(payload):
    """Structural detection for renamed JSON files."""
    if isinstance(payload, dict):
        if "login_events" in payload:
            return "login_history"
        rows = payload.get("reflections")
        if isinstance(rows, list) and any(isinstance(row, dict) and "seconds" in row for row in rows):
            return "time_spent"
        if "data_files" in payload and "total_files" in payload:
            return "manifest"
        if "artifacts" in payload:
            return "artifacts"
    return None


LIST_KEYS = {"login_history": "login_events", "time_spent": "reflections", "artifacts": "artifacts"}


def _rows_of(kind, payload):
    """The list of rows a document of this kind holds, or None when the structure does not fit."""
    if kind in LIST_KEYS:
        payload = payload.get(LIST_KEYS[kind]) if isinstance(payload, dict) else None
    return payload if isinstance(payload, list) else None


def _expand_inputs(raw_paths, not_checked):
    if not raw_paths:
        raise ExportAuditError("Supply at least one local export ZIP, JSON file, or directory.")
    files = []
    seen = set()

    def _add(file_path: Path):
        key = os.path.normcase(os.path.abspath(file_path))
        if key not in seen:
            seen.add(key)
            files.append(file_path)

    def _skip_directory(_error=None):
        not_checked.add(SUBDIRECTORY, UNREADABLE, ALL_KINDS)

    for raw in raw_paths:
        try:
            candidate = local_path(Path(raw))
            check_ancestors(candidate.parent)
            info = checked_stat(candidate)
        except (OSError, RuntimeError, SnapshotError, ValueError):
            raise ExportAuditError("One of the supplied paths is missing, linked, or not local.") from None

        if stat.S_ISREG(info.st_mode):
            if candidate.suffix.lower() not in (".zip", ".json"):
                raise ExportAuditError("Only .zip and .json files are supported.")
            _add(candidate)
        elif stat.S_ISDIR(info.st_mode):
            candidates = []
            for root, dirs, names in os.walk(candidate, onerror=_skip_directory, followlinks=False):
                root_path = Path(root)
                kept = []
                for name in sorted(dirs):
                    try:
                        checked_stat(root_path / name)
                    except SnapshotError:
                        not_checked.add(SUBDIRECTORY, UNSAFE, ALL_KINDS)
                    except OSError:
                        _skip_directory()
                    else:
                        kept.append(name)
                if len(root_path.relative_to(candidate).parts) >= MAX_DIR_DEPTH:
                    if kept:
                        not_checked.add(SUBDIRECTORY, TOO_DEEP, ALL_KINDS, len(kept))
                    kept = []
                dirs[:] = kept
                for name in sorted(names):
                    if name.lower().endswith((".zip", ".json")):
                        candidates.append(root_path / name)
            candidates.sort(key=lambda path: _read_order(path.name))
            found = 0
            for path in candidates:
                try:
                    regular = stat.S_ISREG(checked_stat(path).st_mode)
                except SnapshotError:
                    regular = False
                except OSError:
                    not_checked.add_file(path.name, UNREADABLE)
                    continue
                if not regular:
                    not_checked.add_file(path.name, UNSAFE)
                elif found >= MAX_DIR_FILES:
                    not_checked.add_file(path.name, TOO_MANY)
                else:
                    found += 1
                    _add(path)
        else:
            raise ExportAuditError("Only regular local files and directories are supported.")

    if not files and not not_checked.counts:
        raise ExportAuditError("No .zip or .json export files were found in the supplied path(s).")
    return files


def _phone_state(user):
    """True or False when the export states it, None when the field is missing or unusable."""
    if "verified_phone_number" not in user:
        return None
    value = user["verified_phone_number"]
    if value is None or isinstance(value, bool):
        return bool(value)
    return bool(value.strip()) if isinstance(value, str) else None


class _Bundle:
    """The few fields the checks need, taken from every readable export file."""

    def __init__(self):
        self.manifests = []
        self.phone_states = Counter()
        self.login_events = []
        self.time_spent = []
        self._seen = {"login_history": Counter(), "time_spent": Counter()}
        self.artifacts_count = 0
        self.artifact_types = set()
        self.conversations_count = None
        self.sources_loaded = []
        self.not_checked = _NotChecked()
        self.known_budget = MAX_TOTAL_JSON_BYTES
        self.other_budget = MAX_OTHER_JSON_BYTES

    def incomplete(self, *kinds):
        return [KIND_LABELS[kind] for kind in kinds if kind in self.not_checked.kinds]

    def _keep_rows(self, kind, target, rows, project, limit):
        """Keep the needed fields of each row, once per row when several files repeat it.

        A folder may hold an archive and its extracted copy. Repeats inside one file are kept.
        """
        seen = self._seen[kind]
        in_file = Counter()
        over = 0
        for index, row in enumerate(rows):
            key = project(row)
            if in_file[key] < seen[key]:
                in_file[key] += 1
            elif len(target) < limit:
                target.append(key)
                seen[key] += 1
                in_file[key] += 1
            else:
                # The list is incomplete from here on, so the rest is only counted.
                over = len(rows) - index
                break
        if over:
            self.not_checked.add(KIND_LABELS[kind], TOO_MANY, (kind,), over)

    def drop_rows(self, kind, count):
        if count:
            self.not_checked.add(KIND_LABELS[kind], BAD_ROWS, (kind,), count)

    def ingest(self, kind, payload):
        if kind == "manifest":
            if not isinstance(payload, dict):
                raise _Skipped(WRONG_SHAPE)
            files = payload.get("data_files")
            total = payload.get("total_files")
            self.manifests.append({
                "created_at": _parse_iso_utc(payload.get("created_at"), require_offset=True),
                "total_files": total if type(total) is int and 0 <= total <= 1_000_000 else None,
                "has_links": isinstance(files, list) and any(
                    isinstance(entry, dict) and bool(entry.get("export_url")) for entry in files
                ),
            })
        else:
            rows = _rows_of(kind, payload)
            if rows is None:
                raise _Skipped(WRONG_SHAPE)
            if kind == "conversations":
                self.conversations_count = (self.conversations_count or 0) + len(rows)
            else:
                usable = [row for row in rows if isinstance(row, dict)]
                self.drop_rows(kind, len(rows) - len(usable))
                if kind == "users":
                    self.phone_states.update(_phone_state(row) for row in usable)
                elif kind == "login_history":
                    self._keep_rows(kind, self.login_events, usable, _login_row, MAX_LOGIN_EVENTS)
                elif kind == "time_spent":
                    self._keep_rows(kind, self.time_spent, usable, _usage_row, MAX_TIME_SPENT_ROWS)
                elif kind == "artifacts":
                    self.artifacts_count += len(usable)
                    self.artifact_types.update(_label(row.get("type"), ARTIFACT_TYPE_LABELS)[0] for row in usable)
        if kind not in self.sources_loaded:
            self.sources_loaded.append(kind)

    def _charge(self, kind, size):
        if kind:
            self.known_budget -= size
        else:
            self.other_budget -= size

    def read_json(self, name, declared_size, read):
        """Read, parse and take in one JSON document, or note that it was left out."""
        kind = _kind_from_name(name)
        try:
            budget = self.known_budget if kind else self.other_budget
            if declared_size > min(MAX_MEMBER_BYTES, budget):
                raise _Skipped(TOO_LARGE)
            # Archive members are charged before reading, so damaged ones use up the budget too.
            self._charge(kind, declared_size)
            raw = read(min(MAX_MEMBER_BYTES, budget))
            self._charge(kind, len(raw) - declared_size)
            payload = _parse_json_bytes(raw)
            del raw
            found = kind
            if kind is None or (kind != "manifest" and _rows_of(kind, payload) is None):
                # The name says nothing or something else: go by the structure.
                found = _kind_from_payload(payload) or kind
            if found is None:
                if payload:
                    raise _Skipped(UNRECOGNIZED)
                return
            try:
                self.ingest(found, payload)
            except _Skipped as exc:
                self.not_checked.add(KIND_LABELS[found], exc.reason, (found,))
        except _Skipped as exc:
            self.not_checked.add_json(name, exc.reason)


# Everything zipfile and zlib raise for damaged, encrypted or unsupported members.
ZIP_ERRORS = (
    zipfile.BadZipFile, zlib.error, EOFError, LookupError, MemoryError, OSError, OverflowError,
    RuntimeError, TypeError, ValueError, UserWarning, struct.error,
)


def _read_archive(path, bundle):
    skipped = bundle.not_checked
    try:
        with _open_regular(path, MAX_ZIP_BYTES) as stream, warnings.catch_warnings():
            # zipfile warns about overlapping entries with the raw member name; skip those members instead.
            warnings.simplefilter("error", UserWarning)
            source = _BoundedZipSource(stream, os.fstat(stream.fileno()).st_size)
            with zipfile.ZipFile(source, "r") as archive:
                members = []
                for info in archive.infolist():
                    # Some systems drop trailing spaces and dots, so they do not hide a data file.
                    name = _posix_member(info.filename.rstrip(" .")).as_posix()
                    if not name.lower().endswith((".json", ".zip")):
                        continue
                    if not info.is_dir():
                        members.append((name, info))
                    elif info.file_size or info.compress_size > 2:
                        # zipfile calls this a directory, yet it holds data (nothing compresses to 2 bytes).
                        skipped.add_file(_posix_member(name).name, UNREADABLE)
                members.sort(key=lambda member: _read_order(member[0]))
                for index, (name, info) in enumerate(members):
                    _read_member(archive, name, info, bundle, over_limit=index >= MAX_ZIP_ENTRIES)
    except _Skipped as exc:
        skipped.add_archive(path.name, exc.reason)
    except ZIP_ERRORS:
        skipped.add_archive(path.name, UNREADABLE)


def _read_member(archive, name, info, bundle, over_limit):
    posix = _posix_member(name)
    if over_limit:
        bundle.not_checked.add_file(posix.name, TOO_MANY)
    elif posix.is_absolute() or ".." in posix.parts or stat.S_ISLNK(info.external_attr >> 16):
        bundle.not_checked.add_file(posix.name, UNSAFE)
    elif name.lower().endswith(".zip"):
        bundle.not_checked.add_archive(posix.name, NOT_EXPANDED, NESTED_ARCHIVE)
    else:
        def read(limit):
            # Other methods are not used by exports, and LZMA can ask for gigabytes of dictionary.
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise _Skipped(UNREADABLE)
            try:
                with archive.open(info, "r") as member:
                    return _read_bounded(member, limit)
            except _Skipped:
                raise
            except ZIP_ERRORS:
                raise _Skipped(UNREADABLE) from None

        bundle.read_json(name, info.file_size, read)


def _load_export_bundle(raw_paths):
    bundle = _Bundle()
    for path in _expand_inputs(raw_paths, bundle.not_checked):
        if path.suffix.lower() == ".zip":
            _read_archive(path, bundle)
        else:
            def read(limit, path=path):
                try:
                    with _open_regular(path, limit) as stream:
                        return _read_bounded(stream, limit)
                except OSError:
                    # The disk can fail after the file was opened.
                    raise _Skipped(UNREADABLE) from None

            bundle.read_json(path.name, 0, read)

    if not bundle.sources_loaded:
        if bundle.not_checked.counts:
            raise ExportAuditError(
                "No usable Claude export data was found. "
                "Every candidate file was too large, over the count limit, empty, unsafe, damaged or not recognized."
            )
        raise ExportAuditError("No recognized Claude export JSON structures were found.")
    return bundle


def _is_switching(logins, clients, ips):
    return logins >= BURST_MIN_LOGINS and (clients >= 2 or ips >= 2)


def _analyze_login_events(raw_events, burst_window_minutes=BURST_WINDOW_MINUTES):
    dated = []
    for timestamp, *fields in raw_events:
        ts = _parse_iso_utc(timestamp)
        if ts is not None:
            dated.append((ts, fields))
    dated.sort(key=lambda pair: pair[0])

    ip_aliases = {}
    subnet_aliases = {}
    parsed = []

    for ts, (raw_ip, raw_method, raw_os, raw_browser, raw_country) in dated:
        ip_alias = sub_alias = "unknown"
        addr = _ip_address(raw_ip)
        if addr is not None:
            ip_alias = ip_aliases.setdefault(addr, f"IP#{len(ip_aliases) + 1}")
            sub_alias = subnet_aliases.setdefault(_subnet_key(addr), f"SUBNET#{len(subnet_aliases) + 1}")

        browser, browser_key = _label(raw_browser, BROWSER_LABELS)
        os_family, os_key = _os_label(raw_os)
        method, _ = _label(raw_method, METHOD_LABELS)
        # The operating system decides. Claude is also a desktop app, so the browser name
        # counts only when the system is unknown. None means the entry does not tell.
        if os_family not in (UNKNOWN_LABEL, OTHER_LABEL):
            mobile = os_family in MOBILE_OS_LABELS
        elif os_family == UNKNOWN_LABEL and browser in MOBILE_BROWSER_LABELS:
            mobile = True
        else:
            mobile = None

        parsed.append({
            "ts": ts,
            "timestampUtc": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ipAlias": ip_alias,
            "subnetAlias": sub_alias,
            "browserFamily": browser,
            "osFamily": os_family,
            "osKey": os_key,
            "browserKey": browser_key,
            "method": method,
            "country": _country_label(raw_country),
            "isMobileNative": mobile,
            "comparable": ip_alias != "unknown" and UNKNOWN_LABEL not in (os_key, browser_key),
        })

    parsed.sort(key=lambda item: item["ts"])
    if not parsed:
        return {
            "eventCount": 0,
            "spanDays": None,
            "firstTimestampUtc": None,
            "lastTimestampUtc": None,
            "distinctIpCount": 0,
            "distinctSubnetCount": 0,
            "countries": [],
            "osFamilies": [],
            "distinctOsCount": 0,
            "clientPairs": [],
            "methods": {},
            "mobileNativeEventCount": 0,
            "clientUndeterminedEventCount": 0,
            "burstWindowMinutes": burst_window_minutes,
            "peakBurst": None,
            "burstIncomparableEventCount": 0,
            "redactedTimeline": [],
        }

    # Pick the window to report: one that meets the switching threshold if there is any, then the
    # one with most logins, breaking ties by distinct clients + IPs.
    window = timedelta(minutes=burst_window_minutes)
    best = None
    incomparable = 0
    for i, start_ev in enumerate(parsed):
        slice_events = list(takewhile(lambda ev: ev["ts"] - start_ev["ts"] <= window, islice(parsed, i, None)))
        if len(slice_events) >= BURST_MIN_LOGINS:
            incomparable = max(incomparable, sum(1 for ev in slice_events if not ev["comparable"]))
        distinct_ips = {ev["ipAlias"] for ev in slice_events if ev["ipAlias"] != "unknown"}
        distinct_subs = {ev["subnetAlias"] for ev in slice_events if ev["subnetAlias"] != "unknown"}
        distinct_os = {ev["osKey"] for ev in slice_events if ev["osKey"] != UNKNOWN_LABEL}
        # A missing system or browser is not a difference. Count only what is known to differ.
        distinct_browsers = {ev["browserKey"] for ev in slice_events if ev["browserKey"] != UNKNOWN_LABEL}
        known_clients = {
            (ev["osKey"], ev["browserKey"]) for ev in slice_events
            if UNKNOWN_LABEL not in (ev["osKey"], ev["browserKey"])
        }
        client_count = max(len(known_clients), len(distinct_os), len(distinct_browsers))
        magic_links = sum(1 for ev in slice_events if ev["method"] == "magic_link")
        duration_min = round((slice_events[-1]["ts"] - slice_events[0]["ts"]).total_seconds() / 60.0, 1)
        score = (
            _is_switching(len(slice_events), client_count, len(distinct_ips)),
            len(slice_events), client_count, len(distinct_ips), len(distinct_os),
        )
        if best is None or score > best[0]:
            best = (score, {
                "eventCount": len(slice_events),
                "durationMinutes": duration_min,
                "startTimestampUtc": slice_events[0]["timestampUtc"],
                "endTimestampUtc": slice_events[-1]["timestampUtc"],
                "distinctIpCount": len(distinct_ips),
                "distinctSubnetCount": len(distinct_subs),
                "distinctOsCount": len(distinct_os),
                "distinctClientCount": client_count,
                "magicLinkCount": magic_links,
                "osFamilies": sorted({ev["osFamily"] for ev in slice_events if ev["osFamily"] != UNKNOWN_LABEL}),
                "clientPairs": sorted({f"{ev['osFamily']}/{ev['browserFamily']}" for ev in slice_events}),
            })

    span_days = round((parsed[-1]["ts"] - parsed[0]["ts"]).total_seconds() / 86400.0, 2)
    countries = sorted({ev["country"] for ev in parsed if ev["country"] != "UNKNOWN"})
    os_families = sorted({ev["osFamily"] for ev in parsed if ev["osFamily"] != "unknown"})
    client_pairs = sorted({f"{ev['osFamily']}/{ev['browserFamily']}" for ev in parsed})
    methods = dict(sorted(Counter(ev["method"] for ev in parsed).items()))
    mobile_count = sum(1 for ev in parsed if ev["isMobileNative"])

    redacted_timeline = [
        {
            "timestampUtc": ev["timestampUtc"],
            "ipAlias": ev["ipAlias"],
            "subnetAlias": ev["subnetAlias"],
            "country": ev["country"],
            "osFamily": ev["osFamily"],
            "browserFamily": ev["browserFamily"],
            "method": ev["method"],
        }
        for ev in parsed
    ]

    return {
        "eventCount": len(parsed),
        "spanDays": span_days,
        "firstTimestampUtc": parsed[0]["timestampUtc"],
        "lastTimestampUtc": parsed[-1]["timestampUtc"],
        "distinctIpCount": len(ip_aliases),
        "distinctSubnetCount": len(subnet_aliases),
        "countries": countries,
        "osFamilies": os_families,
        "distinctOsCount": len({ev["osKey"] for ev in parsed if ev["osKey"] != UNKNOWN_LABEL}),
        "clientPairs": client_pairs,
        "methods": methods,
        "mobileNativeEventCount": mobile_count,
        "clientUndeterminedEventCount": sum(1 for ev in parsed if ev["isMobileNative"] is None),
        "burstWindowMinutes": burst_window_minutes,
        "peakBurst": best[1] if best else None,
        # Most logins without a usable IP address or client in any window with enough logins to count.
        "burstIncomparableEventCount": incomparable,
        "redactedTimeline": redacted_timeline,
    }


def _analyze_time_spent(rows, ref_utc: datetime | None, countries: list[str]):
    valid = []
    for raw_day, seconds, unfocused in rows:
        day = _parse_iso_date(raw_day)
        numbers = (seconds, 0 if unfocused is None else unfocused)
        if day is None or not all(
            type(number) in (int, float) and 0 <= number <= MAX_DAY_SECONDS for number in numbers
        ):
            continue
        valid.append((day, int(numbers[0]), int(numbers[1])))

    reference = ref_utc.strftime("%Y-%m-%dT%H:%M:%SZ") if ref_utc else None
    if not valid:
        return {
            "daysRecorded": 0,
            "totalSeconds": 0,
            "unfocusedSeconds": 0,
            "unfocusedRatio": None,
            "minLocalDate": None,
            "maxLocalDate": None,
            "referenceUtc": reference,
            "referenceStatus": "usable" if ref_utc else "missing",
            "aheadOfUtcDetected": False,
            "minImpliedUtcOffsetHours": None,
            "conflictsWithLoginCountries": False,
        }

    valid.sort(key=lambda item: item[0])
    total_sec = sum(x[1] for x in valid)
    unfocused_sec = sum(x[2] for x in valid)
    ratio = round(unfocused_sec / total_sec, 3) if total_sec > 0 else None
    max_date = valid[-1][0]

    ahead_of_utc = False
    min_implied_offset = None
    conflicts_country = False
    reference_status = "missing" if ref_utc is None else "usable"

    if ref_utc is not None and max_date > ref_utc.date():
        # For local date to already be max_date at ref_utc, offset must push
        # ref_utc past midnight into max_date: (max_date 00:00Z - ref_utc).
        midnight_target = datetime(max_date.year, max_date.month, max_date.day, tzinfo=timezone.utc)
        needed_hours = (midnight_target - ref_utc).total_seconds() / 3600.0
        if needed_hours > MAX_UTC_OFFSET_HOURS:
            # No time zone explains this: the manifest belongs to another export or its time is wrong.
            reference_status = "invalid"
        else:
            ahead_of_utc = True
            min_implied_offset = round(math.ceil(needed_hours * 2) / 2.0, 1)
            max_country_offsets = [
                COUNTRY_MAX_UTC_OFFSET_HOURS[c] for c in countries if c in COUNTRY_MAX_UTC_OFFSET_HOURS
            ]
            if countries and len(max_country_offsets) == len(countries):
                conflicts_country = max(max_country_offsets) < needed_hours
            elif countries:
                conflicts_country = all(c in WESTERN_HEMISPHERE_COUNTRIES for c in countries)

    return {
        "daysRecorded": len(valid),
        "totalSeconds": total_sec,
        "unfocusedSeconds": unfocused_sec,
        "unfocusedRatio": ratio,
        "minLocalDate": valid[0][0].isoformat(),
        "maxLocalDate": max_date.isoformat(),
        "referenceUtc": reference,
        "referenceStatus": reference_status,
        "aheadOfUtcDetected": ahead_of_utc,
        "minImpliedUtcOffsetHours": min_implied_offset,
        "conflictsWithLoginCountries": conflicts_country,
    }


def audit_export_paths(paths, burst_window_minutes=BURST_WINDOW_MINUTES):
    """Analyze local Claude account export files and return a redacted report dict."""
    bundle = _load_export_bundle(paths)
    login = _analyze_login_events(bundle.login_events, burst_window_minutes=burst_window_minutes)
    bundle.drop_rows("login_history", len(bundle.login_events) - login["eventCount"])

    # Only the manifest says when the export was made. The last login or artifact can be weeks
    # older than the last usage day, so neither may stand in for it. A manifest without a usable
    # time could be the newest one, so then there is no reference either.
    created = [m["created_at"] for m in bundle.manifests]
    ref_utc = max(created) if created and None not in created else None
    manifest_total_files = next(
        (m["total_files"] for m in reversed(bundle.manifests) if m["total_files"] is not None), None)
    manifest_has_links = any(m["has_links"] for m in bundle.manifests)

    time_spent = _analyze_time_spent(bundle.time_spent, ref_utc, login["countries"])
    bundle.drop_rows("time_spent", len(bundle.time_spent) - time_spent["daysRecorded"])

    # Account baseline (strictly redacted: never output email, name, phone, or UUID).
    phone_verified = None
    if any(bundle.phone_states):
        phone_verified = True
    elif bundle.phone_states and None not in bundle.phone_states:
        phone_verified = False

    # Build structured checks using the kit's honest evidence tiers.
    checks = []

    # A check whose input was partly left out never passes. A signal found in what was read stays,
    # unless the missing part could overturn it.

    # 1. Timezone / local date split
    tz_missing = bundle.incomplete("time_spent", "manifest", "login_history")
    if time_spent["daysRecorded"] == 0:
        tz_status = "unknown"
        tz_detail = "没有可用的 time_spent.json 记录，无法核对客户端本地日期与出口地区时区。"
    elif time_spent["referenceStatus"] == "missing":
        tz_status = "unknown"
        tz_detail = (
            "没有可用的导出时间（manifest.json 的 created_at，需带时区；有多份时每份都要有），"
            "无法判断本地日期是否超前于 UTC。请只放同一次导出的文件，并把它的 manifest.json 一并放进来再运行。"
        )
    elif time_spent["referenceStatus"] == "invalid":
        tz_status = "unknown"
        tz_detail = (
            f"manifest.json 的导出时间 {time_spent['referenceUtc']} 比最晚使用日期 {time_spent['maxLocalDate']} "
            "早得超出任何时区能解释的范围（UTC+14），不能用作参考。请确认 manifest.json 与其余文件来自同一次导出。"
        )
    elif tz_missing:
        tz_status = "unknown"
        tz_detail = f"{'、'.join(tz_missing)}有内容未检查，无法判断本地日期与出口时区是否一致。"
    elif time_spent["conflictsWithLoginCountries"]:
        tz_status = "signal"
        tz_detail = (
            f"在参考 UTC 时间 {time_spent['referenceUtc']}，time_spent.json 已记录本地日期 "
            f"{time_spent['maxLocalDate']}（至少需 UTC+{time_spent['minImpliedUtcOffsetHours']:g} 及以东时区），"
            f"与已记录登录国家 {', '.join(login['countries'])} 的当地日历日期直接冲突。"
        )
    elif time_spent["aheadOfUtcDetected"]:
        tz_status = "signal"
        tz_detail = (
            f"在参考 UTC 时间 {time_spent['referenceUtc']}，time_spent.json 已出现超前于 UTC 的本地日期 "
            f"{time_spent['maxLocalDate']}（至少 UTC+{time_spent['minImpliedUtcOffsetHours']:g}）；请与实际出口所在时区对照。"
        )
    else:
        tz_status = "no_signal"
        tz_detail = (
            f"未在已记录的 {time_spent['daysRecorded']} 天 time_spent 日期（最晚 {time_spent['maxLocalDate']}）"
            "中观察到超前于参考 UTC 的跨日矛盾；仍无法证明浏览器/系统时区与出口完全一致。"
        )
    checks.append({
        "id": "timezone_date_split",
        "title": "客户端本地日期与出口时区一致性",
        "status": tz_status,
        "evidenceTier": "observed_export",
        "detail": tz_detail,
    })

    # 2. Rapid multi-client / multi-IP switching
    burst = login["peakBurst"]
    login_missing = bundle.incomplete("login_history")
    if login["eventCount"] == 0:
        sw_status = "unknown"
        sw_detail = "没有可用的 login_history.json 记录，无法核查登录频率与端侧切换。"
    else:
        burst_flag = burst is not None and _is_switching(
            burst["eventCount"], burst["distinctClientCount"], burst["distinctIpCount"])
        lifetime_os_flag = (
            not login_missing
            and login["distinctOsCount"] >= 3
            and login["spanDays"] is not None
            and login["spanDays"] <= 14.0
        )
        if burst_flag or lifetime_os_flag:
            sw_status = "signal"
            sw_detail = (
                f"在 {burst['durationMinutes']} 分钟窗口内记录到 {burst['eventCount']} 次登录"
                f"（{burst['distinctClientCount']} 种端侧组合、{burst['distinctOsCount']} 类系统、"
                f"{burst['distinctIpCount']} 个独立 IP / {burst['distinctSubnetCount']} 个网段、"
                f"{burst['magicLinkCount']} 次 magic_link）；全周期 {login['spanDays']} 天内共跨越 "
                f"{login['distinctOsCount']} 类系统（{', '.join(login['osFamilies'])}）。"
            )
        elif login_missing:
            sw_status = "unknown"
            sw_detail = f"已读到的 {login['eventCount']} 次登录未触发切换阈值，但登录历史有内容未检查，不能下结论。"
        elif login["burstIncomparableEventCount"]:
            sw_status = "unknown"
            sw_detail = (
                f"{burst_window_minutes} 分钟内有 {BURST_MIN_LOGINS} 次以上登录，其中 "
                f"{login['burstIncomparableEventCount']} 次缺少可用的 IP、系统或浏览器，无法比较是否切换，不能下结论。"
            )
        else:
            sw_status = "no_signal"
            sw_detail = (
                f"共 {login['eventCount']} 次登录，{burst_window_minutes} 分钟内峰值 {burst['eventCount']} 次，"
                f"未触发短时高频多端/多 IP 切换阈值。"
            )
    checks.append({
        "id": "rapid_multi_client_switch",
        "title": "短时多端 / 多系统 / 多出口切换",
        "status": sw_status,
        "evidenceTier": "observed_export",
        "detail": sw_detail,
    })

    # 3. Mobile native client surface
    if login["eventCount"] == 0:
        mob_status = "unknown"
        mob_detail = "没有可用的 login_history.json 记录，无法判断是否使用过原生移动端客户端。"
    elif login["mobileNativeEventCount"] > 0:
        mob_status = "signal"
        mob_detail = (
            f"检测到 {login['mobileNativeEventCount']} 次移动端（iOS / Android / Aibo）登录，"
            "导出数据不能可靠区分手机浏览器与原生 App。原生 App 相比隔离浏览器具有更多设备级系统语言、时区与权限边界，需按 mobile/README.md 单独复核。"
        )
    elif login_missing or login["clientUndeterminedEventCount"]:
        mob_status = "unknown"
        mob_detail = (
            f"已读到的 {login['eventCount']} 次登录中未确认移动端，其中 {login['clientUndeterminedEventCount']} 次无法判断系统"
            f"{'，另有登录历史内容未检查' if login_missing else ''}，不能下结论。"
        )
    else:
        mob_status = "no_signal"
        mob_detail = "已记录登录中未观察到原生移动端（iOS / Android）客户端条目。"
    checks.append({
        "id": "mobile_native_exposure",
        "title": "原生移动端客户端介入",
        "status": mob_status,
        "evidenceTier": "observed_export",
        "detail": mob_detail,
    })

    # 4. Account baseline fragility
    # Each note needs the whole of its own input: a partial login history would look short.
    notes = []
    gaps = bundle.incomplete("users", "login_history", "conversations", "time_spent")
    if phone_verified is False and "users" not in bundle.not_checked.kinds:
        notes.append("未绑定已验证手机号（verified_phone_number 为空）")
    if login["spanDays"] is not None and login["spanDays"] <= 14.0 and not login_missing:
        notes.append(f"可观测登录跨度仅 {login['spanDays']} 天")
    if bundle.conversations_count == 0 and "conversations" not in bundle.not_checked.kinds:
        notes.append("conversations.json 为空（0 条对话）")
    if (time_spent["unfocusedRatio"] is not None and time_spent["unfocusedRatio"] >= 0.4
            and "time_spent" not in bundle.not_checked.kinds):
        notes.append(f"time_spent 后台未聚焦占比 {time_spent['unfocusedRatio']:.1%}")
    unavailable = [label for label, absent in (
        ("手机验证字段", phone_verified is None),
        ("登录记录", login["eventCount"] == 0),
        ("对话列表", bundle.conversations_count is None),
        ("使用时长", time_spent["daysRecorded"] == 0),
    ) if absent]
    limits = []
    if unavailable:
        limits.append(f"缺少可用的{'、'.join(unavailable)}")
    if gaps:
        limits.append(f"{'、'.join(gaps)}有内容未检查")
    if notes:
        base_status = "signal"
        base_detail = "；".join(notes + limits) + "。"
    elif limits:
        base_status = "unknown"
        base_detail = "；".join(limits) + "，无法完整评估账号基础基线。"
    else:
        base_status = "no_signal"
        base_detail = "账号基础字段未见明显薄弱基线信号。"
    checks.append({
        "id": "account_baseline_profile",
        "title": "账号基础基线（手机验证 / 账龄 / 活跃形态）",
        "status": base_status,
        "evidenceTier": "observed_export",
        "detail": base_detail,
    })

    # 5. External blind spot (always unknown — consistent with environment_report.py)
    checks.append({
        "id": "server_side_enforcement_blind_spot",
        "title": "服务端风控裁决、IP 信誉库与支付/地区政策边界",
        "status": "unknown",
        "evidenceTier": "external_blind_spot",
        "detail": (
            "官方自助导出包不含 Anthropic 内部风控打分、商业 IP 信誉库（如 Spur/IPQS）、"
            "支付渠道关联或地区政策裁决日志；上述信号只说明导出包里的客观异常，不能单独认定为官方封号主因。"
        ),
    })

    counts = {
        "signal": sum(1 for c in checks if c["status"] == "signal"),
        "no_signal": sum(1 for c in checks if c["status"] == "no_signal"),
        "unknown": sum(1 for c in checks if c["status"] == "unknown"),
    }

    return {
        "schemaVersion": SCHEMA_VERSION,
        "scope": (
            "Offline redacted audit of local Claude account export files. "
            "No network requests were made. Emails, names, UUIDs, raw IP addresses, "
            "download URLs, and conversation text are omitted. Exact login times are kept."
        ),
        "networkCallsMade": 0,
        "sourcesLoaded": bundle.sources_loaded,
        "notChecked": bundle.not_checked.report(),
        "manifestNotice": {
            "manifestPresent": bool(bundle.manifests),
            "totalFilesDeclared": manifest_total_files,
            "containsDownloadLinks": manifest_has_links,
            "warning": (
                "manifest 文件含带令牌的个人导出下载链接，切勿提交到 Git 仓库或分享给他人。"
                if manifest_has_links else None
            ),
        },
        "accountBaseline": {
            "userRecords": bundle.phone_states.total(),
            "phoneVerified": phone_verified,
            "conversationsCount": bundle.conversations_count,
            "artifactsCount": bundle.artifacts_count,
            "artifactTypes": sorted(bundle.artifact_types),
        },
        "loginSummary": login,
        "timeSpentSummary": time_spent,
        "summary": {"counts": counts, "totalChecks": len(checks)},
        "checks": checks,
        "evidenceLimits": [
            "Export archives contain user-facing metadata and content only, not internal platform risk scores or enforcement decisions.",
            "IP addresses are anonymized locally into aliases and subnet counts; external proxy/reputation databases are never queried.",
            "Observed timezone, device-switching, or baseline signals do not establish legal eligibility or override platform Terms and supported-region policies.",
        ],
    }


def format_text_report(report: dict) -> str:
    labels = {"signal": "风险信号", "no_signal": "未见信号", "unknown": "待核实/盲区"}
    lines = [
        "Claude 账号导出包离线脱敏分析（仅本地只读，零联网，已省略邮箱/UUID/真实 IP/令牌）",
        "报告仍含精确登录时间，分享前请先看一遍。",
        f"已识别数据源：{', '.join(report['sourcesLoaded'])}",
        (
            f"汇总：风险信号 {report['summary']['counts']['signal']} 项，"
            f"未见信号 {report['summary']['counts']['no_signal']} 项，"
            f"待核实/盲区 {report['summary']['counts']['unknown']} 项"
        ),
    ]
    if report["notChecked"]:
        lines.append("未检查的内容（相关检查不会判为“未见信号”）：")
        for item in report["notChecked"]:
            affects = f"（可能影响：{'、'.join(item['affects'])}）" if item["affects"] else "（未识别，不计入任何检查）"
            lines.append(f"  - {item['category']}：{item['reason']}，{item['count']} 项{affects}")
    if report["manifestNotice"]["warning"]:
        lines.append(f"安全提醒：{report['manifestNotice']['warning']}")
    lines.append("")
    for idx, check in enumerate(report["checks"], 1):
        lines.append(f"{idx}. [{labels[check['status']]}] {check['title']}")
        lines.append(f"   {check['detail']}")
    timeline = report["loginSummary"]["redactedTimeline"]
    if timeline:
        lines.append("")
        lines.append("脱敏登录时间线（UTC）：")
        for row in timeline:
            lines.append(
                f"  - {row['timestampUtc']} | {row['country']} | {row['ipAlias']} ({row['subnetAlias']}) "
                f"| {row['osFamily']} / {row['browserFamily']} | {row['method']}"
            )
    return "\n".join(lines)


def main(argv=None) -> int:
    tolerate_unencodable_output()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "paths",
        nargs="+",
        type=Path,
        help="Local export .zip files, .json files, or a directory containing them.",
    )
    parser.add_argument(
        "--burst-minutes",
        type=int,
        default=BURST_WINDOW_MINUTES,
        help=f"Sliding window in minutes for rapid login switching check (default: {BURST_WINDOW_MINUTES}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Print the redacted structured JSON report instead of plain text.",
    )
    args = parser.parse_args(argv)
    if not 5 <= args.burst_minutes <= 1440:
        parser.exit(2, "Error: --burst-minutes must be between 5 and 1440.\n")
    try:
        report = audit_export_paths(args.paths, burst_window_minutes=args.burst_minutes)
    except ExportAuditError as exc:
        parser.exit(1, f"Error: {exc}\n")
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_text_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

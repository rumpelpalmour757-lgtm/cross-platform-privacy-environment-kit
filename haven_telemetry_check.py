"""Verify four Claude Code telemetry settings without reporting their names or values."""
from decimal import Decimal, InvalidOperation
import json
import os
from pathlib import Path

import config_snapshot as snapshot

_KEYS = ("DISABLE_TELEMETRY", "DO_NOT_TRACK", "DISABLE_ERROR_REPORTING",
         "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
_LIMIT = 16 * 1024 * 1024


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _invalid(_token):
    raise ValueError


def _settings(config):
    path = Path(config) / "settings.json"
    snapshot.check_ancestors(path.parent)
    try:
        info = snapshot.checked_stat(path)
    except FileNotFoundError:
        return {}
    if info.st_size > _LIMIT:
        raise ValueError
    raw = snapshot.read_checked_file(path, info, _LIMIT)
    after = snapshot.checked_stat(path)
    if (raw is None or not os.path.samestat(info, after) or info.st_mtime_ns != after.st_mtime_ns
            or not info.st_size == len(raw) == after.st_size):
        raise ValueError
    # Tag numbers so Python cannot equate true, 1 and 1.0, even inside nested values.
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique, parse_constant=_invalid,
                      parse_int=lambda n: (int, int(n)), parse_float=lambda n: (float, Decimal(n)))
    if not isinstance(data, dict) or not isinstance(env := data.get("env", {}), dict):
        raise ValueError
    return {key: env[key] for key in _KEYS if key in env}


def compare(backup_config, current_config):
    """True for exact inheritance (including absence), False for a change, None if unverifiable."""
    try:
        return _settings(backup_config) == _settings(current_config)
    except (OSError, ValueError, InvalidOperation, OverflowError, RecursionError, snapshot.SnapshotError):
        return None

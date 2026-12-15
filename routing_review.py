"""Offline, value-free comparison of two v2rayN / v2rayNG rule arrays."""

from collections import defaultdict, deque
import ipaddress
import json
import os
import re
import stat
import sys
from typing import NamedTuple

from build_routing import DOMAIN_LABEL, unique_json_object
from config_snapshot import (
    SnapshotError, check_ancestors, checked_stat, local_path, tolerate_unencodable_output,
)

MAX_BYTES = 16 * 1024 * 1024
MAX_RULES = 512
MAX_ENTRIES = 500_000
ACTIONS = {"direct": "直连", "proxy": "代理", "block": "阻断"}
FIELDS = {"remarks", "outboundTag", "enabled", "port", "network", "domain", "ip"}
USAGE = "用法  python3 routing_review.py 旧规则.json 新规则.json（只读，0 表示已对比，2 表示未完成）"


class _Match(NamedTuple):
    domain: tuple
    ip: tuple
    port: str
    network: str


class _Rule(NamedTuple):
    match: _Match
    action: str
    enabled: bool


def _read(path):
    path = local_path(path)
    check_ancestors(path.parent)
    info = checked_stat(path)
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_BYTES:
        raise ValueError
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError
        raw = stream.read(MAX_BYTES + 1)
        if len(raw) != info.st_size:
            raise ValueError
        for current in (os.fstat(stream.fileno()), checked_stat(path)):
            if (not os.path.samestat(info, current) or current.st_size != info.st_size
                    or current.st_mtime_ns != info.st_mtime_ns):
                raise ValueError
    # Also bound JSON container and scalar counts before allocating Python objects.
    if raw.count(b"[") + raw.count(b"{") > 4096 or raw.count(b",") > MAX_ENTRIES + 8192:
        raise ValueError
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_json_object)


def _entries(rule, field):
    if field not in rule:
        return ()
    items = rule[field]
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_ENTRIES:
        raise ValueError
    for item in items:
        if not isinstance(item, str) or not 0 < len(item) <= 265:
            raise ValueError
        kind, _, value = item.partition(":")
        if field == "ip":
            if kind == "geoip":
                if not re.fullmatch(r"[a-z0-9_!-]+", value):
                    raise ValueError
            elif "%" in item:
                raise ValueError
            else:
                ipaddress.ip_network(item)
        elif kind in ("geosite", "keyword"):
            if not re.fullmatch(r"[a-zA-Z0-9.!_@-]+", value):
                raise ValueError
        elif kind not in ("domain", "full") or len(value) > 253 or not all(
                DOMAIN_LABEL.fullmatch(label) for label in value.lower().split(".")):
            raise ValueError
    return tuple(items)


def _load(path):
    rows = _read(path)
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_RULES:
        raise ValueError
    rules = []
    total = 0
    for row in rows:
        if not isinstance(row, dict) or row.keys() - FIELDS or not isinstance(row.get("remarks", ""), str):
            raise ValueError
        action, enabled = row.get("outboundTag"), row.get("enabled")
        if not isinstance(action, str) or action not in ACTIONS or not isinstance(enabled, bool):
            raise ValueError
        network, port = row.get("network", ""), row.get("port", "")
        if "network" in row and network not in ("tcp", "udp", "tcp,udp", "udp,tcp"):
            raise ValueError
        if "port" in row:
            if not isinstance(port, str) or not re.fullmatch(r"[0-9]{1,5}(-[0-9]{1,5})?", port):
                raise ValueError
            ends = [int(p) for p in port.split("-")]
            if not ends[0] <= ends[-1] <= 65535:
                raise ValueError
        match = _Match(_entries(row, "domain"), _entries(row, "ip"), port, network)
        total += len(match.domain) + len(match.ip)
        if not any(match) or total > MAX_ENTRIES:
            raise ValueError
        rules.append(_Rule(match, action, enabled))
    return rules


def _tail(rules):
    last = "无启用规则"
    fallback = "未声明"
    shadowed = False
    for i, rule in enumerate(rules, 1):
        if not rule.enabled:
            continue
        last = f"第 {i} 条{ACTIONS[rule.action]}"
        if fallback != "未声明":
            shadowed = True
        elif rule.match == _Match((), (), "0-65535", ""):
            fallback = last
    return f"末条启用规则为{last}，全端口兜底{fallback}" + ("，其后仍有启用规则，可能被遮挡" if shadowed else "")


def _item_diff(before, after, field, label):
    def active(rows):
        return {entry for rule in rows if rule.enabled for entry in getattr(rule.match, field)}
    old, new = active(before), active(after)
    return f"{label}表达式（启用去重） {len(old)} → {len(new)}，新增 {len(new - old)}，移除 {len(old - new)}"


def review_files(before, after) -> str:
    """Only controlled labels and counts leave this function, including errors."""
    try:
        old, new = _load(before), _load(after)
    except (OSError, RuntimeError, TypeError, ValueError, SnapshotError, OverflowError):
        raise ValueError("未完成对比。请选择工具包格式的本地 UTF-8 JSON 规则数组，勿选链接或完整客户端配置。"
                         "每份最多 16 MiB、512 条规则、50 万个域名与 IP 条目。") from None

    # Pair repeated selectors in occurrence order. Ignore free-text labels.
    positions = defaultdict(deque)
    for i, rule in enumerate(old):
        positions[rule.match].append(i)
    indices = []
    switched = toggled = 0
    for rule in new:
        if positions[rule.match]:
            i = positions[rule.match].popleft()
            indices.append(i)
            switched += old[i].action != rule.action
            toggled += old[i].enabled != rule.enabled
    common = len(indices)
    order = "已变化" if indices != sorted(indices) else ("未变化" if common >= 2 else "可比项不足")
    first = next((i for i, (a, b) in enumerate(zip(old, new), 1) if a != b), min(len(old), len(new)) + 1)
    return "\n".join([
        f"规则 {len(old)} → {len(new)} 条，启用 {sum(r.enabled for r in old)} → {sum(r.enabled for r in new)} 条",
        f"匹配条件新增 {len(new) - common} 条，移除 {len(old) - common} 条。共同条件的相对顺序{order}。",
        f"共同条件中，动作变化 {switched} 条，启用状态变化 {toggled} 条。",
        _item_diff(old, new, "domain", "域名"),
        _item_diff(old, new, "ip", "IP"),
        "旧版  " + _tail(old),
        "新版  " + _tail(new),
        ("未见规则差异（忽略备注）。" if old == new else
         f"从第 {first} 条起有差异。请复核优先级和范围，变动可能影响日常应用。"),
        "条件修改按一删一增统计，重复条件按出现顺序配对。仅识别单独的 0-65535 全端口兜底。",
        "只对比文件内容，未展开分类库、推断客户端默认动作或验证实际流量。没有应用改动。",
    ])


def main(argv=None):
    tolerate_unencodable_output()
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print(USAGE)
        return 0 if args in (["--help"], ["-h"]) else 2
    try:
        print(review_files(*args))
    except ValueError as error:
        print(error)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

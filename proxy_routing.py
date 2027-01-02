"""Put the repository's own ecosystem routing into the proxy program a person already uses, and take it out.

The rules come from build_routing unchanged. Lines, nodes, subscriptions and the person's own rule sets stay.
Each program gets them where it keeps its own additions, so a subscription update does not wipe them.
"""
from contextlib import closing
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import sys
import tempfile

import build_routing

WINDOWS, MAC = sys.platform == "win32", sys.platform == "darwin"
NAME, PARTY_ID = "Claude Haven 生态分流", "claudehaven"
VERGE = "io.github.clash-verge-rev.clash-verge-rev"
# Process name without .exe, lower case. `auto`: this module can put the rules in by itself.
PROGRAMS = {
    "v2rayn": ("v2rayN", ("v2rayn",)),
    "verge": ("Clash Verge", ("clash-verge", "clash verge")),
    "party": ("Clash Party", ("mihomo-party", "clash-party", "clash party")),
    "shadowrocket": ("小火箭", ("shadowrocket",)),
    "flclash": ("FlClash", ("flclash",)),
    "nyanpasu": ("Clash Nyanpasu", ("clash-nyanpasu", "clash nyanpasu")),
    "cfw": ("Clash for Windows", ("clash for windows",)),
    "hiddify": ("Hiddify", ("hiddify",)),
    "nekoray": ("NekoRay", ("nekoray", "nekobox")),
    "surge": ("Surge", ("surge",)),
}
AUTO = ("v2rayn", "verge", "party")
EXPORT = {"flclash": "clash", "nyanpasu": "clash", "cfw": "clash", "hiddify": "singbox", "nekoray": "singbox"}


class Refused(Exception):
    """A reason in words for the person. Nothing was changed."""


# --- Reading and writing their files -----------------------------------------------------------------

def _read(path):
    """YAML 1.2 as both Clash programs read it: `no` is a word, `1e5` in an identity stays text."""
    import yaml

    class Loader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
        pass
    Loader.yaml_implicit_resolvers = {}
    for tag, pattern, first in (("null", r"~|null|Null|NULL|", ["~", "n", "N", ""]),
                                ("bool", r"true|True|TRUE|false|False|FALSE", list("tTfF")),
                                ("int", r"[-+]?[0-9]+", list("-+0123456789")),
                                ("float", r"[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?", list("-+.0123456789")),
                                ("merge", r"<<", ["<"])):
        Loader.add_implicit_resolver("tag:yaml.org,2002:" + tag, re.compile(f"(?:{pattern})$"), first)
    Loader.add_constructor("tag:yaml.org,2002:int", lambda loader, node: int(node.value))
    try:
        return yaml.load(path.read_text("utf-8-sig"), Loader)
    except FileNotFoundError:
        return None
    except (UnicodeError, yaml.YAMLError) as error:
        raise Refused("它的设置文件读不懂，没有改动。") from error


def _write(path, data):
    """JSON is YAML too, and leaves no doubt about what is text. The program rewrites it in its own style later."""
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".haven-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
        if path.exists():
            shutil.copymode(path, name)
        os.replace(name, path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


def _rows(value):
    return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []


# --- The rules ---------------------------------------------------------------------------------------

def clash_rules(group):
    """main's Clash rules, with its PROXY placeholder replaced by the person's own group, as its comment says."""
    lines = [line[4:] for line in build_routing.build_clash_yaml().splitlines() if line.startswith("  - ")]
    return [",".join(group if part == "PROXY" else part for part in line.split(",")) for line in lines]


def _block(rules):
    """(start, group) of this kit's rules inside a list, or None."""
    rules = rules if isinstance(rules, list) else []
    marker = "DOMAIN-SUFFIX,claude.ai,"
    for rule in rules:
        if isinstance(rule, str) and rule.startswith(marker):
            block = clash_rules(rule[len(marker):])
            for start in range(len(rules) - len(block) + 1):
                if rules[start:start + len(block)] == block:
                    return start, rule[len(marker):]
    return None


def _without(rules):
    rules = list(rules) if isinstance(rules, list) else []
    while found := _block(rules):
        del rules[found[0]:found[0] + len(clash_rules(found[1]))]
    return rules


def groups(profile):
    """Names of the person's proxy groups, the likeliest first: where unmatched traffic ends up today."""
    rows = {}
    for group in _rows((profile or {}).get("proxy-groups") if isinstance(profile, dict) else None):
        name, members = group.get("name"), group.get("proxies")
        members = [m for m in members if isinstance(m, str)] if isinstance(members, list) else []
        if (isinstance(name, str) and name and "," not in name and name == name.strip()
                and not any(ord(c) < 32 for c in name)
                and (not members or members[0] not in ("DIRECT", "REJECT", "REJECT-DROP", "PASS"))):
            rows[name] = members
    rules = profile.get("rules") if isinstance(profile, dict) else None
    last = next((r.split(",")[1].strip() for r in reversed(rules if isinstance(rules, list) else [])
                 if isinstance(r, str) and r.startswith("MATCH,")), None)
    seen = set()
    while last in rows and last not in seen:
        seen.add(last)
        if not rows[last] or rows[last][0] not in rows:
            break
        last = rows[last][0]
    return sorted(rows, key=lambda name: name != last)


# --- v2rayN ------------------------------------------------------------------------------------------

def _database(folder):
    path = folder / "guiNDB.db"
    if not path.is_file():
        raise Refused("v2rayN 还没有自己的设置。先打开它一次，再回来。")
    return closing(sqlite3.connect(path, timeout=10))


def _columns(db):
    columns = [row[1] for row in db.execute("PRAGMA table_info(RoutingItem)")]
    if not {"Id", "Remarks", "RuleSet", "RuleNum", "IsActive", "Sort"} <= set(columns):
        raise Refused("这个 v2rayN 太旧，放不进去。先在它里面检查更新，再回来。")
    return columns


def _identity():
    return str(5 * 10**18 + secrets.randbelow(4 * 10**18))


def _key(rules):
    """Rules as v2rayN means them. It drops the last catch-all into a field of its own and adds identities."""
    def words(rule, name):
        value = rule.get(name) or rule.get(name[0].upper() + name[1:])
        return tuple(value) if isinstance(value, list) else value or None
    rows = [tuple(words(r, n) for n in ("outboundTag", "domain", "ip", "port", "network", "process")) for r in _rows(rules)]
    return [r for r in rows if r != ("proxy", None, None, "0-65535", None, None)]


def _v2rayn_sets(db):
    found, wanted = [], _key(build_routing.build_rules(claude_ecosystem=True))
    for identity, name, rules, active in db.execute("SELECT Id, Remarks, RuleSet, IsActive FROM RoutingItem ORDER BY Sort"):
        try:
            same = _key(json.loads(rules or "[]")) == wanted
        except ValueError:
            same = False
        found.append({"id": identity, "ours": name == NAME, "same": same, "active": bool(active)})
    return found


def _v2rayn_state(folder):
    with _database(folder) as db:
        _columns(db)
        sets = _v2rayn_sets(db)
    active = next((s for s in sets if s["active"]), None)
    return {"on": bool(active and active["same"]), "ours": any(s["ours"] for s in sets)}


def _v2rayn_put(folder, record):
    rules = [{"Id": _identity(), **{k[0].upper() + k[1:]: v for k, v in rule.items()}}
             for rule in build_routing.build_rules(claude_ecosystem=True)]
    with _database(folder) as db, db:
        columns, sets = _columns(db), _v2rayn_sets(db)
        ours = next((s["id"] for s in sets if s["ours"]), None)
        if before := next((s["id"] for s in sets if s["active"] and not s["ours"]), None):
            record["active"] = before
        values = {"Remarks": NAME, "RuleSet": json.dumps(rules, ensure_ascii=False), "RuleNum": len(rules),
                  "RuleVersion": 0, "FinalOutboundTag": None, "IsActive": 1}
        if not ours:
            sort = db.execute("SELECT COALESCE(MAX(Sort), 0) + 1 FROM RoutingItem").fetchone()[0]
            values |= {"Id": _identity(), "Url": "", "Enabled": 1, "Sort": sort}
        values = {k: v for k, v in values.items() if k in columns}
        db.execute("UPDATE RoutingItem SET IsActive = 0")
        if ours:
            db.execute(f"UPDATE RoutingItem SET {', '.join(k + ' = ?' for k in values)} WHERE Id = ?", [*values.values(), ours])
        else:
            db.execute(f"INSERT INTO RoutingItem ({', '.join(values)}) VALUES ({', '.join('?' * len(values))})", [*values.values()])


def _v2rayn_undo(folder, record):
    with _database(folder) as db, db:
        _columns(db)
        sets = _v2rayn_sets(db)
        if not any(s["ours"] for s in sets):
            raise Refused("里面没有我们放的分流。")
        others = [s["id"] for s in sets if not s["ours"]]
        if any(s["active"] and s["ours"] for s in sets):
            if not others:
                raise Refused("它里面只剩这一套分流，去掉就没有规则了，所以没有动。")
            back = record.get("active") if record.get("active") in others else others[0]
            db.execute("UPDATE RoutingItem SET IsActive = (Id = ?)", [back])
        db.execute("DELETE FROM RoutingItem WHERE Remarks = ?", [NAME])


# --- The two Clash programs --------------------------------------------------------------------------

def _inside(folder, name):
    """A file of the program itself, never a path out of its folder."""
    if not isinstance(name, str) or not re.fullmatch(r"[\w.-]{1,80}", name) or name.startswith("."):
        raise Refused("它的设置和预想的不一样，没有改动。")
    return folder / name


def _verge(folder):
    """(the person's profile file, the rule additions that belong to it)"""
    index = _read(folder / "profiles.yaml")
    index = index if isinstance(index, dict) else {}
    items = {r.get("uid"): r for r in _rows(index.get("items")) if r.get("uid")}
    current = items.get(index.get("current"))
    if not current:
        raise Refused("Clash Verge 里还没有在用的订阅。先在它里面导入订阅，再回来。")
    option = current.get("option")
    extra = items.get(option.get("rules")) if isinstance(option, dict) else None
    if not extra or extra.get("type") != "rules":
        raise Refused("在 Clash Verge 的订阅上点右键，选「编辑规则」并保存一次，再回来。")
    return _inside(folder / "profiles", current.get("file")), _inside(folder / "profiles", extra.get("file"))


def _verge_state(folder):
    profile, extra = _verge(folder)
    found = _block((_read(extra) or {}).get("prepend"))
    running = _read(folder / "clash-verge.yaml")
    live = _block(running.get("rules")) if isinstance(running, dict) else None
    return {"on": bool(found and live), "ours": bool(found), "group": found and found[1], "groups": groups(_read(profile))}


def _verge_change(folder, group):
    _, extra = _verge(folder)
    data = _read(extra) or {}
    if not isinstance(data, dict):
        raise Refused("它的设置和预想的不一样，没有改动。")
    rules = _without(data.get("prepend"))
    _write(extra, {**data, "prepend": (clash_rules(group) if group else []) + rules,
                   "append": data.get("append") or [], "delete": data.get("delete") or []})


def _party(folder):
    index = _read(folder / "profile.yaml")
    index = index if isinstance(index, dict) else {}
    current = next((r for r in _rows(index.get("items")) if r.get("id") == index.get("current")), None)
    if not current:
        raise Refused("Clash Party 里还没有在用的订阅。先在它里面导入订阅，再回来。")
    return index, current, _inside(folder / "profiles", f"{current['id']}.yaml")


def _party_state(folder):
    _, current, profile = _party(folder)
    data = _read(folder / "override" / f"{PARTY_ID}.yaml")
    found = _block(data.get("+rules")) if isinstance(data, dict) and PARTY_ID in (current.get("override") or []) else None
    running = _read(folder / "work/config.yaml")
    live = _block(running.get("rules")) if isinstance(running, dict) else None
    return {"on": bool(found and live), "ours": bool(found), "group": found and found[1], "groups": groups(_read(profile))}


def _party_change(folder, group):
    """Its own override, tied to the subscription in use: another subscription may not have this group."""
    index, current, _ = _party(folder)
    listing = _read(folder / "override.yaml")
    listing = listing if isinstance(listing, dict) else {}
    others = [r for r in _rows(listing.get("items")) if r.get("id") != PARTY_ID]
    rows = _rows(index.get("items"))
    for row in rows:
        kept = [x for x in row.get("override") or [] if x != PARTY_ID]
        if kept or row.get("override"):
            row["override"] = kept
    rules = folder / "override" / f"{PARTY_ID}.yaml"
    if group:
        rules.parent.mkdir(exist_ok=True)
        _write(rules, {"+rules": clash_rules(group)})
        others.append({"id": PARTY_ID, "name": NAME, "type": "local", "ext": "yaml", "global": False, "updated": 0})
        _write(folder / "override.yaml", {**listing, "items": others})
        current["override"] = [*(current.get("override") or []), PARTY_ID]
        _write(folder / "profile.yaml", index)
    else:
        _write(folder / "profile.yaml", index)
        _write(folder / "override.yaml", {**listing, "items": others})
        rules.unlink(missing_ok=True)


# --- What the window calls ---------------------------------------------------------------------------

def folder(program, settings=None):
    """Where the program keeps its settings. v2rayN's folder is found by haven_core."""
    if program == "v2rayn":
        return settings
    if WINDOWS:
        base = Path(os.environ["APPDATA"])
    elif MAC:
        base = Path.home() / "Library/Application Support"
    elif program == "verge":
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    place = base / (VERGE if program == "verge" else "mihomo-party")
    return place if (place / ("profiles.yaml" if program == "verge" else "profile.yaml")).is_file() else None


def programs(names, settings=None):
    """What is running or has settings here, running ones first. `names` are the processes of this computer."""
    found = []
    for key, (title, processes) in PROGRAMS.items():
        running, place = any(n in names for n in processes), folder(key, settings) if key in AUTO else None
        if running or place:
            found.append({"id": key, "name": title, "running": running, "folder": place,
                          "file": "iphone" if key == "shadowrocket" else EXPORT.get(key),
                          "can": "put" if key in AUTO else "template" if key == "shadowrocket" else
                          "export" if key in EXPORT else "look"})
    return sorted(found, key=lambda r: not r["running"])


_STATE = {"v2rayn": _v2rayn_state, "verge": _verge_state, "party": _party_state}


def state(row):
    """on: the running rules are ours. ours: we put them there. wait: there, and not used yet."""
    if row["can"] != "put":
        return {}
    if not row["folder"]:
        return {"why": f"没找到 {row['name']} 的设置。先打开它一次，再回来。"}
    try:
        return _STATE[row["id"]](row["folder"])
    except Refused as error:
        return {"why": str(error)}
    except (OSError, sqlite3.Error, ValueError, TypeError, AttributeError):
        return {"why": "它的设置读不出来，没有改动。"}


def _keep(row, place):
    """The files as they were before this kit first touched them, for this person only."""
    target = place / row["id"]
    if target.exists():
        return
    target.mkdir(mode=0o700, parents=True)
    base = row["folder"]
    if row["id"] == "v2rayn":
        with _database(base) as db, closing(sqlite3.connect(target / "guiNDB.db")) as copy:
            db.backup(copy)
        return
    files = [_verge(base)[1]] if row["id"] == "verge" else [base / "profile.yaml", base / "override.yaml"]
    for path in files:
        if path.is_file():
            shutil.copyfile(path, target / path.name)


def change(row, group, place):
    """Put the rules in (`group` only matters for Clash) or, with None, take them out. Words on refusal."""
    if row["can"] != "put" or not row["folder"]:
        raise Refused(f"{row['name']} 还不能自动放。")
    if row["id"] == "party" and row["running"]:
        raise Refused("先从托盘退出 Clash Party，再点一次。它开着的时候会把改动盖掉。")
    if group and row["id"] != "v2rayn" and group not in state(row).get("groups", ()):
        raise Refused("没有这个代理组，请重新选。")
    note = place / "record.json"
    try:
        record = json.loads(note.read_text("utf-8"))
        record = record if isinstance(record, dict) else {}
    except (OSError, ValueError):
        record = {}
    _keep(row, place)
    if row["id"] == "v2rayn":
        (_v2rayn_put if group else _v2rayn_undo)(row["folder"], record)
        _write(note, record)
    else:
        if not group and not state(row).get("ours"):
            raise Refused("里面没有我们放的分流。")
        (_verge_change if row["id"] == "verge" else _party_change)(row["folder"], group)
    if not group:
        shutil.rmtree(place / row["id"], ignore_errors=True)

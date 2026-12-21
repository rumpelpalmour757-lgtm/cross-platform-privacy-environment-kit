#!/usr/bin/env python3
"""Offline, redacted audit of Claude account export archives and JSON files.

Reads local ZIP archives or JSON files from an official Claude account export
(manifest, light_metadata, reflections, frames, conversations) without making
any network request or writing raw identifiers (emails, names, UUIDs, IP
addresses, download tokens, or conversation text) to output.
"""

import argparse
from collections import Counter
from datetime import date, datetime, timedelta, timezone
import ipaddress
import json
import math
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import zipfile

from build_routing import unique_json_object
from config_snapshot import (
    SnapshotError,
    check_ancestors,
    checked_stat,
    local_path,
    tolerate_unencodable_output,
)


SCHEMA_VERSION = 1
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_ZIP_ENTRIES = 256
MAX_DIR_FILES = 64
BURST_WINDOW_MINUTES = 60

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

MOBILE_OS_MARKERS = frozenset({"ios", "android"})
MOBILE_BROWSER_MARKERS = frozenset({"claude", "aibo", "android"})


class ExportAuditError(ValueError):
    """Raised when an export file cannot be safely read or parsed."""


def _parse_iso_utc(value):
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _parse_iso_date(value):
    if not isinstance(value, str) or len(value.strip()) != 10:
        return None
    try:
        return date.fromisoformat(value.strip())
    except ValueError:
        return None


def _subnet_key(raw_ip):
    if not isinstance(raw_ip, str) or not raw_ip.strip():
        return None
    try:
        addr = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return None
    prefix = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))


def _read_regular_bytes(path: Path, max_bytes: int):
    try:
        path = local_path(path)
        check_ancestors(path.parent)
        info = checked_stat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size <= 0 or info.st_size > max_bytes:
            raise ExportAuditError("Input file must be a non-empty regular local file within size limits.")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            opened_stat = os.fstat(fd)
            if not stat.S_ISREG(opened_stat.st_mode) or not os.path.samestat(info, opened_stat):
                raise ExportAuditError("Input file changed or is not a regular local file.")
            with os.fdopen(fd, "rb") as stream:
                fd = -1
                data = stream.read(max_bytes + 1)
        finally:
            if fd >= 0:
                os.close(fd)
    except ExportAuditError:
        raise
    except (OSError, RuntimeError, SnapshotError, ValueError):
        raise ExportAuditError("Could not safely open a local export file (links and special files are refused).") from None

    if len(data) > max_bytes:
        raise ExportAuditError("Input file exceeds the offline size limit.")
    return data


def _parse_json_bytes(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_json_object)
    except (RecursionError, UnicodeError, ValueError):
        raise ExportAuditError("Export file contains invalid or deeply nested JSON.") from None


def _classify_json_name(member_name: str, payload):
    posix = PurePosixPath(member_name.replace("\\", "/"))
    if posix.is_absolute() or ".." in posix.parts:
        return None
    base = posix.name.lower()
    if base == "users.json":
        return "users"
    if base == "login_history.json":
        return "login_history"
    if base == "time_spent.json":
        return "time_spent"
    if base == "artifacts.json":
        return "artifacts"
    if base == "conversations.json":
        return "conversations"
    if base.startswith("manifest") and base.endswith(".json"):
        return "manifest"
    # Fallback structural detection for renamed single JSON files.
    if isinstance(payload, dict):
        if "login_events" in payload:
            return "login_history"
        if "reflections" in payload and any(isinstance(x, dict) and "seconds" in x for x in (payload.get("reflections") or [])):
            return "time_spent"
        if "data_files" in payload and "total_files" in payload:
            return "manifest"
        if "artifacts" in payload:
            return "artifacts"
    return None


def _expand_inputs(raw_paths):
    if not raw_paths:
        raise ExportAuditError("Supply at least one local export ZIP, JSON file, or directory.")
    files = []
    seen = set()

    def _add(file_path: Path):
        resolved = file_path.resolve()
        if resolved in seen:
            return
        seen.add(resolved)
        files.append(file_path)

    for raw in raw_paths:
        try:
            candidate = local_path(Path(raw))
            check_ancestors(candidate.parent)
            info = checked_stat(candidate)
        except (OSError, RuntimeError, SnapshotError, ValueError):
            raise ExportAuditError("One of the supplied paths is missing, linked, or not local.") from None

        if stat.S_ISREG(info.st_mode):
            _add(candidate)
        elif stat.S_ISDIR(info.st_mode):
            found = 0
            for root, dirs, names in os.walk(candidate, followlinks=False):
                root_path = Path(root)
                rel_depth = len(root_path.relative_to(candidate).parts)
                if rel_depth >= 2:
                    dirs[:] = []
                else:
                    kept = []
                    for d in sorted(dirs):
                        sub = root_path / d
                        try:
                            if not sub.is_symlink() and stat.S_ISDIR(checked_stat(sub).st_mode):
                                kept.append(d)
                        except (OSError, SnapshotError):
                            pass
                    dirs[:] = kept
                for name in sorted(names):
                    if not name.lower().endswith((".zip", ".json")):
                        continue
                    item = root_path / name
                    try:
                        item_stat = checked_stat(item)
                    except (OSError, SnapshotError):
                        continue
                    if stat.S_ISREG(item_stat.st_mode):
                        _add(item)
                        found += 1
                        if found >= MAX_DIR_FILES:
                            break
                if found >= MAX_DIR_FILES:
                    break
        else:
            raise ExportAuditError("Only regular local files and directories are supported.")

    if not files:
        raise ExportAuditError("No .zip or .json export files were found in the supplied path(s).")
    return files


def _load_export_bundle(raw_paths):
    bundle = {
        "manifests": [],
        "users": [],
        "login_events": [],
        "time_spent": [],
        "artifacts": [],
        "conversations_count": None,
        "sources_loaded": [],
    }
    input_files = _expand_inputs(raw_paths)

    def _ingest_payload(kind, payload):
        if kind == "manifest" and isinstance(payload, dict):
            bundle["manifests"].append(payload)
        elif kind == "users" and isinstance(payload, list):
            bundle["users"].extend(item for item in payload if isinstance(item, dict))
        elif kind == "login_history" and isinstance(payload, dict):
            events = payload.get("login_events")
            if isinstance(events, list):
                bundle["login_events"].extend(item for item in events if isinstance(item, dict))
        elif kind == "time_spent" and isinstance(payload, dict):
            rows = payload.get("reflections")
            if isinstance(rows, list):
                bundle["time_spent"].extend(item for item in rows if isinstance(item, dict))
        elif kind == "artifacts" and isinstance(payload, dict):
            rows = payload.get("artifacts")
            if isinstance(rows, list):
                bundle["artifacts"].extend(item for item in rows if isinstance(item, dict))
        elif kind == "conversations" and isinstance(payload, list):
            bundle["conversations_count"] = (bundle["conversations_count"] or 0) + len(payload)
        else:
            return False
        if kind not in bundle["sources_loaded"]:
            bundle["sources_loaded"].append(kind)
        return True

    for path in input_files:
        suffix = path.suffix.lower()
        if suffix == ".zip":
            raw_zip = _read_regular_bytes(path, MAX_FILE_BYTES)
            try:
                from io import BytesIO
                with zipfile.ZipFile(BytesIO(raw_zip), "r") as zf:
                    infos = zf.infolist()
                    if len(infos) > MAX_ZIP_ENTRIES:
                        raise ExportAuditError("ZIP archive contains too many entries.")
                    for info in infos:
                        if info.is_dir() or not info.filename.lower().endswith(".json"):
                            continue
                        if info.file_size > MAX_MEMBER_BYTES:
                            raise ExportAuditError("A JSON member inside the ZIP archive exceeds the size limit.")
                        with zf.open(info, "r") as member:
                            member_bytes = member.read(MAX_MEMBER_BYTES + 1)
                        if len(member_bytes) > MAX_MEMBER_BYTES:
                            raise ExportAuditError("A JSON member inside the ZIP archive exceeds the size limit.")
                        payload = _parse_json_bytes(member_bytes)
                        kind = _classify_json_name(info.filename, payload)
                        if kind is not None:
                            _ingest_payload(kind, payload)
            except ExportAuditError:
                raise
            except (zipfile.BadZipFile, OSError, RuntimeError):
                raise ExportAuditError("Could not read a supplied ZIP archive.") from None
        elif suffix == ".json":
            raw_json = _read_regular_bytes(path, MAX_MEMBER_BYTES)
            payload = _parse_json_bytes(raw_json)
            kind = _classify_json_name(path.name, payload)
            if kind is not None:
                _ingest_payload(kind, payload)
        else:
            raise ExportAuditError("Only .zip and .json files are supported.")

    if not bundle["sources_loaded"]:
        raise ExportAuditError("No recognized Claude export JSON structures were found.")
    return bundle


def _analyze_login_events(raw_events, burst_window_minutes=BURST_WINDOW_MINUTES):
    dated = []
    for ev in raw_events:
        ts = _parse_iso_utc(ev.get("timestamp"))
        if ts is not None:
            dated.append((ts, ev))
    dated.sort(key=lambda pair: pair[0])

    ip_aliases = {}
    subnet_aliases = {}
    parsed = []

    for ts, ev in dated:
        raw_ip = str(ev.get("ip_address") or "").strip()
        if raw_ip:
            if raw_ip not in ip_aliases:
                ip_aliases[raw_ip] = f"IP#{len(ip_aliases) + 1}"
            ip_alias = ip_aliases[raw_ip]
        else:
            ip_alias = "unknown"

        sub = _subnet_key(raw_ip)
        if sub:
            if sub not in subnet_aliases:
                subnet_aliases[sub] = f"SUBNET#{len(subnet_aliases) + 1}"
            sub_alias = subnet_aliases[sub]
        else:
            sub_alias = "unknown"

        ua = ev.get("user_agent") if isinstance(ev.get("user_agent"), dict) else {}
        browser = str(ua.get("browser_family") or "unknown").strip() or "unknown"
        os_family = str(ua.get("os_family") or "unknown").strip() or "unknown"
        device = str(ua.get("device_family") or "unknown").strip() or "unknown"
        method = str(ev.get("method") or "unknown").strip() or "unknown"
        loc = ev.get("location_info") if isinstance(ev.get("location_info"), dict) else {}
        country = str(loc.get("country") or "unknown").strip().upper() or "UNKNOWN"

        parsed.append({
            "ts": ts,
            "timestampUtc": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ipAlias": ip_alias,
            "subnetAlias": sub_alias,
            "browserFamily": browser,
            "osFamily": os_family,
            "deviceFamily": device,
            "method": method,
            "country": country,
            "isMobileNative": (
                os_family.lower() in MOBILE_OS_MARKERS
                or browser.lower() in MOBILE_BROWSER_MARKERS
            ),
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
            "clientPairs": [],
            "methods": {},
            "mobileNativeEventCount": 0,
            "burstWindowMinutes": burst_window_minutes,
            "peakBurst": None,
            "redactedTimeline": [],
        }

    # Find densest burst window (most logins, breaking ties by distinct clients + IPs).
    window = timedelta(minutes=burst_window_minutes)
    best = None
    for i, start_ev in enumerate(parsed):
        end_ts = start_ev["ts"] + window
        slice_events = [ev for ev in parsed[i:] if ev["ts"] <= end_ts]
        distinct_ips = {ev["ipAlias"] for ev in slice_events if ev["ipAlias"] != "unknown"}
        distinct_subs = {ev["subnetAlias"] for ev in slice_events if ev["subnetAlias"] != "unknown"}
        distinct_os = {ev["osFamily"] for ev in slice_events if ev["osFamily"] != "unknown"}
        distinct_clients = {f"{ev['osFamily']}/{ev['browserFamily']}" for ev in slice_events}
        magic_links = sum(1 for ev in slice_events if ev["method"] == "magic_link")
        duration_min = round((slice_events[-1]["ts"] - slice_events[0]["ts"]).total_seconds() / 60.0, 1)
        score = (len(slice_events), len(distinct_clients), len(distinct_ips), len(distinct_os))
        if best is None or score > best[0]:
            best = (score, {
                "eventCount": len(slice_events),
                "durationMinutes": duration_min,
                "startTimestampUtc": slice_events[0]["timestampUtc"],
                "endTimestampUtc": slice_events[-1]["timestampUtc"],
                "distinctIpCount": len(distinct_ips),
                "distinctSubnetCount": len(distinct_subs),
                "distinctOsCount": len(distinct_os),
                "distinctClientCount": len(distinct_clients),
                "magicLinkCount": magic_links,
                "osFamilies": sorted(distinct_os),
                "clientPairs": sorted(distinct_clients),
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
        "clientPairs": client_pairs,
        "methods": methods,
        "mobileNativeEventCount": mobile_count,
        "burstWindowMinutes": burst_window_minutes,
        "peakBurst": best[1] if best else None,
        "redactedTimeline": redacted_timeline,
    }


def _analyze_time_spent(rows, ref_utc: datetime | None, countries: list[str]):
    valid = []
    for row in rows:
        d = _parse_iso_date(row.get("date"))
        secs = row.get("seconds")
        unfocused = row.get("unfocused_seconds")
        if d is None or not isinstance(secs, (int, float)) or isinstance(secs, bool):
            continue
        unfocused_val = unfocused if isinstance(unfocused, (int, float)) and not isinstance(unfocused, bool) else 0
        valid.append((d, int(secs), int(unfocused_val)))

    if not valid:
        return {
            "daysRecorded": 0,
            "totalSeconds": 0,
            "unfocusedSeconds": 0,
            "unfocusedRatio": None,
            "minLocalDate": None,
            "maxLocalDate": None,
            "referenceUtc": ref_utc.strftime("%Y-%m-%dT%H:%M:%SZ") if ref_utc else None,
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

    if ref_utc is not None:
        ref_date = ref_utc.date()
        if max_date > ref_date:
            ahead_of_utc = True
            # For local date to already be max_date at ref_utc, offset must push
            # ref_utc past midnight into max_date: (max_date 00:00Z - ref_utc).
            midnight_target = datetime(max_date.year, max_date.month, max_date.day, tzinfo=timezone.utc)
            needed_hours = (midnight_target - ref_utc).total_seconds() / 3600.0
            min_implied_offset = round(math.ceil(needed_hours * 2) / 2.0, 1)
            if countries:
                max_country_offsets = [
                    COUNTRY_MAX_UTC_OFFSET_HOURS[c]
                    for c in countries
                    if c in COUNTRY_MAX_UTC_OFFSET_HOURS
                ]
                if len(max_country_offsets) == len(countries):
                    if max(max_country_offsets) < needed_hours:
                        conflicts_country = True
                elif all(c in WESTERN_HEMISPHERE_COUNTRIES for c in countries):
                    conflicts_country = True

    return {
        "daysRecorded": len(valid),
        "totalSeconds": total_sec,
        "unfocusedSeconds": unfocused_sec,
        "unfocusedRatio": ratio,
        "minLocalDate": valid[0][0].isoformat(),
        "maxLocalDate": max_date.isoformat(),
        "referenceUtc": ref_utc.strftime("%Y-%m-%dT%H:%M:%SZ") if ref_utc else None,
        "aheadOfUtcDetected": ahead_of_utc,
        "minImpliedUtcOffsetHours": min_implied_offset,
        "conflictsWithLoginCountries": conflicts_country,
    }


def audit_export_paths(paths, burst_window_minutes=BURST_WINDOW_MINUTES):
    """Analyze local Claude account export files and return a redacted report dict."""
    bundle = _load_export_bundle(paths)
    login = _analyze_login_events(bundle["login_events"], burst_window_minutes=burst_window_minutes)

    # Determine latest reference UTC timestamp (prefer manifest.created_at, else latest event/artifact).
    ref_candidates = []
    manifest_has_links = False
    manifest_total_files = None
    for m in bundle["manifests"]:
        ts = _parse_iso_utc(m.get("created_at"))
        if ts is not None:
            ref_candidates.append(ts)
        if isinstance(m.get("total_files"), int) and not isinstance(m.get("total_files"), bool):
            manifest_total_files = m["total_files"]
        for entry in (m.get("data_files") or []):
            if isinstance(entry, dict) and entry.get("export_url"):
                manifest_has_links = True
    if login["lastTimestampUtc"]:
        ts = _parse_iso_utc(login["lastTimestampUtc"])
        if ts is not None:
            ref_candidates.append(ts)
    for art in bundle["artifacts"]:
        for key in ("updated_at", "created_at"):
            ts = _parse_iso_utc(art.get(key))
            if ts is not None:
                ref_candidates.append(ts)
    ref_utc = max(ref_candidates) if ref_candidates else None

    time_spent = _analyze_time_spent(bundle["time_spent"], ref_utc, login["countries"])

    # Account baseline (strictly redacted: never output email, name, phone, or UUID).
    phone_verified = None
    if bundle["users"]:
        phone_verified = any(bool(u.get("verified_phone_number")) for u in bundle["users"])
    artifact_types = sorted({str(a.get("type") or "unknown") for a in bundle["artifacts"]})

    # Build structured checks using the kit's honest evidence tiers.
    checks = []

    # 1. Timezone / local date split
    if time_spent["daysRecorded"] == 0:
        tz_status = "unknown"
        tz_detail = "导出样本中未包含 time_spent.json，无法核对客户端本地日期与出口地区时区。"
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
    if login["eventCount"] == 0:
        sw_status = "unknown"
        sw_detail = "导出样本中未包含 login_history.json，无法核查登录频率与端侧切换。"
    else:
        burst_flag = (
            burst is not None
            and burst["eventCount"] >= 3
            and (burst["distinctClientCount"] >= 2 or burst["distinctIpCount"] >= 2)
        )
        lifetime_os_flag = (
            len(login["osFamilies"]) >= 3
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
                f"{len(login['osFamilies'])} 类系统（{', '.join(login['osFamilies'])}）。"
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
        mob_detail = "未提供 login_history.json，无法判断是否使用过原生移动端客户端。"
    elif login["mobileNativeEventCount"] > 0:
        mob_status = "signal"
        mob_detail = (
            f"检测到 {login['mobileNativeEventCount']} 次原生移动端（iOS / Android / Aibo）登录。"
            "原生 App 相比隔离浏览器具有更多设备级系统语言、时区与权限边界，需按 mobile/README.md 单独复核。"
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
    if phone_verified is None and bundle["conversations_count"] is None:
        base_status = "unknown"
        base_detail = "缺少 users.json 与 conversations.json，无法评估账号基础基线。"
    else:
        notes = []
        if phone_verified is False:
            notes.append("未绑定已验证手机号（verified_phone_number 为空）")
        if login["spanDays"] is not None and login["spanDays"] <= 14.0:
            notes.append(f"可观测登录跨度仅 {login['spanDays']} 天")
        if bundle["conversations_count"] == 0:
            notes.append("conversations.json 为空（0 条对话）")
        if time_spent["unfocusedRatio"] is not None and time_spent["unfocusedRatio"] >= 0.4:
            notes.append(f"time_spent 后台未聚焦占比 {time_spent['unfocusedRatio']:.1%}")
        if notes:
            base_status = "signal"
            base_detail = "；".join(notes) + "。"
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
            "download URLs, and conversation text are omitted."
        ),
        "networkCallsMade": 0,
        "sourcesLoaded": bundle["sources_loaded"],
        "manifestNotice": {
            "manifestPresent": bool(bundle["manifests"]),
            "totalFilesDeclared": manifest_total_files,
            "containsDownloadLinks": manifest_has_links,
            "warning": (
                "manifest 文件含带令牌的个人导出下载链接，切勿提交到 Git 仓库或分享给他人。"
                if manifest_has_links else None
            ),
        },
        "accountBaseline": {
            "userRecords": len(bundle["users"]),
            "phoneVerified": phone_verified,
            "conversationsCount": bundle["conversations_count"],
            "artifactsCount": len(bundle["artifacts"]),
            "artifactTypes": artifact_types,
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
        f"已识别数据源：{', '.join(report['sourcesLoaded'])}",
        (
            f"汇总：风险信号 {report['summary']['counts']['signal']} 项，"
            f"未见信号 {report['summary']['counts']['no_signal']} 项，"
            f"待核实/盲区 {report['summary']['counts']['unknown']} 项"
        ),
    ]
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

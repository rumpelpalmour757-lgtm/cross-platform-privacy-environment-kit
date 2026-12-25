#!/usr/bin/env python3
"""Offline v1 rule-based heuristic risk model across three local evidence layers.

Combines up to three read-only local sources without making network requests or
emitting personal identifiers (emails, names, UUIDs, raw IP addresses, paths,
or tokens):
  1. Local host environment report (--env-json or --run-env-audit)
  2. Routing rules and/or Xray Vaccess logs (--routing-file, --vaccess-log)
  3. Claude account export archives (--export)

Outputs a dual-axis assessment:
  - Axis 1: Observable exposure tier (low / elevated / high) with transparent
    rule-by-rule scores and compound amplifiers.
  - Axis 2: Fixed unobservable external blind spots.

This is a heuristic v1 rule engine, NOT a calibrated ban-probability model.
"""

import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import stat
import sys

import audit_account_export as export_audit
from build_routing import (
    ANTHROPIC_IPV4_CIDRS,
    ANTHROPIC_IPV6_BLOCK,
    CLAUDE_ECOSYSTEM_DOMAINS,
    unique_json_object,
)
from config_snapshot import (
    SnapshotError,
    check_ancestors,
    checked_stat,
    local_path,
    restrict_private_permissions,
    tolerate_unencodable_output,
)
import environment_report
from mobile.validate_android_v2rayng import validate_v2rayng_rules


MODEL_VERSION = "heuristic-v1"
SCHEMA_VERSION = 1
FEATURE_ROW_SCHEMA = "risk-feature-row-v1"
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_LOG_BYTES = 64 * 1024 * 1024
CASE_TAG_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
VACCESS_LINE_RE = re.compile(
    r"accepted\s+(?:tcp|udp):(?P<target>[^\s]+)\s+\[(?P<route>[^\]]+)\]",
    re.IGNORECASE,
)

# Broad standard/DST UTC offset ranges (hours) for host-vs-target timezone checks.
COUNTRY_OFFSET_BOUNDS = {
    "US": (-10.0, -4.0),
    "CA": (-8.0, -2.5),
    "MX": (-8.0, -5.0),
    "GB": (0.0, 1.0),
    "IE": (0.0, 1.0),
    "PT": (0.0, 1.0),
    "DE": (1.0, 2.0),
    "FR": (1.0, 2.0),
    "NL": (1.0, 2.0),
    "ES": (1.0, 2.0),
    "IT": (1.0, 2.0),
    "CH": (1.0, 2.0),
    "SE": (1.0, 2.0),
    "NO": (1.0, 2.0),
    "SG": (8.0, 8.0),
    "HK": (8.0, 8.0),
    "TW": (8.0, 8.0),
    "CN": (8.0, 8.0),
    "JP": (9.0, 9.0),
    "KR": (9.0, 9.0),
    "AU": (8.0, 11.0),
    "NZ": (12.0, 13.0),
}
ENGLISH_TARGET_COUNTRIES = frozenset({"US", "GB", "CA", "AU", "NZ", "IE"})
CJK_LOCALE_MARKERS = ("chinese", "china", "zh_", "zh-", "taiwan", "hong kong")

BILLING_WINDOWS = ("unknown", "none", "first_payment_24h", "renewal_24h")
PAYMENT_CHANNELS = ("unknown", "apple_iap", "google_play", "web_card", "free")
OUTCOMES = ("unknown", "active", "hold", "banned")
APPEAL_RESULTS = ("unknown", "not_applicable", "pending", "restored", "upheld")

FIXED_BLIND_SPOTS = [
    {
        "id": "exit_ip_reputation",
        "title": "出口 IP 历史信誉与代理池复用记录",
        "detail": "本机离线模型不查询商业 IP 信誉库（如 Spur / IPQS / MaxMind），无法获知住宅或商宽出口的历史污染情况。",
    },
    {
        "id": "payment_and_store_region",
        "title": "付款渠道、发卡行/商店地区与账单风控",
        "detail": "离线脚本无法读取银行卡 BIN、账单地址、Apple/Google 商店归属或支付网关风控评分。",
    },
    {
        "id": "content_and_safety_classifiers",
        "title": "未导出或已删除会话的内容安全分类",
        "detail": "不会分析对话正文，也无法观测服务端内容审核、自动分类或历史上下文标记。",
    },
    {
        "id": "platform_terms_and_supported_regions",
        "title": "平台使用条款与支持地区政策边界",
        "detail": "任何技术层低风险评分都不代表满足服务商的支持地区政策，也无法预测或保证账号处置结果。",
    },
]

_CLAUDE_DOMAINS = tuple(
    item.split(":", 1)[1].lower()
    for item in CLAUDE_ECOSYSTEM_DOMAINS
    if item.startswith("domain:")
)
_CLAUDE_KEYWORDS = tuple(
    item.split(":", 1)[1].lower()
    for item in CLAUDE_ECOSYSTEM_DOMAINS
    if item.startswith("keyword:")
)
_ANTHROPIC_NETS = tuple(
    ipaddress.ip_network(cidr) for cidr in (*ANTHROPIC_IPV4_CIDRS, *ANTHROPIC_IPV6_BLOCK)
)


class RiskModelError(ValueError):
    """Raised when inputs or outputs fail validation or safety checks."""


def _read_safe_bytes(path: Path, max_bytes: int) -> bytes:
    try:
        checked = local_path(path)
        check_ancestors(checked.parent)
        info = checked_stat(checked)
        if not stat.S_ISREG(info.st_mode) or info.st_size <= 0 or info.st_size > max_bytes:
            raise RiskModelError("Input file must be a non-empty regular local file within size limits.")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(checked, flags)
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
                raise RiskModelError("Input file changed or is not a regular local file.")
            with os.fdopen(fd, "rb") as stream:
                fd = -1
                data = stream.read(max_bytes + 1)
        finally:
            if fd >= 0:
                os.close(fd)
    except RiskModelError:
        raise
    except (OSError, RuntimeError, SnapshotError, ValueError):
        raise RiskModelError("Could not safely open a local input file (links and network paths are refused).") from None

    if len(data) > max_bytes:
        raise RiskModelError("Input file exceeds the offline size limit.")
    return data


def _read_safe_json(path: Path, max_bytes: int = MAX_JSON_BYTES):
    raw = _read_safe_bytes(path, max_bytes)
    try:
        return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_json_object)
    except (RecursionError, UnicodeError, ValueError):
        raise RiskModelError("Input JSON is invalid, malformed, or nested too deeply.") from None


def _extract_host(target: str) -> str:
    text = target.strip()
    if text.startswith("["):
        end = text.find("]")
        return text[1:end] if end > 1 else text
    if text.count(":") == 1:
        return text.rsplit(":", 1)[0]
    if text.count(":") > 1:
        # IPv6 with port (e.g. 2607:6bc0::1:443) or bare IPv6
        head, tail = text.rsplit(":", 1)
        try:
            ipaddress.ip_address(head)
            return head
        except ValueError:
            return text
    return text


def _is_claude_target(host: str) -> bool:
    low = host.strip().lower().rstrip(".")
    if not low:
        return False
    try:
        addr = ipaddress.ip_address(low)
    except ValueError:
        pass
    else:
        return any(addr in net for net in _ANTHROPIC_NETS if net.version == addr.version)
    if any(low == dom or low.endswith("." + dom) for dom in _CLAUDE_DOMAINS):
        return True
    return any(key in low for key in _CLAUDE_KEYWORDS)


def inspect_vaccess_logs(paths) -> dict:
    """Scan local Xray Vaccess logs offline for Claude ecosystem outbound tags only."""
    files_read = 0
    lines_scanned = 0
    matched_total = 0
    proxy_hits = 0
    direct_hits = 0
    block_hits = 0
    other_hits = 0

    for raw_path in paths:
        data = _read_safe_bytes(Path(raw_path), MAX_LOG_BYTES)
        files_read += 1
        for line in data.decode("utf-8", errors="replace").splitlines():
            lines_scanned += 1
            match = VACCESS_LINE_RE.search(line)
            if not match:
                continue
            host = _extract_host(match.group("target"))
            if not _is_claude_target(host):
                continue
            matched_total += 1
            route = match.group("route")
            out_tag = route.split("->")[-1].split(">>")[-1].strip().lower()
            if out_tag == "direct":
                direct_hits += 1
            elif out_tag == "block":
                block_hits += 1
            elif "proxy" in out_tag or out_tag == "out":
                proxy_hits += 1
            else:
                other_hits += 1

    return {
        "filesRead": files_read,
        "linesScanned": lines_scanned,
        "claudeMatchedConnections": matched_total,
        "proxyHits": proxy_hits,
        "directHits": direct_hits,
        "blockHits": block_hits,
        "otherHits": other_hits,
    }


def inspect_routing_file(path: Path) -> dict:
    """Validate a local v2rayN/v2rayNG routing rule JSON array offline."""
    rules = _read_safe_json(path)
    if not isinstance(rules, list) or not rules:
        return {"valid": False, "ruleCount": 0, "hasExplicitProxyFallback": False, "error": "Not a non-empty rule array."}

    has_proxy_fallback = False
    for rule in rules:
        if (
            isinstance(rule, dict)
            and rule.get("enabled") is True
            and rule.get("outboundTag") == "proxy"
            and str(rule.get("port", "")) == "0-65535"
            and not rule.get("domain")
            and not rule.get("ip")
            and not rule.get("network")
        ):
            has_proxy_fallback = True
            break

    # Check against the kit's structural rules (mobile/v2rayNG validator covers all key invariants).
    try:
        validate_v2rayng_rules(rules)
        structural_ok = True
        err = None
    except ValueError as exc:
        # Desktop templates (routing-claude-ecosystem / routing-claude-global) may use explicit
        # LOCAL_NETWORKS instead of geoip:private and have 7-9 rules. Check core safety invariants.
        structural_ok = _check_desktop_routing_invariants(rules)
        err = None if structural_ok else str(exc)

    return {
        "valid": structural_ok,
        "ruleCount": len(rules),
        "hasExplicitProxyFallback": has_proxy_fallback,
        "error": err,
    }


def _check_desktop_routing_invariants(rules) -> bool:
    has_udp443 = False
    has_claude = False
    has_v4 = False
    has_v6 = False
    for rule in rules:
        if not isinstance(rule, dict) or rule.get("enabled") is not True:
            return False
        tag = rule.get("outboundTag")
        if tag not in {"proxy", "direct", "block"}:
            return False
        doms = rule.get("domain") or []
        ips = rule.get("ip") or []
        if tag == "direct" and (not doms and not ips):
            return False
        if tag == "direct" and ("0.0.0.0/0" in ips or "::/0" in ips or str(rule.get("port", "")) == "0-65535"):
            return False
        if tag == "block" and rule.get("network") == "udp" and str(rule.get("port", "")) == "443":
            has_udp443 = True
        if tag == "block" and set(ANTHROPIC_IPV6_BLOCK).issubset(set(ips)):
            has_v6 = True
        if tag == "proxy" and set(CLAUDE_ECOSYSTEM_DOMAINS).issubset(set(doms)):
            has_claude = True
        if tag == "proxy" and set(ANTHROPIC_IPV4_CIDRS).issubset(set(ips)):
            has_v4 = True
    return has_udp443 and has_claude and has_v4 and has_v6


def _add_signal(signals, rule_id, layer, severity, points, title, detail):
    signals.append({
        "id": rule_id,
        "layer": layer,
        "severity": severity,
        "points": points,
        "title": title,
        "detail": detail,
    })


def evaluate_risk(
    *,
    env_report=None,
    vaccess_summary=None,
    routing_summary=None,
    export_report=None,
    expected_country=None,
    billing_window="unknown",
    payment_channel="unknown",
    outcome="unknown",
    appeal_result="unknown",
    case_tag=None,
) -> dict:
    """Compute the transparent v1 heuristic risk assessment and redacted feature row."""
    if billing_window not in BILLING_WINDOWS:
        raise RiskModelError(f"Unsupported billing_window: {billing_window}")
    if payment_channel not in PAYMENT_CHANNELS:
        raise RiskModelError(f"Unsupported payment_channel: {payment_channel}")
    if outcome not in OUTCOMES:
        raise RiskModelError(f"Unsupported outcome: {outcome}")
    if appeal_result not in APPEAL_RESULTS:
        raise RiskModelError(f"Unsupported appeal_result: {appeal_result}")
    if case_tag is not None and not CASE_TAG_RE.fullmatch(case_tag):
        raise RiskModelError("case_tag must be 1-40 ASCII characters from [A-Za-z0-9._-].")

    layers_observed = []
    if env_report is not None:
        layers_observed.append("environment")
    if vaccess_summary is not None or routing_summary is not None:
        layers_observed.append("routing_log")
    if export_report is not None:
        layers_observed.append("account_export")
    if not layers_observed:
        raise RiskModelError("Provide at least one local layer (--env-json, --run-env-audit, --routing-file, --vaccess-log, or --export).")

    all_layers = ("environment", "routing_log", "account_export")
    missing_layers = [layer for layer in all_layers if layer not in layers_observed]

    # Resolve expected target country: explicit flag wins, else infer when export has one consistent country.
    target_country = expected_country.strip().upper() if isinstance(expected_country, str) and expected_country.strip() else None
    if target_country is None and export_report is not None:
        countries = export_report.get("loginSummary", {}).get("countries") or []
        if len(countries) == 1:
            target_country = countries[0]

    signals = []
    features = {
        "schema": FEATURE_ROW_SCHEMA,
        "modelVersion": MODEL_VERSION,
        "recordedDateUtc": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "caseTag": case_tag,
        "layersObserved": layers_observed,
        "targetCountry": target_country,
        # Layer 1 features
        "hostUtcOffsetHours": None,
        "hostTimezoneMismatch": None,
        "hostLocaleMismatch": None,
        "hostNativeFootprintGap": None,
        "localMcpBridgeCount": None,
        "telemetryFileCount": None,
        "failClosedVerified": None,
        # Layer 2 features
        "vaccessClaudeConnections": None,
        "vaccessDirectHits": None,
        "routingValid": None,
        "routingExplicitProxyFallback": None,
        # Layer 3 features
        "exportTimezoneConflict": None,
        "exportAheadOfUtc": None,
        "exportLoginCount": None,
        "exportSpanDays": None,
        "exportPeakBurstEvents": None,
        "exportPeakBurstClients": None,
        "exportPeakBurstIps": None,
        "exportPeakBurstSubnets": None,
        "exportLifetimeOsCount": None,
        "exportMobileNativeCount": None,
        "exportPhoneVerified": None,
        "exportConversationsCount": None,
        "exportUnfocusedRatio": None,
        # Operator context & calibration labels (strictly non-PII enums)
        "billingWindow": billing_window,
        "paymentChannel": payment_channel,
        "outcome": outcome,
        "appealResult": appeal_result,
    }

    # --- Layer 1: Local Host Environment ---
    if isinstance(env_report, dict):
        cb = (env_report.get("clientBoundary") or {}).get("data") or {}
        host_env = cb.get("hostEnvironment") or {}
        utc_offset = host_env.get("utcOffsetHours")
        locale_str = str(host_env.get("detectedLocale") or "")
        if isinstance(utc_offset, (int, float)) and not isinstance(utc_offset, bool):
            features["hostUtcOffsetHours"] = float(utc_offset)
            if target_country in COUNTRY_OFFSET_BOUNDS:
                lo, hi = COUNTRY_OFFSET_BOUNDS[target_country]
                tz_mismatch = not (lo <= float(utc_offset) <= hi)
                features["hostTimezoneMismatch"] = tz_mismatch
                if tz_mismatch:
                    _add_signal(
                        signals,
                        "env_host_timezone_mismatch",
                        "environment",
                        "high",
                        18,
                        "宿主机时区与目标出口国家冲突",
                        f"本机时区偏移 UTC{utc_offset:+g} 超出目标国家 {target_country} 的常规范围（UTC{lo:+g}..UTC{hi:+g}）。",
                    )
        if locale_str and target_country in ENGLISH_TARGET_COUNTRIES:
            loc_mismatch = any(marker in locale_str.lower() for marker in CJK_LOCALE_MARKERS)
            features["hostLocaleMismatch"] = loc_mismatch
            if loc_mismatch:
                _add_signal(
                    signals,
                    "env_host_locale_mismatch",
                    "environment",
                    "medium",
                    8,
                    "宿主机区域语言与目标英文出口不一致",
                    "本机区域语言为中文环境，若直接在该宿主机运行原生端或未隔离浏览器，可能暴露区域特征。",
                )

        summary_checks = {
            c.get("id"): c for c in ((env_report.get("summary") or {}).get("checks") or []) if isinstance(c, dict)
        }
        footprint_gap = summary_checks.get("host_client_boundary", {}).get("status") == "gap"
        features["hostNativeFootprintGap"] = footprint_gap
        if footprint_gap:
            _add_signal(
                signals,
                "env_host_native_footprint",
                "environment",
                "medium",
                10,
                "宿主机存在原生 Claude 客户端痕迹",
                "本机检测到原生 CLI 或 Desktop 痕迹，需避免将其与隔离浏览器会话混用。",
            )

        mcp = cb.get("localMcpBridges") or {}
        mcp_count = int(mcp.get("claudeCliMcpServerCount") or 0) + int(mcp.get("claudeDesktopMcpServerCount") or 0)
        features["localMcpBridgeCount"] = mcp_count
        if mcp_count > 0:
            _add_signal(
                signals,
                "env_local_mcp_bridges",
                "environment",
                "low",
                6,
                "本机配置了全局/本地 MCP 桥接",
                f"检测到 {mcp_count} 个本地 MCP 服务配置，调用时可能把宿主机路径或时钟元数据带入会话。",
            )

        net_data = (env_report.get("network") or {}).get("data") or {}
        fail_closed = net_data.get("FailClosedVerified")
        if isinstance(fail_closed, bool):
            features["failClosedVerified"] = fail_closed
            if not fail_closed:
                _add_signal(
                    signals,
                    "env_unverified_fail_closed",
                    "environment",
                    "low",
                    6,
                    "尚未完成本机断网防漏演练",
                    "FailClosedVerified 为 false，无法确认隧道断开瞬间是否完全阻断直连回落。",
                )

        telem = ((env_report.get("claudeLocalData") or {}).get("data") or {}).get("telemetryDirectory") or {}
        telem_files = telem.get("files")
        if isinstance(telem_files, int) and not isinstance(telem_files, bool):
            features["telemetryFileCount"] = telem_files
            if telem_files > 0:
                _add_signal(
                    signals,
                    "env_telemetry_files_present",
                    "environment",
                    "low",
                    4,
                    "本地遥测目录存在历史文件",
                    f"~/.claude/telemetry 下观测到 {telem_files} 个文件（文件存在不代表已上传，建议核查历史客户端启动环境）。",
                )

    # --- Layer 2: Routing & Xray Vaccess Log ---
    if isinstance(vaccess_summary, dict):
        features["vaccessClaudeConnections"] = vaccess_summary["claudeMatchedConnections"]
        features["vaccessDirectHits"] = vaccess_summary["directHits"]
        if vaccess_summary["directHits"] > 0:
            _add_signal(
                signals,
                "vaccess_claude_direct_leak",
                "routing_log",
                "high",
                35,
                "代理日志中发现 Claude 生态流量命中 direct 直连",
                f"在扫描的 {vaccess_summary['filesRead']} 份日志中，有 {vaccess_summary['directHits']} 次 Claude/Anthropic 生态连接命中了 direct 出站。",
            )

    if isinstance(routing_summary, dict):
        features["routingValid"] = routing_summary["valid"]
        features["routingExplicitProxyFallback"] = routing_summary["hasExplicitProxyFallback"]
        if not routing_summary["valid"]:
            _add_signal(
                signals,
                "routing_validation_failed",
                "routing_log",
                "medium",
                15,
                "路由规则文件未通过安全结构校验",
                "所检路由规则缺少关键生态置顶、IPv6/QUIC 防护或存在不安全直连兜底。",
            )
        elif not routing_summary["hasExplicitProxyFallback"]:
            _add_signal(
                signals,
                "routing_missing_proxy_fallback",
                "routing_log",
                "low",
                8,
                "路由规则缺少显式 0-65535 代理兜底",
                "末条未显式声明全端口代理兜底，未命中规则的流量去向依赖客户端默认行为。",
            )

    # --- Layer 3: Account Export Audit ---
    fragility_count = 0
    if isinstance(export_report, dict):
        ts_sum = export_report.get("timeSpentSummary") or {}
        login = export_report.get("loginSummary") or {}
        base = export_report.get("accountBaseline") or {}

        tz_conflict = bool(ts_sum.get("conflictsWithLoginCountries"))
        ahead_utc = bool(ts_sum.get("aheadOfUtcDetected"))
        features["exportTimezoneConflict"] = tz_conflict
        features["exportAheadOfUtc"] = ahead_utc
        if tz_conflict:
            _add_signal(
                signals,
                "export_timezone_date_split",
                "account_export",
                "high",
                35,
                "导出包证实客户端本地日期与出口国家时区跨日冲突",
                (
                    f"参考 UTC {ts_sum.get('referenceUtc')} 时，time_spent.json 已记入 {ts_sum.get('maxLocalDate')} "
                    f"（至少 UTC+{ts_sum.get('minImpliedUtcOffsetHours'):g}），与登录国家 {', '.join(login.get('countries') or [])} 当地日期冲突。"
                ),
            )
        elif ahead_utc:
            _add_signal(
                signals,
                "export_timezone_ahead_of_utc",
                "account_export",
                "medium",
                15,
                "导出包本地日期超前于参考 UTC",
                f"time_spent.json 出现超前于参考 UTC 的日期 {ts_sum.get('maxLocalDate')}，请核对是否与出口所在时区一致。",
            )

        burst = login.get("peakBurst") or {}
        ev_count = int(login.get("eventCount") or 0)
        span_days = login.get("spanDays")
        os_families = login.get("osFamilies") or []
        features["exportLoginCount"] = ev_count
        features["exportSpanDays"] = span_days
        features["exportPeakBurstEvents"] = burst.get("eventCount")
        features["exportPeakBurstClients"] = burst.get("distinctClientCount")
        features["exportPeakBurstIps"] = burst.get("distinctIpCount")
        features["exportPeakBurstSubnets"] = burst.get("distinctSubnetCount")
        features["exportLifetimeOsCount"] = len(os_families)

        burst_high = (
            burst.get("eventCount", 0) >= 3
            and (burst.get("distinctClientCount", 0) >= 2 or burst.get("distinctIpCount", 0) >= 2)
        )
        lifetime_os_high = len(os_families) >= 3 and span_days is not None and span_days <= 14.0
        if burst_high:
            _add_signal(
                signals,
                "export_burst_multi_client_switch",
                "account_export",
                "high",
                30,
                "短时窗口内高频多端 / 多网段切换登录",
                (
                    f"在 {burst.get('durationMinutes')} 分钟内登录 {burst.get('eventCount')} 次，"
                    f"跨越 {burst.get('distinctClientCount')} 种端侧组合、{burst.get('distinctIpCount')} 个 IP / "
                    f"{burst.get('distinctSubnetCount')} 个网段（magic_link {burst.get('magicLinkCount')} 次）。"
                ),
            )
        elif lifetime_os_high:
            _add_signal(
                signals,
                "export_multi_os_short_span",
                "account_export",
                "high",
                22,
                "短期内跨越多类操作系统登录",
                f"在 {span_days} 天内跨越了 {len(os_families)} 类操作系统（{', '.join(os_families)}）。",
            )

        mob_count = int(login.get("mobileNativeEventCount") or 0)
        features["exportMobileNativeCount"] = mob_count
        if mob_count > 0:
            pts = 18 if mob_count >= 3 else 12
            _add_signal(
                signals,
                "export_mobile_native_exposure",
                "account_export",
                "medium",
                pts,
                "账号介入原生移动端 App（iOS / Android / Aibo）",
                f"共观测到 {mob_count} 次原生移动端登录，端侧系统语言/时区/设备边界显著宽于隔离浏览器。",
            )

        phone_verified = base.get("phoneVerified")
        conv_count = base.get("conversationsCount")
        unfocused_ratio = ts_sum.get("unfocusedRatio")
        features["exportPhoneVerified"] = phone_verified
        features["exportConversationsCount"] = conv_count
        features["exportUnfocusedRatio"] = unfocused_ratio

        frag_pts = 0
        frag_notes = []
        if phone_verified is False:
            frag_pts += 8
            fragility_count += 1
            frag_notes.append("未绑定已验证手机号")
        if span_days is not None and span_days <= 14.0:
            frag_pts += 6
            fragility_count += 1
            frag_notes.append(f"账龄跨度仅 {span_days} 天")
        if conv_count == 0:
            frag_pts += 4
            fragility_count += 1
            frag_notes.append("对话记录为空（0 条）")
        if unfocused_ratio is not None and unfocused_ratio >= 0.4:
            frag_pts += 4
            fragility_count += 1
            frag_notes.append(f"后台未聚焦占比 {unfocused_ratio:.1%}")
        if frag_pts > 0:
            _add_signal(
                signals,
                "export_fragile_baseline",
                "account_export",
                "medium" if fragility_count >= 2 else "low",
                min(frag_pts, 20),
                "账号基础信任基线偏薄",
                "；".join(frag_notes) + "。",
            )

    # --- Compound Amplifiers ---
    high_signals = [s for s in signals if s["severity"] == "high"]
    if len(high_signals) >= 2:
        _add_signal(
            signals,
            "compound_multi_high_convergence",
            "compound",
            "high",
            15,
            "多项高危信号同时叠加",
            f"同时触发了 {len(high_signals)} 项高危信号（{', '.join(s['id'] for s in high_signals)}），显著放大异步风控聚合触发概率。",
        )
    if billing_window == "first_payment_24h" and (high_signals or fragility_count >= 2):
        _add_signal(
            signals,
            "compound_first_payment_window",
            "compound",
            "high",
            20,
            "首笔订阅付款窗口叠加风险放大",
            "新号首次订阅扣款通常会触发全量异步风控复检，与上述异常信号叠加时风险显著抬升。",
        )
    elif billing_window == "renewal_24h" and high_signals:
        _add_signal(
            signals,
            "compound_renewal_window",
            "compound",
            "medium",
            10,
            "续费窗口叠加高危信号",
            "在订阅续费窗口同时存在高危异常信号，建议先收敛端侧与出口再操作。",
        )

    raw_score = sum(s["points"] for s in signals)
    score = min(raw_score, 100)
    if score >= 50:
        tier = "high"
        tier_label = "高危叠加预警"
    elif score >= 20:
        tier = "elevated"
        tier_label = "中度预警"
    else:
        tier = "low"
        tier_label = "低可观测摩擦"

    features["observableScore"] = score
    features["observableRawScore"] = raw_score
    features["observableTier"] = tier
    features["triggeredRuleIds"] = [s["id"] for s in signals]

    return {
        "schemaVersion": SCHEMA_VERSION,
        "modelVersion": MODEL_VERSION,
        "calibratedProbability": False,
        "networkCallsMade": 0,
        "scope": (
            "Heuristic v1 offline risk assessment across local environment, routing/logs, "
            "and redacted account export signals. Outputs an explainable friction tier, "
            "NOT a calibrated ban probability."
        ),
        "layersObserved": layers_observed,
        "missingLayers": missing_layers,
        "targetCountry": target_country,
        "observableAssessment": {
            "tier": tier,
            "tierLabel": tier_label,
            "score": score,
            "rawScore": raw_score,
            "maxScore": 100,
            "signalCount": len(signals),
            "highSignalCount": len(high_signals),
        },
        "signals": signals,
        "blindSpots": list(FIXED_BLIND_SPOTS),
        "featureRow": features,
        "layerSummaries": {
            "vaccess": vaccess_summary,
            "routing": routing_summary,
        },
        "disclaimer": (
            "初级规则模型（heuristic-v1）只对本地可观测到的异常摩擦做分级预警，不是经过大样本校准的封号概率模型；"
            "「低可观测摩擦」不代表账号安全，也不覆盖商业 IP 信誉库、支付渠道审核或平台支持地区政策。"
        ),
    }


def append_feature_row_jsonl(target: Path, feature_row: dict) -> Path:
    """Append one redacted feature row to a private local JSONL file (refuses links & cloud sync)."""
    try:
        checked = local_path(target)
        check_ancestors(checked.parent)
        if not checked.parent.is_dir():
            raise RiskModelError("Parent directory for --append-jsonl must already exist.")
        existed = os.path.lexists(checked)
        if existed:
            info = checked_stat(checked)
            if not stat.S_ISREG(info.st_mode):
                raise RiskModelError("JSONL target must be a regular local file.")
        line = (json.dumps(feature_row, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(checked, flags, 0o600)
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode):
                raise RiskModelError("JSONL target is not a regular file.")
            os.write(fd, line)
        finally:
            os.close(fd)
        if not existed:
            restrict_private_permissions(checked, is_dir=False)
        return checked
    except RiskModelError:
        raise
    except (OSError, RuntimeError, SnapshotError, ValueError):
        raise RiskModelError("Could not safely append redacted feature row (links and cloud-synced folders are refused).") from None


def format_text_report(report: dict) -> str:
    assess = report["observableAssessment"]
    sev_labels = {"high": "高危", "medium": "中危", "low": "提醒"}
    lines = [
        f"跨层初级风险评估模型（{report['modelVersion']} · 纯本地离线 · 非概率预测）",
        f"已采集证据层：{', '.join(report['layersObserved'])}（未提供：{', '.join(report['missingLayers']) or '无'}）",
        f"轴 1 · 可观测摩擦等级：{assess['tierLabel']}（{assess['tier']}，规则分 {assess['score']}/100，原始分 {assess['rawScore']}，触发 {assess['signalCount']} 条）",
        f"轴 2 · 固定外部盲区：{len(report['blindSpots'])} 项未观测（不计入低风险）",
        "",
    ]
    if report["signals"]:
        lines.append("触发规则明细：")
        for idx, sig in enumerate(report["signals"], 1):
            lines.append(f"  {idx}. [{sev_labels[sig['severity']]} +{sig['points']}] {sig['title']}（{sig['layer']} / {sig['id']}）")
            lines.append(f"     {sig['detail']}")
    else:
        lines.append("触发规则明细：已提供证据层中未触发可观测异常规则。")

    lines.append("")
    lines.append("外部盲区（本地离线无法观测，务必单独核对）：")
    for spot in report["blindSpots"]:
        lines.append(f"  - {spot['title']}：{spot['detail']}")
    lines.append("")
    lines.append(f"边界声明：{report['disclaimer']}")
    return "\n".join(lines)


def main(argv=None) -> int:
    tolerate_unencodable_output()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-json", type=Path, help="Existing environment_report.py JSON file.")
    parser.add_argument("--run-env-audit", action="store_true", help="Run offline environment_report.py collection directly.")
    parser.add_argument("--routing-file", type=Path, help="Local v2rayN/v2rayNG routing rule JSON file to inspect.")
    parser.add_argument("--vaccess-log", nargs="+", type=Path, help="One or more local Xray Vaccess*.txt logs to audit.")
    parser.add_argument("--export", nargs="+", type=Path, help="Claude account export .zip/.json files or directory.")
    parser.add_argument("--expected-country", help="Expected 2-letter exit country code (e.g. US) for host timezone checks.")
    parser.add_argument("--billing-window", choices=BILLING_WINDOWS, default="unknown")
    parser.add_argument("--payment-channel", choices=PAYMENT_CHANNELS, default="unknown")
    parser.add_argument("--outcome", choices=OUTCOMES, default="unknown")
    parser.add_argument("--appeal-result", choices=APPEAL_RESULTS, default="unknown")
    parser.add_argument("--case-tag", help="Optional sanitized case tag ([A-Za-z0-9._-], 1-40 chars) for JSONL export.")
    parser.add_argument("--append-jsonl", type=Path, help="Append redacted feature row to a private local JSONL dataset.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Print the full redacted report as JSON.")
    args = parser.parse_args(argv)

    if args.env_json and args.run_env_audit:
        parser.exit(2, "Error: use either --env-json or --run-env-audit, not both.\n")

    try:
        env_report = None
        if args.env_json:
            env_report = _read_safe_json(args.env_json)
            if not isinstance(env_report, dict):
                raise RiskModelError("Environment report JSON must be an object.")
        elif args.run_env_audit:
            env_report = environment_report.build_report(platform.system())

        vaccess_summary = inspect_vaccess_logs(args.vaccess_log) if args.vaccess_log else None
        routing_summary = inspect_routing_file(args.routing_file) if args.routing_file else None
        export_report = export_audit.audit_export_paths(args.export) if args.export else None

        report = evaluate_risk(
            env_report=env_report,
            vaccess_summary=vaccess_summary,
            routing_summary=routing_summary,
            export_report=export_report,
            expected_country=args.expected_country,
            billing_window=args.billing_window,
            payment_channel=args.payment_channel,
            outcome=args.outcome,
            appeal_result=args.appeal_result,
            case_tag=args.case_tag,
        )
        if args.append_jsonl:
            append_feature_row_jsonl(args.append_jsonl, report["featureRow"])
    except (RiskModelError, export_audit.ExportAuditError) as exc:
        parser.exit(1, f"Error: {exc}\n")

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_text_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Collect a local, read-only desktop environment report."""

import argparse
from datetime import datetime, timezone
import html
import json
import locale
import os
from pathlib import Path
import platform
import stat
import subprocess
import sys
import tempfile

import audit_client_boundary
import live_network
import network_monitor
from claude_local_data import MAX_TELEMETRY_FILES
from share_report import CHECK_LABELS_ZH, is_share_page, render_share_html as _share_from_summary, share_button
from config_snapshot import SnapshotError, checked_stat, windows_powershell


ROOT = Path(__file__).resolve().parent
KIT_VERSION = "0.8.4"

STATUS_META = {
    "pass": ("已通过", "pass"),
    "gap": ("存在缺口", "gap"),
    "unknown": ("待核实", "unknown"),
}

TIER_META = {
    "observed_local": "本机观测",
    "live_probe": "联网实测",
    "saved_probe": "历史测试记录",
    "not_measured": "未实测",
    "static_config": "静态配置",
    "external_blind_spot": "外部盲区",
}

DEFAULT_PREFIXES = {
    "IPv4": ("0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"),
    "IPv6": ("::/0", "::/1", "8000::/1"),
}
MAX_REPORT_JSON_BYTES = 16 * 1024 * 1024


def _unique_fields(pairs):
    """Do not let a second field silently replace conflicting saved evidence."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field in saved JSON")
        result[key] = value
    return result


def _decode_json_bytes(raw):
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        encoding = locale.getpreferredencoding(False) or "utf-8"
        return raw.decode(encoding)


def _ensure_unlinked_script(script_path):
    try:
        info = checked_stat(script_path)
        return stat.S_ISREG(info.st_mode)
    except (OSError, SnapshotError):
        return False


def capture_json(command):
    try:
        run_kwargs = {
            "stdin": subprocess.DEVNULL,
            "capture_output": True,
            "timeout": 70,
            "check": False,
        }
        if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW"):
            run_kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        result = subprocess.run(command, **run_kwargs)
    except (OSError, subprocess.SubprocessError):
        return {"status": "unavailable", "reason": "collector-start-or-timeout"}
    if result.returncode != 0:
        return {"status": "unavailable", "reason": "collector-exit", "exitCode": result.returncode}
    try:
        data = json.loads(_decode_json_bytes(result.stdout))
    except (UnicodeError, ValueError):
        return {"status": "unavailable", "reason": "invalid-collector-output"}
    if not isinstance(data, dict):
        return {"status": "unavailable", "reason": "unexpected-collector-shape"}
    return {"status": "collected", "data": data}


def _collect_client_boundary(system, config_dir=None, project_dir=None):
    boundary_script = ROOT / "audit_client_boundary.py"
    if not _ensure_unlinked_script(boundary_script):
        return {"status": "unavailable", "reason": "collector-script-invalid"}
    try:
        data = audit_client_boundary.collect_boundary_audit(
            system=system,
            config_dir=config_dir,
            project_dir=project_dir,
        )
    except Exception:
        return {"status": "unavailable", "reason": "boundary-audit-error"}
    if not isinstance(data, dict):
        return {"status": "unavailable", "reason": "unexpected-collector-shape"}
    return {"status": "collected", "data": data}


def _make_check(check_id, category, title, status, evidence_tier, detail):
    return {
        "id": check_id,
        "category": category,
        "title": title,
        "status": status,
        "evidenceTier": evidence_tier,
        "detail": detail,
    }


def _as_count(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


MAX_LISTED_DNS_ROWS = 8


def _is_zero_count(value):
    # False and 0.0 also compare equal to zero, but neither is an observed integer count.
    return type(value) is int and value == 0


def _strict_dns_row(row):
    count = _as_count(row.get("ResolverCount"))
    return (
        count > 0
        and _as_count(row.get("AutoUpgradeCount")) == count
        and _is_zero_count(row.get("AutoUpgradeWithFallback"))
        and _as_count(row.get("RegisteredDohCount")) == count
    )


def _dns_row_label(row):
    """Name a Windows DNS row by address family and interface index (never by adapter name)."""
    family = row.get("AddressFamily")
    index = row.get("InterfaceIndex")
    family = family if family in ("IPv4", "IPv6") else "?"
    index = str(index) if isinstance(index, int) and not isinstance(index, bool) else "?"
    return f"{family} #{index}"


READ_STATE_TEXT = {
    "not_regular_file": "symbolic link or not a regular file",
    "too_large": "larger than the read limit",
    "invalid_json": "not valid JSON",
    "invalid_shape": "invalid configuration structure",
    "unreadable": "could not be opened",
}


def _is_unread_state(state):
    """True for a boundary-audit read state that means "exists but was not read"."""
    return state not in (None, "absent", "read")


def _read_state_text(state):
    return READ_STATE_TEXT.get(state, "could not be read")


def _has_observed_network_subsystem(network_data):
    if not isinstance(network_data, dict):
        return False
    if "Routing" in network_data or "Dns" in network_data or "Firewall" in network_data:
        routing = network_data.get("Routing") if isinstance(network_data.get("Routing"), dict) else {}
        dns = network_data.get("Dns") if isinstance(network_data.get("Dns"), dict) else {}
        firewall = network_data.get("Firewall") if isinstance(network_data.get("Firewall"), dict) else {}
        return (
            routing.get("ActiveStore") == "observed"
            or dns.get("AdapterResolvers") == "observed"
            or firewall.get("ActiveStore") == "observed"
        )
    if "default_routes" in network_data or "dns_configuration" in network_data:
        routes = network_data.get("default_routes") if isinstance(network_data.get("default_routes"), dict) else {}
        ipv4 = routes.get("ipv4") if isinstance(routes.get("ipv4"), dict) else {}
        ipv6 = routes.get("ipv6") if isinstance(routes.get("ipv6"), dict) else {}
        dns = network_data.get("dns_configuration") if isinstance(network_data.get("dns_configuration"), dict) else {}
        return (
            ipv4.get("status") == "observed"
            or ipv6.get("status") == "observed"
            or dns.get("status") == "observed"
        )
    return False


def _unix_route_interface_types(route_obj, *, split_family=None):
    """An empty set requires explicit evidence of zero forwarding candidates."""
    if not isinstance(route_obj, dict) or route_obj.get("status") != "observed":
        return None
    active = route_obj.get("forwarding_candidate_count")
    mapping = route_obj.get("candidate_interface_types")
    if type(active) is not int or active < 0 or not isinstance(mapping, dict):
        return None
    total = route_obj.get("split_route_count" if split_family else "default_route_count", active)
    if type(total) is not int or total < active:
        return None
    scoped = route_obj.get("interface_scoped_route_count", 0)
    if type(scoped) is not int or not 0 <= scoped <= total - active:
        return None
    if any(type(n) is not int or n < 0 for n in mapping.values()):
        return None
    types = {kind for kind, n in mapping.items() if n}
    # A route can have several next hops and several routes can share a device.
    # The presence of routes and interfaces must agree, but not their counts.
    if bool(active) != bool(types) or types - {
        "tunnel_candidate", "wifi_candidate", "wired_or_wifi_candidate", "virtual_or_bridge", "loopback",
    }:
        return None
    if split_family and "tunnel_split_prefixes" in route_obj:
        prefixes = route_obj["tunnel_split_prefixes"]
        allowed = ("0.0.0.0/1", "128.0.0.0/1") if split_family == "ipv4" else ("::/1", "8000::/1", "2000::/3")
        if (not isinstance(prefixes, list) or any(item not in allowed for item in prefixes)
                or len(prefixes) > active or len(set(prefixes)) != len(prefixes)
                or bool(prefixes) != ("tunnel_candidate" in types)):
            return None
    return types


def _unix_ipv6_surface(platform_key, ipv6, split_v6):
    """Classify IPv6 default-route exposure as ("clear" | "gap" | "unknown", detail)."""
    if not isinstance(ipv6, dict) or ipv6.get("status") != "observed":
        unsupported = {"status": "unavailable", "reason": "address_family_unsupported"}
        if platform_key == "linux" and ipv6 == unsupported and split_v6 in (None, unsupported):
            return "clear", "the running kernel has no IPv6 support"
        return "unknown", (
            "Tunnel interface candidate observed in local IPv4 routes, but the local IPv6 route table "
            "could not be observed; IPv6 exposure was not verified."
        )
    defaults = _unix_route_interface_types(ipv6)
    splits = _unix_route_interface_types(split_v6, split_family="ipv6")
    if defaults is None or splits is None:
        return "unknown", "IPv6 default or split-route evidence is incomplete or inconsistent."
    default_tunnel, default_other = "tunnel_candidate" in defaults, bool(defaults - {"tunnel_candidate"})
    split_tunnel, split_other = "tunnel_candidate" in splits, bool(splits - {"tunnel_candidate"})
    if not (default_tunnel or default_other or split_tunnel or split_other):
        return "clear", "no forwarding IPv6 default or split-default route candidate observed"
    if not (default_tunnel or split_tunnel):
        return "gap", "Active non-tunnel IPv6 default route candidate observed; confirm IPv6 is tunnelled or blocked."
    if split_tunnel and not default_tunnel and not split_other and (platform_key == "macos" or not default_other):
        prefixes = split_v6.get("tunnel_split_prefixes")
        # ::/1 contains 2000::/3. An isolated 8000::/1 cannot establish coverage.
        if not (isinstance(prefixes, list) and ("2000::/3" in prefixes or "::/1" in prefixes)):
            return "unknown", (
                "IPv6 split-default routes were not shown to cover global unicast (2000::/3); "
                "IPv6 exposure was not verified."
            )
    if not (default_other or split_other):
        return "clear", "IPv6 default/split-default route candidates use tunnel interface candidates only"
    if platform_key == "macos":
        # One routing table once interface-scoped rows are excluded: more-specific split routes win.
        if split_tunnel and not split_other and not default_tunnel:
            return "clear", (
                "more-specific IPv6 split-default routes over tunnel interface candidates cover global "
                "unicast (2000::/3) ahead of a non-tunnel IPv6 default route"
            )
        return "gap", (
            "Non-tunnel IPv6 default route candidate observed alongside a tunnel candidate; "
            "confirm IPv6 is tunnelled or blocked."
        )
    return "unknown", (
        "Both tunnel and non-tunnel IPv6 default/split-default route candidates were observed; "
        "which one takes precedence (policy routing, metrics) was not tested."
    )


def _evaluate_routing_check(network_data):
    if not isinstance(network_data, dict):
        return _make_check(
            "routing_and_ipv6_surface",
            "network",
            "Default route and IPv6 surface",
            "unknown",
            "observed_local",
            "Network collector data unavailable; routing and IPv6 surface were not observed.",
        )
    if "Routing" in network_data:
        routing = network_data.get("Routing")
        if not isinstance(routing, dict) or routing.get("ActiveStore") != "observed":
            return _make_check(
                "routing_and_ipv6_surface",
                "network",
                "Default route and IPv6 surface",
                "unknown",
                "observed_local",
                "Windows ActiveStore routing table could not be observed.",
            )
        candidates = routing.get("Candidates")
        if candidates is not None and not isinstance(candidates, list):
            raise ValueError("Expected an array of Windows route candidates")
        if candidates is None or routing.get("Interfaces") != "observed":
            return _make_check(
                "routing_and_ipv6_surface", "network", "Default route and IPv6 surface",
                "unknown", "observed_local",
                "Windows route candidates or interface states were unavailable; tunnel use was not determined.",
            )
        active = {"IPv4": 0, "IPv6": 0}
        uncertain = set()
        for row in candidates:
            family = row.get("AddressFamily") if isinstance(row, dict) else None
            if family not in ("IPv4", "IPv6") or row.get("DestinationPrefix") not in DEFAULT_PREFIXES[family]:
                uncertain.update(active)
                continue
            state = row.get("InterfaceState")
            if state == "Connected":
                active[family] += 1
            elif state != "Disconnected":
                uncertain.add(family)
        # Windows does not identify which of these rows belongs to a tunnel.
        if active["IPv6"]:
            return _make_check(
                "routing_and_ipv6_surface",
                "network",
                "Default route and IPv6 surface",
                "unknown",
                "observed_local",
                f"Observed {active['IPv6']} active IPv6 default/split-default route candidate(s); "
                "confirm IPv6 is tunnelled or blocked to prevent dual-stack bypass or 502 errors. "
                "Interface types are not collected on Windows, so a tunnelled IPv6 route is listed here as well.",
            )
        if uncertain:
            return _make_check(
                "routing_and_ipv6_surface", "network", "Default route and IPv6 surface",
                "unknown", "observed_local",
                "Incomplete Windows route or interface state for " + ", ".join(sorted(uncertain))
                + ". Check Get-NetIPInterface and Get-NetRoute before drawing conclusions.",
            )
        if active["IPv4"]:
            return _make_check(
                "routing_and_ipv6_surface",
                "network",
                "Default route and IPv6 surface",
                "unknown",
                "observed_local",
                f"Observed {active['IPv4']} active IPv4 default/split-default route candidate(s) and 0 active "
                "IPv6 default route candidates. This only shows that no IPv6 default route is active; interface "
                "types are not collected on Windows, so whether IPv4 uses a tunnel was not determined. "
                "Live proxy exit still requires Test-ProxyState.ps1.",
            )
        return _make_check(
            "routing_and_ipv6_surface",
            "network",
            "Default route and IPv6 surface",
            "gap",
            "observed_local",
            "No active IPv4 default or split-default route candidate was observed.",
        )

    if "default_routes" in network_data:
        if network_data.get("platform") not in ("linux", "macos"):
            return _make_check(
                "routing_and_ipv6_surface", "network", "Default route and IPv6 surface",
                "unknown", "observed_local",
                "The platform of the saved route observations could not be determined.",
            )
        default_routes = network_data.get("default_routes") or {}
        split_routes = network_data.get("split_tunnel_routes") or {}
        ipv4 = default_routes.get("ipv4") if isinstance(default_routes, dict) else None
        ipv6 = default_routes.get("ipv6") if isinstance(default_routes, dict) else None
        split_v4 = split_routes.get("ipv4") if isinstance(split_routes, dict) else None
        v4_defaults = _unix_route_interface_types(ipv4)
        v4_splits = _unix_route_interface_types(split_v4, split_family="ipv4")
        if v4_defaults is None or v4_splits is None:
            return _make_check(
                "routing_and_ipv6_surface",
                "network",
                "Default route and IPv6 surface",
                "unknown",
                "observed_local",
                "IPv4 default or split-route evidence is incomplete or inconsistent.",
            )
        v4_types = v4_defaults | v4_splits
        split_v6 = split_routes.get("ipv6") if isinstance(split_routes, dict) else None
        v6_state, v6_detail = _unix_ipv6_surface(network_data.get("platform"), ipv6, split_v6)
        scoped = _as_count(ipv6.get("interface_scoped_route_count")) if isinstance(ipv6, dict) else 0
        scoped_note = (
            f" {scoped} interface-scoped IPv6 default route row(s) were not counted as forwarding candidates."
            if scoped else ""
        )
        if v6_state == "gap":
            return _make_check(
                "routing_and_ipv6_surface",
                "network",
                "Default route and IPv6 surface",
                "gap",
                "observed_local",
                v6_detail + scoped_note,
            )
        if "tunnel_candidate" not in v4_types:
            return _make_check(
                "routing_and_ipv6_surface",
                "network",
                "Default route and IPv6 surface",
                "gap",
                "observed_local",
                "No tunnel interface candidate observed in local IPv4 default or split-tunnel routes.",
            )
        if v6_state == "unknown":
            return _make_check(
                "routing_and_ipv6_surface",
                "network",
                "Default route and IPv6 surface",
                "unknown",
                "observed_local",
                v6_detail + scoped_note,
            )
        v4_prefixes = split_v4.get("tunnel_split_prefixes")
        covers_v4 = (
            network_data.get("platform") == "macos" and v4_splits == {"tunnel_candidate"}
            and isinstance(v4_prefixes, list) and "0.0.0.0/1" in v4_prefixes and "128.0.0.0/1" in v4_prefixes
        )
        if not covers_v4 and (v4_types != {"tunnel_candidate"} or "tunnel_candidate" not in v4_defaults):
            return _make_check(
                "routing_and_ipv6_surface", "network", "Default route and IPv6 surface",
                "unknown", "observed_local",
                "The IPv4 candidates do not establish route precedence or full split-default coverage.",
            )
        return _make_check(
            "routing_and_ipv6_surface",
            "network",
            "Default route and IPv6 surface",
            "unknown",
            "observed_local",
            f"Tunnel interface candidate observed in local IPv4 routes; {v6_detail}; "
            f"policy-routing precedence and the actual traffic path were not verified.{scoped_note}",
        )

    return _make_check(
        "routing_and_ipv6_surface",
        "network",
        "Default route and IPv6 surface",
        "unknown",
        "observed_local",
        "Unrecognized routing snapshot shape.",
    )


def _evaluate_dns_check(network_data):
    if not isinstance(network_data, dict):
        return _make_check(
            "system_dns_observations",
            "network",
            "System DNS and encrypted transport",
            "unknown",
            "observed_local",
            "Network collector data unavailable; DNS configuration was not observed.",
        )
    if "Dns" in network_data:
        dns = network_data.get("Dns")
        if not isinstance(dns, dict) or dns.get("AdapterResolvers") != "observed":
            return _make_check(
                "system_dns_observations",
                "network",
                "System DNS and encrypted transport",
                "unknown",
                "observed_local",
                "Windows adapter DNS resolvers could not be observed.",
            )
        if dns.get("SystemRegistrations") != "observed":
            return _make_check(
                "system_dns_observations", "network", "System DNS and encrypted transport",
                "unknown", "observed_local", "Windows system DoH registrations were unavailable.",
            )
        # Keep incomplete rows in the denominator, even when other adapters are strict.
        interfaces = dns.get("Interfaces")
        rows, failing, seen = [], [], set()
        for entry in interfaces if isinstance(interfaces, list) else ():
            row = entry if isinstance(entry, dict) else {}
            index, family = row.get("InterfaceIndex"), row.get("AddressFamily")
            identified = type(index) is int and index > 0 and family in ("IPv4", "IPv6")
            unique = identified and (index, family) not in seen
            if identified:
                seen.add((index, family))
            if unique and all(_is_zero_count(row.get(key)) for key in (
                "ResolverCount", "RegisteredDohCount", "AutoUpgradeCount", "AutoUpgradeWithFallback",
            )):
                continue
            rows.append(row)
            if not unique or not _strict_dns_row(row):
                failing.append(_dns_row_label(row))
        if rows and not failing:
            return _make_check(
                "system_dns_observations",
                "network",
                "System DNS and encrypted transport",
                "unknown",
                "static_config",
                f"All {len(rows)} adapter resolver row(s) register OS-level DoH auto-upgrade without UDP "
                "fallback for every configured resolver. This checks the registration only; actual DNS transport "
                "and application-specific resolvers were not observed.",
            )
        if rows:
            named = ", ".join(failing[:MAX_LISTED_DNS_ROWS])
            if len(failing) > MAX_LISTED_DNS_ROWS:
                named += f" and {len(failing) - MAX_LISTED_DNS_ROWS} more"
            return _make_check(
                "system_dns_observations",
                "network",
                "System DNS and encrypted transport",
                "unknown",
                "observed_local",
                f"{len(failing)} of {len(rows)} adapter resolver row(s) lack evidence of "
                f"strict OS-level DoH auto-upgrade: {named} (address family and interface index; "
                "Get-DnsClientServerAddress lists them). Every row with resolvers counts, including tunnel, "
                "virtual and disconnected adapters and IPv6 rows; live proxy DoH, LAN port-53 guard status, "
                "and browser DNS traffic are not verified statically.",
            )
        return _make_check(
            "system_dns_observations",
            "network",
            "System DNS and encrypted transport",
            "unknown",
            "observed_local",
            "No configured adapter resolvers were observed; live proxy DoH, "
            "LAN port-53 guard status, and browser DNS traffic are not verified statically.",
        )

    if "dns_configuration" in network_data:
        dns = network_data.get("dns_configuration")
        if not isinstance(dns, dict) or dns.get("status") != "observed":
            return _make_check(
                "system_dns_observations",
                "network",
                "System DNS and encrypted transport",
                "unknown",
                "observed_local",
                "Local Unix resolver configuration could not be observed.",
            )
        source = dns.get("source") or "local"
        count = dns.get("configured_resolver_count", 0)
        return _make_check(
            "system_dns_observations",
            "network",
            "System DNS and encrypted transport",
            "unknown",
            "observed_local",
            f"Observed {count} configured resolver(s) via {source} (dns_transport_tested=false); "
            "encrypted DNS transport and browser/app DNS are not tested by read-only snapshots.",
        )

    return _make_check(
        "system_dns_observations",
        "network",
        "System DNS and encrypted transport",
        "unknown",
        "observed_local",
        "DNS configuration data was not present in network snapshot.",
    )


def _evaluate_firewall_check(platform_name, network_data):
    if platform_name != "Windows":
        return _make_check(
            "firewall_and_fail_closed",
            "firewall",
            "Firewall outbound policy and fail-closed verification",
            "unknown",
            "observed_local",
            f"Windows Firewall checks do not apply on {platform_name}; verify pf/nftables/iptables separately.",
        )
    if not isinstance(network_data, dict):
        return _make_check(
            "firewall_and_fail_closed",
            "firewall",
            "Firewall outbound policy and fail-closed verification",
            "unknown",
            "observed_local",
            "Windows network evidence unavailable; firewall profiles were not observed.",
        )
    firewall = network_data.get("Firewall")
    if not isinstance(firewall, dict) or firewall.get("ActiveStore") != "observed":
        return _make_check(
            "firewall_and_fail_closed",
            "firewall",
            "Firewall outbound policy and fail-closed verification",
            "unknown",
            "observed_local",
            "Windows Firewall ActiveStore profiles could not be observed.",
        )
    profiles = firewall.get("Profiles")
    if not isinstance(profiles, list) or not profiles:
        return _make_check(
            "firewall_and_fail_closed",
            "firewall",
            "Firewall outbound policy and fail-closed verification",
            "unknown",
            "observed_local",
            "No Windows Firewall profile entries were returned.",
        )
    disabled, allow_profiles, seen = [], [], set()
    incomplete = False
    for row in profiles:
        name = row.get("Profile") if isinstance(row, dict) else None
        if name not in ("Domain", "Private", "Public") or name in seen:
            incomplete = True
            continue
        seen.add(name)
        enabled = row.get("Enabled")
        action = row.get("DefaultOutboundAction")
        if enabled is False or enabled == "False":
            disabled.append(name)
        elif enabled is not True and enabled != "True":
            incomplete = True
        elif action == "Allow":
            allow_profiles.append(name)
        elif action != "Block":
            incomplete = True
    if disabled:
        return _make_check(
            "firewall_and_fail_closed",
            "firewall",
            "Firewall outbound policy and fail-closed verification",
            "gap",
            "observed_local",
            f"Disabled Windows Firewall profile(s): {', '.join(disabled)}.",
        )
    if allow_profiles:
        return _make_check(
            "firewall_and_fail_closed",
            "firewall",
            "Firewall outbound policy and fail-closed verification",
            "gap",
            "observed_local",
            f"DefaultOutboundAction is not Block on {', '.join(allow_profiles)} "
            "(normal for split mode; enable Manage-WindowsKillSwitch.ps1 for strict fail-closed blocking).",
        )
    # A saved FailClosedVerified flag alone is not evidence of a disconnect drill.
    if incomplete or len(seen) < 3:
        return _make_check(
            "firewall_and_fail_closed",
            "firewall",
            "Firewall outbound policy and fail-closed verification",
            "unknown",
            "observed_local",
            "The firewall profiles or effective outbound actions are incomplete. A live check is separate.",
        )
    return _make_check(
        "firewall_and_fail_closed",
        "firewall",
        "Firewall outbound policy and fail-closed verification",
        "unknown",
        "observed_local",
        "All active firewall profiles default-block outbound, but live disconnect verification and explicit "
        "Allow-rule bypasses (such as MSIX Claude.exe) require Inspect-WindowsFirewall.ps1 and a disconnect drill.",
    )


CLI_FOOTPRINTS = ("claudeCliConfigDirPresent", "claudeCliStateFilePresent")
DESKTOP_FOOTPRINTS = ("claudeDesktopDataPresent", "claudeDesktopMsixPresent")
LOG_LABELS = {
    "OTEL_LOG_SYSTEM_PROMPTS": "系统提示（仅静态线索）",
    "OTEL_LOG_USER_PROMPTS": "用户输入",
    "OTEL_LOG_ASSISTANT_RESPONSES": "助手回复",
    "OTEL_LOG_TOOL_CONTENT": "工具输出",
    "OTEL_LOG_MANAGED_SETTINGS": "脱敏后的管理设置",
    "OTEL_LOG_TOOL_DETAILS": "工具参数与细节",
    "OTEL_LOG_RAW_API_BODIES": "完整请求和响应",
}


def _content_logging_check(boundary):
    """Inspect content configuration independently of the vendor telemetry opt-out."""
    flags = audit_client_boundary.content_logging_states(boundary)
    enabled = [LOG_LABELS[key] for key, state in flags.items() if state is True]
    pending = [LOG_LABELS[key] for key, state in flags.items() if state is None]
    if enabled:
        status = "gap"
        detail = "请核对这些日志选项是否符合预期：" + "、".join(enabled) + "。"
        if pending:
            detail += "另有配置未能确认。"
    elif pending:
        status = "unknown"
        detail = "项目配置、配置来源或选项含义未核实，无法确认内容日志的生效状态。"
    else:
        status = "unknown"
        detail = "当前终端和用户设置未见开启内容日志，运行中的客户端是否采用这些设置仍待核实。"
    if pending:
        detail += "待核实：" + "、".join(pending) + "。"
    detail += "仅核对配置，未读取日志或验证实际传输。"
    return _make_check("cli_content_logging", "client_boundary", "CLI content logging",
                       status, "static_config", detail)


def _footprint_state(footprints, keys):
    """Known present if either path exists, known absent only if both were observed absent."""
    if any(footprints.get(key) is True for key in keys):
        return True
    if all(footprints.get(key) is False for key in keys):
        return False
    return None


def _privacy_check(boundary, has_cli):
    controls = boundary.get("cliPrivacyControls")
    unread = _is_unread_state(boundary.get("cliSettingsReadState"))
    flags = boundary.get("cliAntiTelemetryFlags")
    project_present = (boundary.get("localClientFootprints") or {}).get("claudeProjectSettingsPresent") is True
    if unread:
        status = "unknown"
        detail = f"Claude CLI settings.json could not be read ({_read_state_text(boundary['cliSettingsReadState'])})."
    elif audit_client_boundary.privacy_settings_uncertain(boundary):
        status = "unknown"
        undetermined = boundary.get("cliAntiTelemetryUndetermined")
        keys = [key for key in audit_client_boundary.AUDITED_ENV_KEYS
                if isinstance(undetermined, list) and key in undetermined]
        detail = ("Switch state could not be determined for: " + ", ".join(keys) + "."
                  if keys else "配置来源不完整、值相互矛盾或项目是否受信任尚未确认。请在实际启动环境中核实。")
    elif (has_cli is False and not project_present and flags and all(v is False for v in flags.values())
          and isinstance(controls, dict) and all(controls[k] is False for k in audit_client_boundary.CORE_CONTROLS)):
        status, detail = "pass", "已检查位置未发现命令行工具文件或启用的开关。"
    elif isinstance(controls, dict):
        gaps = [key for key in audit_client_boundary.CORE_CONTROLS if controls[key] is False]
        if gaps:
            status, detail = "gap", "这些选项未配置：" + "、".join(gaps) + "。"
        else:
            status, detail = "unknown", "退出选项已配置，但未核验客户端版本、组织策略和实际启动环境是否采用这些配置。"
        if boundary.get("cliWhitespacePresenceFlags"):
            detail += " 有开关只含空白字符，请核对其是否按非空值生效。"
    else:
        status, detail = "unknown", "旧记录没有完整的配置来源和生效范围，请用当前版本重新检查。"
    return _make_check("cli_anti_telemetry_switches", "client_boundary",
                       "Claude Code privacy and background request settings", status, "static_config", detail)


def _count_known(value):
    return type(value) is int and value >= 0


def _mcp_complete(mcp):
    for prefix in ("claudeDesktopMcp", "claudeCliMcp"):
        count = mcp.get(prefix + "ServerCount")
        if not _count_known(count) or not _is_zero_count(mcp.get(prefix + "UnreadableConfigCount")):
            return False
        if mcp.get(prefix + "Configured", count > 0) is not (count > 0):
            return False
    return True


def build_tri_state_summary(report):
    platform_name = report.get("platform") or "unknown"
    network = report.get("network") if isinstance(report.get("network"), dict) else {}
    network_data = network.get("data") if network.get("status") == "collected" and isinstance(network.get("data"), dict) else None
    boundary = report.get("clientBoundary") if isinstance(report.get("clientBoundary"), dict) else {}
    boundary_data = boundary.get("data") if boundary.get("status") == "collected" and isinstance(boundary.get("data"), dict) else None
    local_data = report.get("claudeLocalData") if isinstance(report.get("claudeLocalData"), dict) else {}
    local_payload = local_data.get("data") if local_data.get("status") == "collected" and isinstance(local_data.get("data"), dict) else None

    checks = []
    if network_data is not None and _has_observed_network_subsystem(network_data):
        checks.append(_make_check(
            "network_collector",
            "network",
            "Local network evidence collection",
            "pass",
            "observed_local",
            f"Read-only local network observations collected for {platform_name}.",
        ))
    elif network_data is not None:
        checks.append(_make_check(
            "network_collector",
            "network",
            "Local network evidence collection",
            "unknown",
            "observed_local",
            f"Network collector returned no observed routing, DNS, or firewall subsystem on {platform_name}.",
        ))
    else:
        reason = network.get("reason") or network.get("status") or "missing"
        checks.append(_make_check(
            "network_collector",
            "network",
            "Local network evidence collection",
            "unknown",
            "observed_local",
            f"Network collector unavailable ({reason}); network state was not verified.",
        ))

    checks.append(_evaluate_routing_check(network_data))
    checks.append(_evaluate_dns_check(network_data))
    checks.append(_evaluate_firewall_check(platform_name, network_data))

    live = network_monitor.live_observations(report)
    probe_tier = "saved_probe" if report.get("evidenceOrigin") == "saved_report" else "live_probe"
    for key, (status, detail) in live_network.evaluate(live).items():
        checks.append(_make_check(
            key, "live_network", CHECK_LABELS_ZH[key], status,
            probe_tier if live_network.measured(live, key) else "not_measured", detail,
        ))
    monitor = report.get("networkMonitor")
    status, detail = network_monitor.evaluate(monitor)
    checks.append(_make_check(
        "live_monitor", "live_network", CHECK_LABELS_ZH["live_monitor"], status,
        probe_tier if network_monitor.measured(monitor) else "not_measured", detail,
    ))

    if boundary_data is None:
        reason = boundary.get("reason") or boundary.get("status") or "missing"
        checks.append(_make_check(
            "host_client_boundary",
            "client_boundary",
            "Host native client boundary",
            "unknown",
            "static_config",
            f"Client boundary audit unavailable ({reason}).",
        ))
        checks.append(_make_check(
            "cli_anti_telemetry_switches",
            "client_boundary",
            "Claude Code privacy and background request settings",
            "unknown",
            "static_config",
            f"Client boundary audit unavailable ({reason}).",
        ))
        checks.append(_make_check(
            "local_mcp_host_bridges",
            "client_boundary",
            "Local MCP / host-tool bridges",
            "unknown",
            "static_config",
            f"Client boundary audit unavailable ({reason}).",
        ))
    else:
        footprints = boundary_data.get("localClientFootprints") or {}
        has_desktop = _footprint_state(footprints, DESKTOP_FOOTPRINTS)
        has_cli = _footprint_state(footprints, CLI_FOOTPRINTS)
        if has_desktop or has_cli:
            present_parts = []
            if has_desktop:
                present_parts.append("Desktop")
            if has_cli:
                present_parts.append("CLI")
            detail = (
                f"Native host Claude footprint detected ({', '.join(present_parts)}). File presence "
                "alone does not establish runtime behavior."
            )
            desktop_tel = boundary_data.get("claudeDesktopTelemetry")
            if has_desktop and isinstance(desktop_tel, dict):
                tel_signals = [
                    label for key, label in (
                        ("antDidPresent", "ant-did"),
                        ("sentryStatePresent", "sentry"),
                        ("fcachePresent", "fcache"),
                        ("crashpadUploadLatched", "crashpadUploadLatched"),
                    )
                    if desktop_tel.get(key) is True
                ]
                if tel_signals:
                    detail += (
                        " Desktop 1p telemetry artifacts observed ("
                        + ", ".join(tel_signals)
                        + "); CLI anti-telemetry switches do not disable Desktop 1p telemetry."
                    )
                cowork = desktop_tel.get("coworkVmService")
                if isinstance(cowork, dict) and cowork.get("installed") is True:
                    detail += (
                        " CoworkVMServiceStore installed "
                        f"(status={cowork.get('status', 'unknown')}, startType={cowork.get('startType', 'unknown')})."
                    )
            checks.append(_make_check(
                "host_client_boundary",
                "client_boundary",
                "Host native client boundary",
                "gap",
                "static_config",
                detail,
            ))
        else:
            checks.append(_make_check(
                "host_client_boundary",
                "client_boundary",
                "Host native client boundary",
                "pass" if has_cli is False and has_desktop is False else "unknown",
                "static_config",
                "No native Claude Desktop or CLI data footprint detected in inspected host locations."
                if has_cli is False and has_desktop is False else "Native client footprint observations are incomplete.",
            ))

        checks.append(_privacy_check(boundary_data, has_cli))

        mcp = boundary_data.get("localMcpBridges")
        if not isinstance(mcp, dict):
            checks.append(_make_check(
                "local_mcp_host_bridges",
                "client_boundary",
                "Local MCP / host-tool bridges",
                "unknown",
                "static_config",
                "Local MCP bridge summary missing from boundary audit.",
            ))
        else:
            desktop_mcp = int(mcp.get("claudeDesktopMcpServerCount") or 0)
            cli_mcp = int(mcp.get("claudeCliMcpServerCount") or 0)
            unreadable = (
                _as_count(mcp.get("claudeDesktopMcpUnreadableConfigCount"))
                + _as_count(mcp.get("claudeCliMcpUnreadableConfigCount"))
            )
            unreadable_note = (
                f" {unreadable} config file(s) could not be read (symbolic link or other non-regular file, "
                "oversized, not valid JSON, or not readable), so the count may be incomplete."
                if unreadable else ""
            )
            if any(_as_count(mcp.get(k)) for k in ("claudeDesktopMcpServerCount", "claudeCliMcpServerCount")):
                checks.append(_make_check(
                    "local_mcp_host_bridges",
                    "client_boundary",
                    "Local MCP / host-tool bridges",
                    "gap",
                    "static_config",
                    f"Detected local MCP server config(s) (Desktop={desktop_mcp}, CLI={cli_mcp}). "
                    "Audit enabled bridges so host clock, timezone, or local filesystem metadata do not cross boundaries."
                    + unreadable_note,
                ))
            elif unreadable or not _mcp_complete(mcp):
                checks.append(_make_check(
                    "local_mcp_host_bridges",
                    "client_boundary",
                    "Local MCP / host-tool bridges",
                    "unknown",
                    "static_config",
                    "No MCP server entries were counted, but the local MCP configuration was not fully read."
                    + unreadable_note,
                ))
            elif mcp.get("projectMcpConfigInspected") is not True:
                checks.append(_make_check(
                    "local_mcp_host_bridges", "client_boundary", "Local MCP / host-tool bridges",
                    "unknown", "static_config",
                    "已检查的用户配置中没有发现桥接工具，但未核对项目目录。请用 --project-dir 指定项目检查 .mcp.json。",
                ))
            else:
                checks.append(_make_check(
                    "local_mcp_host_bridges",
                    "client_boundary",
                    "Local MCP / host-tool bridges",
                    "pass",
                    "static_config",
                    "用户配置和所选项目均未发现 MCP 桥接工具配置。其他项目未检查。",
                ))

    checks.append(_content_logging_check(boundary_data))

    if local_payload is not None:
        file_count = int(local_payload.get("files") or 0)
        byte_count = int(local_payload.get("bytes") or 0)
        skipped = _as_count(local_payload.get("unsafe_or_unavailable"))
        if (any(not _count_known(local_payload.get(key)) for key in ("files", "bytes", "unsafe_or_unavailable"))
                or (file_count == 0 and byte_count != 0)):
            checks.append(_make_check(
                "claude_local_data_audit", "local_data", "Local inventory",
                "unknown", "static_config", "文件数、字节数或未能检查的位置数不完整或相互矛盾，请重新盘点。",
            ))
        elif skipped:
            checks.append(_make_check(
                "claude_local_data_audit",
                "local_data",
                "Redacted local Claude data inventory",
                "unknown",
                "static_config",
                f"Inventory incomplete: {skipped} location(s) could not be inspected (symbolic link, special "
                f"file, or unreadable); {file_count} file(s), {byte_count} bytes listed. If the configuration "
                "directory is reached through a symbolic link, pass its resolved path with --config-dir.",
            ))
        else:
            checks.append(_make_check(
                "claude_local_data_audit",
                "local_data",
                "Redacted local Claude data inventory",
                "pass",
                "static_config",
                f"已盘点 {file_count} 个工作文件，共 {byte_count} 字节。未读取正文。单独统计的遥测目录不计入工作文件。",
            ))
    else:
        reason = local_data.get("reason") or local_data.get("status") or "missing"
        checks.append(_make_check(
            "claude_local_data_audit",
            "local_data",
            "Redacted local Claude data inventory",
            "unknown",
            "static_config",
            f"Local Claude data audit unavailable ({reason}).",
        ))

    checks.append(_make_check(
        "exit_ip_reputation",
        "external_blind_spot",
        "Exit IP historical reputation and proxy-pool databases",
        "unknown",
        "external_blind_spot",
        "Local offline reports never query external IP reputation or proxy-pool databases "
        "(such as Spur, IPQS, or MaxMind) or verify public exit history. Treat exit reputation as unknown.",
    ))
    checks.append(_make_check(
        "runtime_environment_and_policy_boundaries",
        "external_blind_spot",
        "Runtime GPU/TPM health and platform Terms/regional policy",
        "unknown",
        "external_blind_spot",
        "网络观测无法确定图形或设备注册功能是否可用，也无法判断平台服务资格或账号处置原因。",
    ))

    counts = {"pass": 0, "gap": 0, "unknown": 0}
    tiers = dict.fromkeys(TIER_META, 0)
    inconsistent = network_monitor.conflicts(report)
    incomplete = (report.get("evidenceOrigin") == "saved_report"
                  and not all(isinstance(report.get(k), dict)
                              for k in ("network", "clientBoundary", "claudeLocalData")))
    for item in checks:
        if inconsistent and item["category"] == "live_network":
            item.update(status="unknown", detail="连续采样与单次联网记录不一致，请重新采集。")
        elif incomplete and item["status"] == "pass":
            item.update(status="unknown", detail="缺少完整的历史体检记录，无法复核通过结论。")
        counts[item["status"]] += 1
        tiers[item["evidenceTier"]] += 1

    blind_spots = [item["id"] for item in checks if item["status"] == "unknown"]
    return {
        "counts": counts,
        "totalChecks": len(checks),
        "evidenceTiers": tiers,
        "blindSpots": blind_spots,
        "checks": checks,
    }


def attach_monitor(report, raw):
    """Attach one sampling session to a fresh local check without issuing further probes."""
    if report.get("evidenceOrigin") == "saved_report":
        raise ValueError("Cannot attach current observations to a saved report")
    report["networkMonitor"] = raw
    base = network_monitor.baseline(raw)
    report.pop("liveNetwork", None)
    if base:
        report["liveNetwork"] = {"schema": 1, "baseline": base}
    report["scope"] = "Opt-in example.com samples. First sample used for DNS and IPv6. No route guarantee."
    report["summary"] = build_tri_state_summary(report)


def build_report(system, config_dir=None, project_dir=None, evidence_directory=None, *, cancelled=None):
    """Stop between local collectors, without starting the next one after cancellation."""
    if cancelled is not None and cancelled():
        return None
    report = {
        "schemaVersion": 2,
        "evidenceOrigin": "current_run",
        "kitVersion": KIT_VERSION,
        "generatedAtUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platform": system,
        "scope": "Local observations only. No route, DNS, or disconnection guarantee.",
    }
    if system not in {"Windows", "Darwin", "Linux"}:
        report["status"] = "unsupported-platform"
        return report

    if system == "Windows":
        system_root = (os.environ.get("SystemRoot") or "").strip()
        win_collector = ROOT / "Collect-WindowsEvidence.ps1"
        if not system_root:
            report["network"] = {"status": "unavailable", "reason": "windows-system-root-unset"}
        elif not _ensure_unlinked_script(win_collector):
            report["network"] = {"status": "unavailable", "reason": "collector-script-invalid"}
        else:
            command = [
                windows_powershell(system_root),
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(win_collector),
            ]
            if evidence_directory is not None:
                # Preserve symlinks/junctions so Collect-WindowsEvidence.ps1 can reject reparse points.
                command.extend(["-EvidenceDirectory", os.path.abspath(evidence_directory)])
            report["network"] = capture_json(command)
    else:
        unix_collector = ROOT / "inspect_unix_network.py"
        if not _ensure_unlinked_script(unix_collector):
            report["network"] = {"status": "unavailable", "reason": "collector-script-invalid"}
        else:
            report["network"] = capture_json([sys.executable, "-B", str(unix_collector)])

    if cancelled is not None and cancelled():
        return None
    claude_script = ROOT / "claude_local_data.py"
    if not _ensure_unlinked_script(claude_script):
        report["claudeLocalData"] = {"status": "unavailable", "reason": "collector-script-invalid"}
    else:
        local_data = [sys.executable, "-B", str(claude_script), "audit"]
        if config_dir is not None:
            local_data.extend(["--config-dir", str(config_dir)])
        if project_dir is not None:
            local_data.extend(["--project-dir", str(project_dir)])
        report["claudeLocalData"] = capture_json(local_data)

    if cancelled is not None and cancelled():
        return None
    report["clientBoundary"] = _collect_client_boundary(system, config_dir=config_dir, project_dir=project_dir)
    if cancelled is not None and cancelled():
        return None
    report["summary"] = build_tri_state_summary(report)
    return report


def _escape(value):
    return html.escape(str(value), quote=True)


def _network_hint(platform_name, check_id, status):
    """Show only local read-only checks, never a command taken from an imported report."""
    if platform_name != "Windows":
        return ""
    if check_id == "routing_and_ipv6_surface":
        if status == "unknown":
            return "等网络连接稳定后重新体检。在 PowerShell 里用 Get-NetIPInterface 查看连接状态，按接口编号与 Get-NetRoute 对照。"
        if status == "gap":
            return "用 Get-NetRoute 核对 IPv4 和 IPv6 的默认路由。看到 IPv6 路由时，先确认它是否经过隧道。"
    if check_id == "system_dns_observations" and status == "unknown":
        return ("用 Get-DnsClientServerAddress 核对网卡和 DNS 地址，再用 Get-DnsClientDohServerAddress "
                "查看对应地址。AutoUpgrade 应为 True，AllowFallbackToUdp 应为 False。缺少记录时无法确认。")
    return ""


def _content_logging_html(boundary):
    config = boundary.get("cliContentLogging")
    if not isinstance(config, dict) or not isinstance(config.get("flags"), dict):
        return '<p class="muted">这份记录没有内容日志检查数据。</p>'
    flags = audit_client_boundary.content_logging_states(boundary)
    rows = []
    for key in audit_client_boundary.CLI_CONTENT_LOGGING_KEYS:
        value = flags.get(key)
        label = "需复核" if value is True else ("未见开启" if value is False else "待核实")
        style = "gap" if value is True else ("pass" if value is False else "unknown")
        rows.append(
            f'<li><span class="pill pill-{style}">{label}</span> {LOG_LABELS[key]}'
            f'<div class="code-sub">{key}</div></li>'
        )
    note = "检查普通终端与用户设置。回复开关未设置时，按用户输入开关判断。"
    project = config.get("projectKeys")
    if isinstance(project, list):
        observed = [LOG_LABELS[k] for k in audit_client_boundary.CLI_CONTENT_LOGGING_KEYS if k in project]
        if observed:
            note += " 项目文件另有这些键，未据此推断生效状态：" + "、".join(observed) + "。"
    if config.get("projectReadIncomplete") is True:
        note += " 项目设置未能完整读取。"
    return '<ul class="log-options">' + "".join(rows) + '</ul><p class="muted">' + note + '</p>'


def _telemetry_note(report):
    """Only display validated, first-level totals in the personal report."""
    local = report.get("claudeLocalData")
    payload = local.get("data") if isinstance(local, dict) and local.get("status") == "collected" else None
    item = payload.get("telemetryDirectory") if isinstance(payload, dict) else None
    if not isinstance(item, dict):
        return "待核实，未提供目录记录。"
    state = item.get("status")
    if state == "absent" and set(item) == {"status"}:
        return "检查时未找到该目录。"
    if state == "observed" and set(item) == {"status", "files", "bytes"}:
        count, size = item["files"], item["bytes"]
        if _count_known(count) and count <= MAX_TELEMETRY_FILES and _count_known(size) and (count or size == 0):
            return f"第一层共 {count:,} 个普通文件，合计 {size:,} 字节。"
    return "待核实，目录读取不完整或记录不一致。"


def _live_html(live, *, saved):
    rows = live_network.stage_labels(live)
    if not rows:
        return ""
    cells = "".join(f"<div><strong>{_escape(stage)}</strong>{_escape(result)}</div>"
                    for stage, result in rows)
    title = "历史联网记录 · 未复测" if saved else "联网实测记录"
    return f"""<section class="card">
      <h2>{title}</h2>
      <p class="muted">固定目标 example.com · 只反映探测程序当时的连接。连接成功表示 TLS 证书校验通过。
      这不能证明其他应用发出了请求或服务端收到了业务数据。
      断开期间复用预先解析的地址，不重新查询 DNS。超时不能证明断网保护生效。</p>
      <div class="drill-grid">{cells}</div>
    </section>"""


def _monitor_html(raw, *, saved):
    """Show validated, ordered samples only in the private report."""
    samples = network_monitor.samples(raw)
    if not samples:
        return ""
    title = "历史连续采样 · 未复测" if saved else "连续网络采样"
    labels = {"tls": "连接成功", "no_address": "无可测地址", "timeout": "超时",
              "not_measured": "未实测", "dns_timeout": "解析超时",
              "unverified": "证书未验证", "unavailable": "连接未完成", "denied": "本机拒绝"}
    rows = []
    for index, row in enumerate(samples, 1):
        status = ("pass" if all(s == "tls" for s in row.values()) else "unknown")
        rows.append(
            f'<div class="sample-{status}"><strong>第 {index} 轮</strong>'
            f'IPv4 · {labels[row["ipv4"]]}<br>IPv6 · {labels[row["ipv6"]]}</div>'
        )
    detail = network_monitor.evaluate(raw)[1]
    return f"""<section class="card">
      <h2>{title}</h2>
      <p>{_escape(detail)}</p>
      <p class="muted">每轮检查 example.com。首个完整轮次用于域名解析和 IPv6 单项判断。
      以下按采样顺序排列，间隔会随网络响应变化。分享版不包含逐轮记录。</p>
      <details><summary>查看 {len(rows)} 轮记录</summary>
        <div class="drill-grid samples">{''.join(rows)}</div>
      </details>
    </section>"""


def render_share_html(report):
    """The public report renderer, like the personal renderer, ignores cached verdicts."""
    return _share_from_summary(dict(report, summary=build_tri_state_summary(report)))


def render_html_report(report):
    saved = report.get("evidenceOrigin") == "saved_report"
    summary = build_tri_state_summary(report)
    report = dict(report, summary=summary)
    counts = summary.get("counts") or {"pass": 0, "gap": 0, "unknown": 0}
    checks = summary.get("checks") or []
    boundary_wrap = report.get("clientBoundary") if isinstance(report.get("clientBoundary"), dict) else {}
    boundary = boundary_wrap.get("data") if isinstance(boundary_wrap.get("data"), dict) else {}
    host_env = boundary.get("hostEnvironment") if isinstance(boundary.get("hostEnvironment"), dict) else {}
    footprints = boundary.get("localClientFootprints") if isinstance(boundary.get("localClientFootprints"), dict) else {}
    anti_flags = boundary.get("cliAntiTelemetryFlags") if isinstance(boundary.get("cliAntiTelemetryFlags"), dict) else {}
    mcp = boundary.get("localMcpBridges") if isinstance(boundary.get("localMcpBridges"), dict) else {}
    notes = boundary.get("boundaryNotes") if isinstance(boundary.get("boundaryNotes"), list) else []

    rows_html = []
    for item in checks:
        check_id = str(item.get("id") or "")
        status = str(item.get("status") or "unknown")
        tier = str(item.get("evidenceTier") or "observed_local")
        status_zh, status_cls = STATUS_META.get(status, STATUS_META["unknown"])
        tier_zh = TIER_META.get(tier, tier)
        label_zh = CHECK_LABELS_ZH.get(check_id, str(item.get("title") or check_id))
        hint = _network_hint(report.get("platform"), check_id, status)
        hint_html = f'<div class="next-step"><strong>建议排查</strong>　{_escape(hint)}</div>' if hint else ""
        rows_html.append(
            "<tr>"
            f"<td><strong>{_escape(label_zh)}</strong><div class=\"code-sub\">{_escape(check_id)}</div></td>"
            f"<td><span class=\"pill pill-{_escape(status_cls)}\">{_escape(status_zh)} ({_escape(status)})</span></td>"
            f"<td><span class=\"tier\">{_escape(tier_zh)}</span></td>"
            f"<td>{hint_html}{_escape(item.get('detail') or '')}</td>"
            "</tr>"
        )

    undetermined_flags = boundary.get("cliAntiTelemetryUndetermined")
    undetermined_flags = set(undetermined_flags) if isinstance(undetermined_flags, list) else set()
    uncertain = audit_client_boundary.privacy_settings_uncertain(boundary)
    flag_chips = []
    for key, enabled in anti_flags.items():
        short_key = key[:-8] if key.endswith("_enabled") else key
        if short_key in undetermined_flags or type(enabled) is not bool or uncertain:
            cls, state_txt = "pill-unknown", "待核实"
        else:
            cls = "pill-unknown"
            state_txt = "已配置，生效待核实" if enabled else "未见开启"
        flag_chips.append(
            f"<span class=\"pill {cls}\">{_escape(short_key)}: {state_txt}</span>"
        )
    flags_html = " ".join(flag_chips) if flag_chips else "<span class=\"muted\">未采集</span>"
    if _is_unread_state(boundary.get("cliSettingsReadState")):
        flags_html += '<div class="muted">用户 settings.json 未能读取。</div>'
    controls = boundary.get("cliPrivacyControls")
    if isinstance(controls, dict):
        labels = {
            "telemetryOptOut": "使用遥测退出", "errorReportingOptOut": "错误报告退出",
            "autoUpdatesDisabled": "停用自动更新", "featureFlagsDisabled": "停用功能标志获取",
            "nonessentialTrafficDisabled": "非必要流量总开关",
            "feedbackSurveyOptOutSwitch": "显式停用反馈调查", "surveyToOwnOtelSwitch": "调查发往自己的 OTel 收集器（可选）",
            "skipWebFetchPreflight": "跳过 WebFetch 域名安全预检（可选）",
        }
        control_rows = []
        for key, label in labels.items():
            value = None if uncertain else controls.get(key)
            state = "已配置，生效待核实" if value is True else ("未见开启" if value is False else "待核实")
            control_rows.append(f"<li>{label}：{state}</li>")
        flags_html = "<ul>" + "".join(control_rows) + "</ul>" + flags_html
        if boundary.get("cliPrivacyProjectComparison"):
            flags_html += '<div class="muted">项目设置载入与否会改变结果；本次未验证工作区信任。两种情况见 JSON。</div>'

    notes = list(notes)
    if uncertain:
        notes.append("隐私开关待核实。配置来源或实际生效情况无法确认。")
    if any(anti_flags.get(key + "_enabled") is True for key in (
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "CLAUDE_CODE_DISABLE_FEATURE_FLAGS", "DISABLE_GROWTHBOOK",
    )):
        notes.append("当前设置可能影响远程控制。请核对客户端版本和功能开关，体检未启动远程会话。")
    elif isinstance(controls, dict) and controls.get("telemetryOptOut") is True:
        notes.append("仅退出遥测时，远程控制能否使用还取决于版本和组织的可信设备要求。")
    if _footprint_state(footprints, DESKTOP_FOOTPRINTS) is True:
        notes.append("桌面应用启动的内置终端可能使用不同的环境，不能套用独立终端的结果。")
    notes_html = "".join(f"<li>{_escape(note)}</li>" for note in notes) or "<li>无额外提示。</li>"
    pretty_json = _escape(json.dumps(report, indent=2, ensure_ascii=False))

    platform_name = _escape(report.get("platform") or "unknown")
    generated_at = _escape(report.get("generatedAtUtc") or "未记录")
    kit_ver = _escape(report.get("kitVersion") or ("未知" if saved else KIT_VERSION))
    origin = ("历史记录复核 · 本次仅离线重算，未在当前设备复测。" if saved
              else "本次采集 · 仅反映采集时的状态。")
    tz_name = _escape(host_env.get("timezoneName", "unknown"))
    utc_offset = _escape(host_env.get("utcOffsetHours", "unknown"))
    detected_locale = _escape(host_env.get("detectedLocale", "unknown"))
    presence_labels = {True: "检测到", False: "未检测到", None: "待核实"}
    desktop_flag = presence_labels[_footprint_state(footprints, DESKTOP_FOOTPRINTS)]
    cli_flag = presence_labels[_footprint_state(footprints, CLI_FOOTPRINTS)]
    mcp_summary = (
        f"Desktop {int(mcp.get('claudeDesktopMcpServerCount') or 0)} 项 / "
        f"CLI {int(mcp.get('claudeCliMcpServerCount') or 0)} 项"
        if mcp else "未采集"
    )
    mcp_unreadable = (
        _as_count(mcp.get("claudeDesktopMcpUnreadableConfigCount"))
        + _as_count(mcp.get("claudeCliMcpUnreadableConfigCount"))
    )
    if mcp and not _mcp_complete(mcp) and not mcp_unreadable:
        mcp_summary = "待核实（计数缺失或不一致）"
    if mcp_unreadable:
        mcp_summary += f"（另有 {mcp_unreadable} 个配置文件未能读取，数量可能不全）"
    if mcp and mcp.get("projectMcpConfigInspected") is not True:
        mcp_summary += "（未检查项目目录）"

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>跨平台网络隐私与本机边界体检报告（v{kit_ver}）</title>
  <style>
    :root {{
      --bg: #F6F4EE;
      --card: #FFFFFF;
      --ink: #1F2A44;
      --muted: #5B6478;
      --border: #DAD5C8;
      --accent: #1D5F8A;
      --pass-bg: #E6F4EE;
      --pass-ink: #176646;
      --gap-bg: #FCECE8;
      --gap-ink: #A3311E;
      --unk-bg: #F2EFE6;
      --unk-ink: #6D5417;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", "PingFang SC", sans-serif;
      line-height: 1.6;
      padding: 28px 18px 48px;
    }}
    .wrap {{ max-width: 1020px; margin: 0 auto; }}
    .hero {{
      background: var(--card);
      border: 1px solid var(--border);
      border-top: 5px solid var(--accent);
      border-radius: 14px;
      padding: 22px 24px;
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      flex-wrap: wrap;
    }}
    .hero h1 {{ margin: 0 0 6px; font-size: 22px; }}
    .meta {{ color: var(--muted); font-size: 13.5px; }}
    .actions {{ display:flex; flex-wrap:wrap; gap:10px; align-items:center; }}
    .share-btn, .print-btn {{
      text-align:center;
      text-decoration:none;
      background: var(--accent);
      color: #fff;
      border: 0;
      border-radius: 8px;
      padding: 9px 15px;
      font-size: 13.5px;
      font-weight: 600;
      cursor: pointer;
    }}
    .print-btn {{ background:var(--card); border:1px solid var(--border); color:var(--accent); }}
    .print-btn:hover, .share-btn:hover {{ opacity: 0.92; }}
    .actions a:focus-visible {{ outline:3px solid var(--accent); outline-offset:3px; }}
    .drill-grid {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(min(100%,220px),1fr)); gap:10px; }}
    .drill-grid div {{ padding:10px; border:1px solid var(--border); border-radius:8px; font-size:13px; }}
    .drill-grid strong {{ display:block; margin-bottom:6px; }}
    .samples {{ margin-top:12px; grid-template-columns:repeat(auto-fit,minmax(min(100%,148px),1fr)); }}
    .samples div {{ break-inside:avoid; }}
    .samples .sample-pass {{ border-left:4px solid #087362; }}
    .samples .sample-unknown {{ border-left:4px solid #c68113; }}
    .kpis {{
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 14px;
      margin: 18px 0;
    }}
    .kpi {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px 18px;
    }}
    .kpi-num {{ font-size: 28px; font-weight: 700; line-height: 1.2; }}
    .kpi-pass .kpi-num {{ color: var(--pass-ink); }}
    .kpi-gap .kpi-num {{ color: var(--gap-ink); }}
    .kpi-unk .kpi-num {{ color: var(--unk-ink); }}
    .kpi-label {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
    .card {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px 20px;
      margin-top: 16px;
    }}
    .card h2 {{ margin: 0 0 10px; font-size: 17px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; }}
    th, td {{
      text-align: left;
      overflow-wrap: anywhere;
      padding: 10px 10px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }}
    th {{ background: #F8F6F0; font-weight: 600; }}
    .next-step {{ color: var(--accent); margin-bottom: 6px; }}
    .code-sub {{
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      font-size: 11.5px;
      color: var(--muted);
      margin-top: 2px;
    }}
    .pill {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      white-space: nowrap;
      margin: 2px 2px 2px 0;
    }}
    .pill-pass {{ background: var(--pass-bg); color: var(--pass-ink); }}
    .pill-gap {{ background: var(--gap-bg); color: var(--gap-ink); }}
    .pill-unknown {{ background: var(--unk-bg); color: var(--unk-ink); }}
    .tier {{
      display: inline-block;
      padding: 2px 7px;
      border: 1px solid var(--border);
      border-radius: 6px;
      font-size: 12px;
      color: var(--muted);
      white-space: nowrap;
    }}
    .grid-2 {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 14px;
    }}
    .grid-2 > * {{ min-width: 0; overflow-wrap: anywhere; }}
    .grid-2 .pill {{ max-width: 100%; white-space: normal; }}
    .kv {{ font-size: 13.5px; }}
    .kv div {{ padding: 4px 0; border-bottom: 1px dashed var(--border); }}
    .kv strong {{ display: inline-block; min-width: 148px; }}
    .log-options {{ list-style: none; padding: 0; }}
    .log-options li {{ margin: 6px 0; }}
    .callout {{
      background: #FBF6EA;
      border: 1px solid #E3D3AD;
      border-left: 4px solid #B57B1C;
      border-radius: 8px;
      padding: 12px 14px;
      font-size: 13.5px;
    }}
    ul {{ margin: 8px 0 0; padding-left: 20px; font-size: 13.5px; }}
    details {{ margin-top: 10px; }}
    summary {{ cursor: pointer; font-weight: 600; font-size: 13.5px; color: var(--accent); }}
    pre {{
      background: #1B2436;
      color: #E8EEF8;
      padding: 14px;
      border-radius: 10px;
      overflow-x: auto;
      font-size: 12px;
      line-height: 1.5;
    }}
    .muted {{ color: var(--muted); }}
    footer {{
      margin-top: 22px;
      text-align: center;
      font-size: 12.5px;
      color: var(--muted);
    }}
    @media screen and (max-width: 720px) {{
      .kpis, .grid-2 {{ grid-template-columns: 1fr; }}
      table, tbody, tr, td {{ display: block; }}
      thead {{ position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }}
      tr {{ border-bottom: 1px solid var(--border); padding: 10px 0; }}
      td {{ padding: 3px 0; border: 0; }}
      td:nth-child(2), td:nth-child(3) {{ display: inline-block; }}
      .pill {{ max-width: 100%; white-space: normal; overflow-wrap: anywhere; }}
      .card, .hero {{ padding: 14px; overflow-wrap: anywhere; }}
    }}
    @media print {{
      body {{ background: #fff; padding: 0; }}
      .actions, details {{ display: none; }}
      .hero, .kpi, .card {{ box-shadow: none; break-inside: avoid; }}
      tr {{ break-inside: avoid; }}
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <section class="hero">
      <div>
        <h1>跨平台网络隐私与本机边界体检报告</h1>
        <div class="meta">
          <strong>{origin}</strong><br>
          平台：<strong>{platform_name}</strong> · 采集版本：<strong>{kit_ver}</strong> · 采集时间（UTC）：<strong>{generated_at}</strong><br>
          范围说明　这是自用报告，含时区、区域语言和原始观测数据。转发请用下方按钮，只导出检查名称、状态、固定说明和统计。
        </div>
      </div>
      <div class="actions">
        {share_button(report)}
        <button type="button" class="print-btn" onclick="window.print()">打印完整体检单（自用）</button>
      </div>
    </section>

    <section class="kpis">
      <div class="kpi kpi-pass">
        <div class="kpi-num">{int(counts.get('pass', 0))}</div>
        <div class="kpi-label">已通过（pass）· 记录符合该项要求</div>
      </div>
      <div class="kpi kpi-gap">
        <div class="kpi-num">{int(counts.get('gap', 0))}</div>
        <div class="kpi-label">存在缺口（gap）· 建议按需排查或加固</div>
      </div>
      <div class="kpi kpi-unk">
        <div class="kpi-num">{int(counts.get('unknown', 0))}</div>
        <div class="kpi-label">待核实（unknown）· 未测试或证据不足</div>
      </div>
    </section>

    {"" if network_monitor.conflicts(report) else _live_html(network_monitor.live_observations(report), saved=saved)}
    {"" if network_monitor.conflicts(report) else _monitor_html(report.get("networkMonitor"), saved=saved)}
    <section class="card">
      <h2>检查结论（通过 / 缺口 / 待核实）</h2>
      <table>
        <thead>
          <tr>
            <th style="width:24%;">核验项</th>
            <th style="width:17%;">状态</th>
            <th style="width:12%;">证据层级</th>
            <th>实测与边界说明</th>
          </tr>
        </thead>
        <tbody>
          {"".join(rows_html)}
        </tbody>
      </table>
    </section>

    <section class="card">
      <h2>宿主机与客户端边界快照（已合并 audit_client_boundary）</h2>
      <div class="grid-2">
        <div class="kv">
          <div><strong>宿主机时区</strong> {tz_name}（UTC {utc_offset}）</div>
          <div><strong>宿主机区域语言</strong> {detected_locale}</div>
          <div><strong>原生 Desktop 足迹</strong> {_escape(desktop_flag)}</div>
          <div><strong>本地 CLI 足迹</strong> {_escape(cli_flag)}</div>
          <div><strong>本地 MCP 桥接数量</strong> {_escape(mcp_summary)}</div>
          <h3>本机遥测目录</h3>
          <div>{_telemetry_note(report)}</div>
          <p class="muted">只统计文件数量和大小，不读正文。文件大小不能换算成上传量，空目录也不能证明没有发送数据。此项不进入分享版。</p>
          <h3>内容日志 · OpenTelemetry</h3>
          {_content_logging_html(boundary)}
        </div>
        <div>
          <div style="font-size:13.5px; font-weight:600; margin-bottom:6px;">CLI 隐私和后台请求配置</div>
          <div>{flags_html}</div>
          <div style="font-size:13.5px; font-weight:600; margin:12px 0 4px;">边界提醒</div>
          <ul>{notes_html}</ul>
        </div>
      </div>
    </section>

    <section class="card">
      <h2>证据边界与工程提醒</h2>
      <div class="callout">
        <strong>“待核实（unknown）”表示证据不足</strong><br>
        1. 仅手动启用联网实测时才连接测试站点。工具不查询外部出口 IP 信誉库， <code>exit_ip_reputation</code> 固定标为 <code>unknown</code>。<br>
        2. 桌面端的图形报错和 <code>no_tpm</code> 只描述本地功能状态。不能据此推断网页登录失败或账号受限的原因。<br>
        3. 网络隐私工具包无法替代服务提供商的使用条款或地区政策，也不提供任何检测绕过方案。
      </div>
      <details>
        <summary>展开自用 JSON 原始观测数据（含导入字段，请勿直接分享）</summary>
        <pre>{pretty_json}</pre>
      </details>
    </section>

    <footer>
      Cross-Platform Privacy Environment Kit v{kit_ver} · MIT License · 100% 离线单文件报告（无外部 CDN）
    </footer>
  </div>
</body>
</html>
"""


def _check_output_target(target_path, *, private=False):
    destination = Path(target_path)
    if os.path.islink(destination):
        raise ValueError(f"Refusing to write through symbolic link: {destination}")
    if destination.exists() and not destination.is_file():
        raise ValueError(f"Output path exists and is not a regular file: {destination}")
    if os.path.islink(destination.parent):
        raise ValueError(f"Refusing to write into symbolic link directory: {destination.parent}")
    if private:
        # The desktop button and the CLI use the same default filename. A
        # renamed share page must also stay safe across separate invocations.
        name = destination.name.rstrip(" .").casefold()
        if name == "privacy-summary.html" or (destination.is_file() and is_share_page(destination)):
            raise ValueError("Private output cannot replace a share page. Use a separate private filename.")
    return destination


def _write_text_safely(target_path, content, *, private=False):
    destination = _check_output_target(target_path, private=private)
    parent = destination.parent
    parent.mkdir(parents=True, exist_ok=True)
    # mkstemp creates an unpredictable file. On macOS and Linux it is owner-only (0600) and the
    # report keeps that mode; on Windows the mode only sets the read-only flag, so the file gets
    # the permissions of the folder it is written to.
    descriptor, temp_name = tempfile.mkstemp(prefix=f".{destination.name}.", suffix=".part", dir=parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        _check_output_target(destination, private=private)
        os.replace(temp_name, destination)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-dir", type=Path, help="Override the Claude configuration directory.")
    parser.add_argument("--project-dir", type=Path, help="Inspect one explicit project configuration.")
    parser.add_argument("--evidence-directory", type=Path, help="Windows-only saved probe results.")
    parser.add_argument("--from-json", type=Path, help="Re-evaluate a saved report offline. No new observations.")
    parser.add_argument("--json-out", type=Path, help="Save private observations and imported fields. Use --share-out for sharing.")
    parser.add_argument("--html-out", type=Path, help="Write self-contained printable offline HTML report to this file.")
    parser.add_argument("--share-out", type=Path, help="Only fixed labels, verdicts, evidence categories and totals. Suppresses stdout.")
    parser.add_argument("--live", action="store_true", help="Opt in to system DNS and direct TLS connectivity checks to example.com:443.")
    parser.add_argument("--drill", choices=("wifi", "disconnect", "both"),
                        help="Includes --live. Follow prompts to change Wi-Fi or disconnect and restore the tunnel yourself.")
    parser.add_argument("--monitor", type=int, metavar="SECONDS",
                        help="Opt in to repeated example.com DNS/TLS samples for 10-300 seconds. The site can see your IP.")
    parser.add_argument("--quiet", action="store_true", help="Suppress printing JSON to stdout.")
    args = parser.parse_args(argv)
    if args.from_json is not None and (args.live or args.drill or args.monitor is not None):
        parser.error("--from-json is offline and cannot be used with --live, --drill or --monitor")
    if args.monitor is not None:
        if args.live or args.drill:
            parser.error("--monitor already includes a baseline. Run --live or --drill separately.")
        if not network_monitor.MIN_SECONDS <= args.monitor <= network_monitor.MAX_SECONDS:
            parser.error("--monitor requires a duration of 10 to 300 seconds")
    if args.drill and not sys.stdin.isatty():
        parser.error("--drill requires an interactive terminal")
    try:
        paths = [path for path in (args.from_json, args.html_out, args.json_out, args.share_out) if path is not None]
        resolved = [os.path.normcase(str(path.resolve())).casefold() for path in paths]
        if len(set(resolved)) != len(paths) or any(
            a.exists() and b.exists() and a.samefile(b) for i, a in enumerate(paths) for b in paths[i+1:]
        ):
            parser.error("Use separate paths for the input, private outputs and --share-out")
        for destination in (args.html_out, args.json_out, args.share_out):
            if destination is not None:
                _check_output_target(destination, private=destination != args.share_out)
    except (OSError, RuntimeError, ValueError) as exc:
        parser.error(f"Could not write the report: {exc}")

    if args.from_json is not None:
        if not _ensure_unlinked_script(args.from_json):
            parser.error("--from-json must point to an unlinked regular JSON file")
        try:
            if args.from_json.stat().st_size > MAX_REPORT_JSON_BYTES:
                parser.error("--from-json is larger than a saved environment report can be")
            report = json.loads(args.from_json.read_text(encoding="utf-8-sig"), object_pairs_hook=_unique_fields)
        except (OSError, UnicodeError, ValueError, RecursionError) as exc:
            parser.error(f"Could not parse --from-json: {type(exc).__name__}: {exc}")
        if not isinstance(report, dict):
            parser.error("--from-json must contain a JSON object")
        report["evidenceOrigin"] = "saved_report"
        report["scope"] = "Re-evaluated saved observations only. No new collection or network probes."
    else:
        system = platform.system()
        if args.evidence_directory is not None and system != "Windows":
            parser.error("--evidence-directory is only supported on Windows")
        report = build_report(system, args.config_dir, args.project_dir, args.evidence_directory)
        if args.monitor is not None and report.get("status") != "unsupported-platform":
            print("Monitoring example.com (DNS/TLS). The site sees your IP. Wait for a verified connection. "
                  "Keep your tunnel connected. Ctrl+C stops sampling.", file=sys.stderr, flush=True)

            def progress(count):
                if sys.stderr.isatty() and not args.quiet:
                    print(f"Samples: {count}", file=sys.stderr, flush=True)

            def ready():
                print("Connection verified. You can now switch Wi-Fi manually.", file=sys.stderr, flush=True)

            attach_monitor(report, network_monitor.collect(args.monitor, on_sample=progress, on_ready=ready))
        if (args.live or args.drill) and report.get("status") != "unsupported-platform":
            report["liveNetwork"] = live_network.collect(args.drill)
            report["scope"] = "Local observations plus opt-in example.com DNS/TLS samples. No route guarantee."
            report["summary"] = build_tri_state_summary(report)

    # Build every output before touching the disk, so a bad saved report or a bad
    # target path ends in one error line instead of a traceback or a half-written pair.
    try:
        if args.from_json is not None:
            # No historical verdict is evidence. Recompute even partial and summary-only imports.
            if isinstance(report.get("summary"), dict):
                old = report["summary"]
                if (not isinstance(old.get("counts", {}), dict)
                        or any(not _count_known(n) for n in old.get("counts", {}).values())
                        or not isinstance(old.get("checks", []), list)
                        or not all(isinstance(row, dict) for row in old.get("checks", []))):
                    raise ValueError("invalid old summary")
            report["summary"] = build_tri_state_summary(report)
        serialized = json.dumps(report, indent=2, ensure_ascii=True)
        outputs = []
        if args.share_out is not None:
            outputs.append((args.share_out, render_share_html(report)))
        if args.json_out is not None:
            outputs.append((args.json_out, serialized + "\n"))
        if args.html_out is not None:
            rendered = render_html_report(report)
            rendered.encode("utf-8")
            outputs.append((args.html_out, rendered))
    except (AttributeError, KeyError, OverflowError, TypeError, ValueError, RecursionError) as exc:
        if args.from_json is None:
            raise
        parser.error(f"--from-json does not have the shape of an environment report ({type(exc).__name__})")
    try:
        for target, _ in outputs:
            _check_output_target(target, private=target != args.share_out)
        for target, content in outputs:
            _write_text_safely(target, content, private=target != args.share_out)
    except (OSError, ValueError) as exc:
        parser.error(f"Could not write the report: {type(exc).__name__}: {exc}")
    if not args.quiet and args.share_out is None:
        print(serialized)
    if report.get("status") == "unsupported-platform":
        return 2
    if args.monitor is not None and network_monitor.reason(report.get("networkMonitor")) == "cancelled":
        return 130
    required_keys = ("network", "claudeLocalData", "clientBoundary")
    return 0 if all(
        isinstance(report.get(key), dict) and report[key].get("status") == "collected"
        for key in required_keys
    ) else 2


if __name__ == "__main__":
    sys.exit(main())

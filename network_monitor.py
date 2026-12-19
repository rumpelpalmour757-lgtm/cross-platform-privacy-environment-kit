"""Opt-in, bounded sampling of example.com reachability across network changes.

The only persistent observations are fixed IPv4/IPv6 outcome codes in order
and Wi-Fi comparison counts. In particular, neither the link comparison token
nor endpoint addresses, input duration or timestamps leave the collector.
"""

from time import monotonic, sleep

import live_network as live
from wifi_observation import observe_tunnel_token, observe_wifi, windows_tunnel_unchanged


MIN_SECONDS = 10
MAX_SECONDS = 300
INTERVAL = 3
MAX_SAMPLES = MAX_SECONDS // INTERVAL
_FIELDS = {"schema", "end", "samples", "wifiSeen", "wifiChanges"}
_PARTIAL_FIELDS = _FIELDS | {"partial"}


def collect(seconds, *, on_sample=None, cancelled=None, on_ready=None):
    """Sample explicitly. Caller discloses the network request before opting in.

    Notify on_sample(count) with a number only. Call on_ready() once after
    a complete round with at least one verified TLS connection. Poll cancelled() between
    bounded I/O calls and while waiting. Never catch up with a burst of probes.
    An operation already in progress may finish after the sampling deadline.
    """
    if (type(seconds) is not int or not MIN_SECONDS <= seconds <= MAX_SECONDS
            or (on_sample is not None and not callable(on_sample))
            or (on_ready is not None and not callable(on_ready))
            or (cancelled is not None and not callable(cancelled))):
        raise ValueError("Invalid network monitoring duration or callback")
    raw = {"schema": 1, "end": "complete", "samples": [], "wifiSeen": 0, "wifiChanges": 0}
    previous = None
    initial_tunnel = None
    row = {}
    next_start = monotonic()
    deadline = next_start + seconds
    next_link_check = next_start + 0.4

    def stop():
        if cancelled is not None and cancelled():
            raw["end"] = "cancelled"
            return True
        return monotonic() >= deadline

    try:
        while not stop():
            delay = next_start - monotonic()
            if delay > 0:
                # Independently inspect the local adapter during the quiet part
                # of the three-second interval. Do not add internet probes.
                if monotonic() >= next_link_check:
                    if not windows_tunnel_unchanged(initial_tunnel):
                        raw["end"] = "incomplete"
                        break
                    next_link_check = monotonic() + 0.4
                    continue
                sleep(min(0.2, delay))
                continue
            next_start = monotonic() + INTERVAL
            # Incomplete rounds must not turn earlier successful samples green.
            raw["end"] = "incomplete"
            wifi = observe_wifi()
            if stop():
                break
            # Compare the whole set, not just "any tunnel up". A second VPN
            # can otherwise hide a disappearing adapter. Never persist tokens.
            before = observe_tunnel_token()
            if stop():
                break
            if not raw["samples"]:
                initial_tunnel = before
            elif before != initial_tunnel:
                # Do not start another DNS request on a changed path.
                break
            addresses = live._resolve()
            row = {}
            if addresses.get("dns_timeout") is True:
                # Resolution has already finished. This is evidence even if its
                # timeout used up the remaining time. No address can be probed.
                row = dict.fromkeys(live.FAMILIES, "dns_timeout")
            else:
                for family in live.FAMILIES:
                    if stop():
                        break
                    row[family] = live._connect(addresses[family]) if family in addresses else "no_address"
                if len(row) < len(live.FAMILIES):
                    break
            raw["samples"].append(row)
            if wifi is not None:
                raw["wifiSeen"] += 1
                if previous is not None and previous != wifi:
                    raw["wifiChanges"] += 1
                previous = wifi
            # Keep the completed observations even if the link vanished during
            # TLS. A consistently observed non-tunnel link (b"") is also valid.
            if stop():
                if on_sample is not None:
                    on_sample(len(raw["samples"]))
                break
            after = observe_tunnel_token()
            if initial_tunnel is not None and after == initial_tunnel and monotonic() <= deadline:
                raw["end"] = "complete"
            if on_sample is not None:
                on_sample(len(raw["samples"]))
            if after != initial_tunnel:
                break
            if on_ready is not None and "tls" in row.values():
                if stop():
                    break
                on_ready()
                on_ready = None
    except KeyboardInterrupt:
        raw["end"] = "cancelled"
    # Keep the finished IPv4 outcome even if the cutoff occurs before IPv6
    # or the user cancels during IPv6. Do not count a partial round as complete.
    if len(row) == 1:
        raw["partial"] = row
    return raw


def _valid(raw):
    if not isinstance(raw, dict) or raw.keys() not in (_FIELDS, _PARTIAL_FIELDS):
        return False
    rows, seen, changes = raw["samples"], raw["wifiSeen"], raw["wifiChanges"]
    if (type(raw["schema"]) is not int or raw["schema"] != 1
            or raw["end"] not in ("complete", "cancelled", "incomplete")
            or not isinstance(rows, list) or len(rows) > MAX_SAMPLES
            or type(seen) is not int or not 0 <= seen <= len(rows)
            or type(changes) is not int or not 0 <= changes <= max(0, seen - 1)):
        return False
    if "partial" in raw:
        part = raw["partial"]
        if (raw["end"] == "complete" or len(rows) >= MAX_SAMPLES
                or not isinstance(part, dict) or part.keys() != {"ipv4"}
                or part["ipv4"] not in live.RESULTS or part["ipv4"] == "dns_timeout"):
            return False
    return all(isinstance(row, dict) and len(row) == 2 and live._valid(row) for row in rows)


def measured(raw):
    return _valid(raw) and bool(raw["samples"] or raw.get("partial"))


def samples(raw):
    """Bounded, ordered, private status strips with no clocks or identifiers."""
    if not _valid(raw):
        return []
    result = [dict(row) for row in raw["samples"]]
    if "partial" in raw:
        result.append(dict(raw["partial"], ipv6="not_measured"))
    return result


def baseline(raw):
    """Reuse the first observation for the ordinary DNS/IPv6 checks."""
    return dict(raw["samples"][0]) if _valid(raw) and raw["samples"] else None


def live_observations(report):
    """Restore a missing first-sample copy, without overriding contradictory evidence."""
    if "liveNetwork" in report:
        return report["liveNetwork"]
    first = baseline(report.get("networkMonitor"))
    return {"schema": 1, "baseline": first} if first else None


def conflicts(report):
    """The monitor and baseline in a saved session must describe the same first sample."""
    if "networkMonitor" not in report or "liveNetwork" not in report:
        return False
    first = baseline(report["networkMonitor"])
    raw = report["liveNetwork"]
    return (first is None or not isinstance(raw, dict) or type(raw.get("schema")) is not int
            or raw["schema"] != 1 or raw.get("baseline") != first
            or "wifi" in raw or "disconnect" in raw)


def _observations(raw):
    """All actual outcomes in order, never a fabricated IPv6 result."""
    return raw["samples"] + [raw["partial"]] if "partial" in raw else raw["samples"]


def reason(raw):
    """Fixed codes for the separate share sheet. Saved verdicts are never inputs."""
    if raw is None:
        return "not_measured"
    if not _valid(raw):
        return "insufficient"
    if raw["end"] == "cancelled":
        return "cancelled"
    rows = _observations(raw)
    states = set()
    for family in live.FAMILIES:
        worked = False
        for row in rows:
            if family not in row:
                continue
            value = row[family]
            if worked and value == "denied":
                return "denied"
            if value == "tls":
                worked = True
            states.add(value)
    if "timeout" in states:
        return "timeout"
    if "dns_timeout" in states:
        return "dns_timeout"
    if states - {"tls"}:
        return "unavailable"
    if len(rows) < 3 or raw["end"] != "complete":
        return "insufficient"
    return "stable"


def _family_summary(rows, family):
    values = [row[family] for row in rows if family in row]
    if not values:
        return "未实测"
    successes = values.count("tls")
    if all(value == "no_address" for value in values):
        return "无可测地址"
    result = f"{successes}/{len(values)} 轮连接成功"
    if "timeout" in values:
        result += f"，超时 {values.count('timeout')} 轮"
    if "denied" in values:
        result += f"，本机拒绝 {values.count('denied')} 轮"
    if "dns_timeout" in values:
        result += f"，解析超时 {values.count('dns_timeout')} 轮"
    if values[0] == values[-1] == "tls" and successes < len(values):
        result += "，中途异常，末轮恢复"
    return result


def evaluate(raw):
    """Recompute one continuity verdict offline, never a leak or routing verdict."""
    code = reason(raw)
    if code == "not_measured":
        return "unknown", "未启用持续网络体检。"
    if not _valid(raw):
        return "unknown", "持续体检记录不完整或相互矛盾。"
    rows = _observations(raw)
    status, explanation = {
        "cancelled": ("unknown", "已取消持续体检。"),
        "insufficient": ("unknown", "采样不足三轮、探测未完成，或隧道状态有变化或无法确认。"),
        "timeout": ("unknown", "采样出现超时，无法确认原因。"),
        "dns_timeout": ("unknown", "域名解析超时，该轮没有发起连接。"),
        "unavailable": ("unknown", "未能在每轮确认 IPv4 和 IPv6 均可用。"),
        "denied": ("gap", "此前可用的连接在后续采样中被本机明确拒绝。"),
        "stable": ("pass", "各轮 IPv4 和 IPv6 均完成了加密连接。"),
    }[code]
    if not rows:
        return status, explanation
    if "partial" in raw:
        explanation += "末轮未完成，IPv6 未实测。"
    counts = "。".join(
        f"{label} {_family_summary(rows, family)}" for label, family in zip(("IPv4", "IPv6"), live.FAMILIES)
    )
    if raw["wifiSeen"] < 2:
        wifi = "无法比较 Wi-Fi。"
    else:
        wifi = f"可比较的 Wi-Fi 记录中观察到 {raw['wifiChanges']} 次变化。"
    return status, f"{explanation}{counts}。{wifi}轮次之间可能漏测，无法证明流量路径或断线保护。"

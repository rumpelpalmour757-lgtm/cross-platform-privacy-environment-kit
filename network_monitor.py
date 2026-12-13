"""Opt-in, bounded sampling of example.com reachability across network changes.

The only persistent observations are fixed IPv4/IPv6 outcome codes in order
and Wi-Fi comparison counts. In particular, neither the link comparison token
nor endpoint addresses, input duration or timestamps leave the collector.
"""

from time import monotonic, sleep

import live_network as live
from wifi_observation import observe_wifi


MIN_SECONDS = 10
MAX_SECONDS = 300
INTERVAL = 3
MAX_SAMPLES = MAX_SECONDS // INTERVAL
_FIELDS = {"schema", "end", "samples", "wifiSeen", "wifiChanges"}


def collect(seconds, *, on_sample=None, cancelled=None):
    """Sample explicitly. Caller discloses the network request before opting in.

    Notify on_sample(count) with a number only. Poll cancelled() between
    bounded I/O calls and while waiting. Never catch up with a burst of probes.
    An operation already in progress may finish after the sampling deadline.
    """
    if (type(seconds) is not int or not MIN_SECONDS <= seconds <= MAX_SECONDS
            or (on_sample is not None and not callable(on_sample))
            or (cancelled is not None and not callable(cancelled))):
        raise ValueError("Invalid network monitoring duration or callback")
    raw = {"schema": 1, "end": "complete", "samples": [], "wifiSeen": 0, "wifiChanges": 0}
    previous = None
    next_start = monotonic()
    deadline = next_start + seconds

    def stop():
        if cancelled is not None and cancelled():
            raw["end"] = "cancelled"
            return True
        return monotonic() >= deadline

    try:
        while not stop():
            delay = next_start - monotonic()
            if delay > 0:
                sleep(min(0.2, delay))
                continue
            next_start = monotonic() + INTERVAL
            # Incomplete rounds must not turn earlier successful samples green.
            raw["end"] = "incomplete"
            wifi = observe_wifi()
            if stop():
                break
            addresses = live._resolve()
            row = {}
            for family in live.FAMILIES:
                if stop():
                    return raw
                row[family] = live._connect(addresses[family]) if family in addresses else "no_address"
            raw["samples"].append(row)
            if wifi is not None:
                raw["wifiSeen"] += 1
                if previous is not None and previous != wifi:
                    raw["wifiChanges"] += 1
                previous = wifi
            if monotonic() <= deadline:
                raw["end"] = "complete"
            if on_sample is not None:
                on_sample(len(raw["samples"]))
    except KeyboardInterrupt:
        raw["end"] = "cancelled"
    return raw


def _valid(raw):
    if not isinstance(raw, dict) or len(raw) != len(_FIELDS) or set(raw) != _FIELDS:
        return False
    rows, seen, changes = raw["samples"], raw["wifiSeen"], raw["wifiChanges"]
    if (type(raw["schema"]) is not int or raw["schema"] != 1
            or raw["end"] not in ("complete", "cancelled", "incomplete")
            or not isinstance(rows, list) or len(rows) > MAX_SAMPLES
            or type(seen) is not int or not 0 <= seen <= len(rows)
            or type(changes) is not int or not 0 <= changes <= max(0, seen - 1)):
        return False
    return all(isinstance(row, dict) and len(row) == 2 and live._valid(row) for row in rows)


def measured(raw):
    return _valid(raw) and bool(raw["samples"])


def samples(raw):
    """Bounded, ordered, private status strips with no clocks or identifiers."""
    return [dict(row) for row in raw["samples"]] if _valid(raw) else []


def baseline(raw):
    """Reuse the first observation for the ordinary DNS/IPv6 checks."""
    return dict(raw["samples"][0]) if measured(raw) else None


def conflicts(report):
    """The monitor and baseline in a saved session must describe the same first sample."""
    if "networkMonitor" not in report or "liveNetwork" not in report:
        return False
    first = baseline(report["networkMonitor"])
    raw = report["liveNetwork"]
    return (first is None or not isinstance(raw, dict) or type(raw.get("schema")) is not int
            or raw["schema"] != 1 or raw.get("baseline") != first
            or "wifi" in raw or "disconnect" in raw)


def reason(raw):
    """Fixed codes for the separate share sheet. Saved verdicts are never inputs."""
    if raw is None:
        return "not_measured"
    if not _valid(raw):
        return "insufficient"
    if raw["end"] == "cancelled":
        return "cancelled"
    rows = raw["samples"]
    states = set()
    for family in live.FAMILIES:
        worked = False
        for row in rows:
            value = row[family]
            if worked and value == "denied":
                return "denied"
            if value == "tls":
                worked = True
            states.add(value)
    if "timeout" in states:
        return "timeout"
    if states - {"tls"}:
        return "unavailable"
    if len(rows) < 3 or raw["end"] != "complete":
        return "insufficient"
    return "stable"


def _family_summary(rows, family):
    values = [row[family] for row in rows]
    successes = values.count("tls")
    if all(value == "no_address" for value in values):
        return "无可测地址"
    result = f"{successes}/{len(rows)} 轮连接成功"
    if "timeout" in values:
        result += f"，超时 {values.count('timeout')} 轮"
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
    rows = raw["samples"]
    status, explanation = {
        "cancelled": ("unknown", "已取消持续体检。"),
        "insufficient": ("unknown", "未完成至少三轮采样，或到期时仍有未完成的探测。"),
        "timeout": ("unknown", "采样出现超时，无法确认原因。"),
        "unavailable": ("unknown", "未能在每轮确认 IPv4 和 IPv6 均可用。"),
        "denied": ("gap", "此前可用的连接在后续采样中被本机明确拒绝。"),
        "stable": ("pass", "各轮 IPv4 和 IPv6 均完成了加密连接。"),
    }[code]
    if not rows:
        return status, explanation
    counts = "。".join(
        f"{label} {_family_summary(rows, family)}" for label, family in zip(("IPv4", "IPv6"), live.FAMILIES)
    )
    if raw["wifiSeen"] < 2:
        wifi = "无法比较 Wi-Fi。"
    else:
        wifi = f"可比较的 Wi-Fi 记录中观察到 {raw['wifiChanges']} 次变化。"
    return status, f"{explanation}{counts}。{wifi}轮次之间可能漏测，无法证明流量路径或断线保护。"

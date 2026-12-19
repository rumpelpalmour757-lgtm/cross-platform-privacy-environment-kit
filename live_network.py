"""Opt-in, bounded connectivity checks. No network or system changes on import.

One fixed host, two address families, TCP 443 only. A successful handshake
establishes reachability from this process, not the route used by another app.
"""

import errno
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys

from wifi_observation import observe_tunnel, observe_wifi


HOST = "example.com"
TIMEOUT = 4
FAMILIES = ("ipv4", "ipv6")
RESULTS = ("tls", "denied", "timeout", "unverified", "unavailable", "no_address", "dns_timeout")
# A system lookup has no portable socket timeout. Run it in a short-lived child
# so an unresponsive resolver cannot stall the drill or remain active afterward.
_LOOKUP = """import json, socket, sys
try:
    rows = socket.getaddrinfo(sys.argv[1], 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
    print(json.dumps([r[4][0] for r in rows if r[0] in (socket.AF_INET, socket.AF_INET6)]))
except TimeoutError:
    sys.exit(3)
except OSError:
    sys.exit(2)
"""


def _public_ip(address):
    if not isinstance(address, str) or "%" in address:
        return None
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    if not ip.is_global or ip.is_multicast or ip.is_reserved or getattr(ip, "ipv4_mapped", None):
        return None
    return ip


def _resolve():
    try:
        reply = subprocess.run(
            [sys.executable, "-I", "-B", "-c", _LOOKUP, HOST + "."],
            stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=TIMEOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
        )
        values = json.loads(reply.stdout)
    except (subprocess.TimeoutExpired, TimeoutError):
        # The whole lookup failed before either address family could be tested.
        return {"dns_timeout": True}
    except subprocess.CalledProcessError as error:
        return {"dns_timeout": True} if error.returncode == 3 else {}
    except (OSError, subprocess.SubprocessError, UnicodeError, ValueError):
        return {}
    if not isinstance(values, list):
        return {}
    addresses = {}
    for value in values:
        ip = _public_ip(value)
        if ip is not None:
            addresses.setdefault("ipv" + str(ip.version), str(ip))
    return addresses


def _connect(address, *, alert_on_tls_error=False):
    """No HTTP body, cookies, redirects, client certificates or proxy credentials."""
    ip = _public_ip(address)
    if ip is None:
        return "no_address"
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    try:
        # Construct the context explicitly: do not enable SSLKEYLOGFILE logging.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs()
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(TIMEOUT)
            try:
                sock.connect((str(ip), 443))
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EPERM) or getattr(exc, "winerror", 0) == 10013:
                    return "denied"
                raise
            with context.wrap_socket(sock, server_hostname=HOST):
                return "tls"
    except TimeoutError:
        return "timeout"
    except ssl.SSLCertVerificationError:
        return "unverified"
    except ssl.SSLError:
        # Other TLS failures, including abrupt EOF, do not prove a bad certificate.
        # A restricted account must still warn that TCP may have succeeded.
        return "unverified" if alert_on_tls_error else "unavailable"
    except OSError:
        return "unavailable"


def _sample(addresses, *, alert_on_tls_error=False):
    if addresses.get("dns_timeout") is True:
        return dict.fromkeys(FAMILIES, "dns_timeout")
    flags = {"alert_on_tls_error": True} if alert_on_tls_error else {}
    return {key: _connect(addresses[key], **flags) if key in addresses else "no_address" for key in FAMILIES}


def _confirm(prompt):
    print(prompt + "  完成后按回车，输入 q 跳过。", file=sys.stderr, flush=True)
    try:
        return input().strip() == ""
    except (EOFError, KeyboardInterrupt):
        return False


def _wifi_drill(ask, result, *, require_tunnel):
    prompt = ("请先连好第一个 Wi-Fi 和隧道，暂停敏感流量。请勿在远程会话中演练。"
              if require_tunnel else "请先连好第一个 Wi-Fi。")
    if not ask(prompt):
        return {}
    first = observe_wifi()
    if first is None or (require_tunnel and observe_tunnel() is not True):
        print("无法确认起始网络状态，已停止演练。", file=sys.stderr)
        return {}
    before = _sample(_resolve())
    result["baseline"] = before
    if (first != observe_wifi() or "tls" not in before.values()
            or (require_tunnel and observe_tunnel() is not True)):
        print("换网前没有稳定的连接基线，已停止演练。", file=sys.stderr)
        return {}
    prompt = ("请手动切换 Wi-Fi，确认隧道已重新连接。"
              if require_tunnel else "请手动切到另一个 Wi-Fi，等系统显示已连接。")
    if not ask(prompt):
        return {}
    second = observe_wifi()
    if second is None or first == second or (require_tunnel and observe_tunnel() is not True):
        print("未能确认切换后的网络状态，已停止演练。", file=sys.stderr)
        return {}
    after = _sample(_resolve())
    changed = second == observe_wifi() and (not require_tunnel or observe_tunnel() is True)
    return {"changed": changed, "before": before, "after": after}


def _disconnect_drill(ask, result):
    if not ask("请先确认隧道已连接，暂停敏感流量。请勿在远程会话中演练。"):
        return {}
    if observe_tunnel() is not True:
        print("未能确认活动隧道，跳过断开演练。", file=sys.stderr)
        return {}
    # Preserve the same numeric destinations. Never issue a new DNS query
    # while the tunnel is disconnected or test a destination supplied by JSON.
    addresses = _resolve()
    before = _sample(addresses)
    result.setdefault("baseline", before)
    if observe_tunnel() is not True or "tls" not in before.values():
        print("没有稳定的连接基线，跳过断开演练。", file=sys.stderr)
        return {}
    print("接下来请只断开隧道，保持底层网络在线。保护失效时，测试站点可能看到直连地址。", file=sys.stderr)
    try:
        if not ask("请手动断开隧道。"):
            return {}
        down = observe_tunnel() is False
        attempts = [_sample(addresses) for _ in range(2)] if down else []
        down = down and observe_tunnel() is False
    finally:
        print("请恢复隧道并确认连接正常，再恢复其他应用的流量。", file=sys.stderr, flush=True)
    restored = False
    after = {}
    if ask("请确认隧道已重新连接。") and observe_tunnel() is True:
        after = _sample(addresses)
        restored = observe_tunnel() is True
    return {"connected": True, "before": before, "down": down, "attempts": attempts,
            "restored": restored, "after": after}


def collect(drill=None, ask=None):
    """Deliberate opt-in only. Never put endpoint IPs or network identifiers in the result."""
    ask = ask or _confirm
    if drill not in (None, "wifi", "disconnect", "both"):
        raise ValueError("Unknown network drill")
    print("联网实测：系统解析 example.com，并向公网地址发起 TLS/443 连接。"
          "测试站点可见来源 IP。只测当前程序的系统网络路径。", file=sys.stderr, flush=True)
    # No advance "baseline" probe for a drill. Only a confirmed phase may
    # collect one, and its first sample also supplies the DNS/IPv6 results.
    result = {"schema": 1}
    if drill is None:
        result["baseline"] = _sample(_resolve())
    if drill in ("wifi", "both"):
        result["wifi"] = _wifi_drill(ask, result, require_tunnel=drill == "both")
    if drill in ("disconnect", "both"):
        # Cancelling or losing the first phase must not start a second one.
        ready = drill == "disconnect" or _wifi_result(result["wifi"])[0] == "pass"
        result["disconnect"] = _disconnect_drill(ask, result) if ready else {}
    return result


def _valid(sample):
    return (isinstance(sample, dict) and set(sample) == set(FAMILIES)
            and all(sample[k] in RESULTS for k in FAMILIES)
            and (sample["ipv4"] == "dns_timeout") == (sample["ipv6"] == "dns_timeout"))


def _wifi_result(drill):
    if not isinstance(drill, dict) or not drill:
        return "unknown", "未完成换网演练。可用 --drill wifi 按提示切换两个 Wi-Fi。"
    before, after = drill.get("before"), drill.get("after")
    if drill.get("changed") is not True or not _valid(before) or not _valid(after):
        return "unknown", "未确认两个不同且稳定的 Wi-Fi，或缺少前后记录。同名网络、权限受限时无法判定。"
    original = [f for f in FAMILIES if before[f] == "tls"]
    if not original:
        return "unknown", "换网前没有成功的 TLS 连接可作对照。"
    if all(after[f] == "tls" for f in original):
        return "pass", "确认 Wi-Fi 已变化，切换前可用的地址族在切换后均能解析并完成 TLS。未连续监控切换瞬间。"
    if any(after[f] == "denied" for f in original):
        return "gap", "换网后至少一个原本可用的地址族被本机明确拒绝。请核对新网络和应用策略。"
    return "unknown", "已确认切换，但未复现原有连通性。解析失败、超时或证书异常都不能单独确定原因。"


def _disconnect_result(drill):
    if not isinstance(drill, dict) or not drill:
        return "unknown", "未完成断网演练。可用 --drill disconnect 手动断开并恢复隧道。"
    before, after, attempts = drill.get("before"), drill.get("after"), drill.get("attempts")
    if (drill.get("connected") is not True or drill.get("down") is not True
            or not _valid(before) or "tls" not in before.values()
            or not isinstance(attempts, list) or len(attempts) != 2 or not all(map(_valid, attempts))):
        return "unknown", "无法确认隧道由连接变成断开，或缺少可比的网络记录。"
    if any("tls" in row.values() for row in attempts):
        return "gap", "检测到隧道断开期间仍能完成测试连接。请核对放行规则和其他活动链路。"
    if (drill.get("restored") is True and _valid(after)
            and all(before[f] == after[f] == "tls" and all(row[f] == "denied" for row in attempts)
                    for f in FAMILIES)):
        return "pass", "IPv4、IPv6 固定目标在断开前及恢复后均可用，断开时两轮连接均被本机明确拒绝。只覆盖本次目标和时段。"
    return "unknown", "缺少双栈前后对照或两轮明确拒绝。超时、暂时离线和单一地址族不可用均不能证明保护已生效。"


def evaluate(raw):
    """Rebuild all verdicts from bounded observations, never a cached pass flag."""
    if not isinstance(raw, dict) or type(raw.get("schema")) is not int or raw["schema"] != 1:
        raw = {}
    baseline = raw.get("baseline")
    dns = ("unknown", "未做联网实测。使用 --live 检查系统解析和连接。")
    ipv6 = ("unknown", "未做 IPv6 实测。")
    if _valid(baseline) and baseline["ipv4"] == "dns_timeout":
        dns = ("unknown", "域名解析超时，未取得可测试的公网地址。")
        ipv6 = ("unknown", "域名解析超时，未发起 IPv6 连接。")
    elif _valid(baseline):
        if any(baseline[f] != "no_address" for f in FAMILIES):
            dns = ("pass", "系统解析返回了公网地址。结果可能来自缓存，未验证 DNS 是否加密或经过隧道。")
        else:
            dns = ("unknown", "未取得可测试的公网地址。可能是解析失败、本地映射或网络限制。")
        if baseline["ipv6"] == "no_address":
            ipv6 = ("unknown", "未取得可测的 IPv6 地址，未发起 IPv6 连接。")
        elif baseline["ipv6"] == "tls":
            ipv6 = ("pass", "IPv6 连接通过 TLS 证书校验。仅说明当时可达，不能确认是否经过隧道。")
        else:
            ipv6 = ("unknown", "未完成 IPv6 连接。不能据此认定 IPv6 被阻止或不存在泄漏。")
    return {"live_dns": dns, "live_ipv6": ipv6,
            "live_disconnect": _disconnect_result(raw.get("disconnect")),
            "live_wifi": _wifi_result(raw.get("wifi"))}


def _stages(raw):
    if not isinstance(raw, dict) or type(raw.get("schema")) is not int or raw["schema"] != 1:
        return
    if _valid(raw.get("baseline")):
        yield "baseline", "初始连接", raw["baseline"]
    for key, label in (("wifi", "Wi-Fi 切换"), ("disconnect", "隧道断开")):
        drill = raw.get(key)
        if not isinstance(drill, dict):
            continue
        if _valid(drill.get("before")):
            yield key, label + "前", drill["before"]
        attempts = drill.get("attempts")
        if key == "disconnect" and isinstance(attempts, list) and len(attempts) == 2:
            for i, row in enumerate(attempts, 1):
                if _valid(row):
                    yield key, f"断开阶段 · 第 {i} 轮", row
        if _valid(drill.get("after")):
            yield key, "恢复阶段" if key == "disconnect" else "Wi-Fi 切换后", drill["after"]


def measured(raw, check):
    phase = {"live_wifi": "wifi", "live_disconnect": "disconnect"}.get(check, "baseline")
    return any(key == phase and (check != "live_ipv6" or row["ipv6"] not in ("no_address", "dns_timeout"))
               for key, _, row in _stages(raw))


def stage_labels(raw):
    labels = {"tls": "连接成功", "denied": "本机拒绝", "timeout": "超时",
              "unverified": "TLS 未验证", "unavailable": "连接未完成", "no_address": "无可测地址",
              "dns_timeout": "域名解析超时"}
    return [(title, " · ".join(f"{family} {labels[row[family.lower()]]}" for family in ("IPv4", "IPv6")))
            for _, title, row in _stages(raw)]

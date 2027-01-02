"""Which network adapter do new connections leave through, and does the proxy behind it answer?

Looks at this computer only and contacts no website. It asks the system which adapter it would use
(nothing is sent for that) and sends one DNS question for a random, nonexistent name to a DNS server
that is already configured here, only when that server is reached through the tunnel. When the way
out is direct it tries a TCP connection to a reserved address that nobody uses, to see if the local
firewall refuses it. It changes nothing, and never prints or stores an address or an adapter name.
"""

import ctypes
import errno
import ipaddress
import json
import os
import platform
import re
import secrets
import socket
import struct
import sys

import wifi_observation as link
from inspect_unix_network import interface_kind


# Two destinations per family. For IPv4 one in each half of the address space: proxies often install
# two half-size routes instead of one default route. They are only looked up in the routing table.
DESTINATIONS = {"ipv4": ("1.1.1.1", "208.67.222.222"), "ipv6": ("2606:4700:4700::1111", "2a00:1450::1")}
# Windows refuses a blocked TCP connect with its own error, but lets a UDP connect through (measured).
# Documentation addresses: no website is contacted when nothing blocks. Not port 53 or 443, so that
# rules against DNS or QUIC alone do not look like a cut connection.
RESERVED = {"ipv4": "203.0.113.50", "ipv6": "2001:db8:99::1"}
PROBE_PORT = 40404
WAIT = 2
TRIES = 2
BLOCKED = {errno.EACCES, errno.EPERM, 10013}
NO_ROUTE = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT, 10047, 10049, 10051, 10065}
CONSENT = ("只看这台电脑，不联系任何网站，也不改设置。\n\n"
           "会向你电脑里已经设好的 DNS 服务器问一个随机的、不存在的域名，看代理程序有没有回应。这不能说明节点通不通。"
           "那台服务器会像平时上网一样看到这次查询。\n\n没走代理网卡时，还会试着连一个没人使用的保留地址，看本机防火墙拦不拦。\n\n最多约 10 秒。现在开始吗？")
LIMITS = "只代表检查的这一刻。代理软件里设成直连的网站仍会直连。"


def _windows_interface(address):
    """Index of the adapter the system would use, from the local routing table."""
    ip = ipaddress.ip_address(address)
    if ip.version == 4:
        target = struct.pack("<HH4s8x", socket.AF_INET, 0, ip.packed)
    else:
        target = struct.pack("<HHI16sI", socket.AF_INET6, 0, 0, ip.packed, 0)
    find = ctypes.WinDLL("iphlpapi.dll", winmode=0x800).GetBestInterfaceEx
    find.argtypes, find.restype = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint32)], ctypes.c_uint32
    index = ctypes.c_uint32()
    if find(target, ctypes.byref(index)):
        raise OSError("no answer from the routing table")
    return index.value


def _windows_row(index):
    row = link._InterfaceRow(index=index)
    if link._entry_reader()(2, row) or row.index != index:
        raise OSError("adapter not readable")
    return row


# A PPPoE line to the provider has the same kind of name as some VPNs.
_DIAL_UP = re.compile(r"(?i)(?:^|[\s_.-])ppp(?:oe)?[0-9]*(?:$|[\s_.-])")


def _text(field):
    return bytes(field).decode("utf-16-le").partition("\0")[0]


def _windows_kind(row):
    alias, description = _text(row.alias), _text(row.description)
    if row.flags & 1:
        return "direct"
    if link._TUNNEL_NAME.search(alias) or link._TUNNEL_NAME.search(description):
        return "other" if _DIAL_UP.search(alias) else "tunnel"
    # With a Hyper-V external switch the computer's own traffic leaves through this adapter.
    if alias.startswith("vEthernet") and description.startswith("Hyper-V Virtual Ethernet Adapter"):
        return "direct"
    return "other"


def _unix_kind(address):
    if platform.system() == "Linux":
        rows = json.loads(link._read("ip", "-j", "route", "get", address) or b"[]")
        names = {row["dev"] for row in rows}
        links = json.loads(link._read("ip", "-j", "-d", "link", "show") or b"[]")
        kinds = {row["ifname"].lower(): row.get("linkinfo", {}).get("info_kind", "") for row in links}
    else:
        family = ["-inet6"] if ":" in address else []
        reply = link._read("route", "-n", "get", *family, address) or b""
        names, kinds = {name.decode("ascii") for name in re.findall(rb"(?m)^\s*interface: (\S+)\s*$", reply)}, {}
    if len(names) != 1:
        raise OSError("no single adapter")
    name = names.pop()
    if _DIAL_UP.search(name) or kinds.get(name.lower()) == "ppp":
        return "other"
    role = interface_kind(name, kinds)
    return {"tunnel_candidate": "tunnel", "wifi_candidate": "direct", "wired_or_wifi_candidate": "direct"}.get(role, "other")


def path(address):
    """tunnel, direct, other (an adapter we do not know), blocked (by a local firewall), none (no route) or unknown."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    if sys.platform == "darwin" and ipaddress.ip_address(address).is_private:
        # macOS asks the person for "local network" permission as soon as a program connects towards the
        # router, even without sending. The routing table answers the same question silently.
        try:
            return _unix_kind(address)
        except (KeyError, OSError, TypeError, ValueError):
            return "unknown"
    try:
        # Connecting a UDP socket sends nothing. The system only picks a route, or says there is none.
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.connect((address, PROBE_PORT))
    except OSError as error:
        codes = {error.errno, getattr(error, "winerror", None)}
        # Windows maps several of its codes to EACCES, so its own code is read first.
        if codes & NO_ROUTE:
            return "none"
        return "blocked" if codes & BLOCKED else "unknown"
    try:
        if os.name == "nt":
            return _windows_kind(_windows_row(_windows_interface(address)))
        return _unix_kind(address)
    except (AttributeError, KeyError, OSError, TypeError, ValueError, ctypes.ArgumentError):
        return "unknown"


def _refused(name):
    """True when the local firewall refuses a direct TCP connection."""
    family = socket.AF_INET6 if name == "ipv6" else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            sock.connect((RESERVED[name], PROBE_PORT))
    except OSError as error:
        return bool({error.errno, getattr(error, "winerror", None)} & BLOCKED)
    return False


def _route_pair(name):
    return tuple(map(path, DESTINATIONS[name]))


def _family(name, pair=None, ask=True):
    first, second = pair if pair is not None else _route_pair(name)
    for kind in ("direct", "other", "unknown", "blocked"):  # the weaker half decides
        if kind in (first, second):
            return "blocked" if ask and kind == "direct" and _refused(name) else kind
    return first if first == second else "unknown"


def _registry_servers():
    """DNS servers configured on the adapters that are up. Read-only."""
    import winreg
    servers = []
    for index, _ in socket.if_nameindex():
        row = _windows_row(index)
        if row.oper_status != 1:
            continue
        a, b, c = struct.unpack("<IHH", bytes(row.guid)[:8])
        tail = bytes(row.guid)[8:].hex()
        key = rf"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{{{a:08x}-{b:04x}-{c:04x}-{tail[:4]}-{tail[4:]}}}"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as handle:
                for name in ("NameServer", "DhcpNameServer"):
                    try:
                        value = winreg.QueryValueEx(handle, name)[0]
                    except FileNotFoundError:
                        continue
                    if isinstance(value, str) and value.strip():
                        servers.extend(re.split(r"[,\s]+", value.strip()))
                        break  # a server set by hand or by the proxy replaces the one from the router
        except FileNotFoundError:
            continue
    return servers


def _servers():
    try:
        if os.name == "nt":
            found = _registry_servers()
        else:
            with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as handle:
                found = re.findall(r"(?m)^\s*nameserver\s+(\S+)", handle.read(65536))
    except (AttributeError, OSError, ValueError, ctypes.ArgumentError):
        return []
    result = []
    for value in found:
        try:
            ip = ipaddress.IPv4Address(value)
        except ValueError:
            continue
        if not ip.is_loopback and not ip.is_unspecified and str(ip) not in result:
            result.append(str(ip))
    return result[:8]


def _ask(server, port=53):
    """answered, silent or blocked. Any reply to our own question counts, also "no such name"."""
    number = secrets.token_bytes(2)
    label = secrets.token_hex(8).encode("ascii")
    name = b"".join(bytes([len(part)]) + part for part in (label, b"example", b"com")) + b"\0"
    question = number + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0) + name + struct.pack(">HH", 1, 1)
    for _ in range(TRIES):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(WAIT)
                sock.connect((server, port))
                sock.send(question)
                reply = sock.recv(2048)
                if len(reply) >= 12 and reply[:2] == number and reply[2] & 0x80:
                    return "answered"
        except OSError as error:
            if {error.errno, getattr(error, "winerror", None)} & BLOCKED:
                return "blocked"
    return "silent"


def collect(ask=True):
    """ask=False only reads this computer's own tables. Nothing is sent, so whether anything answers stays open."""
    before = {name: _route_pair(name) for name in DESTINATIONS}
    paths = {name: _family(name, pair, ask) for name, pair in before.items()}
    seen = {**paths, "tunnelUp": link.observe_tunnel(), "reply": None, "changed": False}
    if "tunnel" in paths.values():
        replies = []
        for server in [s for s in _servers() if path(s) == "tunnel"][:2] if ask else []:
            replies.append(_ask(server))
            if replies[-1] == "answered":
                break
        for state in ("answered", "silent", "blocked"):
            if state in replies:
                seen["reply"] = state
                break
        seen["changed"] = paths != {name: _family(name, ask=ask) for name in DESTINATIONS}
    elif seen["tunnelUp"] is True:
        # The adapter may have connected while we were reading the routes.
        # Re-read local routes only. Do not add DNS or TCP probes.
        seen["changed"] = any(_route_pair(name) != pair for name, pair in before.items())
    return seen


def judge(seen):
    """(level, title, text) with level good, warn or bad. Only complete evidence is good."""
    label = {"ipv4": "IPv4", "ipv6": "IPv6"}
    families = {name: seen[name] for name in label}
    used = [name for name in label if families[name] != "none"]
    direct = [name for name in used if families[name] == "direct"]
    open_ = [name for name in used if families[name] != "blocked"]
    if seen.get("changed"):
        return "warn", "检查途中网络变了", "代理可能刚断开或刚连上。请等几秒再检查一次。"
    if not used:
        return "warn", "电脑现在没有联网", "没有任何网卡能连到外面。请先确认网线或 Wi-Fi 已连接。"
    if direct and len(direct) == len(open_):
        unguarded = ("装过本工具的断网规则却看到这个结果，说明规则现在没拦住，请检查它的状态。" if os.name == "nt"
                     else "这台电脑另外装的防火墙有没有在拦，这里看不出来。")
        if seen.get("tunnelUp") is True:
            return "bad", "代理网卡开着，但连接没走它", ("新连接会直接从网线或 Wi-Fi 出去，网站能看到你的真实 IP。"
                    "请在代理软件里把虚拟网卡（TUN）关掉再打开。" + unguarded)
        return "bad", "没有走代理网卡", ("新连接会直接从网线或 Wi-Fi 出去。要让所有程序都走代理，请打开虚拟网卡（TUN），"
                "v2rayN 主窗口下方有「启用 Tun」。你只用“系统代理”时，这个结果是正常的，但不认系统代理的程序会直连。" + unguarded)
    if direct:
        name = label[direct[0]]
        fix = "请在代理软件的虚拟网卡设置里打开 IPv6，或在网卡属性里关掉 IPv6。" if name == "IPv6" else "请重启代理软件的虚拟网卡。"
        return "bad", f"{name} 没走代理网卡", f"支持 {name} 的网站能看到你的真实 IP。{fix}"
    if any(families[name] == "unknown" for name in used):
        return "warn", "读不到连接从哪张网卡出去", "这次无法判断。请再试一次。"
    if any(families[name] == "other" for name in used):
        return "warn", "连接走的是一张认不出的虚拟网卡", "可能是别的 VPN，也可能是拨号连接。无法判断它是不是你的代理。"
    if families["ipv4"] == "blocked" or not open_:
        # Without IPv4 most sites are out of reach, whatever IPv6 does.
        lead = "代理网卡开着，但连接没有都走它，" if seen.get("tunnelUp") is True or "tunnel" in families.values() else "代理网卡没在用，"
        return "warn", "直连被本机防火墙拦住了", (lead + "试探的直连也出不去。装过本工具的断网规则时，多半是它在拦。这次没有看到直连泄漏。"
                "请把代理软件的虚拟网卡（TUN）关掉再打开，再检查一次。没装过断网规则的话，可能只拦了这个检查程序，别的程序仍会直连。")
    if len(open_) == 2:
        both = "IPv4 和 IPv6 都走代理网卡。"
    elif len(used) == 2:
        both = "IPv4 走代理网卡。IPv6 被本机防火墙拦着，没有看到直连泄漏。这只试了检查程序，浏览器请再用 leak-check.html 查一次。"
    else:
        both = f"{label[used[0]]} 走代理网卡。这台电脑没有 {'IPv6' if used[0] == 'ipv4' else 'IPv4'} 出口。"
    if seen.get("reply") == "answered":
        return "good", "连接从代理网卡出去，代理程序有回应", "没有测节点通不通，网页打不开就换个节点。" + both + LIMITS
    if seen.get("reply") == "silent":
        return "bad", "代理网卡还在，但没有回应", ("多半是代理程序卡住了，也可能是节点连不上。网页也打不开的话，"
                "先打开「断网急救」选 1 重启 v2rayN；还不行就换一个节点。")
    if seen.get("reply") == "blocked":
        return "warn", "问代理的查询被本机拦下了", both + "防火墙或安全软件拦住了这次查询，无法判断代理有没有回应。"
    return "warn", "连接从代理网卡出去，没测到代理有没有回应", both + "没找到经过代理网卡的 DNS 服务器，没法用它来问。网页能打开就说明代理在工作。"


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    level, title, text = judge(collect())
    print({"good": "[通过] ", "warn": "[待核实] ", "bad": "[有问题] "}[level] + title)
    print(text)
    return {"good": 0, "bad": 1, "warn": 2}[level]


if __name__ == "__main__":
    sys.exit(main())

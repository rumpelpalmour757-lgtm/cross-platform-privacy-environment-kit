"""Local, opt-in link observations. Never change interfaces, scan, or log their names."""

import ctypes
import hashlib
from functools import cache
import json
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess

from inspect_unix_network import SYSTEM_COMMAND_PATH, interface_kind


# The sampling loop compares two associations in memory. Do not persist the token.
_KEY = secrets.token_bytes(32)
_TUNNEL_NAME = re.compile(
    r"(?i)^meta(?:[-_]tun)?[0-9]*$|(?:^|[\s_.-])(?:(?<!meta[-_])u?tun|wintun|tap|ppp|wg|"
    r"ipsec|wireguard|tailscale|sing[-_]?box|mihomo|clash|xray|v2rayn)[0-9]*(?:$|[\s_.-])"
)
_WINDOWS_TUNNEL = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$tunnelPattern = 'TUNNEL_PATTERN'
$physical = $false
$unknown = $false
$active = @()
foreach ($a in @(Get-NetAdapter -IncludeHidden -ErrorAction Stop -WarningAction SilentlyContinue)) {
    if ($a.HardwareInterface -eq $true) {
        if ($a.Status -eq 'Up') { $physical = $true }
    } elseif ($a.Name -match $tunnelPattern -or $a.InterfaceDescription -match $tunnelPattern) {
        if ($a.HardwareInterface -eq $false -and $a.Status -eq 'Up') {
            if ([int]$a.ifIndex -le 0) { $unknown = $true; continue }
            $active += ('{0}:{1}' -f [int]$a.ifIndex, [string]$a.InterfaceGuid)
            continue
        }
        if ($a.Status -notin @('Disabled', 'Disconnected', 'Not Present')) { $unknown = $true }
    }
}
if ($unknown) { exit }
if ($active.Count -gt 0) {
    # Never print an alias, interface GUID, index or address.
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $data = [Text.Encoding]::UTF8.GetBytes((($active | Sort-Object) -join '|'))
        'up:' + ([BitConverter]::ToString($sha.ComputeHash($data))).Replace('-', '')
    } finally {
        $sha.Dispose()
    }
} elseif ($physical) { 'absent' }
""".replace("TUNNEL_PATTERN", _TUNNEL_NAME.pattern)


class _InterfaceRow(ctypes.Structure):
    """Fixed-width Windows MIB_IF_ROW2. All fields inline, no native string pointers."""
    _fields_ = [
        ("luid", ctypes.c_uint64), ("index", ctypes.c_uint32), ("guid", ctypes.c_ubyte * 16),
        ("alias", ctypes.c_uint16 * 257), ("description", ctypes.c_uint16 * 257),
        ("address_length", ctypes.c_uint32), ("addresses", ctypes.c_ubyte * 64),
        ("media_properties", ctypes.c_uint32 * 7), ("flags", ctypes.c_ubyte),
        ("oper_status", ctypes.c_uint32), ("admin_and_media", ctypes.c_uint32 * 2),
        ("network_guid", ctypes.c_ubyte * 16), ("connection_type", ctypes.c_uint32),
        ("speeds_and_counters", ctypes.c_uint64 * 20),
    ]


@cache
def _entry_reader():
    # System32 only. Validate the Windows ABI before letting the OS fill a row.
    if (os.name != "nt" or ctypes.sizeof(_InterfaceRow) != 1352
            or _InterfaceRow.flags.offset != 1152 or _InterfaceRow.oper_status.offset != 1156):
        raise OSError
    read = ctypes.WinDLL("iphlpapi.dll", winmode=0x800).GetIfEntry2Ex
    read.argtypes = [ctypes.c_uint32, ctypes.POINTER(_InterfaceRow)]
    read.restype = ctypes.c_uint32
    return read


def _windows_native_token():
    """One local read per interface, no new processes or controller connections."""
    read = _entry_reader()
    active, physical = [], False
    adapters = socket.if_nameindex()
    if not adapters:
        raise OSError
    for index, _ in adapters:
        if not 0 < index <= 0xFFFFFFFF:
            raise OSError
        row = _InterfaceRow(index=index)
        # MibIfEntryNormalWithoutStatistics (Windows 10 1703+).
        if read(2, row) or row.index != index or row.oper_status not in range(1, 8):
            raise OSError
        if row.flags & 1:  # HardwareInterface
            physical |= row.oper_status == 1
            continue
        if not any(_TUNNEL_NAME.search(bytes(field).decode("utf-16-le").partition("\0")[0])
                   for field in (row.alias, row.description)):
            continue
        if row.oper_status == 1:
            active.append(index.to_bytes(4, "little") + bytes(row.guid))
        elif row.oper_status not in (2, 6, 7):
            return None
    return _tunnel_set(active, physical)


def _read(name, *args):
    """Read fixed system tools only; never echo private stdout, stderr or errors."""
    try:
        env = None
        if os.name == "nt":
            root = os.environ.get("SystemRoot", "")
            if not re.fullmatch(r"[a-zA-Z]:\\[^:]+", root):
                return None
            executable = os.path.join(root, "System32", name)
        else:
            executable = shutil.which(name, path=SYSTEM_COMMAND_PATH)
            if not executable:
                return None
            env = {"PATH": SYSTEM_COMMAND_PATH, "LC_ALL": "C"}
        result = subprocess.run(
            [executable, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            check=False, timeout=4, env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode == 0 and len(result.stdout) <= 512 * 1024 and b"\0" not in result.stdout:
            return result.stdout
    except (OSError, subprocess.SubprocessError):
        pass
    return None


@cache
def _linux_uses_iw():
    # Keep one source throughout a handoff. A timeout must not switch formats
    # mid-test and make the same network look like a new one.
    return shutil.which("iw", path=SYSTEM_COMMAND_PATH) is not None


def _association(system):
    if system == "Windows":
        data = _read("netsh.exe", "wlan", "show", "interfaces") or b""
        names = re.findall(rb"(?mi)^[ \t]*SSID[ \t]*: ?([^\r\n]*)\r?$", data)
        if len(names) == 1 and b"?" not in names[0]:
            return b"wlan", names[0]
    elif system == "Darwin":
        ports = _read("networksetup", "-listallhardwareports") or b""
        devices = re.findall(rb"(?m)^Hardware Port: (?:Wi-Fi|AirPort)\r?\nDevice: (en[0-9]+)\r?$", ports)
        if len(devices) == 1:
            data = _read("networksetup", "-getairportnetwork", devices[0].decode("ascii")) or b""
            match = re.fullmatch(rb"Current (?:Wi-Fi|AirPort) Network: ([^\r\n]+)\r?\n?", data)
            if match:
                return b"airport", match[1]
    elif system == "Linux":
        if _linux_uses_iw():
            data = _read("iw", "dev") or b""
            names = []
            for block in re.split(rb"(?m)^[ \t]*Interface ", data)[1:]:
                if re.search(rb"(?m)^[ \t]+type managed[ \t]*$", block):
                    names.extend(re.findall(rb"(?m)^[ \t]+ssid ([^\r\n]*)\r?$", block))
            if len(names) == 1:
                return b"iw", names[0]
        else:
            # NetworkManager fallback: explicitly forbid refresh. Ignore inactive rows.
            data = _read("nmcli", "-t", "-f", "ACTIVE,SSID", "device", "wifi", "list", "--rescan", "no") or b""
            names = [row[4:] for row in data.splitlines() if row.startswith(b"yes:")]
            if len(names) == 1:
                return b"nm", names[0]
    return None


def observe_wifi() -> str | None:
    """Opaque equality token for one visible Wi-Fi network, never an address or profile.

    A same-name roam cannot prove a network change. A missing or inconsistent
    source must not be counted as a handoff.
    """
    result = _association(platform.system())
    if not result:
        return None
    source, name = result
    if name.strip().lower() in (b"", b"--", b"<redacted>", b"<hidden>", b"(null)", b"<unknown ssid>"):
        return None
    digest = hashlib.blake2s(name, key=_KEY, person=source, salt=os.getpid().to_bytes(8, "big"), digest_size=16)
    return digest.hexdigest()


def _tunnel_set(keys, link_up):
    if not keys:
        return b"" if link_up else None
    return hashlib.blake2s(b"\0".join(sorted(keys)), key=_KEY, person=b"tun-set", digest_size=16).digest()


def _linux_tunnel(data):
    try:
        rows = json.loads(data)
    except (ValueError, RecursionError):
        return None
    if not isinstance(rows, list):
        return None
    link_up = False
    active = []
    for row in rows:
        if not isinstance(row, dict):
            return None
        name, flags, info = row.get("ifname"), row.get("flags"), row.get("linkinfo", {})
        if not isinstance(name, str) or not name or not isinstance(flags, list) or not isinstance(info, dict):
            return None
        kind = info.get("info_kind", "")
        if not isinstance(kind, str):
            return None
        role = interface_kind(name, {name.lower(): kind})
        if "UP" not in flags:
            continue
        if role == "tunnel_candidate":
            if row.get("operstate") not in ("UP", "UNKNOWN") or "LOWER_UP" not in flags:
                return None
            index = row.get("ifindex", 0)
            if type(index) is not int or index < 0:
                return None
            active.append(f"{index}:{name}".encode("utf-8", "surrogatepass"))
        elif role in ("wifi_candidate", "wired_or_wifi_candidate") and row.get("operstate") == "UP":
            link_up = True
    return _tunnel_set(active, link_up)


def _mac_tunnel(data):
    link_up = False
    active = []
    for block in re.split(rb"(?m)(?=^[a-zA-Z0-9_.-]+: flags=)", data):
        if not block.strip():
            continue
        match = re.match(rb"([a-zA-Z0-9_.-]+): flags=[0-9a-fA-F]+<([^>]+)>", block)
        if not match:
            return None
        role = interface_kind(match[1].decode("ascii"), {})
        flags = match[2].split(b",")
        if b"UP" not in flags:
            continue
        if role == "tunnel_candidate":
            if b"RUNNING" not in flags:
                return None
            active.append(match[1])
        if role == "wired_or_wifi_candidate" and re.search(rb"(?m)^\s+status: active\s*$", block):
            link_up = True
    return _tunnel_set(active, link_up)


def windows_tunnel_unchanged(expected):
    """Check short Windows gaps without starting PowerShell in the wait loop."""
    if os.name != "nt" or expected is None:
        return True
    try:
        return _windows_native_token() == expected
    except (AttributeError, OSError, ValueError, ctypes.ArgumentError):
        # An adapter may have disappeared while the OS filled the inventory.
        return False


def observe_tunnel_token() -> bytes | None:
    """In-memory set comparison only. b'' means absent, None means unobserved."""
    system = platform.system()
    if system == "Windows":
        try:
            return _windows_native_token()
        except (AttributeError, OSError, ValueError, ctypes.ArgumentError):
            # Missing API, unreadable row or adapter removed mid-snapshot.
            # Retain the bounded PowerShell path. Different token formats can
            # only make a comparison inconclusive, never invent continuity.
            pass
        raw = _read(r"WindowsPowerShell\v1.0\powershell.exe", "-NoLogo", "-NoProfile",
                    "-NonInteractive", "-Command", _WINDOWS_TUNNEL)
        value = (raw or b"").strip()
        if value == b"absent":
            return b""
        if re.fullmatch(rb"up:[A-F0-9]{64}", value):
            return _tunnel_set([value], False)
        return None
    if system == "Linux":
        return _linux_tunnel(_read("ip", "-j", "-d", "link", "show") or b"")
    if system == "Darwin":
        return _mac_tunnel(_read("ifconfig", "-a") or b"")
    return None


def observe_tunnel() -> bool | None:
    """An up candidate does not prove the route. Absence needs a non-tunnel link."""
    token = observe_tunnel_token()
    return bool(token) if token is not None else None

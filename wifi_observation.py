"""Local, opt-in link observations. Never change interfaces, scan, or log their names."""

import hashlib
from functools import cache
import json
import os
import platform
import re
import secrets
import shutil
import subprocess

from inspect_unix_network import SYSTEM_COMMAND_PATH, interface_kind


# The sampling loop compares two associations in memory. Do not persist the token.
_KEY = secrets.token_bytes(32)
_WINDOWS_TUNNEL = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$tunnelPattern = '(?i)^meta(?:[-_]tun)?[0-9]*$|(?:^|[\s_.-])(?:(?<!meta[-_])u?tun|wintun|tap|ppp|wg|ipsec|wireguard|tailscale|sing[-_]?box|mihomo|clash)[0-9]*(?:$|[\s_.-])'
$physical = $false
$unknown = $false
foreach ($a in @(Get-NetAdapter -IncludeHidden -ErrorAction Stop -WarningAction SilentlyContinue)) {
    if ($a.HardwareInterface -eq $true) {
        if ($a.Status -eq 'Up') { $physical = $true }
    } elseif ($a.Name -match $tunnelPattern -or $a.InterfaceDescription -match $tunnelPattern) {
        if ($a.HardwareInterface -eq $false -and $a.Status -eq 'Up') { 'up'; exit }
        if ($a.Status -notin @('Disabled', 'Disconnected', 'Not Present')) { $unknown = $true }
    }
}
if ($physical -and -not $unknown) { 'absent' }
"""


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


def _linux_tunnel(data):
    try:
        rows = json.loads(data)
    except (ValueError, RecursionError):
        return None
    if not isinstance(rows, list):
        return None
    link_up = False
    tunnel_up = False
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
            tunnel_up = True
        elif role in ("wifi_candidate", "wired_or_wifi_candidate") and row.get("operstate") == "UP":
            link_up = True
    return True if tunnel_up else (False if link_up else None)


def _mac_tunnel(data):
    link_up = False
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
            return True if b"RUNNING" in flags else None
        if role == "wired_or_wifi_candidate" and re.search(rb"(?m)^\s+status: active\s*$", block):
            link_up = True
    return False if link_up else None


def observe_tunnel() -> bool | None:
    """Local interface hint only. False requires a second, non-tunnel link up.

    An up candidate does not establish that a connection passed through it.
    An absent candidate does not rule out unrecognized drivers or system proxies.
    """
    system = platform.system()
    if system == "Windows":
        raw = _read(r"WindowsPowerShell\v1.0\powershell.exe", "-NoLogo", "-NoProfile",
                    "-NonInteractive", "-Command", _WINDOWS_TUNNEL)
        return {b"up": True, b"absent": False}.get((raw or b"").strip())
    if system == "Linux":
        return _linux_tunnel(_read("ip", "-j", "-d", "link", "show") or b"")
    if system == "Darwin":
        return _mac_tunnel(_read("ifconfig", "-a") or b"")
    return None

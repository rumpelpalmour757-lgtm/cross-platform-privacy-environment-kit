"""Offline compatibility hints. Do not read subscriptions or change user/machine settings."""
from dataclasses import dataclass
import json
import platform
import re
import subprocess

import config_snapshot as storage
import inspect_unix_network as unix


# Only these labels can enter a report. A UI plus its helper is not two clients.
APPS = {
    "v2rayn": "v2rayN", "clash-verge": "Clash Verge", "clash-verge-rev": "Clash Verge",
    "clash verge": "Clash Verge", "clash verge rev": "Clash Verge",
    "mihomo-party": "Mihomo Party", "mihomo party": "Mihomo Party",
    "clash-party": "Clash Party", "clash party": "Clash Party",
    "surge": "Surge", "flclash": "FlClash", "hiddify": "Hiddify",
    "nekoray": "NekoRay", "clash for windows": "Clash for Windows",
}
CORES = {"verge-mihomo": "Mihomo", "mihomo": "Mihomo", "xray": "Xray",
         "sing-box": "sing-box", "v2ray": "V2Ray", "clash": "Clash"}
TAILSCALE = {"tailscale", "tailscaled", "tailscale-ipn", "ipnextension"}
QUAD100 = "100.100.100.100"

# Return process basenames, a DNS marker and two known group flags. Do not load
# profiles, read command lines, enumerate installed apps or write firewall rules.
_WINDOWS = r"""
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$p = $null; $dns = $null; $guard = $null; $lan = $null
try { $p = @(Get-Process | ForEach-Object { $_.ProcessName }) } catch {}
try {
  $r = @(Get-DnsClientServerAddress | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ })
  if ($r.Count -gt 0) { $dns = $r -contains '100.100.100.100' }
} catch {}
try {
  $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore)
  if ($rules.Count -gt 0) {
    $on = @($rules | Where-Object { $_.Enabled -eq 'True' } | ForEach-Object { $_.Group })
    $guard = $on -contains 'CPPEK-KillSwitch-v1'
    $lan = $on -contains 'CPPEK-LanDnsGuard-v1'
  }
} catch {}
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
@{ names = $p; quad = $dns; guard = $guard; lan = $lan } | ConvertTo-Json -Compress
"""


@dataclass(frozen=True)
class Observation:
    apps: tuple = ()
    cores: tuple = ()
    processes_seen: bool = False
    tailscale: bool = False
    quad: bool | None = None
    guard: bool | None = None
    lan: bool | None = None


def _observation(names, quad=None, guard=None, lan=None):
    def flag(value):
        return value if type(value) is bool else None

    found = set()
    if isinstance(names, list) and all(isinstance(item, str) for item in names):
        for item in names:
            name = item.strip().rsplit("/", 1)[-1].casefold().removesuffix(".exe")
            if name:
                found.add(name)
    return Observation(tuple(sorted({APPS[key] for key in found & APPS.keys()})),
                       tuple(sorted({CORES[key] for key in found & CORES.keys()})),
                       bool(found), bool(found & TAILSCALE), flag(quad), flag(guard), flag(lan))


def _windows():
    try:
        root = storage._trusted_windows_system_root()
        if not root:
            return Observation()
        result = subprocess.run(
            [storage.windows_powershell(root), "-NoLogo", "-NoProfile", "-NonInteractive",
             "-Command", _WINDOWS],
            stdin=subprocess.DEVNULL, capture_output=True, cwd=root, check=True, timeout=18,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if len(result.stdout) > unix.MAX_TEXT:
            return Observation()
        payload = json.loads(result.stdout.decode("utf-8-sig"))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return Observation()
    if not isinstance(payload, dict):
        return Observation()
    return _observation(*(payload.get(k) for k in ("names", "quad", "guard", "lan")))


def collect(system):
    if system == "Windows":
        return _windows()
    if system not in ("Darwin", "Linux"):
        return Observation()
    names = unix.read_command("ps", "-ax", "-o", "comm=")
    if system == "Darwin":
        dns = unix.read_command("scutil", "--dns")
        pattern = r"^\s*nameserver\[\d+\]\s*:\s*([^\s#]+)"
    else:
        dns = unix.read_local_file("/etc/resolv.conf")
        pattern = r"^\s*nameserver\s+([^\s#]+)"
    resolvers = re.findall(pattern, dns or "", re.MULTILINE)
    return _observation(names.splitlines() if names else None,
                        QUAD100 in resolvers if resolvers else None)


def render(system, item):
    def observed(value):
        return {True: "发现", False: "本次未见", None: "待核实"}[value]

    lines = ["客户端与主账户影响检查", "只读本机线索，不判断哪个进程属于哪个账户。"]
    if item.processes_seen:
        lines.extend(["客户端候选    " + ("、".join(item.apps) or "本次未识别"),
                      "网络内核候选    " + ("、".join(item.cores) or "本次未识别")])
    else:
        lines.append("客户端与内核    进程信息不足，待核实")
    lines.append("Tailscale DNS 地址    " + observed(item.quad))
    if item.tailscale or item.quad:
        lines.append("发现 Tailscale 相关线索。先核对 DNS 管理方，不能据此认定解析路径。")
    if len(item.apps) > 1 or len(item.cores) > 1:
        lines.append("多个客户端或内核可能共用网络设置。先核对正在管理系统代理、DNS 和隧道的程序。")
    if system == "Windows":
        lines.extend(["环境包网卡断网规则    " + observed(item.guard),
                      "环境包网卡 DNS 规则    " + observed(item.lan)])
        if item.guard or item.lan:
            lines.append("主账户可能受影响。发现启用的网卡规则组，暂停叠加限制，先复核主账户连接。")
        elif item.guard is None or item.lan is None:
            lines.append("无法读全规则。不能确认主账户不受影响，请先核实。")
        lines.append("按网卡阻断可能同时影响多个用户，规则组状态不证明已拦截。")
    else:
        lines.append("本检查不读取系统防火墙或过滤扩展，无法确认限制范围。")
    if "v2rayN" in item.apps:
        lines.append("发现 v2rayN 候选。恢复前退出程序和内核，核对快照与原目录。")
    if system != "Windows" or item.apps != ("v2rayN",) or item.cores:
        lines.append("自动原位恢复只适用于已退出的 Windows v2rayN。其他客户端请用各自的恢复功能。")
    lines.extend(["进程名只作提示，不能确认版本、配置格式或真实出口。未发现也不能排除冲突。",
                  "变更前在两个账户分别建立联网基线，变更后复查主账户常用应用和 VPN。"])
    return "\n".join(lines)


def review():
    system = platform.system()
    return render(system, collect(system))


if __name__ == "__main__":
    storage.tolerate_unencodable_output()
    print(review())

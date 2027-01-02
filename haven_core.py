"""Checks and actions behind the main window. Plain data in, plain data out, no screen code.

Nothing here runs on import. Results hold fixed words, counts and times, never an address, a network
name or a path. Only `site()` contacts a website (example.com), and only when the person left that on.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import ctypes
from datetime import datetime
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from threading import Lock, Thread
import time
import traceback
import webbrowser

import claude_local_data
import config_snapshot
import exit_check
import machine_inventory
import machine_setup
import proxy_routing
from config_snapshot import SnapshotError

WINDOWS, MAC = sys.platform == "win32", sys.platform == "darwin"
HOST, WAIT = "example.com", 5
HIDDEN = {"creationflags": subprocess.CREATE_NO_WINDOW} if WINDOWS else {}
# Programs that carry other programs' traffic. Names are those the older pages already know.
CLIENTS = {name: title for name, title in {**machine_inventory._LAUNCHERS, **machine_inventory._CORES}.items()
           if name not in ("cage", "tailscaled")} | {
               name: title for title, names in proxy_routing.PROGRAMS.values() for name in names}
PAGES = {
    "kit": "https://github.com/rumpelpalmour757-lgtm/claude-haven/releases/latest",
    "v2rayn": "https://github.com/2dust/v2rayN/releases/latest",
    "killswitch": "https://github.com/rumpelpalmour757-lgtm/claude-haven/blob/main/WINDOWS-KILL-SWITCH.md",
    "v2rayng": "https://github.com/2dust/v2rayNG/releases/latest",
    "claude": "https://code.claude.com/docs/en/setup",
}


def powershell(script, *, timeout=30, env=None):
    """With the person's own environment, which an installer needs. Local queries use machine_runtime.ps."""
    root = config_snapshot._trusted_windows_system_root()
    clean = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    return subprocess.run(
        [config_snapshot.windows_powershell(root), "-NoLogo", "-NoProfile", "-NonInteractive",
         "-ExecutionPolicy", "Bypass", "-Command", script],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
        timeout=timeout, env={**clean, **(env or {})}, **HIDDEN).stdout.decode("utf-8", "replace").strip()


# --- What this window remembers ------------------------------------------------------------------

def state_file():
    if WINDOWS:
        return Path(os.environ["LOCALAPPDATA"]) / "Claude Haven/state.json"
    if MAC:
        return Path.home() / "Library/Application Support/Claude Haven/state.json"
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "claude-haven/state.json"


class State:
    """A few choices, where v2rayN is, the breaks seen while the window was open, and what failed inside it."""
    DEFAULTS = {"ready": False, "online": True, "remind": True, "asked": False, "client": None, "breaks": [], "errors": []}

    def __init__(self, path=None):
        self.path, self.lock, self.data = path or state_file(), Lock(), dict(self.DEFAULTS, breaks=[], errors=[])
        try:
            saved = json.loads(self.path.read_text("utf-8"))
        except (OSError, ValueError):
            return
        if isinstance(saved, dict):
            self.data.update({k: saved[k] for k in ("ready", "online", "remind", "asked") if type(saved.get(k)) is bool})
            if isinstance(saved.get("client"), str):
                self.data["client"] = saved["client"]
            rows = saved.get("breaks")
            self.data["breaks"] = [
                row for row in (rows if isinstance(rows, list) else [])
                if isinstance(row, dict) and row.get("kind") in BREAKS
                and type(row.get("at")) is int and type(row.get("seconds")) is int][-200:]
            notes = saved.get("errors")
            self.data["errors"] = [n for n in (notes if isinstance(notes, list) else [])
                                   if isinstance(n, str) and re.fullmatch(r"\d\d-\d\d \d\d:\d\d (-|[a-z0-9_]{1,40}\.py:\d{1,6}) [A-Za-z]{1,40}", n)][-20:]

    def __getitem__(self, key):
        return self.data[key]

    def failed(self, error):
        """Keep the kind of error and the line of our own code. Its message may hold a path or an address."""
        own = [f for f in traceback.extract_tb(error.__traceback__) if Path(f.filename).parent == Path(__file__).parent]
        place = f"{Path(own[-1].filename).name}:{own[-1].lineno}" if own else "?"
        note = f"{datetime.now():%m-%d %H:%M} {place.replace('?', '-')} {type(error).__name__}"
        try:
            self.set(errors=[*self["errors"], note][-20:])
        except OSError:
            pass

    def set(self, **changes):
        with self.lock:
            self.data.update(changes)
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            handle, name = tempfile.mkstemp(dir=self.path.parent, prefix=".state-")
            try:
                with os.fdopen(handle, "w", encoding="utf-8") as stream:
                    json.dump(self.data, stream, ensure_ascii=False)
                os.replace(name, self.path)
            except BaseException:
                Path(name).unlink(missing_ok=True)
                raise


# --- Is the line whole, and if not, where is it broken? --------------------------------------------

def _tls(sock):
    """A verified certificate proves this really is the site, whatever address the proxy handed out.

    Ask the system itself, as its browsers do. Python alone reads only the roots that Windows has already
    fetched, or an old list on macOS, and would then report a real site as a false one.
    """
    try:
        import truststore
        context = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except ImportError:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs()
    with context.wrap_socket(sock, server_hostname=HOST):
        return "ok"


def _failure(error):
    if isinstance(error, ssl.SSLCertVerificationError):
        # 20 and 21: no known issuer. That can be this computer's list, so it accuses nobody.
        return "unverified" if getattr(error, "verify_code", 0) in (20, 21) else "certificate"
    if isinstance(error, ssl.SSLError):
        return "failed"  # Its own error numbers overlap with the system's.
    codes = {error.errno, getattr(error, "winerror", None)}
    return "blocked" if codes & exit_check.BLOCKED else "failed"


def _lookup():
    """getaddrinfo has no timeout of its own, so a stuck resolver must not hold the answer."""
    found = []

    def ask():
        try:
            found.append(socket.getaddrinfo(HOST, 443, type=socket.SOCK_STREAM))
        except OSError:
            found.append([])
    worker = Thread(target=ask, daemon=True)
    worker.start()
    worker.join(WAIT)
    first = {}
    for family, _, _, _, address in (found[0] if found else []):
        first.setdefault(family, address)
    return list(first.items())


def site(port=None):
    """ok, closed (nothing listens on the local proxy port), certificate, unverified, blocked, lookup or failed."""
    if port:
        try:
            sock = socket.create_connection(("127.0.0.1", port), WAIT)
        except OSError:
            return "closed"
        try:
            with sock:
                sock.settimeout(WAIT * 2)
                sock.sendall(f"CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n\r\n".encode())
                reply = b""
                while not reply.endswith(b"\r\n\r\n") and len(reply) < 8192:
                    part = sock.recv(1)
                    if not part:
                        return "failed"
                    reply += part
                return _tls(sock) if re.match(rb"HTTP/1\.[01] 200\b", reply) else "failed"
        except OSError as error:
            return _failure(error)
    addresses = _lookup()
    if not addresses:
        return "lookup"
    result = "failed"
    for family, address in addresses:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(WAIT)
                sock.connect(address)
                return _tls(sock)
        except OSError as error:
            result = _failure(error)
            if result in ("certificate", "unverified"):
                break
    return result


def names_path():
    """Who answers a question for a random name: proxy, both, direct, or None when it cannot be told.

    Windows keeps the router's DNS server on the Wi-Fi adapter while a tunnel is up, and may ask it too.
    So ask every configured server: one that answers outside the tunnel is a way around the proxy.
    Elsewhere the listed servers are the ones in use, so their route is enough. Asking a router there would
    also make macOS ask the person for permission.
    """
    servers = exit_check._servers()[:4]
    if not servers:
        return None

    def look(server):
        kind = exit_check.path(server)
        return kind, exit_check._ask(server) if WINDOWS or kind == "tunnel" else "answered"
    with ThreadPoolExecutor(len(servers)) as pool:
        rows = list(pool.map(look, servers))
    inside = [reply for kind, reply in rows if kind == "tunnel"]
    outside = "answered" in [reply for kind, reply in rows if kind != "tunnel"]
    if "answered" in inside:
        return "both" if outside else "proxy"
    return "direct" if outside and not inside else None


def route(seen, port):
    """tunnel, system (only programs that follow the system proxy), direct, blocked, none or unknown."""
    kinds = [seen["ipv4"], seen["ipv6"]]
    main = kinds[0] if kinds[0] != "none" else kinds[1]
    if seen.get("changed"):
        return "unknown"
    if main == "tunnel":
        return "tunnel"
    if main == "none":
        return "none"
    if port:
        return "system"
    return main if main in ("direct", "blocked") else "unknown"


UNSURE, WAITING = "待核实", "先修好前面"


def picture(seen, port, result, *, client=None):
    """The four stops on the line. `result` is what site() said, or None when it was not asked."""
    mode = route(seen, port)
    level, title, text = exit_check.judge(seen)
    stops = {"pc": ["ok", "已联网"], "proxy": ["unknown", UNSURE], "exit": ["unknown", UNSURE],
             "site": ["unknown", "没有查" if result is None else UNSURE]}
    running = f"{client} 运行中" if client else "有回应"
    broken = None
    if mode == "none":
        broken, title = "pc", "电脑没有联网"
        stops["pc"] = ["bad", "没有联网"]
    elif result == "certificate":
        level, broken, title = "warn", "site", "连到的不是真正的网站"
        text = "证书对不上。常见原因是公共 Wi-Fi 还没登录，也可能有软件在中间拦截。先别输入密码。"
        stops["site"] = ["bad", "证书对不上"]
    elif result == "unverified":
        level, title = "warn", "网站有回应，但核对不了它的证书"
        text = "可能是这台电脑的证书列表太旧，也可能有软件在中间检查流量。换浏览器打开几个网站看看。"
    elif mode in ("tunnel", "system"):
        silent = seen.get("reply") == "silent" if mode == "tunnel" else result == "closed"
        answers = seen.get("reply") == "answered" if mode == "tunnel" else result not in (None, "closed")
        if result == "ok":
            # The system proxy is only a request. Terminals and many programs ignore it.
            level, title, text = (("good", "网络正常", "网页、终端和其他软件都从代理网卡出去，测试网站能打开。")
                                  if mode == "tunnel" else
                                  ("warn", "网页能用，终端没走代理",
                                   "现在只开了系统代理，终端和一部分软件不认它，会直接上网。要全部覆盖，请在代理软件里打开虚拟网卡（TUN）。"))
            stops.update(proxy=["ok", running], exit=["ok", "能连上"], site=["ok", "能打开"])
        elif silent:
            level, broken, title = "bad", "proxy", "断在代理这一段"
            text = (f"{client + ' ' if client else '代理软件'}收不到回应，多半是卡住了。" if mode == "tunnel" else
                    "电脑设了系统代理，但代理软件没有开着。")
            stops["proxy"] = ["bad", "没有回应"]
        elif result == "lookup":
            # No connection was tried, so nothing is known about the line behind the proxy.
            level, broken, title = "bad", "site", "域名没有查出来"
            text = "测试网站的地址没查到，所以还没有开始连。线路好不好，这次不知道。先点一键恢复，再重新检查。"
            stops["site"] = ["bad", "查不到地址"]
            if answers:
                stops["proxy"] = ["ok", running]
        elif result == "blocked":
            level, broken, title = "bad", "site", "连接被这台电脑拦住了"
            text = "防火墙或安全软件拦下了这次连接，还没有出去，所以不知道线路好不好。开着断线保护时，先看它是不是在拦。"
            stops["site"] = ["bad", "被本机拦住"]
            if answers:
                stops["proxy"] = ["ok", running]
        elif result is None:
            if answers:
                level, title, text = "warn", "代理有回应，后面没有查", "联网检查关着，所以不知道网站能不能打开。"
                stops["proxy"] = ["ok", running]
            elif mode == "tunnel":
                level, title = "warn", "连接从代理网卡出去，后面没有查"
                text = "联网检查关着，没有问代理有没有回应，也没有打开网站。"
                stops["proxy"] = ["unknown", "没有查"]
            else:
                level, title = "warn", "只开了系统代理，后面没有查"
                text = "终端和一部分软件不认系统代理，会直接上网。联网检查关着，没有试代理有没有回应，也没有打开网站。"
                stops["proxy"] = ["unknown", "没有查"]
        elif answers:
            level, broken, title = "bad", "exit", "断在出口这一段"
            text = "代理软件有回应，多半是线路不通，也可能只是测试网站打不开。换一个节点试试，几个节点都不行，再找提供线路的人。"
            stops.update(proxy=["ok", running], exit=["bad", "连不出去"])
        else:
            level, broken, title = "bad", "site", "网站打不开"
            text = "断在代理之后，这次没查出是代理还是节点。先点一键恢复，不行再换节点。"
            stops["site"] = ["bad", "打不开"]
        if mode == "tunnel" and broken is None and {seen["ipv4"], seen["ipv6"]} - {"tunnel", "none", "blocked"}:
            level, title, text = exit_check.judge(seen)
    elif mode == "direct":
        stops["proxy"] = ["off", "没有在用"]
        if seen.get("tunnelUp") is True:
            broken, stops["proxy"] = "proxy", ["bad", "开着但没接上"]
        else:
            level, title = "warn", "没有走代理"
            text = "网站能看到你的真实 IP。要走代理，请打开代理软件的虚拟网卡（TUN）或系统代理。"
        if result == "ok":
            stops.update(exit=["ok", "直接出去"], site=["ok", "能打开"])
        elif result:
            broken = broken or "site"
            level, stops["site"] = "bad", ["bad", "查不到地址" if result == "lookup" else "打不开"]
    elif mode == "blocked":
        level, broken, stops["proxy"] = "bad", "proxy", ["bad", "没接上"]
        title = "直接上网被拦住了，代理又没接上"
    elif result == "ok":
        stops["site"] = ["ok", "能打开"]
    else:
        stops["pc"] = ["unknown", UNSURE]
    if broken:
        names = list(stops)
        for name in names[names.index(broken) + 1:]:
            stops[name] = ["off", WAITING]
    return {"level": level, "title": title, "text": text, "broken": broken, "mode": mode,
            "stops": [{"name": n, "state": s, "note": t} for n, (s, t) in stops.items()]}


def tiles(seen, port, names, guard):
    mode = route(seen, port)
    lookup = {
        "proxy": ("ok", "走代理", "只有代理里的域名服务器回应"),
        "both": ("bad", "有一条没走代理", "路由器或运营商也能回答，它们可能看到你在打开什么"),
        "direct": ("warn", "没走代理", "域名由路由器或运营商查"),
        "off": ("off", "没有查", "联网检查关着"),
    }.get(names, ("unknown", UNSURE, "没有得到能判断的回应"))
    if mode == "system" and names == "direct":
        lookup = ("warn", "部分没走代理", "浏览器一般交给代理查，其他程序直接查")
    kinds = {seen["ipv4"], seen["ipv6"]}
    if mode == "tunnel" and "direct" not in kinds and not kinds & {"unknown", "other"}:
        address = ("ok", "没有漏出", "新连接都从代理网卡出去")
    elif mode in ("direct", "tunnel") and "direct" in kinds:
        address = ("bad" if mode == "tunnel" else "warn", "会露出来", "有连接直接从本机网卡出去")
    elif mode == "system":
        address = ("warn", "部分会露出", "终端和不认系统代理的软件会直接上网")
    elif mode == "blocked":
        address = ("ok", "没有漏出", "直接上网被本机防火墙拦着")
    else:
        address = ("unknown", UNSURE, "读不出连接从哪里出去")
    six = {"tunnel": ("ok", "走代理", ""), "blocked": ("ok", "已经拦住", ""), "none": ("ok", "没有使用", ""),
           "direct": ("bad", "没走代理", "支持 IPv6 的网站能看到真实 IP")}.get(seen["ipv6"], ("unknown", UNSURE, ""))
    switch = {"on": ("ok", "开着", ""), "paused": ("off", "已暂停", ""), "absent": ("off", "没开", ""),
              "none": ("off", "这个系统没有", ""),
              "waiting": ("warn", "还没生效", "已经选了，但现在没有在拦"),
              "partial": ("warn", "未完全保护", "有规则缺了、没开，或没管到新网卡")}.get(guard, ("unknown", UNSURE, ""))
    return {name: {"state": s, "value": v, "note": n} for name, (s, v, n) in
            {"names": lookup, "address": address, "six": six, "guard": switch}.items()}


def mac_tunnel():
    """macOS always has a few utun adapters of its own. Only a proxy or VPN gives one an IPv4 address."""
    rows = subprocess.run(["/sbin/ifconfig"], capture_output=True, timeout=5).stdout.decode("ascii", "replace")
    return any(block.startswith("utun") and "\n\tinet " in block for block in re.split(r"\n(?=\S)", rows))


def check(online):
    """Everything the overview and protection pages show, read now. Offline it only reads this computer."""
    with ThreadPoolExecutor(5) as pool:
        seen, names = pool.submit(exit_check.collect, online), pool.submit(names_path) if online else None
        rules, newer = pool.submit(guard_state), pool.submit(strong)
        client = pool.submit(running_client)
        port = machine_setup.local_port()
        seen, newer = seen.result(), newer.result()
        guard = protection(rules.result(), newer)
        if not online and guard == "on":
            # Without trying a connection, the rules themselves are what says that direct ones are stopped.
            seen.update({name: "blocked" for name in ("ipv4", "ipv6") if seen[name] == "direct"})
        if MAC and seen["tunnelUp"]:
            seen["tunnelUp"] = mac_tunnel()
        mode = route(seen, port)
        result = site(port if mode == "system" else None) if online and mode != "none" else None
        shown = tiles(seen, port, names.result() if names else "off", guard)
        if newer and newer["why"] and guard in ("on", "waiting", None):
            shown["guard"]["note"] = newer["why"]
            if guard == "on":
                shown["guard"]["state"] = "warn"  # In force, but it could not be renewed or checked.
        return {"at": int(time.time()), **picture(seen, port, result, client=client.result()), "tiles": shown,
                "newer": newer is not None, "recovery": newer and newer.get("recovery"),
                "adapter": seen["tunnelUp"], "drill": last_drill(), "cut": bool(newer) and newer["leak"] in ("strict", "open")}


# --- Noticing a break while the window is open -----------------------------------------------------

BREAKS = {"proxy": "代理没有回应", "offline": "电脑没有联网", "direct": "没走代理，直接上网了"}


def pulse(online=False):
    """One light look: ok, proxy, offline, direct or None. Contacts no website.

    Nothing is tried unless online, not even the proxy's own port on this computer. "route" then says
    only that connections are set to go through a proxy, not that it answers.
    """
    kind = exit_check.path(exit_check.DESTINATIONS["ipv4"][0])
    if kind == "tunnel" and not online:
        return "route"
    if kind == "tunnel":
        replies = {exit_check._ask(s) for s in exit_check._servers()[:4] if exit_check.path(s) == "tunnel"}
        return "ok" if "answered" in replies else "proxy" if replies == {"silent"} else None
    if kind == "none":
        return "offline"
    if port := machine_setup.local_port():
        if not online:
            return "route"
        try:
            socket.create_connection(("127.0.0.1", port), 2).close()
            return "ok"
        except OSError:
            return "proxy"
    return "direct" if kind == "direct" else None


def received():
    """Bytes received by the real network cards since they came up."""
    if WINDOWS:
        import wifi_observation as link
        total, read = 0, link._entry_reader()
        for index, _ in socket.if_nameindex():
            row = link.interface_row(read, index, statistics=True)
            if row.flags & 1 and row.oper_status == 1:
                total += row.speeds_and_counters[2]  # InOctets, after the two link speeds
        return total
    if MAC:
        rows = subprocess.run(["/usr/sbin/netstat", "-ibn"], capture_output=True, timeout=5, check=True).stdout
        found = [line.split() for line in rows.decode("ascii", "replace").splitlines()]
        return sum(int(r[-5]) for r in found if r and re.fullmatch(r"en[0-9]+", r[0]) and r[2].startswith("<Link#"))
    return sum(int((card / "statistics/rx_bytes").read_text()) for card in Path("/sys/class/net").iterdir()
               if (card / "device").exists())


class Watch:
    """Two bad looks in a row make a break. A direct or offline start is how this computer is, not a break."""
    EVERY, AGAIN, KEEP = 20, 5, 60

    def __init__(self, state, tell=lambda title, text: None):
        self.state, self.tell = state, tell
        self.normal, self.suspect, self.open, self.last = False, None, None, None
        self.bars, self.counter = [], None

    def _keep(self, now, *, ended):
        """The open break, in the list from the moment it is sure. Only a good look afterwards ends it."""
        start, kind = self.open
        row = {"at": int(start), "kind": kind, "seconds": max(1, int(now - start)), **({} if ended else {"open": True})}
        rows = self.state["breaks"]
        if rows and rows[-1].get("open") and rows[-1]["at"] == row["at"]:
            rows = rows[:-1]
        self.state.set(breaks=[*rows, row][-200:])
        return row["seconds"]

    def step(self, now, seen):
        """Returns how long to wait before the next look."""
        if seen == "route":  # Nobody asked the proxy, so this cannot say that a silent one is back.
            seen = None if self.open and self.open[1] == "proxy" else "ok"
        if self.last is not None and now - self.last > 90:  # The computer slept, or nothing could be read.
            if self.open:
                self._keep(self.last, ended=False)
            self.normal, self.suspect, self.open = False, None, None
        if seen:
            self.last = now
        if seen == "ok":
            if self.open:
                seconds = self._keep(now, ended=True)
                if self.state["remind"]:
                    self.tell("网络恢复了", f"刚才断了{duration(seconds)}。")
            self.normal, self.suspect, self.open = True, None, None
        elif seen and self.normal and not self.open:
            if self.suspect is None:
                self.suspect = now
                return self.AGAIN
            self.open = (self.suspect, seen)
            self._keep(now, ended=False)
            if self.state["remind"]:
                self.tell(BREAKS[seen], "打开「断网急救」看断在哪里。")
        elif seen is None:
            self.suspect = None
        return self.EVERY

    def count(self, now, total):
        if self.counter is not None and total >= self.counter:
            self.bars = [*self.bars, {"at": int(now), "bytes": total - self.counter, "bad": bool(self.open or self.suspect)}][-self.KEEP:]
        self.counter = total

    def run(self, stop):
        wait = 2
        while not stop.wait(wait):
            try:
                seen = pulse(self.state["online"])
            except Exception:
                seen = None
            wait = self.step(time.time(), seen)
            try:
                self.count(time.time(), received())
            except (OSError, ValueError, IndexError, subprocess.SubprocessError):
                self.counter = None


def duration(seconds):
    if seconds < 60:
        return f" {seconds} 秒"
    return f" {seconds // 60} 分钟" if seconds < 3600 else f" {seconds // 3600} 小时 {seconds % 3600 // 60} 分钟"


def today(state, *, system=True):
    """Breaks seen by this window, plus what Windows itself logged today."""
    start = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    rows = [{"at": r["at"], "what": "断了" + ("至少" if r.get("open") else "") + duration(r["seconds"]),
             "note": BREAKS[r["kind"]] + ("，什么时候恢复待核实" if r.get("open") else "，后来恢复")}
            for r in state["breaks"] if r["at"] >= start]
    unread = []
    if system and WINDOWS:
        import workbench_events as log
        try:
            logs = log.collect()
            # Each log counts: a missing one, or one cut off at its limit, may hide just the break that matters.
            unread = [words for name, words in log.CHANNELS.items() if logs.get(name, {}).get("status") != "ok"]
            for source in logs.values():
                rows += [{"at": e["at"], "what": log.KINDS[e["kind"]], "note": "Windows 自己的记录"}
                         for e in source.get("events") or () if e.get("kind") in log.KINDS and e["at"] >= start]
        except Exception:
            unread = [*log.CHANNELS.values()]
    return {"rows": sorted(rows, key=lambda r: -r["at"])[:40], "complete": not unread, "unread": unread}


def _program_version(state):
    """The proxy program's own version number, or None. At most three groups of digits, whatever its file says."""
    title = running_client()
    try:
        if WINDOWS:
            pid = next(pid for name, pid in processes().items() if CLIENTS.get(name) == title)
            text = powershell("(Get-Item -LiteralPath $env:HAVEN_TARGET).VersionInfo.ProductVersion",
                              env={"HAVEN_TARGET": str(_program(pid))})
        elif MAC:
            import plistlib
            text = plistlib.loads(Path(f"/Applications/{title}.app/Contents/Info.plist").read_bytes())["CFBundleShortVersionString"]
        else:
            return None
        return re.match(r"v?(\d{1,4}\.\d{1,4}(?:\.\d{1,4})?)(?!\d)", text)[1]
    except Exception:
        return None


def _outages():
    """The last ones that the automatic recovery saw, in its own fixed words."""
    if not WINDOWS:
        return []
    import network_recovery as recovery
    return [f"{datetime.fromtimestamp(r['start']):%m-%d %H:%M}  断了{duration(r['seconds'])}  {recovery.CAUSES[r['cause']]}  "
            f"{recovery.ACTIONS[r['action']]}  {recovery.RESULTS[r['result']]}" for r in recovery.history()[:20]]


def report(result, state):
    """For someone who helps: what was seen, in this program's own words.

    Nothing that was read is copied, apart from numbers and the system's name. So no address, node, link,
    account, network name or path can be in it.
    """
    title, newer = running_client(), strong()
    lines = [f"Claude Haven 诊断报告  {datetime.now():%Y-%m-%d %H:%M}", "", result["title"], result["text"], ""]
    lines += [f"{label}：{stop['note']}" for label, stop in zip(("这台电脑", "代理", "出口", "网站"), result["stops"])]
    lines += [""] + [f"{label}：{result['tiles'][key]['value']}" + (f"。{note}" if (note := result["tiles"][key]["note"]) else "")
                     for key, label in (("names", "域名查询"), ("address", "真实 IP"), ("six", "IPv6"), ("guard", "断线保护"))]
    lines += ["", "电脑和软件", f"Claude Haven：{version()}", f"系统：{system_name()[0]}",
              f"代理软件：{f'{title} ' + (_program_version(state) or '版本没读到') if title else '没看到在运行'}",
              "虚拟网卡：" + ("看到了，流量从它走" if result["mode"] == "tunnel" else
                         {True: "看到了，但流量没有走它", False: "没看到"}.get(result.get("adapter"), "没读出来")),
              f"联网检查：{'开着' if state['online'] else '关着'}"]
    if newer:
        kinds = {"off": "没开", "normal": "防泄漏开着", "strict": "开着", "closed": "开着，正在检查", "open": "开着，检查已通过"}
        lines.append(f"后台的断网保护：{kinds.get(newer['leak'], '没读出来')}" + (f"。{newer['why']}" if newer["why"] else ""))
        if newer["recovery"]:
            lines.append(f"掉线自动恢复：{newer['recovery']['value']}" + (f"。{newer['recovery']['note']}" if newer["recovery"]["note"] else ""))
    if drilled := last_drill():
        lines.append(f"上次断网演练：{datetime.fromtimestamp(drilled['at']):%m-%d %H:%M}  {drilled['text']}")
    day = today(state)
    rows = day["rows"]
    lines += ["", "今天的记录"] + [f"{datetime.fromtimestamp(r['at']):%H:%M:%S}  {r['what']}  {r['note']}" for r in rows]
    if not day["complete"]:
        lines += ["有一部分系统记录读不到，这里可能不全，待核实", "没读全的日志：" + "、".join(day["unread"])]
    elif not rows:
        lines.append("没有记到。窗口开着的时候才会记断线")
    try:
        past = _outages()
    except Exception:
        past = ["没读出来"]
    lines += ["", "后台记下的最近断线", *past] if past else []
    lines += ["", "软件自己的出错位置", *state["errors"]] if state["errors"] else []
    return "\n".join(lines) + "\n"


# --- Putting it right ------------------------------------------------------------------------------

def restart_proxy():
    """Ask v2rayN itself to restart its core. Never closes it, picks a node or edits a setting."""
    if not WINDOWS:
        return {"done": False, "text": "这个系统上不能代你点。请在代理软件里点一次「重启服务」，再回来点重新检查。"}
    import v2rayn_recovery as recovery
    pid = recovery.single_client(recovery.read_fast())
    if not pid:
        return {"done": False, "text": "没找到正在运行的 v2rayN。先打开它，再点一次。用别的代理软件时，请在那个软件里重启。"}
    with recovery.recovery_lock(pid) as available:
        if not available:
            return {"done": False, "text": "另一个恢复正在进行，等它做完再试。"}
        answer = recovery.request_reload(pid, False)
    if answer != "requested":
        return {"done": False, "text": recovery.NOT_SENT.get(answer, "没能确认 v2rayN 收到了请求。请在它的窗口里点一次「重启服务」。")}
    return {"done": True, "text": "v2rayN 正在重启网络核心。"}


def _guard_script():
    """The kill switch's own tool. It touches only its own rules."""
    script = Path(__file__).with_name("Manage-WindowsKillSwitch.ps1")
    return Path(sys._MEIPASS) / "collectors" / script.name if getattr(sys, "frozen", False) else script


def guard_state():
    """on only when every rule is there, switched on and bound to every network card in use."""
    if not WINDOWS:  # These rules are for Windows. Mac and Linux have only the one in the background.
        return "absent" if _unix() else "none"
    try:
        root = config_snapshot._trusted_windows_system_root()
        answer = json.loads(subprocess.run(
            [config_snapshot.windows_powershell(root), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
             "Bypass", "-File", str(_guard_script()), "-Action", "Status"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=60,
            env={k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}, **HIDDEN).stdout.decode("utf-8-sig"))
        if answer["ForeignOrUnexpectedRules"]:
            return None  # Somebody changed a rule of this name. What it does now, nobody checked.
        return {"armed": "on", "suspended": "paused", "not-installed": "absent", "partial": "partial"}.get(answer["GuardState"])
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return None


def _unix():
    """The same protection on Linux. None on a computer that cannot have it."""
    if MAC:  # Written, but not yet seen to work on a real Mac. Until then the window does not offer it.
        return None
    import leak_unix
    return leak_unix if leak_unix.supported() else None


def strong():
    """The protection that runs by itself in the background, read from the system. None: not for this computer."""
    if not WINDOWS:
        if not (module := _unix()):
            return None
        now = module.status()
        hold = now["hold"]
        return {"leak": now["leak"], "protect": now["protect"], "starting": hold in (None, "stopped"),
                "why": module.HOLDS.get(hold, ""), "recovery": None}
    try:
        import network_recovery
    except ModuleNotFoundError as error:
        if error.name != "network_recovery":
            raise
        return None
    try:
        now = network_recovery.status()
        hold = now.get("hold")
        return {"leak": now["leak"], "protect": now["protect"], "starting": hold == "stopped",
                "why": network_recovery.HOLDS.get(hold, "没能确认它现在有没有在拦") if hold else "",
                "recovery": _recovery(network_recovery, now)}
    except Exception:  # Unread is an answer of its own. It is never shown as off.
        return {"leak": None, "protect": None, "starting": False, "why": "没读到它现在的状态",
                "recovery": {"state": "unknown", "value": UNSURE, "note": "没读到自动恢复现在的状态", "mode": None}}


def _recovery(module, now):
    """The automatic recovery in the package's own words. What this window does not know is never called fine."""
    state = now.get("state")
    words = module.STATES.get(state)
    level = {"off": "off", "ok": "ok"}.get(state, "warn") if words else "unknown"
    cause = now.get("cause")
    note = module.CAUSES.get(cause, "没能确认是什么原因") if cause else ""
    if words and "，" in words:  # A whole sentence: what is wrong, and what to do.
        words, note = "需要留意", "。".join(filter(None, (words, note)))
    return {"state": level, "value": words or UNSURE, "note": note, "mode": now.get("mode")}


CUTS = ("strict", "closed", "open")  # With these, a proxy that stops takes the whole computer offline.


def protection(rules, newer):
    """One answer for both: the rules installed by hand, and the one in the background."""
    if newer is None or rules == "on":
        return rules
    if newer["leak"] in CUTS:
        return "on"
    if newer["leak"] not in ("off", "normal") or newer["protect"] is None:
        return None
    return "waiting" if newer["protect"] in ("strict", "gate") else rules


def _names_guard():
    """Is the separate guard for router DNS on? None when it cannot be read."""
    try:
        import v2rayn_recovery as recovery
        answer = recovery._powershell(recovery._GUARD).split()
        return int(answer[1]) > 0 if answer[0] == "guard" else None
    except Exception:  # Only an extra sentence depends on it.
        return None


class _Execute(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("mask", ctypes.c_uint32), ("window", ctypes.c_void_p),
                ("verb", ctypes.c_wchar_p), ("file", ctypes.c_wchar_p), ("arguments", ctypes.c_wchar_p),
                ("folder", ctypes.c_wchar_p), ("show", ctypes.c_int), ("instance", ctypes.c_void_p),
                ("ids", ctypes.c_void_p), ("name", ctypes.c_wchar_p), ("key", ctypes.c_void_p),
                ("hotkey", ctypes.c_uint32), ("icon", ctypes.c_void_p), ("process", ctypes.c_void_p)]


def elevated(arguments, program=None, wait=120):
    """Run Windows PowerShell, or this application, behind the system's own permission prompt and wait for it."""
    # Inherited from PowerShell 7 it points Windows PowerShell at modules that it cannot load.
    os.environ.pop("PSMODULEPATH", None)
    system = config_snapshot._trusted_windows_system_root()
    info = _Execute(mask=0x40 | 0x100, verb="runas", file=str(program or config_snapshot.windows_powershell(system)),
                    arguments=subprocess.list2cmdline(arguments if program else ["-NoLogo", "-NoProfile", *arguments]),
                    folder=str(Path(system) / "System32"), show=1 if program else 0)
    info.size = ctypes.sizeof(info)
    shell, kernel = ctypes.WinDLL("shell32.dll", winmode=0x800), ctypes.WinDLL("kernel32.dll")
    if not shell.ShellExecuteExW(ctypes.byref(info)) or not info.process:
        return None  # Declined.
    handle, code = ctypes.c_void_p(info.process), ctypes.c_uint32(1)
    try:
        kernel.WaitForSingleObject(handle, wait * 1000)
        kernel.GetExitCodeProcess(handle, ctypes.byref(code))
    finally:
        kernel.CloseHandle(handle)
    return code.value


def _background(command):
    """One command of the background protection, with administrator rights. It may ask or explain in its own box."""
    if not WINDOWS:  # The system asks for the password, and nothing else is asked.
        code = _unix().change(command.removeprefix("--protect-"))
        return None if code == 2 else code
    try:
        import workbench_deploy
        python, script = workbench_deploy.runtime_paths()
        return elevated([command] if python == script else ["-I", "-S", "-B", str(script), command], python, 600)
    except Exception:  # It did not run. The caller reads the state again and says what is still on.
        return 1


def _rules(on):
    """Pause or resume the rules installed by hand. Their own tool touches nothing else."""
    code = elevated(["-ExecutionPolicy", "Bypass", "-File", str(_guard_script()), "-Action", "Resume" if on else "Suspend"])
    return code, guard_state()


NOW = {"on": "它现在还开着。", "paused": "它现在是暂停的。", "absent": "它现在没有安装。",
       "partial": "它现在只有一部分在起作用，不能当成有保护。"}
OTHER = "局域网 DNS 防护是另一项，没有动，还开着。网页仍打不开时，它也可能在拦。"
REFUSED = "没有得到许可，什么都没改。"


def _release(newer):
    """Both protections, each read back from Windows. Released means that nothing of either is left."""
    rules = guard_state()
    code = second = 0
    if rules != "absent":
        code, rules = _rules(False)
    if code is not None and (newer["leak"] != "off" or newer["protect"] != "off"):
        second = _background("--protect-off")
    before, newer = newer, strong()
    state = protection(rules, newer)
    first_off = code == 0 and rules in ("paused", "absent")
    second_off = second == 0 and newer["leak"] == newer["protect"] == "off"
    if first_off and second_off:
        also = "防泄漏也一起关了。" if before["leak"] != "off" else ""
        return state, "断线保护已经解除。" + also + "现在代理断开时，电脑会直接上网。"
    if None in (code, second):
        text = REFUSED if code is None or rules == "absent" else "没有得到第二次许可，只做了一半。"
    else:
        text = "断线保护没有全部解除。"
    left = []
    if not first_off:
        left.append("手动装的断线规则：" + NOW.get(rules, "它现在开没开，没读出来，待核实。"))
    if not second_off:
        kind = newer["leak"]
        left.append("后台的断网保护：" + ("还开着，网络可能仍被拦着。" if kind in CUTS else "防泄漏还开着。" if kind == "normal"
                    else "现在没有在拦，但没能确认它不会再打开。" if kind == "off" else "它现在开没开，没读出来，待核实。"))
    return state, text + "".join(left)


def _switch_on(newer):
    """Resume the rules installed by hand. Without them, switch on the protection in the background."""
    rules = guard_state()
    if protection(rules, newer) == "waiting":
        return "waiting", f"断网保护已经选了，但还没有生效。原因：{newer['why'] or '没读到'}。想重新来一次，先点「立即解除」，再打开。"
    by_hand = rules != "absent"
    if by_hand:
        code, rules = _rules(True)
        done = code == 0 and rules == "on"
    else:
        code = _background("--protect-strict")  # Asks the person itself, and refuses beside Cage.
        for _ in range(40):  # It starts in the background, and needs a moment to say why it holds back.
            newer = strong()
            if code != 0 or newer["leak"] in CUTS or newer["why"] and not newer["starting"]:
                break
            time.sleep(.5)
        done = code == 0 and newer["leak"] in CUTS
    state = protection(rules, newer)
    if done:
        return state, "断线保护已恢复。" if by_hand else "断网保护已经打开。代理一断，整台电脑就断网。"
    if code is None:
        return state, REFUSED
    now = {"waiting": "已经选了，但还没有生效。", None: "它现在开没开，没读出来，待核实。"}.get(state) or NOW[state]
    why = f"原因：{newer['why']}。" if newer["why"] else "后台还没说明原因，过一会儿点重新检查。" if state == "waiting" else ""
    return state, ("断线保护没有恢复成功。" if by_hand else "断网保护没有打开。") + now + why


def set_guard(on):
    """Switch the protection, and say only what Windows shows afterwards. Installing the rules needs the person's own node."""
    newer = strong()
    if not WINDOWS and newer is None:
        return {"state": "none", "text": "苹果电脑上还没有断线保护。" if MAC else "这台电脑用不了断线保护，它需要 systemd 和 nftables。"}
    if newer is not None:
        state, text = _switch_on(newer) if on else _release(newer)
        if not on and not text.startswith(REFUSED) and _names_guard():
            text += OTHER
        return {"state": state, "text": text}
    code, state = _rules(on)
    if code is None:
        text = REFUSED
    elif code == 0 and state in (("on",) if on else ("paused", "absent")):
        # Both are needed: the tool said it finished, and the firewall then shows it.
        text = "断线保护已恢复。" if on else "断线保护已经解除。现在代理断开时，电脑会直接上网。"
    else:
        text = ("断线保护没有恢复成功。" if on else "断线保护没有解除成功。") + NOW.get(state, "它现在开没开，没读出来，待核实。")
    if not on and code is not None and _names_guard():
        text += OTHER
    return {"state": state, "text": text}


def drill():
    """Cut the proxy off for a few seconds and see what still gets out. The package asks first, and shows the result."""
    if not WINDOWS or (strong() or {}).get("leak") not in ("strict", "open"):
        return {"done": False, "text": "先打开断网保护，再演练。"}
    begun = time.time()
    code = _background("--protect-drill")
    last = last_drill()
    if last and last["at"] < int(begun):  # That was an earlier one.
        last = None
    if code == 0 and last and last["state"] == "ok":
        return {"done": True, "text": last["text"]}
    return {"done": False, "text": "没有演练，网络没有断过。" if code in (None, 2) else last["text"] if last and last["state"] != "ok"
            else "没能确认演练的结果，不能当成有效。"}


def last_drill():
    """The last one: when, and in one sentence. Only a proven result is called fine."""
    if not WINDOWS:
        return None
    try:
        import leak_drill
        import network_recovery
        row = network_recovery.drill()
    except Exception:
        return None
    if not row or row["result"] == "refused":
        return None
    return {"at": row["time"], "state": {"held": "ok", "leaked": "bad"}.get(row["result"], "warn"),
            "text": leak_drill.RESULTS[row["result"]] + "。" + (leak_drill.WHYS[row["why"]] + "。" if row["why"] else "")}


def _cage():
    """Is Cage running? None when that cannot be told."""
    import network_recovery
    return network_recovery._cage()


def set_recovery(on):
    """The automatic recovery in the background. It works on v2rayN, and never starts beside Cage."""
    newer = strong()
    if newer is None:
        return {"done": False, "text": "这个系统上还没有自动恢复。"}
    if on and (cage := _cage()) is not False:
        return {"done": False, "text": "Cage 正在运行，自动恢复没有打开。退出 Cage 后再开。" if cage else
                "没读到 Cage 有没有在运行，所以自动恢复先没有打开。"}
    code = _background("--recovery-on" if on else "--recovery-off")
    now = strong()["recovery"]
    if now["mode"] == ("recover" if on else "off"):
        return {"done": True, "text": "自动恢复已经打开。确认断流后，它会先清域名缓存，还不行就让 v2rayN 重启网络核心。" if on else "自动恢复已经关了。"}
    if code in (None, 2):
        return {"done": False, "text": "自动恢复没有改。" + REFUSED}
    return {"done": False, "text": ("自动恢复没有打开成功。" if on else "自动恢复没有关掉。") + f"它现在的状态：{now['value']}。"}


def guard_offer(state):
    """Ask about the strong protection once, and only where it can work: v2rayN runs, no Cage, nothing of the kind on."""
    if not WINDOWS or state["asked"]:
        return False
    newer = strong()
    return bool(newer and newer["leak"] == newer["protect"] == "off" and guard_state() == "absent"
                and running_client() == "v2rayN" and _cage() is False)


# --- A notice, and a look after sign-in --------------------------------------------------------------

def application():
    """What starts this window again."""
    return [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, "-B", str(Path(__file__).with_name("haven_window.py"))]


def notify(title, text):
    """The system's own notice. It goes away by itself and failing to show one changes nothing."""
    try:
        if WINDOWS:
            powershell("Add-Type -AssemblyName System.Windows.Forms,System.Drawing;"
                       "$n = New-Object System.Windows.Forms.NotifyIcon;"
                       "$n.Icon = [Drawing.Icon]::ExtractAssociatedIcon($env:HAVEN_ICON);"
                       "$n.Text = 'Claude Haven'; $n.Visible = $true;"
                       "$n.ShowBalloonTip(8000, $env:HAVEN_TITLE, $env:HAVEN_TEXT, 'None');"
                       "Start-Sleep 9; $n.Dispose()",
                       env={"HAVEN_ICON": sys.executable, "HAVEN_TITLE": title, "HAVEN_TEXT": text})
        elif MAC:
            subprocess.run(["/usr/bin/osascript", "-e", "on run a", "-e",
                            "display notification (item 2 of a) with title (item 1 of a)", "-e", "end run", title, text],
                           timeout=10, capture_output=True)
        elif program := shutil.which("notify-send"):
            subprocess.run([program, "--app-name=Claude Haven", title, text], timeout=10, capture_output=True)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass


RUN_KEY, RUN_NAME = r"Software\Microsoft\Windows\CurrentVersion\Run", "Claude Haven"


def _startup_file():
    if MAC:
        return Path.home() / "Library/LaunchAgents/org.claudehaven.check.plist"
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "autostart/claude-haven-check.desktop"


def startup():
    if not WINDOWS:
        return _startup_file().is_file()
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            return winreg.QueryValueEx(key, RUN_NAME)[0] == subprocess.list2cmdline([*application(), "--boot-check"])
    except OSError:
        return False


def set_startup(on):
    """One entry for this person only. No administrator, service or scheduled task."""
    command = [*application(), "--boot-check"]
    if WINDOWS:
        import winreg
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            if on:
                winreg.SetValueEx(key, RUN_NAME, 0, winreg.REG_SZ, subprocess.list2cmdline(command))
            else:
                try:
                    winreg.DeleteValue(key, RUN_NAME)
                except FileNotFoundError:
                    pass
        return startup()
    target = _startup_file()
    if not on:
        target.unlink(missing_ok=True)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        if MAC:
            import plistlib
            target.write_bytes(plistlib.dumps({"Label": "org.claudehaven.check", "ProgramArguments": command, "RunAtLoad": True}))
        else:
            words = " ".join('"' + re.sub(r'(["`$\\])', r"\\\1", part).replace("%", "%%") + '"' for part in command)
            target.write_text(f"[Desktop Entry]\nType=Application\nName=Claude Haven 开机检查\nExec={words}\n", "utf-8")
    return startup()


def boot_check(state=None):
    """After sign-in: wait for the network, look once, and say something only when it is not right."""
    state = state or State()
    for _ in range(36):
        if pulse(state["online"]) not in (None, "offline"):
            break
        time.sleep(5)
    result = check(state["online"])
    if result["level"] == "bad":
        notify(result["title"], result["text"])
    return 0


# --- What a new computer still lacks -----------------------------------------------------------------

def process_rows():
    """[(lower-case name without .exe, process id)]"""
    if not WINDOWS:
        rows = subprocess.run(["/bin/ps", "-axo", "pid=,comm="], capture_output=True, timeout=5).stdout
        found = (line.split(None, 1) for line in rows.decode("utf-8", "replace").splitlines())
        return [(row[1].rsplit("/", 1)[-1].strip().lower(), int(row[0])) for row in found if len(row) == 2]

    class Entry(ctypes.Structure):
        _fields_ = [("size", ctypes.c_uint32), ("usage", ctypes.c_uint32), ("pid", ctypes.c_uint32),
                    ("heap", ctypes.c_void_p), ("module", ctypes.c_uint32), ("threads", ctypes.c_uint32),
                    ("parent", ctypes.c_uint32), ("priority", ctypes.c_long), ("flags", ctypes.c_uint32),
                    ("name", ctypes.c_wchar * 260)]
    kernel = ctypes.WinDLL("kernel32.dll")
    kernel.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    handle = ctypes.c_void_p(kernel.CreateToolhelp32Snapshot(2, 0))
    entry, found = Entry(size=ctypes.sizeof(Entry)), []
    try:
        more = kernel.Process32FirstW(handle, ctypes.byref(entry))
        while more:
            found.append((entry.name.lower().removesuffix(".exe"), entry.pid))
            more = kernel.Process32NextW(handle, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(handle)
    return found


def processes():
    """{lower-case name without .exe: process id}"""
    return dict(process_rows())


def running_client():
    try:
        names = processes()
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return next((title for name, title in CLIENTS.items() if name in names), None)


def _program(pid):
    """Full path of a running program. Works for one that runs as administrator too."""
    kernel = ctypes.WinDLL("kernel32.dll")
    kernel.OpenProcess.restype = ctypes.c_void_p
    handle = ctypes.c_void_p(kernel.OpenProcess(0x1000, False, pid))
    if not handle:
        return None
    try:
        size, text = ctypes.c_uint32(1024), ctypes.create_unicode_buffer(1024)
        return Path(text.value) if kernel.QueryFullProcessImageNameW(handle, 0, text, ctypes.byref(size)) else None
    finally:
        kernel.CloseHandle(handle)


def client_settings(state):
    """The folder with v2rayN's settings: where it runs now, where it was last, or a usual place."""
    places = []
    if WINDOWS:
        home, local = Path.home(), Path(os.environ["LOCALAPPDATA"])
        pid = processes().get("v2rayn")
        if pid and (program := _program(pid)):
            places.append(program.parent)
        if state["client"]:
            places.append(Path(state["client"]).parent)
        places.append(local / "v2rayN")
        for base in (home / "Desktop", home / "Downloads", home / "Documents", local / "Programs",
                     Path(os.environ.get("ProgramFiles", "C:\\Program Files")), Path("C:\\"), Path("D:\\")):
            for pattern in ("v2rayN*/v2rayN.exe", "v2rayN*/v2rayN*/v2rayN.exe"):
                try:
                    places += [p.parent for p in base.glob(pattern)][:4]
                except OSError:
                    continue
    else:
        places = [Path(state["client"]).parent] if state["client"] else []
        places.append(Path.home() / ("Library/Application Support/v2rayN" if MAC else ".local/share/v2rayN"))
    for place in places:
        folder = place / "guiConfigs"
        try:
            if (folder / config_snapshot.CONFIG_NAME).is_file():
                if state["client"] != str(folder):
                    state.set(client=str(folder))
                return folder
        except OSError:
            continue
    return None


# --- The repository's routing, in the proxy program this computer already has --------------------------

def _proxy_programs(state):
    try:
        names = processes()
    except (OSError, ValueError, subprocess.SubprocessError):
        names = {}
    return proxy_routing.programs(names, client_settings(state))


def routing(state):
    """Every proxy program found, and whether our routing is in it. No path leaves this function."""
    return [{**{k: v for k, v in row.items() if k != "folder"}, **proxy_routing.state(row)} for row in _proxy_programs(state)]


def _in_use(row):
    """Has v2rayN written a new configuration for its core since we changed the rules?"""
    try:
        return (row["folder"].parent / "binConfigs/config.json").stat().st_mtime
    except OSError:
        return 0


def set_routing(program, group, state):
    """Put the routing in, or take it out when `group` is None. The person agreed to this one change."""
    row = next((r for r in _proxy_programs(state) if r["id"] == program), None)
    if not row:
        return {"done": False, "text": "没找到这个代理软件。先打开它，再试一次。"}
    before = _in_use(row) if program == "v2rayn" else 0
    try:
        proxy_routing.change(row, group, state.path.with_name("routing"))
    except proxy_routing.Refused as error:
        return {"done": False, "text": str(error)}
    done = f"生态分流已经放进 {row['name']}。" if group else f"已经从 {row['name']} 里拿掉，换回你原来的规则。"
    if not row["running"]:
        return {"done": True, "text": done + "下次打开它就生效。"}
    if program == "verge":
        return {"done": True, "text": done + "还差一步：在 Clash Verge 的「订阅」页，点右上角的火焰图标重新激活。"}
    answer = restart_proxy()
    for _ in range(30 if answer["done"] else 0):
        if _in_use(row) > before:
            return {"done": True, "text": done + "v2rayN 已经用上了。它窗口里的路由菜单要重开后才显示新名字。"}
        time.sleep(.5)
    return {"done": True, "text": done + "还差一步：在 v2rayN 窗口里点一次「重启服务」。"}


def install_v2rayn(link, state):
    """Only on a Windows computer without a proxy program, after the person agreed. `link` is never kept here."""
    import v2rayn_setup

    def shortcut(program):
        powershell("$link = (New-Object -ComObject WScript.Shell).CreateShortcut("
                   "[Environment]::GetFolderPath('Programs') + '\\v2rayN.lnk');"
                   "$link.TargetPath = $env:HAVEN_TARGET; $link.WorkingDirectory = Split-Path $env:HAVEN_TARGET; $link.Save()",
                   env={"HAVEN_TARGET": str(program)})
    try:
        nodes, good = v2rayn_setup.install(link, state.path.with_name("routing"),
                                           lambda: site(v2rayn_setup.PORT) == "ok", shortcut)
    except proxy_routing.Refused as error:
        return {"done": False, "text": str(error)}
    except Exception as error:
        state.failed(error)  # The kind of error and our own line, never the link.
        return {"done": False, "text": "v2rayN 没装上，已经撤回，没有留下半截。多半是 GitHub 打不开，或者下载断了。换个网络再试。"}
    text = "v2rayN 装好了，生态分流已经放进去。"
    if good:
        text += f"订阅里有 {nodes} 个节点，已经连上，系统代理也开了。终端也要走代理时，在 v2rayN 窗口下方打开「启用 Tun」。"
    elif nodes:
        text += f"订阅里有 {nodes} 个节点，但第一个连不上，所以系统代理还没开。在 v2rayN 里换一个节点，再打开系统代理。"
    elif link and link.strip():
        text += "订阅没有取到节点，所以系统代理还没开。在 v2rayN 里检查订阅链接，再更新一次。"
    else:
        text += "还差你的订阅：在 v2rayN 的「订阅分组」里填进去，更新后选节点。"
    return {"done": True, "text": text}


def claude_program():
    name = "claude.exe" if WINDOWS else "claude"
    own = Path.home() / ".local/bin" / name
    usual = [own] if WINDOWS else [own, Path("/opt/homebrew/bin/claude"), Path("/usr/local/bin/claude"), Path("/usr/bin/claude")]
    return next((p for p in usual if p.is_file()), None) or (Path(found) if (found := shutil.which("claude")) else None)


def system_name():
    if WINDOWS:
        build = sys.getwindowsversion().build
        return ("Windows 11" if build >= 22000 else "Windows 10"), build >= 17763
    import platform
    if MAC:
        version = platform.mac_ver()[0]
        return f"macOS {version}", int(version.split(".")[0] or 0) >= 13
    try:
        return platform.freedesktop_os_release().get("PRETTY_NAME", "Linux"), True
    except OSError:
        return "Linux", True


def setup(state):
    """The first-run list. `kind` says what the window may offer: nothing, install, or a page to open."""
    name, supported = system_name()
    client = running_client() or ("v2rayN" if client_settings(state) else None)
    # What an earlier edition put into the system, and who can take it out again.
    old, remover = {True: (Path(os.environ.get("ProgramFiles", "C:\\Program Files")) / "Claude Haven Workbench", "可以在它里面卸载"),
                    False: (Path("/Library/LaunchDaemons/org.claudehaven.machine-watch.plist"), "用旧安装包里的 Uninstall.command 卸载")}[WINDOWS]
    rows = [
        {"name": "系统", "state": "ok" if supported else "warn", "note": name + ("，可以用" if supported else "，太旧，部分功能可能用不了")},
        {"name": "运行环境", "state": "ok", "note": "安装包自带，不用另装" if WINDOWS or MAC else "系统自带，安装时已经补齐"},
        {"name": "代理软件", **(
            {"state": "ok", "note": f"找到 {client}"} if client else
            {"state": "add", "note": "没找到，帮你装 v2rayN", "install": "v2rayn"} if WINDOWS else
            {"state": "self", "note": "没找到，要你自己装一个", "page": "v2rayn"})},
        {"name": "Claude Code", **({"state": "ok", "note": "已经装好"} if claude_program()
                                   else {"state": "add", "note": "没找到，从官方下载", "install": "claude"})},
    ]
    rules = next((r for r in routing(state) if r["can"] == "put"), None)
    if rules:
        rows.insert(3, {"name": "生态分流", **(
            {"state": "ok", "note": f"{rules['name']} 正在用"} if rules.get("on") else
            {"state": "self", "note": rules["why"]} if rules.get("why") else
            {"state": "warn", "note": f"已经放进 {rules['name']}，还没生效"} if rules["ours"] else
            {"state": "add", "note": f"还没放进 {rules['name']}", "route": rules["id"]})})
    newer = strong() if client in (None, "v2rayN") else None
    if newer:
        mode = newer["recovery"]["mode"]
        cage = _cage() if mode in ("off", "watch") else None
        rows.append({"name": "掉线自动恢复", **(
            {"state": "ok", "note": "代理卡住时会自己处理"} if mode == "recover" else
            {"state": "add", "note": "代理卡住时自己重启它", "install": "recovery"} if cage is False else
            {"state": "warn", "note": "Cage 正在运行，先不打开" if cage else "没读到现在的状态，可以在防护页看"})})
    if WINDOWS or MAC:
        left = old.exists()
        rows.append({"name": "旧版本", "state": "warn" if left else "ok", "note": f"还留着旧版，{remover}" if left else "没有残留"})
    return {"rows": rows, "missing": sum(r["state"] in ("add", "self") for r in rows),
            "install": [r["install"] for r in rows if r.get("install")]}


@contextmanager
def _undo_new(paths):
    """If the work inside fails, remove those of these paths that did not exist before it. Nothing else."""
    new = [p for p in paths if not os.path.lexists(p)]
    try:
        yield
    except BaseException:
        for path in new:
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink(missing_ok=True)
        raise


def _on_path(folder):
    """New terminal windows find `claude`. The official installer leaves this step to the person."""
    if WINDOWS:
        import winreg
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
            try:
                value, kind = winreg.QueryValueEx(key, "Path")
            except FileNotFoundError:
                value, kind = "", winreg.REG_EXPAND_SZ
            parts = [os.path.expandvars(p).rstrip("\\").casefold() for p in value.split(";")]
            if str(folder).casefold() in parts:
                return
            winreg.SetValueEx(key, "Path", 0, kind, ";".join(filter(None, [value.rstrip(";"), str(folder)])))
        # Explorer hands new programs the new value only after this message.
        ctypes.WinDLL("user32.dll").SendMessageTimeoutW(ctypes.c_void_p(0xFFFF), 0x1A, 0, "Environment", 2, 5000, None)
        return
    shell = os.environ.get("SHELL") or ("/bin/zsh" if MAC else "/bin/bash")
    try:
        if subprocess.run([shell, "-lc", "command -v claude"], capture_output=True, timeout=15, env={
                "HOME": str(Path.home()), "PATH": "/usr/bin:/bin"}).returncode == 0:
            return
    except (OSError, subprocess.SubprocessError):
        pass
    profile = Path.home() / (".zprofile" if shell.endswith("zsh") else ".profile")
    with profile.open("a", encoding="utf-8") as stream:
        stream.write('\n# Claude Code, added by Claude Haven\nexport PATH="$HOME/.local/bin:$PATH"\n')


def install_claude():
    """Anthropic's own installer, for this person only. Called after they agreed in the window."""
    home = Path.home()
    program = home / ".local/bin" / ("claude.exe" if WINDOWS else "claude")
    try:
        with _undo_new([program, home / ".local/share/claude", home / ".claude/downloads"]):
            if WINDOWS:
                powershell("$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue';"
                           "[Net.ServicePointManager]::SecurityProtocol = 'Tls12';"
                           "irm https://claude.ai/install.ps1 | iex", timeout=1200)
            else:
                port = machine_setup.local_port()
                via = {"https_proxy": f"http://127.0.0.1:{port}"} if port else {}
                subprocess.run(["/bin/bash", "-c", "set -o pipefail; curl -fsSL https://claude.ai/install.sh | bash"],
                               stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=1200,
                               env={**os.environ, **via})
            answer = subprocess.run([program, "--version"], capture_output=True, stdin=subprocess.DEVNULL,
                                    check=True, timeout=60, **HIDDEN).stdout
            if not re.match(rb"\d+\.\d+", answer):
                raise OSError("no version")
            _on_path(program.parent)
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"done": False, "text": "Claude Code 没装上，已经撤回，没有留下半截。多半是官方下载地址打不开，先让网络通了再试。"}
    return {"done": True, "text": "Claude Code 装好了。打开一个新的终端窗口，输入 claude 登录。"}


# --- Backups -----------------------------------------------------------------------------------------

KINDS = {"v2rayn": "v2rayN 配置", "claude": "Claude Code 设置"}
_NAMES = {"v2rayn": re.compile(r"(\d{8}-\d{6})-[0-9a-f]{8}"), "claude": re.compile(r"claude-work-(\d{8}T\d{6})Z-[0-9a-f]{32}")}
_checked = {}


def _words(error):
    message = str(error)
    if message.startswith("Inline API keys"):
        return "设置里直接写着密钥，为了安全没有备份。先把密钥换成环境变量，再备份。"
    if message.startswith("Audit found"):
        return "设置文件夹里有链接或读不了的文件，没有备份。"
    return config_snapshot.hint_zh(message) or "没有完成，原来的文件没有动。"


def backups():
    root, rows = config_snapshot.default_backup_root(), []
    for entry in root.iterdir() if root.is_dir() else ():
        for kind, pattern in _NAMES.items():
            if (match := pattern.fullmatch(entry.name)) and entry.is_dir():
                made = (datetime.strptime(match[1], "%Y%m%d-%H%M%S") if kind == "v2rayn" else
                        datetime.strptime(match[1] + "+0000", "%Y%m%dT%H%M%S%z"))
                rows.append({"id": entry.name, "kind": kind, "at": int(made.timestamp())})
    rows.sort(key=lambda r: -r["at"])
    return rows


def verified(identity):
    """Compare a copy with its own list, once per window."""
    row = next((r for r in backups() if r["id"] == identity), None)
    if row is None:
        return False
    if identity not in _checked:
        folder = config_snapshot.default_backup_root() / identity
        try:
            (config_snapshot.verify_snapshot if row["kind"] == "v2rayn" else claude_local_data.verify)(folder)
            _checked[identity] = True
        except (OSError, RuntimeError, ValueError, SnapshotError):
            _checked[identity] = False
    return _checked[identity]


def back_up(kind, state):
    try:
        if kind == "v2rayn":
            source = client_settings(state)
            if not source:
                return {"done": False, "text": "没找到 v2rayN 的设置。先打开一次 v2rayN，再来备份。"}
            made = config_snapshot.create_snapshot(source)
        else:
            source = claude_local_data.selected_config()
            if not source.is_dir():
                return {"done": False, "text": "这台电脑上还没有 Claude Code 的设置。"}
            root = config_snapshot.default_backup_root()
            if not root.exists():
                root.mkdir(mode=0o700)
                config_snapshot.restrict_private_permissions(root, is_dir=True)
            made = claude_local_data.backup(source, None, root, include_sessions=False)
        _checked[Path(made).name] = True
        return {"done": True, "text": KINDS[kind] + "已经备份，并且核对过。"}
    except (OSError, RuntimeError, ValueError, SnapshotError) as error:
        return {"done": False, "text": f"{KINDS[kind]}没有备份。{_words(error)}"}


def restore(identity):
    """v2rayN goes back in place on Windows. Anything else comes out into a new folder beside the copy."""
    row = next((r for r in backups() if r["id"] == identity), None)
    if row is None:
        return {"done": False, "text": "找不到这份备份。"}
    root = config_snapshot.default_backup_root()
    try:
        if row["kind"] == "v2rayn" and WINDOWS:
            target, _ = config_snapshot.verify_snapshot(root / identity)
            previous = config_snapshot.restore_snapshot(root / identity, target, apply=True, client_stopped=True)
            return {"done": True, "text": "已经还原。" + ("还原前的那份也留着，在原文件夹旁边。" if previous else "") + "现在可以打开 v2rayN 了。"}
        out = (config_snapshot.recover_snapshot if row["kind"] == "v2rayn" else claude_local_data.recover)(root / identity, root)
        open_folder(out)
        return {"done": True, "text": "已经取出到一个新文件夹，现在用的设置没有动。关掉软件后，把里面的文件复制回去。"}
    except (OSError, RuntimeError, ValueError, SnapshotError, subprocess.SubprocessError) as error:
        return {"done": False, "text": _words(error)}


# --- Opening things outside the window ---------------------------------------------------------------

# --- The phone -------------------------------------------------------------------------------------

# The repository's own rule files, shown and saved exactly as they are. They hold no line or subscription.
PHONE = Path(__file__).with_name("mobile")
PHONE_FILES = {"android": "android-v2rayng-claude-routing.json", "iphone": "shadowrocket-local-proxy.conf"}
IPHONE_URL = "https://raw.githubusercontent.com/rumpelpalmour757-lgtm/claude-haven/main/mobile/" + PHONE_FILES["iphone"]
WAYS = {"proxy": "走代理", "direct": "直连", "block": "拦下"}


def phone_file(kind):
    return (PHONE / PHONE_FILES[kind]).read_bytes()


def phones():
    """Both codes and the names to compare with on the phone. What the phone shows, only the person can see."""
    def image(path, kind):
        return f"data:image/{kind};base64," + base64.b64encode(path.read_bytes()).decode()
    return {"android": image(PHONE / "android-v2rayng-claude-routing-qr.png", "png"),
            "iphone": image(Path(__file__).with_name("ui") / "iphone-qr.svg", "svg+xml"),
            "rules": [{"name": r["remarks"], "way": WAYS[r["outboundTag"]]} for r in json.loads(phone_file("android"))],
            "url": IPHONE_URL, "dns": "https://cloudflare-dns.com/dns-query"}


# The same rules as on the home page, for the programs on a computer.
RULES = {"v2rayn": "已经保存。在 v2rayN 的「设置」里打开「路由设置」，添加一组规则，再从文件导入。",
         "clash": "已经保存。用之前，把里面的 PROXY 换成你自己那个代理组的名字。",
         "singbox": "已经保存。sing-box 启动前还要备好规则集文件，仓库说明里有下载办法。"}


def rule_file(kind):
    import build_routing
    content, ending = build_routing.export_client_rules(kind)
    return f"claude-haven-{kind}{ending}", content.encode("utf-8"), RULES[kind]


# Whole-computer routing, which this kit's own tunnel does for programs that ignore the system proxy.
WHOLE = {"none": ("off", "没设置"), "live": ("ok", "开着"), "active": ("warn", "开着，还没确认网络"), "idle": ("warn", "设置好了，没在运行"),
         "record": ("warn", "只留有设置记录"), "unread": ("unknown", UNSURE)}


def whole():
    if not WINDOWS:
        return None
    import machine_network
    state = machine_network.profile()
    tone, value = WHOLE[state]
    return {"state": tone, "value": value, "set": state != "none", "running": state in ("live", "active")}


def whole_change(undo):
    import machine_network
    if machine_network.launch(machine_network.UNDO if undo else machine_network.INSTALL):
        return {"done": True, "text": "已经打开向导，它会一步步问你。做完后回来点重新检查。"}
    return {"done": False, "text": "向导没有打开。没有改任何设置。"}


def open_folder(path):
    if WINDOWS:
        os.startfile(path)
    else:
        subprocess.Popen(["/usr/bin/open" if MAC else "xdg-open", str(path)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def open_page(name):
    webbrowser.open(PAGES[name])


def open_leak_check():
    """The page asks before it contacts anything. What it finds stays in the browser."""
    page = Path(__file__).with_name("leak-check.html")
    if WINDOWS:
        os.startfile(page)
    else:
        webbrowser.open(page.as_uri())


NEWS = "https://api.github.com/repos/rumpelpalmour757-lgtm/claude-haven/releases/latest"


def updates():
    """Is there a newer version, and what is new in it? Asked only on a press. Downloads and installs nothing."""
    import urllib.request
    try:
        request = urllib.request.Request(NEWS, headers={"User-Agent": "Claude-Haven", "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(request, timeout=15) as answer:
            latest = json.loads(answer.read(1 << 20))
        number = re.fullmatch(r"v?(\d{1,4}\.\d{1,4}\.\d{1,4})", latest["tag_name"])[1]
        text = str(latest.get("body") or "")
    except Exception:
        return {"done": False, "newer": False, "text": "没查到。多半是 GitHub 打不开，先让网络通了再试。"}
    if tuple(map(int, number.split("."))) <= tuple(map(int, re.match(r"\d+\.\d+\.\d+", version())[0].split("."))):
        return {"done": True, "newer": False, "text": f"已经是最新的。公开发布的是 {number}，你用的是 {version()}。"}
    news = re.split(r"(?m)^## ", text.partition("## 这次更新")[2] or "")[0]
    news = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", news).replace("**", "").replace("`", "").strip()
    return {"done": True, "newer": True, "text": f"有新版本 {number}，你用的是 {version()}。", "news": news[:1500] or "发布页没有写更新内容。"}


def zone():
    """What the time zone is now, in one sentence. Only reads."""
    import taipei_time
    return taipei_time.check()


def set_zone():
    """Asia/Taipei, and no automatic change any more. Never touches the clock. The person agreed to this one change."""
    import taipei_time
    before = zone()
    if before["matched"]:
        return {"done": True, "text": before["message"]}
    if WINDOWS:
        code = elevated(["-Command", "$ErrorActionPreference = 'Stop'; Set-ItemProperty -LiteralPath "
                         "'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\tzautoupdate' -Name Start -Value 4; "
                         "& (Join-Path $env:SystemRoot 'System32\\tzutil.exe') /s 'Taipei Standard Time'; exit $LASTEXITCODE"])
    else:
        command = (["/usr/bin/osascript", "-e", 'do shell script "/usr/sbin/systemsetup -settimezone Asia/Taipei" with administrator privileges']
                   if MAC else ["/usr/bin/pkexec", taipei_time._timedatectl(), "set-timezone", taipei_time.ZONE])
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=300)
        code = None if (b"-128" in done.stderr if MAC else done.returncode in (126, 127)) else done.returncode
    if code is None:
        return {"done": False, "text": "时区没有改。" + REFUSED}
    now = zone()
    return {"done": now["matched"], "text": now["message"]}


def version():
    from environment_report import KIT_VERSION
    return KIT_VERSION

"""For a Windows computer without any proxy program: the official v2rayN, this repository's routing and the
person's own subscription, for this person only.

The link goes from the window straight into v2rayN's own database. It is never printed, logged or kept here.
The system proxy is switched on last, after a real site has opened through the new proxy, so a bad link or a
dead node cannot take the computer offline. Any error removes everything this run added.
"""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit
import zipfile

import proxy_routing
from proxy_routing import Refused

# GPL-3, downloaded from its own release page, never part of our package. Its own updater takes over afterwards.
URL = "https://github.com/2dust/v2rayN/releases/download/8.0.7/v2rayN-windows-64.zip"
SIZE, SHA256 = 170546589, "2bb1d5820d320f49f4cad698a68caf00ab5c38137c93ec12fca70c9cd95d6e84"
PORT = 10808


def checked_link(text):
    """The person's subscription address, or '' when they left the box empty."""
    text = (text or "").strip()
    if not text:
        return ""
    try:
        parts = urlsplit(text)
        good = parts.scheme in ("http", "https") and parts.hostname and len(text) < 4000 and parts.port != 0
    except ValueError:
        good = False
    if not good or any(c.isspace() or ord(c) < 33 for c in text):
        raise Refused("订阅链接不对。它要以 https:// 开头，中间没有空格。从卖家的网站重新复制一次。")
    return text


def download(target):
    digest, size = hashlib.sha256(), 0
    with urllib.request.urlopen(URL, timeout=30) as source, target.open("xb") as out:
        while part := source.read(1 << 20):
            size += len(part)
            if size > SIZE:
                raise OSError("too large")
            digest.update(part)
            out.write(part)
    if digest.hexdigest() != SHA256:
        raise OSError("digest")


def unpack(archive, folder):
    """One folder inside the archive becomes `folder`. Nothing may point outside it."""
    with zipfile.ZipFile(archive) as package:
        names = package.namelist()
        top = names[0].split("/")[0]
        if any(n.split("/")[0] != top or ".." in n.split("/") or "\\" in n or ":" in n for n in names):
            raise OSError("unexpected name")
        package.extractall(folder.parent)
    (folder.parent / top).rename(folder)


class Program:
    """The copy this run installed, and only that one."""
    def __init__(self, exe):
        self.exe, self.child = exe, None

    def start(self):
        self.child = subprocess.Popen([self.exe], cwd=self.exe.parent, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def stop(self):
        if self.child and self.child.poll() is None:
            if os.name == "nt":  # With the core it started.
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(self.child.pid)], capture_output=True,
                               creationflags=subprocess.CREATE_NO_WINDOW)
            else:
                self.child.terminate()
            self.child.wait(20)
        self.child = None


def _settings(folder, **system_proxy):
    """Only the system proxy choice. v2rayN fills in everything else itself."""
    path = folder / "guiNConfig.json"
    data = json.loads(path.read_text("utf-8-sig")) if path.exists() else {}
    data["SystemProxyItem"] = {**(data.get("SystemProxyItem") or {}), **system_proxy}
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _count(folder, table):
    try:
        with closing(sqlite3.connect(f"file:{(folder / 'guiNDB.db').as_posix()}?mode=ro", uri=True, timeout=2)) as db:
            return db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    except sqlite3.Error:
        return 0


def _until(check, seconds):
    deadline = time.monotonic() + seconds
    while not (answer := check()):
        if time.monotonic() > deadline:
            return None
        time.sleep(.5)
    return answer


def _listening():
    try:
        socket.create_connection(("127.0.0.1", PORT), 1).close()
        return True
    except OSError:
        return False


def deploy(program, link, place, works):
    """(nodes, does a site open). `works` asks a real site through the local port."""
    folder = program.exe.parent / "guiConfigs"
    folder.mkdir(exist_ok=True)
    _settings(folder, SysProxyType=2)  # Leave the computer's own proxy setting alone for now.
    program.start()
    if not _until(lambda: _count(folder, "RoutingItem") >= 3, 60):
        raise OSError("first start")
    time.sleep(2)
    program.stop()
    proxy_routing.change({"id": "v2rayn", "name": "v2rayN", "running": False, "folder": folder, "can": "put"}, "yes", place)
    if link:
        row = {"Id": proxy_routing._identity(), "Remarks": "我的订阅", "SubItemType": 0, "Url": link, "MoreUrl": "", "Enabled": 1,
               "UserAgent": "", "Sort": 1, "AutoUpdateInterval": 720, "UpdateTime": 0}
        with closing(sqlite3.connect(folder / "guiNDB.db", timeout=10)) as db, db:
            db.execute(f"INSERT INTO SubItem ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", [*row.values()])
    program.start()
    if not link:
        return 0, False
    # v2rayN looks for subscriptions that are due once a minute, then takes the first node by itself.
    nodes = _until(lambda: _count(folder, "ProfileItem"), 100) or 0
    if not nodes or not _until(_listening, 20) or not _until(works, 30):
        return nodes, False
    program.stop()
    _settings(folder, SysProxyType=1)
    program.start()
    if not _until(_listening, 40):
        raise OSError("second start")
    return nodes, True


def install(link, place, works, shortcut=lambda exe: None):
    link = checked_link(link)
    programs = Path(os.environ["LOCALAPPDATA"]) / "Programs"
    folder = programs / "v2rayN"
    if folder.exists():
        raise Refused("已经有一个 v2rayN 文件夹，没有动它。先打开里面的 v2rayN，再回来。")
    if _listening():
        raise Refused("这台电脑的 10808 端口已经有程序在用，可能是别的代理软件。没有改动。")
    programs.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(programs).free < 900 << 20:
        raise Refused("磁盘空间不够，要留出 1 GB。没有改动。")
    stage = Path(tempfile.mkdtemp(prefix="haven-", dir=programs))
    program, kept = Program(folder / "v2rayN.exe"), place.exists()
    try:
        download(stage / "v2rayN.zip")
        unpack(stage / "v2rayN.zip", stage / "ready")
        (stage / "ready").rename(folder)
        nodes, good = deploy(program, link, place, works)
        shortcut(program.exe)
    except BaseException:
        program.stop()
        shutil.rmtree(folder, ignore_errors=True)
        if not kept:
            shutil.rmtree(place, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return nodes, good

"""The main window: four pages drawn by the system's own web view. All checks are in haven_core.

The page is one document built from ui/. It loads nothing from the network, and a content policy
keeps it that way. It can call only the public methods of Api.
"""
from pathlib import Path
import subprocess
import sys
from threading import Event, Lock, Thread
import time

import haven_cleanup
import haven_core as core

TITLE = "Claude Haven"
UI = Path(__file__).with_name("ui")
# Microsoft's small online installer for the web view that Windows 11 already has.
WEBVIEW2 = "https://go.microsoft.com/fwlink/p/?LinkId=2124703"


def document():
    page, style, script = ((UI / name).read_text("utf-8") for name in ("index.html", "app.css", "app.js"))
    return page.replace("/*style*/", style).replace("/*script*/", script)


class Api:
    """What the page may ask for. Each call runs on its own thread and answers with plain data."""

    def __init__(self, state=None):
        self._state = state or core.State()
        self._watch = core.Watch(self._state, self._tell)
        self._stop, self._busy, self._result, self._report, self._window = Event(), Lock(), None, "", None
        self._cleanup = haven_cleanup.Cleanup()

    def _tell(self, title, text):
        Thread(target=core.notify, args=(title, text), daemon=True).start()

    def _alone(self, action, *args):
        """Two changes never run at once."""
        if not self._busy.acquire(blocking=False):
            return {"done": False, "text": "上一步还没做完，等一下。"}
        try:
            return action(*args)
        except Exception as error:  # Never show a path or an address from a traceback.
            self._state.failed(error)
            return {"done": False, "text": "没有完成，请再试一次。"}
        finally:
            self._busy.release()

    def start(self):
        system = "windows" if core.WINDOWS else "mac" if core.MAC else "linux"
        return {"ready": self._state["ready"], "online": self._state["online"], "remind": self._state["remind"],
                "system": system, "version": core.version()}

    def setup(self):
        return core.setup(self._state)

    def install(self, name, link=""):
        if name == "v2rayn":
            return self._alone(core.install_v2rayn, link, self._state)
        if name == "recovery":
            return self._alone(core.set_recovery, True)
        return self._alone(core.install_claude) if name == "claude" else {"done": False, "text": "没有这一项。"}

    def enter(self, online):
        self._state.set(ready=True, online=bool(online))
        return True

    def check(self):
        try:
            self._result = core.check(self._state["online"])
        except Exception as error:
            self._state.failed(error)
            raise
        return self._result

    def now(self):
        """Cheap: only what the window already noticed."""
        kind = self._watch.open and self._watch.open[1]
        return {"bars": self._watch.bars, "break": core.BREAKS.get(kind)}

    def today(self):
        return core.today(self._state)

    def log(self):
        """Windows' own log around the break: fixed words and times."""
        import workbench_events
        return workbench_events.read()

    def restart(self):
        return self._alone(core.restart_proxy)

    def guard(self, on):
        return self._alone(core.set_guard, bool(on))

    def recovery(self, on):
        return self._alone(core.set_recovery, bool(on))

    def drill(self):
        return self._alone(core.drill)

    def updates(self):
        return core.updates()

    def zone(self):
        return core.zone()["message"]

    def set_zone(self):
        return self._alone(core.set_zone)

    def guard_offer(self):
        return core.guard_offer(self._state)

    def guard_asked(self):
        self._state.set(asked=True)

    def remind(self, on):
        self._state.set(remind=bool(on))
        return self._state["remind"]

    def online(self, on):
        self._state.set(online=bool(on))
        return self._state["online"]

    def startup(self, on=None):
        return core.startup() if on is None else core.set_startup(bool(on))

    def backups(self):
        return sorted([*core.backups(), *haven_cleanup.copies()], key=lambda r: -r["at"])

    def clean_look(self):
        return self._alone(self._cleanup.look)

    def clean_prepare(self, choice):
        return self._alone(self._cleanup.prepare, choice)

    def clean_progress(self):
        return self._cleanup.progress()

    def clean_cancel(self):
        self._cleanup.cancel()

    def clean_apply(self):
        return self._alone(self._cleanup.apply)

    def clean_undo(self, identity):
        return self._alone(self._cleanup.undo, identity)

    def verified(self, identity):
        return core.verified(identity)

    def back_up(self, kind):
        return self._alone(core.back_up, kind, self._state) if kind in core.KINDS else None

    def restore(self, identity):
        return self._alone(core.restore, identity)

    def open(self, name):
        if name == "leak":
            core.open_leak_check()
        elif name == "backups":
            core.open_folder(core.config_snapshot.default_backup_root())
        elif name in core.PAGES:
            core.open_page(name)
        elif name == "remove" and core.WINDOWS:
            import machine_network
            machine_network.uninstall()

    def routing(self):
        return core.routing(self._state)

    def set_routing(self, program, group):
        return self._alone(core.set_routing, program, group or None, self._state)

    def phones(self):
        return core.phones()

    def phone_file(self, kind):
        return self._save(core.PHONE_FILES[kind], core.phone_file(kind), "已经保存。里面只有规则，没有线路和订阅。")

    def rule_file(self, kind):
        return self._save(*core.rule_file(kind))

    def whole(self, change=None):
        return core.whole() if change is None else self._alone(core.whole_change, change == "undo")

    def report(self):
        """The text as it would be saved. Nothing is written or sent yet."""
        self._report = core.report(self._result or self.check(), self._state)
        return self._report

    def export(self):
        """Exactly the text that was shown."""
        name = f"Claude-Haven-{time.strftime('%Y%m%d-%H%M')}.txt"
        return self._save(name, self._report.encode(), "已经保存。可以发给帮你的人。")

    def _save(self, name, data, text):
        import webview
        chosen = self._window.create_file_dialog(webview.FileDialog.SAVE, save_filename=name)
        if not chosen:
            return {"done": False, "text": ""}
        Path(chosen if isinstance(chosen, str) else chosen[0]).write_bytes(data)
        return {"done": True, "text": text}


def _webview2():
    """Version of the system web view, or None. The two places Microsoft documents."""
    import winreg
    guid = r"Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    for root, key in ((winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node" "\\" + guid), (winreg.HKEY_CURRENT_USER, "Software\\" + guid)):
        try:
            with winreg.OpenKey(root, key) as handle:
                value = winreg.QueryValueEx(handle, "pv")[0]
        except OSError:
            continue
        if value and value != "0.0.0.0":
            return value
    return None


def _ask(text):
    import ctypes
    return ctypes.WinDLL("user32.dll").MessageBoxW(None, text, TITLE, 0x24) == 6


def _tell(text):
    import ctypes
    ctypes.WinDLL("user32.dll").MessageBoxW(None, text, TITLE, 0x30)


def _add_webview2():
    """Download, check that Microsoft signed it, install for this person."""
    core.powershell(f"""
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
$file = Join-Path ([IO.Path]::GetTempPath()) ('haven-' + [guid]::NewGuid().ToString('N') + '.exe')
try {{
    Invoke-WebRequest -UseBasicParsing -Uri '{WEBVIEW2}' -OutFile $file
    $signed = Get-AuthenticodeSignature -LiteralPath $file
    if ($signed.Status -ne 'Valid' -or $signed.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {{ throw 'signature' }}
    $done = Start-Process -FilePath $file -ArgumentList '/silent','/install' -Wait -PassThru
    if ($done.ExitCode -ne 0) {{ throw 'install' }}
}} finally {{ Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }}""", timeout=900)
    return _webview2()


def available():
    """Without the system's web view there is nothing to draw in. The person hears what is missing."""
    if core.WINDOWS and not _webview2():
        if not _ask("这台电脑缺一个显示界面用的 Windows 组件（WebView2）。\n\n从微软官方下载并装上吗？大约需要一两分钟。"):
            return False
        try:
            if _add_webview2():
                return True
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        _tell("没有装上，所以界面打不开。请连上网再打开一次，或者先在微软官网下载安装 WebView2。")
        return False
    try:
        import webview  # noqa: F401
    except ImportError:
        print("Claude Haven needs pywebview and the system web view. Install the package from the release page.", file=sys.stderr)
        return False
    return True


def main():
    import webview
    if core.WINDOWS:
        import ctypes
        # Otherwise the taskbar cannot match this window with its shortcut.
        ctypes.WinDLL("shell32.dll").SetCurrentProcessExplicitAppUserModelID(ctypes.c_wchar_p("ClaudeHaven.Workbench"))
    elif not core.MAC:
        from gi.repository import GLib
        GLib.set_prgname("claude-haven")  # The desktop matches windows to menu entries by this name.
    api = Api()
    screen = webview.screens[0] if webview.screens else None
    width, height = (min(1100, screen.width - 40), min(760, screen.height - 90)) if screen else (1100, 760)
    api._window = webview.create_window(TITLE, html=document(), js_api=api, width=width, height=height,
                                        min_size=(min(880, width), min(600, height)), background_color="#ffffff")
    watcher = Thread(target=api._watch.run, args=(api._stop,), daemon=True)
    watcher.start()
    try:
        webview.start(gui={"windows": "edgechromium", "linux": "gtk"}.get(api.start()["system"]),
                      icon=str(Path(__file__).with_name("docs") / ("images/logo.ico" if core.WINDOWS else "images/logo.png")))
    finally:
        api._stop.set()
    return 0


if __name__ == "__main__":
    # How the Linux package starts. The frozen builds come through tools/ci/desktop_app_entry.py.
    if sys.argv[1:] == ["--boot-check"]:
        sys.exit(core.boot_check())
    sys.exit(2 if sys.argv[1:] else main() if available() else 1)

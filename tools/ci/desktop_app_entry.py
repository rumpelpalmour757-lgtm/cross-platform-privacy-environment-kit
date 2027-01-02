"""Entry point for the windowed application, never a general Python interpreter."""
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import platform
import socket
import sys
import tempfile


_COLLECT = ["-E", "-s", "-S", "-B", "-X", "utf8"]
_GUARD = ("--guard-install", "--guard-remove", "--guard-listen", "--guard-supervise")
_NETWORK = ("--network-install", "--network-undo", "--network-start")
_RECOVERY = ("--recovery-on", "--recovery-watch", "--recovery-off", "--recovery-run",
             "--protect-normal", "--protect-strict", "--protect-gate", "--protect-off",
             "--recovery-pause", "--recovery-resume", "--recovery-remove")
_MAC_CA = "/etc/ssl/cert.pem"


def _emit(text):
    """Write only the fixed child process replies, also in Windows GUI mode."""
    data = text.encode("utf-8")
    if sys.platform == "win32":
        # A windowed bootloader has no sys.stdout. capture_output=True still
        # supplies a Win32 pipe. Never write a report to an unrelated handle.
        import ctypes as c
        api = c.WinDLL("kernel32", use_last_error=True)
        api.GetStdHandle.restype = c.c_void_p
        handle = c.c_void_p(api.GetStdHandle(-11))
        if api.GetFileType(handle) != 3:  # FILE_TYPE_PIPE
            return 2
        used = c.c_uint32()
        if not api.WriteFile(handle, data, len(data), c.byref(used), None) or used.value != len(data):
            return 2
    else:
        with os.fdopen(os.dup(1), "wb") as stream:
            stream.write(data)
    return 0


def _child(argv, root):
    # The source version launches these collectors with sys.executable. In a
    # frozen process that is this GUI, so dispatch ONLY the exact read-only
    # modes. Never evaluate the supplied command or run a file passed by path.
    import live_network as live

    if argv == ["-I", "-S", "-B", "-c", live._LOOKUP, live.HOST + "."]:
        try:
            rows = socket.getaddrinfo(live.HOST + ".", 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
        except TimeoutError:
            return 3
        except OSError:
            return 2
        return _emit(json.dumps([row[4][0] for row in rows if row[0] in (socket.AF_INET, socket.AF_INET6)]))

    import inspect_unix_network
    import claude_local_data
    reply = StringIO()
    with redirect_stdout(reply):
        if argv == [*_COLLECT, str(root / "inspect_unix_network.py")]:
            status = inspect_unix_network.collect(platform.system())
            if status["status"] == "unsupported_platform":
                return 2
            print(json.dumps(status))
        elif argv[:8] == [*_COLLECT, str(root / "claude_local_data.py"), "audit"]:
            if claude_local_data.main(argv[7:]) != 0:
                return 1
        else:
            return 2
    return _emit(reply.getvalue())


def _smoke(report):
    """Offline, no host inventory or production account lookup."""
    import tkinter as tk
    import desktop_check
    import guard_window
    import review_window
    import machine_watch
    import machine_setup
    import build_routing

    if not getattr(sys, "frozen", False) or not all(map(callable, (
        desktop_check.main, guard_window.GuardWindow, review_window.ReviewWindow,
        machine_watch.run, machine_setup.main,
    ))):
        return 3
    if not build_routing.ecosystem_prefix():
        return 4
    if sys.platform == "darwin":
        import ssl
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs()
        if (ssl.get_default_verify_paths().cafile != _MAC_CA or not context.cert_store_stats()["x509_ca"]
                or not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED):
            return 10
    docs = Path(desktop_check.__file__).resolve().with_name("docs")
    if any(not (docs / name).is_file() for name in ("index.html", "app.js", "styles.css")):
        return 5
    import haven_window
    import truststore  # noqa: F401
    import webview  # noqa: F401
    haven_window.core.phones(), haven_window.core.phone_file("iphone")  # Raises when a bundled rule file is missing.
    if any(mark in haven_window.document() for mark in ("/*style*/", "/*script*/")) or not (
            Path(haven_window.__file__).with_name("leak-check.html").is_file()):
        return 11
    for name in ("audit_client_boundary.py", "claude_local_data.py", "Collect-WindowsEvidence.ps1",
                 "inspect_unix_network.py", *(["Manage-WindowsKillSwitch.ps1"] if sys.platform == "win32" else [])):
        if not report._ensure_unlinked_script(report.ROOT / name):
            return 6
    # Exercise the real process boundary and result decoding. An empty fixture
    # cannot read the runner's user profile, settings, login state or history.
    with tempfile.TemporaryDirectory() as tmp:
        fixture = Path(tmp).resolve(strict=True)
        command = [sys.executable, *_COLLECT, str(report.ROOT / "claude_local_data.py"),
                   "audit", "--config-dir", str(fixture)]
        result = report.capture_json(command)
        data = result.get("data", {})
        if (result.get("status") != "collected" or data.get("files") != 0
                or data.get("contents_read") is not False or data.get("user_config_present") is not True):
            return 7
    if sys.platform == "win32":
        import desktop_home
        window = tk.Tk()
        try:
            home = desktop_home.Home(window, refresh=False)
            for page in home.PAGES:
                home.select(page)
                window.update_idletasks()
        finally:
            window.destroy()
    window = tk.Tk()
    window.withdraw()
    try:
        app = desktop_check.DesktopCheck(window)
        window.update_idletasks()
        if not app.rows.get_children() or app.busy:
            return 8
    finally:
        window.destroy()
    return _emit("HAVEN_DESKTOP_OK\n")


def _keychain_smoke():
    """Only one fixed, disposable GitHub-hosted Mac fixture. Never fall back to the login keychain."""
    if (sys.platform != "darwin" or os.getenv("GITHUB_ACTIONS") != "true"
            or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted"):
        return 2
    fixture = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True) / "haven-keychain-ci" / "fake.keychain-db"
    if not fixture.is_file() or fixture.resolve(strict=True) != fixture:
        return 3
    import Security
    import haven_mac_keychain
    code, ref = Security.SecKeychainOpen(os.fsencode(fixture), None)
    if code or ref is None:
        return 4
    code, flags = Security.SecKeychainGetStatus(ref, None)
    if code or not flags & Security.kSecUnlockStateStatus:
        return 5
    message, ok = haven_mac_keychain.check_after_logout(Path.home() / ".claude", keychain=ref)
    return _emit(json.dumps([message, ok]) + "\n")


def main():
    if sys.platform == "darwin":
        # A frozen OpenSSL can retain the build machine's Python install
        # prefix. Use the OS roots for this process, including launchd jobs.
        os.environ["SSL_CERT_FILE"] = _MAC_CA
        os.environ.pop("SSL_CERT_DIR", None)
    argv = sys.argv[1:]
    if argv == ["--self-test-keychain"]:
        return _keychain_smoke() if getattr(sys, "frozen", False) else 2
    if argv == ["--monitor"]:
        from machine_watch import run
        return run()
    if argv == ["--protected-cli"] and sys.platform == "darwin" and os.isatty(0):
        import haven_start
        sys.argv[1:] = ["cli"]
        return haven_start.main()
    if len(argv) == 1 and argv[0] in _GUARD:
        import machine_setup
        return machine_setup.main(argv[0])

    if len(argv) == 1 and argv[0] in _NETWORK and sys.platform == "win32":
        import machine_network
        return machine_network.main(argv[0])

    if len(argv) == 1 and argv[0] in _RECOVERY and sys.platform == "win32":
        try:
            import network_recovery
        except ModuleNotFoundError as error:
            if error.name != "network_recovery":
                raise
            return 2  # This version was packaged without the background recovery.
        return network_recovery.main(argv[0])

    import environment_report as report
    # Resolve the directory (a PyInstaller Frameworks -> Resources symlink
    # on macOS), never individual files. Preserve the collector link checks.
    report.ROOT = (Path(sys._MEIPASS) / "collectors").resolve(strict=True)
    if argv == ["--boot-check"]:
        import haven_core
        return haven_core.boot_check()
    if argv == ["--self-test"]:
        return _smoke(report)
    classic = argv == ["--classic"]
    if argv and not classic:
        return _child(argv, report.ROOT)
    import desktop_check
    import haven_start
    if haven_start.dedicated_login():
        return desktop_check.main()
    if not classic:
        import haven_window
        if haven_window.available():
            return haven_window.main()
    if sys.platform == "win32":
        import desktop_home
        return desktop_home.main()
    return desktop_check.main()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        if not sys.argv[1:]:
            raise
        # A GUI bootloader would show a blocking traceback dialog. Noninteractive
        # callers (including the system supervisor) need a failure exit instead.
        sys.exit(9)

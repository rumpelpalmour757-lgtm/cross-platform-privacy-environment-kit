"""Entry point for the windowed application, never a general Python interpreter."""
import json
import os
from pathlib import Path
import sys


_NETWORK = ("--network-install", "--network-undo", "--network-start")
_RECOVERY = ("--recovery-on", "--recovery-watch", "--recovery-off", "--recovery-run",
             "--protect-normal", "--protect-strict", "--protect-gate", "--protect-off", "--protect-drill",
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


def _smoke():
    """Offline. Every part that is only loaded later must be inside the package."""
    import build_routing
    import haven_window
    import machine_watch
    import truststore  # noqa: F401
    import webview  # noqa: F401

    if not getattr(sys, "frozen", False) or not callable(machine_watch.run):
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
    haven_window.core.phones(), haven_window.core.phone_file("iphone")  # Raises when a bundled rule file is missing.
    if any(mark in haven_window.document() for mark in ("/*style*/", "/*script*/")) or not (
            Path(haven_window.__file__).with_name("leak-check.html").is_file()):
        return 11
    if sys.platform == "win32":
        import leak_drill  # noqa: F401
        import machine_network  # noqa: F401
        import network_recovery  # noqa: F401
        import tkinter as tk  # Its questions are small system windows.
        window = tk.Tk()
        window.withdraw()
        window.destroy()
        if not (Path(sys._MEIPASS) / "collectors/Manage-WindowsKillSwitch.ps1").is_file():
            return 6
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

    if argv == ["--boot-check"]:
        import haven_core
        return haven_core.boot_check()
    if argv == ["--self-test"]:
        return _smoke()
    if argv:
        return 2
    import haven_window
    return haven_window.main() if haven_window.available() else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        if not sys.argv[1:]:
            raise
        # A GUI bootloader would show a blocking traceback dialog. Noninteractive
        # callers (including the system supervisor) need a failure exit instead.
        sys.exit(9)

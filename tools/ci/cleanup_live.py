"""Cleans the data of the real Claude Desktop, puts it back, and removes the app. Disposable runners only.

No account is signed in. The chats and sessions are made up; the app, its identifiers and its removal are real.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

assert os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import haven_cleanup as cleanup  # noqa: E402
import haven_core as core  # noqa: E402

APT = "https://downloads.claude.ai/claude-desktop"
CHAT, SESSION = ".claude/projects/made-up/chat.jsonl", "claude-code-sessions/made-up/local_1.json"


def run(*command, timeout=600, **options):
    answer = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, **options)
    return answer.returncode, answer.stdout.decode("utf-8", "replace").strip()


def install(kind):
    if core.WINDOWS:
        print(run("winget", "install", "--id", "Anthropic.Claude", "-e", "--source", "winget", "--installer-type", kind,
                  "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity")[1][-200:])
    elif core.MAC:
        print(run("brew", "install", "--cask", "claude")[1][-200:])
    else:
        key = "/usr/share/keyrings/claude-desktop-archive-keyring.asc"
        line = f"deb [arch=amd64,arm64 signed-by={key}] {APT}/apt/stable stable main"
        rule = 'polkit.addRule(function(a, s) { if (a.id == "org.freedesktop.policykit.exec") return polkit.Result.YES; });'
        for path, text in (("/etc/apt/sources.list.d/claude-desktop.list", line), ("/etc/polkit-1/rules.d/01-runner.rules", rule)):
            run("sudo", "tee", path, input=text.encode())  # The rule stands in for the person's password.
        run("sudo", "curl", "-fsSLo", key, f"{APT}/key.asc")
        run("sudo", "apt-get", "update", "-q")
        print(run("sudo", "apt-get", "install", "-qy", "--no-install-recommends", "claude-desktop", "xvfb", "xauth", "pkexec")[1][-200:])


def start(kind):
    if kind == "msix":
        core.powershell(f"$p = Get-AppxPackage | Where-Object PackageFamilyName -eq '{cleanup.FAMILY}'; Start-Process "
                        "('shell:AppsFolder\\' + $p.PackageFamilyName + '!' + @((Get-AppxPackageManifest $p).Package.Applications.Application.Id)[0])")
        return
    command = ([str(Path(os.environ["LOCALAPPDATA"]) / "AnthropicClaude/claude.exe")] if core.WINDOWS else
               ["/Applications/Claude.app/Contents/MacOS/Claude"] if core.MAC else
               ["dbus-run-session", "xvfb-run", "-a", "claude-desktop", "--no-sandbox"])
    subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def stop():
    """The page never does this. The person quits the app; here nobody is there to do it."""
    if core.WINDOWS:
        core.powershell("Get-Process claude -ErrorAction SilentlyContinue | Stop-Process -Force")
    elif core.MAC:
        run("pkill", "-f", "/Applications/Claude.app/"), run("pkill", "-f", "ShipIt")
    else:
        run("pkill", "-f", "/usr/lib/claude-desktop")
    for _ in range(30):
        if not cleanup.running(Path.home() / ".claude"):
            return time.sleep(3)
        time.sleep(1)
    raise AssertionError("still running: " + str([name for name, _ in core.process_rows() if "claude" in name]))


def folder():
    return next(path for path in cleanup.desktop_data().values() if (path / "ant-did").is_file())


def opened(root, locked):
    """Windows locks the same cookie differently every time it is saved. This one belongs to an app nobody signed in to."""
    script = """$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName System.Security.Cryptography.ProtectedData
$key = [Convert]::FromBase64String((Get-Content -Raw $env:STATE | ConvertFrom-Json).os_crypt.encrypted_key)
$key = [Security.Cryptography.ProtectedData]::Unprotect($key[5..($key.Length - 1)], $null, 'CurrentUser')
$all = [Convert]::FromHexString($env:LOCKED); $end = $all.Length - 16; $plain = [byte[]]::new($end - 15)
[Security.Cryptography.AesGcm]::new($key, 16).Decrypt($all[3..14], $all[15..($end - 1)], $all[$end..($all.Length - 1)], $plain)
[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($plain))"""
    code, text = run("pwsh", "-NoProfile", "-Command", script,
                     env={**os.environ, "STATE": str(root / "Local State"), "LOCKED": bytes(locked).hex()})
    assert code == 0, text
    return text.encode()


def identifiers():
    """Short checksums only."""
    root, seen = folder(), {}
    short = lambda value: hashlib.sha256(value).hexdigest()[:10]
    for name in ("ant-did", "Crashpad/client_id"):
        if (root / name).is_file():
            seen[name] = short((root / name).read_bytes())
    for path in (root / "Cookies", root / "Network/Cookies"):
        if path.is_file():
            with tempfile.TemporaryDirectory() as temporary:
                shutil.copy(path, temporary)
                database = sqlite3.connect(Path(temporary) / "Cookies")
                for name, value, locked in database.execute("select name, value, encrypted_value from cookies"):
                    if name in ("anthropic-device-id", "ajs_anonymous_id"):
                        seen[name] = short(opened(root, locked) if core.WINDOWS and locked else locked or value.encode())
                database.close()
    return seen


def begin(kind):
    start(kind)
    for _ in range(60):
        time.sleep(1)
        try:
            if "anthropic-device-id" in identifiers():
                break
        except (StopIteration, OSError, sqlite3.Error):
            pass
    time.sleep(5)


def clean(**choice):
    page = cleanup.Cleanup()
    look = page.look()
    assert look["done"] and not look["open"], look
    answer = page.prepare(choice)
    assert answer["done"], answer
    print("\n".join(answer["list"]), answer["size"])
    done = page.apply()
    print(json.dumps(done, ensure_ascii=False))
    assert done["done"] and all(line[2] for line in done["lines"]), done
    return page, done["id"]


def main(kind):
    home = Path.home()
    assert not (home / ".claude").exists()
    (home / CHAT).parent.mkdir(parents=True)
    (home / CHAT).write_text("made-up chat", "utf-8")
    (home / ".claude/CLAUDE.md").write_text("made-up rules", "utf-8")
    install(kind)
    print("installed as", cleanup.desktop_app())
    begin(kind)
    for path in Path(os.environ.get("LOCALAPPDATA", "/nowhere")).glob("Claude-Data/README.txt"):
        print(path.read_text("utf-8", "replace"))
    print("names", sorted({name for name, _ in core.process_rows() if "claude" in name}))
    page = cleanup.Cleanup()
    assert page.look()["open"]
    refused = page.prepare({"data": True})
    assert not refused["done"] and "还开着" in refused["text"], refused
    stop()
    before = identifiers()
    print("identifiers", before)
    assert before.get("ant-did")
    session, work = folder() / SESSION, folder() / "claude-code-worktrees/made-up/app.py"
    for path in (session, work):
        path.parent.mkdir(parents=True)
        path.write_text("made-up session", "utf-8")
    names = sorted(path.name for path in folder().iterdir())

    page, identity = clean(data=True)
    assert not session.exists() and work.is_file(), "a project folder is not the app's own data"
    print("stays", [p.name for p in folder().iterdir()], "of", len(names))
    begin(kind)
    stop()
    assert identifiers() == before, identifiers()
    print("the app starts again with the same identifiers")
    answer = page.undo(identity)
    print(answer)
    assert answer["done"] and session.read_text("utf-8") == "made-up session"
    begin(kind)
    stop()
    assert identifiers() == before and session.is_file()
    print("put back, and the app starts with it")

    page, identity = clean(data=True, app=True)
    assert cleanup.desktop_app() is None
    print("removed; left:", {slot: sorted(p.name for p in path.iterdir()) for slot, path in cleanup.desktop_data().items()})
    assert identifiers() == before, identifiers()
    answer = page.undo(identity)
    print(answer)
    assert answer["done"] and (folder() / SESSION).read_text("utf-8") == "made-up session"
    if core.MAC:
        assert cleanup.desktop_app()
        code, text = run("codesign", "--verify", "--strict", "/Applications/Claude.app")
        print("signature", code, text[:200])
    assert (home / CHAT).read_text("utf-8") == "made-up chat" and (home / ".claude/CLAUDE.md").read_text("utf-8") == "made-up rules"
    print("PASS")


if __name__ == "__main__":
    main(sys.argv[1])

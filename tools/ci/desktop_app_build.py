"""Build and exercise the native desktop installer on a fresh GitHub runner."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
APP = "Claude Haven"
BUNDLE_ID = "org.claudehaven.desktop"
TARGETS = {
    "windows-x64": ("win32", "amd64"),
    "macos-x64": ("darwin", "x86_64"),
    "macos-arm64": ("darwin", "arm64"),
    "linux": ("linux", "x86_64"),
}
COLLECTORS = ("audit_client_boundary.py", "claude_local_data.py", "Collect-WindowsEvidence.ps1",
              "inspect_unix_network.py")


def run(command, *, cwd=ROOT, **options):
    return subprocess.run(command, cwd=cwd, check=True, **options)


def stage_sources(bundle, mac):
    """Only tracked, regular toolkit files and platform-specific installers."""
    toolkit = bundle / "Toolkit"
    listing = run(["git", "ls-files", "--stage", "-z"], stdout=subprocess.PIPE).stdout
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        info, name = entry.split(b"\t", 1)
        rel = Path(name.decode("utf-8"))
        if rel.anchor or ".." in rel.parts or any(part.startswith(".") for part in rel.parts):
            continue
        if len(rel.parts) == 1 and (rel.name == "LICENSE" or rel.suffix in {
                ".py", ".json", ".md", ".txt", ".ps1", ".command", ".cmd", ".html"}):
            dest = toolkit / rel
        elif rel.parts[0] in ("docs", "mobile", "ui") and rel.suffix in {
                ".md", ".html", ".js", ".css", ".svg", ".png", ".ico", ".pdf", ".json", ".conf", ".py"}:
            dest = toolkit / rel
        else:
            continue
        src = ROOT / rel
        mode = info.split()[0]
        if (mode not in (b"100755", b"100644") or not src.is_file()
                or src.resolve(strict=True) != src or dest.exists()):
            raise ValueError(f"Invalid source entry: {rel}")
        dest.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(src, dest)
        if mode == b"100755":
            dest.chmod(0o755)
    return toolkit


def freeze(toolkit, work, mac):
    # Keep tools/ci (including sitecustomize.py) off the app import path.
    work.mkdir()
    entry = work / "desktop_app_entry.py"
    shutil.copyfile(Path(__file__).with_name(entry.name), entry)
    dist = work / "dist"
    command = [
        sys.executable, "-I", "-B", "-m", "PyInstaller", "--clean", "--noconfirm",
        "--onedir", "--windowed", "--noupx", "--name", APP,
        "--paths", toolkit, "--distpath", dist, "--workpath", work / "build", "--specpath", work,
        "--icon", toolkit / ("docs/images/logo.png" if mac else "docs/images/logo.ico"), "--add-data", f"{toolkit / 'docs'}:docs",
        "--add-data", f"{toolkit / 'ui'}:ui", "--add-data", f"{toolkit / 'leak-check.html'}:.",
        "--add-data", f"{toolkit / 'workbench.ico'}:.",
        "--add-data", f"{toolkit / 'config_snapshot.py'}:.",  # Each v2rayN backup takes a copy along to restore itself.
        *(x for name in ("android-v2rayng-claude-routing.json", "android-v2rayng-claude-routing-qr.png",
                         "shadowrocket-local-proxy.conf") for x in ("--add-data", f"{toolkit / 'mobile' / name}:mobile")),
        "--add-data", f"{toolkit / 'LICENSE'}:.", "--add-data", f"{toolkit / 'THIRD-PARTY-NOTICES.md'}:.",
    ]
    for name in ("pywebview", "bottle", "proxy_tools", "typing_extensions", "truststore",
                 *(("pyobjc-core",) if mac else ("pythonnet", "clr_loader", "cffi"))):
        command.extend(["--copy-metadata", name])  # Their licence texts travel with the application.
    for name in (*COLLECTORS, *(() if mac else ("Manage-WindowsKillSwitch.ps1",))):
        command.extend(["--add-data", f"{toolkit / name}:collectors"])
    if mac:
        terminal = work / "Claude-Code.command"
        terminal.write_bytes(b"#!/bin/sh\nexec '/Applications/Claude Haven.app/Contents/MacOS/Claude Haven' --protected-cli\n")
        terminal.chmod(0o755)
        command.extend(["--add-data", f"{terminal}:."])
        command.extend(["--osx-bundle-identifier", BUNDLE_ID, "--target-arch", platform.machine()])
    env = dict(os.environ, PYINSTALLER_CONFIG_DIR=str(work / "cache"),
               PYINSTALLER_STRICT_BUNDLE_CODESIGN_ERROR="1",
               PYINSTALLER_VERIFY_BUNDLE_SIGNATURE="1")
    run([*command, entry], cwd=toolkit, env=env, timeout=600)
    app = APP + ".app" if mac else APP
    shutil.move(dist / app, toolkit.parent / app)


def verify_mac(bundle):
    app = bundle / f"{APP}.app"
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    if info["CFBundleIdentifier"] != BUNDLE_ID or info["CFBundleExecutable"] != APP:
        raise ValueError("Wrong application metadata")
    exe = app / "Contents/MacOS" / APP
    if not os.access(app / "Contents/Resources/Claude-Code.command", os.X_OK):
        raise ValueError("Missing protected Terminal entry")
    run(["/usr/bin/lipo", exe, "-verify_arch", platform.machine()])
    run(["/usr/bin/codesign", "--verify", "--deep", "--strict", "--all-architectures", app])
    return exe


def archive_and_verify(bundle, archive, verified):
    verify_mac(bundle)
    run([sys.executable, "-I", "-B", "tools/desktop/macos/seal.py", bundle])
    # ditto preserves the app's relative framework links and executable bits.
    run(["/usr/bin/ditto", "-c", "-k", "--norsrc", bundle, archive])
    run(["/usr/bin/ditto", "-x", "-k", archive, verified])
    return verify_mac(verified)


def version():
    return re.search(r'(?m)^KIT_VERSION = "([0-9.]+)"$', (ROOT / "environment_report.py").read_text("utf-8"))[1]


def windows_setup(bundle, target):
    sys.path.insert(0, str(ROOT / "tools/desktop/windows"))
    import build
    build.build(bundle / APP, ROOT / "docs/images/logo.ico", version(), target)


def mac_image(bundle, target):
    """A disk image with the app beside Applications. Copying needs no script or password."""
    stage = target.parent / "image"
    stage.mkdir()
    run(["/usr/bin/ditto", "--norsrc", bundle / f"{APP}.app", stage / f"{APP}.app"])
    verify_mac(stage)
    (stage / "Applications").symlink_to("/Applications")
    shutil.copyfile(ROOT / "tools/desktop/macos/先看这里.txt", stage / "先看这里.txt")
    run(["/usr/bin/hdiutil", "create", "-quiet", "-volname", APP, "-srcfolder", stage, "-format", "UDZO", target],
        timeout=180)


def linux_package(toolkit, target):
    """Debian, Ubuntu and Mint, on the system's own Python and web view, which apt adds when missing.

    No maintainer script: dpkg copies the files and removes them again.
    """
    from importlib.metadata import files
    stage = target.parent / "deb"
    app = stage / "opt/claude-haven"
    shutil.copytree(toolkit, app, ignore=shutil.ignore_patterns("test_*", "*.cmd", "*.ps1", "*.command"))
    for name in ("pywebview", "bottle", "proxy_tools", "typing_extensions"):
        for item in files(name):  # Pure Python, and their licence texts.
            if ".." not in item.parts and item.suffix not in (".pyc", ".dll") and item.parts[:2] != ("webview", "lib"):
                copy = app / item
                copy.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(item.locate(), copy)
    icon = stage / "usr/share/icons/hicolor/256x256/apps/claude-haven.png"
    icon.parent.mkdir(parents=True)
    from PIL import Image
    with Image.open(ROOT / "docs/images/logo.png") as image:
        image.resize((256, 256), Image.Resampling.LANCZOS).save(icon)
    menu = stage / "usr/share/applications/claude-haven.desktop"
    menu.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / "tools/desktop/linux/claude-haven.desktop", menu)
    notice = stage / "usr/share/doc/claude-haven/copyright"
    notice.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / "LICENSE", notice)
    for path in (stage, *stage.rglob("*")):
        if not path.is_symlink():
            path.chmod(0o755 if path.is_dir() else 0o644)
    size = sum(p.lstat().st_size for p in stage.rglob("*") if not p.is_dir()) // 1024
    control = (ROOT / "tools/desktop/linux/control").read_text("utf-8")
    (stage / "DEBIAN").mkdir()
    (stage / "DEBIAN/control").write_text(control.format(version=version(), size=size), "utf-8")
    run(["dpkg-deb", "--root-owner-group", "--build", "-Zxz", stage, target], timeout=180)


def smoke(exe, cwd):
    # Run outside the checkout using the extracted files. No source imports,
    # account data, online checks or privileged operations are needed.
    for arguments, expected in ((["--self-test"], 0), (["--monitor", "unexpected"], 2),
                                (["--protected-cli"], 2),
                                (["--guard-install", "unexpected"], 2)):
        result = subprocess.run([exe, *arguments], cwd=cwd, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=100)
        if result.returncode != expected or (expected == 0 and result.stdout.strip() != b"HAVEN_DESKTOP_OK"):
            raise RuntimeError(f"Desktop test {arguments[0]} failed (exit {result.returncode})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=TARGETS)
    target = parser.parse_args().target
    if TARGETS[target] != (sys.platform, platform.machine().lower()):
        parser.error("Use a native runner matching the selected target")
    run(["git", "diff", "--quiet", "HEAD", "--"])
    output = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True) / "haven-desktop"
    output.mkdir()
    bundle = output / "bundle"
    verified = output / "verified"
    mac = sys.platform == "darwin"
    archive = output / f"Claude-Haven-{target}.zip"  # macOS only: the edition with the dedicated account guard.
    setup = output / {"win32": f"Claude-Haven-Setup-{target}.exe", "darwin": f"Claude-Haven-{target}.dmg",
                      "linux": f"Claude-Haven-{target}.deb"}[sys.platform]
    toolkit = stage_sources(bundle, mac)
    if sys.platform == "linux":
        linux_package(toolkit, setup)
        return finished(setup)
    # The older window looks for its icon under the name that the source deployment gives it.
    shutil.copyfile(toolkit / "docs/images/logo.ico", toolkit / "workbench.ico")
    freeze(toolkit, output / "work", mac)
    if mac:
        exe = archive_and_verify(bundle, archive, verified)
        if not (verified / "Toolkit/desktop_check.py").is_file():
            raise ValueError("Missing toolkit")
    else:
        exe = bundle / APP / f"{APP}.exe"
    smoke(exe, output)
    (mac_image if mac else windows_setup)(bundle, setup)
    finished(*((setup, archive) if mac else (setup,)))


def finished(*paths):
    for path in paths:
        with path.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        print(f"Built. SHA-256 {digest}  {path.name}  {path.stat().st_size / 2**20:.1f} MiB")


if __name__ == "__main__":
    main()

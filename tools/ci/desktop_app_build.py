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
        "--icon", toolkit / ("docs/images/logo.png" if mac else "docs/images/logo.ico"),
        "--add-data", f"{toolkit / 'docs/images'}:docs/images",
        "--add-data", f"{toolkit / 'ui'}:ui", "--add-data", f"{toolkit / 'leak-check.html'}:.",
        "--add-data", f"{toolkit / 'config_snapshot.py'}:.",  # Each v2rayN backup takes a copy along to restore itself.
        *(x for name in ("android-v2rayng-claude-routing.json", "android-v2rayng-claude-routing-qr.png",
                         "shadowrocket-local-proxy.conf") for x in ("--add-data", f"{toolkit / 'mobile' / name}:mobile")),
        "--add-data", f"{toolkit / 'LICENSE'}:.", "--add-data", f"{toolkit / 'THIRD-PARTY-NOTICES.md'}:.",
    ]
    for name in ("pywebview", "bottle", "proxy_tools", "typing_extensions", "truststore", "PyYAML",
                 *(("pyobjc-core",) if mac else ("pythonnet", "clr_loader", "cffi"))):
        command.extend(["--copy-metadata", name])  # Their licence texts travel with the application.
    if not mac:
        command.extend(["--add-data", f"{toolkit / 'Manage-WindowsKillSwitch.ps1'}:collectors"])
    if mac:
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
    run(["/usr/bin/lipo", exe, "-verify_arch", platform.machine()])
    run(["/usr/bin/codesign", "--verify", "--deep", "--strict", "--all-architectures", app])
    return exe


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

    dpkg copies the files and removes them again. The one script only switches off a leak protection that is still on.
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
    shutil.copyfile(ROOT / "tools/desktop/linux/prerm", stage / "DEBIAN/prerm")
    (stage / "DEBIAN/prerm").chmod(0o755)
    run(["dpkg-deb", "--root-owner-group", "--build", "-Zxz", stage, target], timeout=180)


def smoke(exe, cwd):
    # Run outside the checkout using the extracted files. No source imports,
    # account data, online checks or privileged operations are needed.
    for arguments, expected in ((["--self-test"], 0), (["--monitor", "unexpected"], 2),
                                (["--guard-install"], 2), (["--classic"], 2)):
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
    mac = sys.platform == "darwin"
    setup = output / {"win32": f"Claude-Haven-Setup-{target}.exe", "darwin": f"Claude-Haven-{target}.dmg",
                      "linux": f"Claude-Haven-{target}.deb"}[sys.platform]
    toolkit = stage_sources(bundle, mac)
    if sys.platform == "linux":
        linux_package(toolkit, setup)
        return finished(setup)
    freeze(toolkit, output / "work", mac)
    exe = verify_mac(bundle) if mac else bundle / APP / f"{APP}.exe"
    smoke(exe, output)
    (mac_image if mac else windows_setup)(bundle, setup)
    finished(setup)


def finished(path):
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    print(f"Built. SHA-256 {digest}  {path.name}  {path.stat().st_size / 2**20:.1f} MiB")


if __name__ == "__main__":
    main()

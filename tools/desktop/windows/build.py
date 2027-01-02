"""Build the one-file Windows installer around the exact frozen payload."""
import ctypes
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import zipfile


def inventory(root):
    def scan(directory):
        for item in sorted(directory.iterdir()):
            info = item.lstat()
            if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError("Links are not permitted")
            relative = str(item.relative_to(root))
            if stat.S_ISDIR(info.st_mode):
                yield f"-\t{relative}\n"
                yield from scan(item)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                with item.open("rb") as stream:
                    yield f"{hashlib.file_digest(stream, 'sha256').hexdigest()}\t{relative}\n"
            else:
                raise ValueError("Expected a regular single-link file")

    if (root.resolve(strict=True) != root or set(root.iterdir()) != {root / "Claude Haven.exe", root / "_internal"}
            or not (root / "Claude Haven.exe").is_file() or not (root / "_internal").is_dir()):
        raise ValueError("Unexpected desktop layout")
    return "".join(scan(root))


def package(target, app, helpers):
    with zipfile.ZipFile(target, "x", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(app.rglob("*")):
            if path.is_file():
                archive.write(path, "app/" + path.relative_to(app).as_posix())
        for path in helpers:
            archive.write(path, path.name)


def build(app, icon, version, target):
    if (os.name != "nt" or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise RuntimeError("Build only on a hosted Windows runner")
    windows = ctypes.create_unicode_buffer(32768)
    if not 0 < ctypes.windll.kernel32.GetSystemWindowsDirectoryW(windows, len(windows)) < len(windows):
        raise OSError("Cannot locate Windows")
    compiler = Path(windows.value) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    source = Path(__file__).resolve().parent
    if not re.fullmatch(r"\d+\.\d+\.\d+", version) or os.path.lexists(target):
        raise ValueError("Invalid version or existing installer")
    with tempfile.TemporaryDirectory(dir=target.parent) as folder:
        work = Path(folder)
        (work / "inventory.tsv").write_bytes(inventory(app).encode())
        (work / "version.cs").write_text(f'[assembly: System.Reflection.AssemblyVersion("{version}.0")]', "ascii")

        def compile(action, name, *extra):
            subprocess.run([
                compiler, "/nologo", "/target:winexe", "/platform:x64", "/optimize+", "/codepage:65001",
                "/reference:System.Windows.Forms.dll,System.Drawing.dll,System.Management.dll,"
                "System.Web.Extensions.dll,Microsoft.CSharp.dll,System.IO.Compression.dll",
                "/resource:inventory.tsv,HavenPayload", *extra, "/win32icon:" + str(icon),
                "/win32manifest:" + str(source / "setup.manifest"),
                "/define:" + action, "/out:" + name, source / "Setup.cs", "version.cs",
            ], cwd=work, check=True, timeout=120)
            return work / name

        helpers = [compile("GUARD", "专用保护.exe"), compile("REMOVE", "卸载.exe")]
        package(work / "package.zip", app, helpers)
        compile("INSTALL", "setup.exe", "/resource:package.zip,HavenPackage").rename(target)

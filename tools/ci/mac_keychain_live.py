"""Exercise the real read-only result on disposable hosted Macs only, without a Claude account."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
SERVICE = 'Claude Code-credentials'
FAKE = 'haven-ci-fictional-entry'
SECURITY = '/usr/bin/security'


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(*args, cwd=None, allowed=(0,)):
    proc = subprocess.run([str(arg) for arg in args], stdin=subprocess.DEVNULL, capture_output=True,
                          cwd=cwd, timeout=90)
    if proc.returncode not in allowed:
        raise RuntimeError(f'{Path(args[0]).name} {args[1]} exited {proc.returncode}')
    return proc


def search_list():
    return shlex.split(command(SECURITY, 'list-keychains', '-d', 'user').stdout.decode())


@contextmanager
def empty_fixture(temp):
    """Only the file created here can be targeted. No default credential is queried."""
    folder = temp / 'haven-keychain-ci'
    folder.mkdir(mode=0o700)
    path = folder / 'fake.keychain-db'
    original = search_list()
    try:
        command(SECURITY, 'create-keychain', '-p', 'temporary-ci-only', path)
        require(path.is_file() and not path.is_symlink(), 'temporary keychain not created')
        command(SECURITY, 'unlock-keychain', '-p', 'temporary-ci-only', path)
        yield path
    finally:
        try:
            if path.is_file() and not path.is_symlink():
                command(SECURITY, 'delete-keychain', path)
        finally:
            if search_list() != original:
                command(SECURITY, 'list-keychains', '-d', 'user', '-s', *original)
            require(search_list() == original, 'user search list not restored')
            shutil.rmtree(folder)  # This job alone created the directory, including any database sidecars.


def present(path):
    # No -w or -g. Only inspect the return code; never print the returned attributes.
    result = command(SECURITY, 'find-generic-password', '-s', SERVICE, '-a', FAKE, path, allowed=(0, 44))
    return result.returncode == 0


def from_image(temp, dest):
    output = temp / 'haven-desktop'
    image, = output.glob('Claude-Haven-macos-*.dmg')
    mount = dest / 'mounted'
    app = dest / 'Claude Haven.app'
    command('/usr/bin/hdiutil', 'attach', '-quiet', '-nobrowse', '-readonly', '-mountpoint', mount, image)
    try:
        command('/usr/bin/ditto', mount / app.name, app)
    finally:
        command('/usr/bin/hdiutil', 'detach', '-quiet', mount)
    command('/usr/bin/codesign', '--verify', '--deep', '--strict', app)
    exe = app / 'Contents/MacOS/Claude Haven'
    require(exe.is_file() and exe.resolve().is_relative_to(dest), 'not the executable from this disk image')
    print('Verified signed app copied from', image.name, flush=True)
    return [exe, '--self-test-keychain']


def exercise(path, cmd, label, cwd):
    for expected in (False, True):
        if expected:
            command(SECURITY, 'add-generic-password', '-s', SERVICE, '-a', FAKE, '-w', 'synthetic-test-value', path)
        require(present(path) is expected, 'fixture precondition was not met')
        text, ok = json.loads(command(*cmd, cwd=cwd).stdout)
        require(present(path) is expected, 'the read-only call changed the test item')
        if expected:
            require(ok is False and '仍有同名条目' in text, 'existing item not reported as present')
        else:
            require(ok is True and '未发现' in text, 'empty keychain not reported as empty')
        print(f'PASS {label} | {text} | 独立复查：{"假条目仍在" if expected else "没有条目"}', flush=True)


def main(mode):
    require(sys.platform == 'darwin' and os.getenv('GITHUB_ACTIONS') == 'true'
            and os.getenv('RUNNER_ENVIRONMENT') == 'github-hosted', 'requires a disposable hosted Mac')
    require(mode in ('source', 'dmg'), 'unknown test mode')
    temp = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    for name in ('CLAUDE_CONFIG_DIR', 'PYTHONPATH', 'PYTHONHOME'):
        os.environ.pop(name, None)
    with TemporaryDirectory(dir=temp) as directory:
        work = Path(directory)
        if mode == 'source':
            source = ("import sys; sys.path.insert(0, sys.argv[1]); sys.path.insert(0, sys.argv[2]); "
                      "import desktop_app_entry; sys.exit(desktop_app_entry._keychain_smoke())")
            cmd = [sys.executable, '-I', '-B', '-c', source, ROOT, ROOT / 'tools/ci']
        else:
            cmd = from_image(temp, work)
        with empty_fixture(temp) as path:
            exercise(path, cmd, mode, work)
    print('PASS disposable keychain removed and search list restored', flush=True)


if __name__ == '__main__':
    main(sys.argv[1])

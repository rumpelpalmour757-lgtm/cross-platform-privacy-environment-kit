"""Install, open and remove the real macOS disk image or Debian package on a disposable runner."""
import base64
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import time

OUTPUT = Path(os.environ['RUNNER_TEMP']) / 'haven-desktop'
SCREENS = OUTPUT / 'screens'


def run(*command, timeout=240, **options):
    return subprocess.run(command, check=True, timeout=timeout, **options)


def screen(name, command):
    SCREENS.mkdir(exist_ok=True)
    target = SCREENS / (name + '.png')
    run(*command, target)
    small = OUTPUT / 'small.jpg'
    if sys.platform == 'darwin':
        run('/usr/bin/sips', '-Z', '1280', '-s', 'format', 'jpeg', '-s', 'formatOptions', '55', target, '--out', small,
            stdout=subprocess.DEVNULL)
    else:
        run('convert', target, '-quality', '60', small)
    print(f'::group::screenshot {name}\n' + base64.encodebytes(small.read_bytes()).decode() + '::endgroup::', flush=True)


READY = '{"ready": true}'
PROTECTION = Path('/var/lib/claude-haven-protection')


def self_test(exe):
    reply = run(exe, '--self-test', cwd='/', capture_output=True).stdout
    assert reply.strip() == b'HAVEN_DESKTOP_OK'


def mac():
    app = Path('/Applications/Claude Haven.app')
    exe = app / 'Contents/MacOS/Claude Haven'
    image, = OUTPUT.glob('Claude-Haven-macos-*.dmg')
    volume = OUTPUT / 'volume'
    assert not app.exists()
    run('/usr/bin/hdiutil', 'attach', '-quiet', '-nobrowse', '-readonly', '-mountpoint', volume, image)
    try:
        assert sorted(p.name for p in volume.iterdir() if p.name[0] != '.') == ['Applications', 'Claude Haven.app', '先看这里.txt']
        assert os.readlink(volume / 'Applications') == '/Applications'
        # Finder's drag is a plain copy by the signed-in person, without an administrator password.
        run('/usr/bin/ditto', volume / 'Claude Haven.app', app)
    finally:
        run('/usr/bin/hdiutil', 'detach', '-quiet', volume)
    try:
        run('/usr/bin/codesign', '--verify', '--deep', '--strict', app)
        self_test(exe)
        # What a browser download adds. Gatekeeper must still refuse an unnotarized app until the person allows it.
        run('/usr/bin/xattr', '-w', 'com.apple.quarantine', '0081;00000000;Safari;', app)
        refused = subprocess.run(['/usr/sbin/spctl', '--assess', '--type', 'execute', '-v', app], capture_output=True, text=True)
        print('Gatekeeper on a browser download:', refused.returncode, refused.stderr.strip().replace(str(app), 'app'), flush=True)
        run('/usr/bin/xattr', '-d', 'com.apple.quarantine', app)
        camera = ['/usr/sbin/screencapture', '-x']
        run('/usr/bin/open', app)
        window(exe, lambda: screen('mac-first-run', camera))
        remember(Path.home() / 'Library/Application Support/Claude Haven')
        run('/usr/bin/open', app)
        window(exe, lambda: screen('mac-home', camera))
        # Finder's "Replace": the old copy goes, the new one comes, the person's choices live elsewhere.
        kept = Path.home() / 'Library/Application Support/Claude Haven/state.json'
        before = json.loads(kept.read_bytes())['ready']
        shutil.rmtree(app)
        run('/usr/bin/hdiutil', 'attach', '-quiet', '-nobrowse', '-readonly', '-mountpoint', volume, image)
        try:
            run('/usr/bin/ditto', volume / 'Claude Haven.app', app)
        finally:
            run('/usr/bin/hdiutil', 'detach', '-quiet', volume)
        self_test(exe)
        assert before is True and json.loads(kept.read_bytes())['ready'] is True
        print('PASS disk image: replaced, choices kept', flush=True)
    finally:
        shutil.rmtree(app)
    assert not app.exists() and not Path('/Library/LaunchDaemons/org.claudehaven.machine-watch.plist').exists()
    print('PASS disk image: copied without a password, opened and removed', flush=True)


def remember(folder):
    """As if the person had been through the first screen."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / 'state.json').write_text(READY)
    return folder / 'state.json'


def window(exe, picture):
    deadline = time.monotonic() + 60
    while subprocess.run(['pgrep', '-f', str(exe)], stdout=subprocess.DEVNULL).returncode:
        assert time.monotonic() < deadline, 'The application did not start'
        time.sleep(.5)
    if sys.platform == 'linux':
        started = time.monotonic()
        # One look at a time: a window of the previous start that closes during the search ends xdotool with an error.
        while (look := subprocess.run(['xdotool', 'search', '--onlyvisible', '--name', '^Claude Haven$'],
                                      capture_output=True, text=True)).returncode:
            assert time.monotonic() < deadline, ('The window did not show', look.returncode, look.stderr[-500:])
            time.sleep(.5)
        print(f'window after {time.monotonic() - started:.0f} s', flush=True)
    time.sleep(20)
    picture()
    run('pkill', '-f', str(exe))
    while not subprocess.run(['pgrep', '-f', str(exe)], stdout=subprocess.DEVNULL).returncode:
        assert time.monotonic() < deadline + 60, 'The application did not stop'
        time.sleep(.5)


def linux():
    package, = OUTPUT.glob('Claude-Haven-linux.deb')
    folder = Path('/opt/claude-haven')
    script = folder / 'haven_window.py'
    entry = Path('/usr/share/applications/claude-haven.desktop')
    camera = ['import', '-window', 'root']
    assert not folder.exists()
    # An older version first, so the real package is a true upgrade.
    run('dpkg-deb', '-R', package, OUTPUT / 'older')
    control = OUTPUT / 'older/DEBIAN/control'
    control.write_text(re.sub(r'(?m)^Version: .*$', 'Version: 0.0.1', control.read_text('utf-8')), 'utf-8')
    (OUTPUT / 'older/opt/claude-haven/only-in-the-old-version').touch()
    older = OUTPUT / 'older.deb'
    run('dpkg-deb', '--root-owner-group', '--build', OUTPUT / 'older', older, stdout=subprocess.DEVNULL)
    # This one also fetches the packages it depends on, which took a slow mirror more than four minutes.
    run('sudo', 'apt-get', 'install', '-qy', older, stdout=subprocess.DEVNULL, timeout=900)
    choices = remember(Path.home() / '.config/claude-haven')
    run('sudo', 'apt-get', 'install', '-qy', package, stdout=subprocess.DEVNULL)
    assert not (folder / 'only-in-the-old-version').exists() and choices.read_text() == READY
    choices.unlink()
    print('PASS Debian package: upgraded from an older version, choices kept', flush=True)
    manager = subprocess.Popen(['openbox'])
    try:
        assert folder.stat().st_uid == 0 and not os.access(script, os.W_OK)
        # The menu entry's own command, with nothing of the build machine's Python around it.
        command = next(line for line in entry.read_text('utf-8').splitlines() if line.startswith('Exec='))[5:].split()
        env = {k: v for k, v in os.environ.items() if not k.startswith(('PYTHON', 'LD_', 'pythonLocation'))}

        def start():
            return subprocess.Popen(command, cwd='/', env=env)
        start()
        window(script, lambda: screen('linux-first-run', camera))
        remember(Path.home() / '.config/claude-haven')
        start()

        def pages():
            for key, name in enumerate(('home', 'sos', 'guard', 'backup', 'phone', 'settings'), 1):
                run('xdotool', 'key', f'ctrl+{key}')
                time.sleep(3)
                screen('linux-' + name, camera)
        window(script, pages)
        run(*command, '--boot-check', cwd='/', env=env)
    finally:
        manager.kill()
        # Left on, it would keep working without the window that switches it off. No proxy runs here, so it only waits.
        run('sudo', '/usr/bin/python3', '-I', '-S', '-B', folder / 'leak_unix.py', '--protect-normal')
        assert PROTECTION.exists()
        run('sudo', 'apt-get', 'remove', '-qy', 'claude-haven', stdout=subprocess.DEVNULL)
    assert not folder.exists() and not entry.exists() and not PROTECTION.exists()
    assert subprocess.run(['systemctl', 'list-unit-files', 'claude-haven*'], capture_output=True, text=True).stdout.count('claude-haven') == 0
    print('PASS Debian package: installed, opened and removed', flush=True)


if __name__ == '__main__':
    if (sys.platform not in ('darwin', 'linux') or not sys.flags.isolated or not __debug__ or
            os.getenv('GITHUB_ACTIONS') != 'true' or os.getenv('RUNNER_ENVIRONMENT') != 'github-hosted'):
        raise SystemExit('Disposable hosted runner required')
    print(platform.platform(), flush=True)
    mac() if sys.platform == 'darwin' else linux()

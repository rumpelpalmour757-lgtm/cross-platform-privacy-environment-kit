"""Install the official v2rayNG app on one USB-connected Android phone.

Without --install nothing changes. Never reads phone files, accounts,
subscriptions or the clipboard, and never touches an existing installation.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import urllib.request

PACKAGE = 'com.v2ray.ang'
VERSION = '2.3.15'
# Reviewed digests of the files on the project's own release page.
APKS = {
    'arm64-v8a': 'ec53590f042ebb3998169506164ca72eeb84de938d6ed8e888d3b10031f548e3',
    'armeabi-v7a': '6380a1d5c8b604b10390d4b59591da6df7345ea981b73500a5a2773e1aab156a',
    'x86_64': '6c5276597d913c1330334b99d03b273201834cf475ab6aa709f7413097613bd5',
}
URL = 'https://github.com/2dust/v2rayNG/releases/download/{version}/v2rayNG_{version}_{abi}.apk'
LIMIT = 200 * 1024 * 1024


class Stop(Exception):
    """A plain message for the person. Never includes device identifiers."""


def find_adb(given):
    path = given or shutil.which('adb')
    if not path or not Path(path).is_file():
        raise Stop('没有找到 adb。请先从 Android 官方下载 platform-tools，或用 --adb 写出 adb 的完整路径。')
    return str(path)


def adb(tool, *args, serial=None, timeout=60):
    command = [tool, *(['-s', serial] if serial else []), *args]
    try:
        return subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise Stop('手机没有及时回应。请看手机上有没有等你确认的弹窗，再试一次。') from None


def choose(listing):
    rows = [line.split('\t')[:2] for line in listing.splitlines()[1:] if '\t' in line]
    if not rows:
        raise Stop('没有找到手机。请确认数据线能传文件，并已打开 USB 调试。')
    if len(rows) > 1:
        raise Stop('连着不止一台手机或模拟器。请只留下要设置的那一台。')
    serial, state = rows[0]
    if state.strip() == 'unauthorized':
        raise Stop('手机还没有同意。请解锁手机，在「允许 USB 调试吗？」里点允许，再试一次。')
    if state.strip() != 'device':
        raise Stop('手机连接不稳定。请重新插拔数据线，再试一次。')
    return serial


def shell(tool, serial, *args):
    return adb(tool, 'shell', *args, serial=serial).stdout.decode('utf-8', 'replace').strip()


def installed(tool, serial):
    return shell(tool, serial, 'pm', 'path', PACKAGE).startswith('package:')


def download(abi, folder):
    target = Path(folder) / 'v2rayNG.apk'
    digest, size = hashlib.sha256(), 0
    try:
        with urllib.request.urlopen(URL.format(version=VERSION, abi=abi), timeout=60) as reply, target.open('xb') as out:
            while chunk := reply.read(1 << 20):
                size += len(chunk)
                if size > LIMIT:
                    raise Stop('下载的文件大小不对，已停止，没有安装。')
                digest.update(chunk)
                out.write(chunk)
    except OSError:
        raise Stop('下载 v2rayNG 失败。请确认这台电脑能打开 GitHub，再试一次。') from None
    if digest.hexdigest() != APKS[abi]:
        raise Stop('下载的文件和核对过的官方版本不一致，已停止，没有安装。')
    return target


def next_steps():
    """The computer cannot write or read the rules. The person scans the code and compares these names."""
    rules = json.loads(Path(__file__).with_name('android-v2rayng-claude-routing.json').read_bytes())
    return ('规则还没有导入，v2rayNG 现在用的可能是自带的那一套。请在手机的「路由设置」里，从二维码导入 '
            'mobile/android-v2rayng-claude-routing-qr.png，再核对从上到下正好是：\n'
            + '\n'.join(f"  {n}. {rule['remarks']}" for n, rule in enumerate(rules, 1))
            + '\n然后自己导入订阅、选节点、点启动并允许 VPN。')


def run(args):
    tool = find_adb(args.adb)
    serial = choose(adb(tool, 'devices').stdout.decode('utf-8', 'replace'))
    if installed(tool, serial):
        print('手机里已经有 v2rayNG，没有改动。\n' + next_steps())
        return 0
    abi = next((a for a in shell(tool, serial, 'getprop', 'ro.product.cpu.abilist').split(',') if a in APKS), None)
    if abi is None:
        raise Stop('这台手机的处理器不在支持范围内。')
    if not args.install:
        print(f'手机已连接，可以安装 v2rayNG {VERSION}。确认后加上 --install 再运行一次。')
        return 0
    with tempfile.TemporaryDirectory() as folder:
        print(f'正在从官方发布页下载 v2rayNG {VERSION} 并核对…', flush=True)
        apk = download(abi, folder)
        print('正在安装。手机上如果弹出安装确认，请点安装…', flush=True)
        adb(tool, 'install', str(apk), serial=serial, timeout=300)
    if not installed(tool, serial):
        raise Stop('没有装上。请看手机上的提示，小米等手机要在开发者选项里打开「USB 安装」。')
    adb(tool, 'shell', 'monkey', '-p', PACKAGE, '-c', 'android.intent.category.LAUNCHER', '1', serial=serial)
    print('已装好并打开 v2rayNG。\n' + next_steps() + '\n用完记得关掉 USB 调试。')
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description='给连着的安卓手机安装官方 v2rayNG。')
    parser.add_argument('--install', action='store_true', help='真正安装。不加只检查')
    parser.add_argument('--adb', help='adb 的完整路径')
    try:
        return run(parser.parse_args(argv))
    except Stop as error:
        print(error, file=sys.stderr)
        return 1


if __name__ == '__main__':
    for stream in (sys.stdout, sys.stderr):
        if stream is not None:
            stream.reconfigure(errors='backslashreplace')
    raise SystemExit(main())

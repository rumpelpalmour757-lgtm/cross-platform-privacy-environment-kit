"""Leak protection on a hosted Mac or Linux runner with a real sing-box tunnel. Never on a user's computer.

The runner itself is the node: sing-box sends everything straight out through the runner's own
adapter. That is enough to see who may use this adapter and who may not.
"""
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import leak_unix  # noqa: E402

MAC = sys.platform == 'darwin'
WORK = Path(os.environ.get('RUNNER_TEMP', '/nonexistent'))
DIRECT, DIRECT6 = ('1.1.1.1', 443), ('2606:4700:4700::1111', 443)
LOOKUP, STUN = ('208.67.222.222', 53), ('162.159.207.0', 3478)
CONTROL = []  # The router, on a port nobody uses.
SITES = ('https://www.iana.org/', 'https://github.com/', 'https://example.com/')


def sh(*words, check=True, **more):
    return subprocess.run(words, check=check, capture_output=True, text=True, timeout=120, **more)


def sudo(*words, check=True):
    return sh('sudo', '-n', *words, check=check)


def until(test, seconds, what):
    begin = time.monotonic()
    while time.monotonic() - begin < seconds:
        if test():
            return time.monotonic() - begin
        time.sleep(1)
    log = sudo('cat', leak_unix.FOLDER / 'rules', check=False).stdout
    raise AssertionError(('Timeout', what, leak_unix.status(), loaded(), log[-1500:]))


def loaded():
    if MAC:
        return (sudo('pfctl', '-a', 'com.apple/zz.ClaudeHaven', '-s', 'rules', check=False).stdout
                + sudo('pfctl', '-s', 'info', check=False).stdout[:200])
    return sudo('nft', 'list', 'table', 'inet', 'claude_haven_protection', check=False).stdout


def adapter():
    text = sh('route', '-n', 'get', '1.1.1.1').stdout if MAC else sh('ip', 'route', 'get', '1.1.1.1').stdout
    return re.search(r'interface: (\S+)' if MAC else r'dev (\S+)', text)[1]


def choose(level):
    code = sudo(sys.executable, '-B', ROOT / 'leak_unix.py', f'--protect-{level}', check=False).returncode
    assert code == 0, (level, code)


class Core:
    """The proxy client's core with its tunnel, as root, the way clients start it."""

    def __init__(self, physical):
        config = {
            'log': {'level': 'warn'},
            'dns': {'servers': [{'type': 'https', 'tag': 'd', 'server': '1.1.1.1'}], 'strategy': 'ipv4_only'},
            'inbounds': [{'type': 'tun', 'address': ['172.19.77.1/30', 'fdfe:77::1/126'], 'auto_route': True, 'stack': 'gvisor'}],
            'outbounds': [{'type': 'direct', 'tag': 'direct'}],
            'route': {'default_interface': physical, 'default_domain_resolver': 'd',
                      'rules': [{'port': 53, 'action': 'hijack-dns'}]}}
        (WORK / 'core.json').write_text(json.dumps(config))
        self.start()

    def start(self):
        self.log = (WORK / 'core.log').open('a')
        self.child = subprocess.Popen(['sudo', '-n', WORK / 'sing-box', 'run', '-c', WORK / 'core.json'],
                                      stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log)
        time.sleep(5)
        assert self.child.poll() is None, (WORK / 'core.log').read_text()[-1500:]

    def kill(self):
        sudo('pkill', '-9', '-x', 'sing-box')
        self.child.wait(timeout=20)
        time.sleep(1)


def page(url=SITES[0], *more):
    return sh('curl', '--noproxy', '*', '-sf', '-m', '12', '-o', '/dev/null', *more, url, check=False).returncode == 0


def cut():
    """Nothing came back at all, by name or by address."""
    for url in (SITES[0], 'https://1.1.1.1/'):
        done = sh('curl', '--noproxy', '*', '-s', '-m', '8', '-o', '/dev/null', '-w', '%{http_code}', url, check=False)
        if done.returncode == 0 or done.stdout.strip() != '000':
            return False
    return True


def bound(physical, family, kind):
    """An ordinary program that picks the cable or Wi-Fi by itself."""
    sock = socket.socket(family, kind)
    if not MAC:
        sock.setsockopt(socket.SOL_SOCKET, 25, physical.encode())  # SO_BINDTODEVICE
    elif family == socket.AF_INET:
        sock.setsockopt(socket.IPPROTO_IP, 25, socket.if_nametoindex(physical))  # IP_BOUND_IF
    else:
        sock.setsockopt(socket.IPPROTO_IPV6, 125, socket.if_nametoindex(physical))
    sock.settimeout(4)
    return sock


def attempt(work):
    """'out', 'stopped' when this computer refused it at once, or 'silent'."""
    begin = time.monotonic()
    try:
        work()
        return 'out'
    except TimeoutError:
        return 'silent'
    except OSError:
        return 'stopped' if time.monotonic() - begin < 1 else 'silent'


def attempts(physical):
    """What gets out around the tunnel, and how many packets the adapter really sent."""
    assert os.geteuid() != 0, 'This has to be an ordinary program'
    wanted = ' or '.join(f'(udp and dst host {host})' for host, _ in (LOOKUP, STUN, CONTROL[0]))
    out = (WORK / 'packets').open('w')
    dump = subprocess.Popen(['sudo', '-n', 'tcpdump', '-i', physical, '-n', '-l', f'{wanted} or (ip6 and dst host {DIRECT6[0]})'],
                            stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL)
    time.sleep(3)

    def tcp(family, server):
        with bound(physical, family, socket.SOCK_STREAM) as sock:
            sock.connect(server)

    def udp(server, data):
        with bound(physical, socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(data, server)
            assert sock.recv(2048)

    query = secrets.token_bytes(2) + bytes.fromhex('01000001000000000000') + b'\x07example\x03com\x00\x00\x01\x00\x01'
    stun = bytes.fromhex('000100002112a442') + secrets.token_bytes(12)
    seen = {'direct': attempt(lambda: tcp(socket.AF_INET, DIRECT)), 'ipv6': attempt(lambda: tcp(socket.AF_INET6, DIRECT6)),
            'lookup': attempt(lambda: udp(LOOKUP, query)), 'udp': attempt(lambda: udp(STUN, stun))}
    with bound(physical, socket.AF_INET, socket.SOCK_DGRAM) as sock:  # Allowed at every open level.
        try:
            for _ in range(5):
                sock.sendto(b'control', CONTROL[0])
        except OSError as error:
            print('control packet refused', error, flush=True)
    time.sleep(2)
    sudo('pkill', '-x', 'tcpdump', check=False)
    dump.wait(timeout=10)
    out.close()
    lines = (WORK / 'packets').read_text()
    return seen, {name: lines.count(f'> {server[0]}.{server[1]}:') for name, server in
                  (('lookup', LOOKUP), ('udp', STUN), ('ipv6', DIRECT6), ('control', CONTROL[0]))}


def router():
    text = sh('route', '-n', 'get', 'default').stdout if MAC else sh('ip', 'route', 'show', 'default').stdout
    return re.search(r'(?:gateway: |via )(\S+)', text)[1]


def sealed(physical):
    seen, packets = attempts(physical)
    # Linux does not always report a refused IPv6 connection to the program. The packets decide.
    assert {seen[k] for k in ('direct', 'lookup', 'udp')} == {'stopped'} and seen['ipv6'] != 'out', (seen, packets, loaded())
    assert packets['lookup'] == packets['udp'] == packets['ipv6'] == 0 and packets['control'], packets
    return seen, packets


def leak():
    return leak_unix.status()['leak']


def resolver(server):
    """System DNS. A client with DNS takeover points it into the tunnel."""
    if MAC:
        for name in sh('networksetup', '-listallnetworkservices').stdout.splitlines()[1:]:
            sudo('networksetup', '-setdnsservers', name.lstrip('*'), server or 'Empty', check=False)
        sudo('dscacheutil', '-flushcache')
    else:
        sudo('resolvectl', 'dns', PHYSICAL, server) if server else sudo('resolvectl', 'revert', PHYSICAL)
        sudo('resolvectl', 'flush-caches')
    time.sleep(2)


def watcher():
    if MAC:
        return int(re.search(r'pid = (\d+)', sudo('launchctl', 'print', 'system/org.claudehaven.protection').stdout)[1])
    return int(sh('systemctl', 'show', '-p', 'MainPID', '--value', 'claude-haven-protection').stdout)


def forget():
    """What a restart of the computer does to the rules: they are gone."""
    if MAC:
        sudo('launchctl', 'bootout', 'system/org.claudehaven.protection', check=False)
        sudo('pfctl', '-a', 'com.apple/zz.ClaudeHaven', '-F', 'rules')
    else:
        sudo('systemctl', 'stop', 'claude-haven-protection')
        sudo('nft', 'delete', 'table', 'inet', 'claude_haven_protection')


def start_again():
    if MAC:
        sudo('launchctl', 'bootstrap', 'system', '/Library/LaunchDaemons/org.claudehaven.protection.plist')
    else:
        sudo('systemctl', 'start', 'claude-haven-protection-boot')
        assert 'jump haven' in loaded(), 'The early start loads the rules before anything else'
        sudo('systemctl', 'start', 'claude-haven-protection')


def main():
    global PHYSICAL
    if os.getenv('GITHUB_ACTIONS') != 'true' or os.getenv('RUNNER_ENVIRONMENT') != 'github-hosted':
        raise SystemExit('Hosted runner required')
    PHYSICAL = physical = adapter()
    CONTROL.append((router(), 9))
    assert ipaddress.ip_address(CONTROL[0][0]).is_private
    before = (sudo('pfctl', '-s', 'rules').stdout, Path('/etc/pf.conf').read_bytes()) if MAC else sudo('nft', 'list', 'ruleset').stdout
    # The runner has no IPv6. A documentation address and a made-up router make IPv6 packets really leave.
    if MAC:
        sudo('ifconfig', physical, 'inet6', '2001:db8:77::10', 'prefixlen', '64', 'alias')
        time.sleep(3)  # The address is checked for duplicates first.
        sudo('route', '-n', 'add', '-inet6', 'default', '2001:db8:77::1', check=False)
        sudo('route', '-n', 'add', '-inet6', '-ifscope', physical, 'default', '2001:db8:77::1', check=False)
        sudo('ndp', '-s', '2001:db8:77::1', '02:00:00:00:00:01')
    else:
        sudo('ip', '-6', 'addr', 'add', '2001:db8:77::10/64', 'dev', physical, 'nodad')
        sudo('ip', '-6', 'route', 'add', 'default', 'via', '2001:db8:77::1', 'dev', physical, 'metric', '5000')
        sudo('ip', '-6', 'neigh', 'replace', '2001:db8:77::1', 'lladdr', '02:00:00:00:00:01', 'dev', physical)
    assert leak_unix.supported() and leak_unix.status() == dict(protect='off', leak='off', hold=None)
    seen, packets = attempts(physical)
    print('without protection', seen, packets, flush=True)
    if MAC and not packets['ipv6']:
        print(sh('netstat', '-rn', '-f', 'inet6').stdout[:1500], sh('ndp', '-an').stdout[:800], sh('ifconfig', physical).stdout)
    assert seen['direct'] == seen['lookup'] == seen['udp'] == 'out' and all(packets.values()), 'The test itself has no teeth'

    choose('normal')
    until(lambda: leak_unix.status()['hold'] == 'proxy', 40, 'waiting for the proxy')
    assert leak() == 'off' and page()
    print('PASS no proxy: nothing is switched on, the network stays as it was', flush=True)
    core = Core(physical)
    try:
        until(page, 30, 'pages through the tunnel')
        hold = until(lambda: leak_unix.status()['hold'] == 'broken' or leak() == 'normal', 60, 'an answer')
        if leak_unix.status()['hold'] == 'broken':
            assert leak() == 'off' and page(), leak_unix.status()
            print(f'PASS DNS still points around the tunnel: taken back by itself after {hold:.0f} s, pages work', flush=True)
        else:
            print('NOTE lookups already went through the tunnel', flush=True)

        resolver('1.1.1.1')
        until(page, 30, 'pages with DNS through the tunnel')
        choose('normal')
        until(lambda: leak() == 'normal', 60, 'normal protection')
        now = sealed(physical)
        pages = {url: page(url) for url in SITES}
        assert all(pages.values()), pages
        print('PASS layers 1 to 3: nothing leaves around the tunnel, pages work', now, flush=True)
        core.kill()
        seconds = until(lambda: leak() == 'off' and page('https://1.1.1.1/'), 60, 'normal protection ends with the tunnel')
        print(f'PASS tunnel gone: normal protection lets go after {seconds:.0f} s, no outage of its own', flush=True)

        core.start()
        until(lambda: leak() == 'normal', 60, 'normal protection again')
        sudo('kill', '-9', str(watcher()))
        core.kill()
        seconds = until(lambda: page('https://1.1.1.1/'), 60, 'network after the watcher was killed')
        print(f'PASS watcher killed while protection was on: network back after {seconds:.0f} s', flush=True)

        # Only the name matters here. This is not Cage.
        cage = WORK / 'claude-cage'
        # On Linux /bin/sleep can be one program with many names, which does not work under another one.
        cage.write_bytes(Path('/bin/sleep' if MAC else '/bin/dash').read_bytes())
        cage.chmod(0o755)
        if MAC:
            sh('codesign', '-f', '-s', '-', cage)
        other = subprocess.Popen([cage, '600'] if MAC else [cage, '-c', 'while :; do sleep 5; done'])
        time.sleep(1)
        assert other.poll() is None
        choose('strict')
        core.start()
        until(lambda: leak_unix.status()['hold'] == 'cage', 60, 'held back because of Cage')
        time.sleep(12)
        assert leak() == 'off' and page() and other.poll() is None
        other.kill()
        seconds = until(lambda: leak() == 'strict', 60, 'strict protection')
        print(f'PASS layer 4 waits while a program named like Cage runs, on {seconds:.0f} s after it left', flush=True)
        now = sealed(physical)
        assert page()
        core.kill()
        for _ in range(3):
            assert cut(), 'Strict protection let a page through'
        now = sealed(physical)
        print('PASS layer 4: proxy killed, nothing leaves', now, flush=True)
        sudo('kill', '-9', str(watcher()))
        assert cut()
        until(lambda: leak() == 'strict', 60, 'the watcher is started again')
        assert cut()
        print('PASS layer 4: also holds when its own watcher is killed', flush=True)
        forget()
        start_again()
        until(lambda: leak() == 'strict', 40, 'strict protection after a restart')
        assert cut()
        print('PASS layer 4: loaded again at the start, before there is a proxy', flush=True)
        core.start()
        seconds = until(page, 60, 'proxy back')
        print(f'PASS layer 4: proxy started again, pages back after {seconds:.0f} s', flush=True)

        choose('gate')
        until(lambda: leak() in ('open', 'closed'), 40, 'gate')
        assert page()
        core.kill()
        forget()
        start_again()
        until(lambda: leak() == 'closed', 40, 'closed after a restart')
        seen, packets = attempts(physical)
        assert cut() and 'out' not in seen.values() and not any(packets.values()), (seen, packets)
        core.start()
        seconds = until(lambda: leak() == 'open', 90, 'gate opens after the checks')
        assert page()
        sealed(physical)
        print(f'PASS layer 5: closed after a restart, even for the local network, open {seconds:.0f} s after the proxy', flush=True)
        core.kill()
        time.sleep(12)
        assert leak() == 'open' and cut()
        print('PASS layer 5: later failures do not close it, and nothing leaves', flush=True)

        choose('off')
        assert leak_unix.status() == dict(protect='off', leak='off', hold=None) and not leak_unix.FOLDER.exists()
        until(lambda: page('https://1.1.1.1/'), 30, 'network given back')
        seen, _ = attempts(physical)
        assert seen['direct'] == seen['udp'] == 'out', seen
        if MAC:
            assert not Path('/Library/LaunchDaemons/org.claudehaven.protection.plist').exists()
            assert before == (sudo('pfctl', '-s', 'rules').stdout, Path('/etc/pf.conf').read_bytes())
            assert 'block' not in loaded()
        else:
            assert not list(Path('/etc/systemd/system').rglob('claude-haven-protection*'))
            assert 'claude_haven' not in sudo('nft', 'list', 'ruleset').stdout
        choose('off')  # Nothing there any more, and that is fine.
        print('PASS one step gives the network back and leaves nothing behind', flush=True)
    except BaseException:
        print((WORK / 'core.log').read_text()[-1500:], flush=True)
        raise
    finally:
        sudo(sys.executable, '-B', ROOT / 'leak_unix.py', '--protect-off', check=False)
        sudo('pkill', '-9', '-x', 'sing-box', check=False)
        resolver(None)
    print('NOT TESTED a real restart, sleep, Wi-Fi, mobile adapters, a real IPv6 line, the password window', flush=True)


if __name__ == '__main__':
    signal.alarm(900)  # Never hold a hosted machine longer than this.
    main()

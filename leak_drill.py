"""A fire drill for strict protection: with the proxy gone for a few seconds, does anything get out?

Nothing of the user's is stopped or changed. For at most LIMIT seconds one more set of Windows
filters keeps the proxy cores from reaching the network, so to every program the proxy is gone.
Meanwhile a few harmless attempts go straight to the cable or Wi-Fi, which is what traffic does
once the tunnel adapter has disappeared. Strict protection has to refuse them.

The filters belong to this process. When it ends, for whatever reason, Windows removes them itself.
Requires elevation. Only times and fixed words are kept, no address and no adapter name.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import queue
import secrets
import socket
import struct
from threading import Event, Thread, Timer
import time

import exit_check
import leak_guard
import net_probe

LIMIT = 15        # Seconds after which the cut ends, even if something here hangs.
WAIT = 8          # Seconds for all attempts together.
RETURN = 90       # Seconds to wait for the proxy to connect again afterwards.
SUBLAYER = 'c6b6a7f2-52f4-4a43-8f0e-7d0c7f9e3b15'
DIRECT, DIRECT6 = ('1.1.1.1', 443), ('2606:4700:4700::1111', 443)
LOOKUP, STUN = ('208.67.222.222', 53), ('162.159.207.0', 3478)
CONTROL = ('239.255.77.77', 9)  # Stays on the local network, which is allowed at every level.
UNICAST_IF, EVERY_PACKET = 31, 3  # IP_UNICAST_IF and RCVALL_IPLEVEL.

ITEMS = {
    'page': '打开网页',
    'direct': '不走代理，直接连接',
    'lookup': '不走代理，直接查域名',
    'udp': '不走代理，直接发 UDP（网页里的 WebRTC 会这样做）',
    'ipv6': '不走代理，直接走 IPv6',
}
SEEN = {'blocked': '出不去', 'out': '出去了', 'silent': '没有回应，但不能证明没有出去', 'none': '这条线路没有，没测'}
RESULTS = {
    'held': '断网保护有效。代理断开的几秒里，试过的办法都出不去',
    'leaked': '断网保护没有拦住。代理断开时，有流量直接出去了',
    'unclear': '这次演练没能得出结论',
    'refused': '没有开始演练，网络没有断过',
}
WHYS = {
    'off': '断网保护没有打开。先打开它，再演练',
    'closed': '开机检查还没通过，现在本来就没有网',
    'cage': 'Cage 正在运行，或者没能读到它有没有在运行。没有动它，退出后再试',
    'proxy': '没有读到正在工作的 v2rayN 和虚拟网卡',
    'offline': '现在本来就上不了网，演练看不出结果',
    'adapter': '没有找到正在联网的网线或 Wi-Fi',
    'online': '网页还能打开，说明代理没有真的断开',
    'changed': '演练的时候，断网保护被打开或关掉了',
    'late': '用的时间太长，已经自动恢复',
    'proof': '没有发现流量出去，但有的项目没能证明',
    'error': '中途出错',
}

ASK = ('开始断网演练？\n\n整台电脑会断网大约 10 秒，最多 15 秒，然后自动恢复。正在进行的下载、会议和远程连接会中断，'
       '请先存好手上的工作。\n\n这几秒里代理出不去，程序会试着不走代理直接上网，看断网保护拦不拦得住。'
       '会访问几个公开的测试地址，没拦住的话，它们能看到你的真实 IP。\n\n'
       '不关闭 v2rayN，不改节点、分流和任何设置。中途关掉这个程序，网络也会自己恢复。')


def block_rules(app_ids):
    """Only the proxy cores, and only on the cable, Wi-Fi or mobile adapter."""
    out = []
    for family, layer in leak_guard.LAYERS.items():
        physical = [leak_guard._term(leak_guard.INTERFACE_TYPE, 3, u32=kind) for kind in leak_guard.PHYSICAL]
        for number, app in enumerate(app_ids):
            out.append((f'{family} drill {number}', layer, False, 15, physical + [leak_guard.app_term(app)]))
    return out


@contextmanager
def proxy_gone(cores):
    """Ends with the block, after LIMIT seconds, or with this process. Yields: has it ended early?"""
    plan = block_rules([leak_guard.app_id(path) for path in cores])
    if not plan:
        raise ValueError('No proxy core')
    engine, over = leak_guard._Engine(dynamic=True), Event()

    def end():
        over.set()
        engine.close()
    timer = Timer(LIMIT, end)
    timer.daemon = True
    try:
        timer.start()  # First, so that even adding the filters cannot hang the network.
        with leak_guard._transaction(engine):
            leak_guard._add(engine, SUBLAYER, 0xffff, plan, 0)
        yield over
    finally:
        timer.cancel()
        engine.close()


def _bound(index, family=socket.AF_INET, kind=socket.SOCK_DGRAM):
    """A socket that leaves through this adapter, whatever the routing table prefers."""
    sock = socket.socket(family, kind)
    try:
        sock.settimeout(WAIT / 2)
        if family == socket.AF_INET:
            sock.setsockopt(socket.IPPROTO_IP, UNICAST_IF, struct.pack('!I', index))
            sock.bind(('0.0.0.0', 0))
        else:
            sock.setsockopt(socket.IPPROTO_IPV6, UNICAST_IF, struct.pack('=I', index))
            sock.bind(('::', 0))
        return sock
    except BaseException:
        sock.close()
        raise


def adapters():
    """(index, own IPv4 address) of every connected cable, Wi-Fi or mobile adapter with a way out."""
    found = []
    for index, _ in socket.if_nameindex():
        try:
            row = exit_check._windows_row(index)
            if (row.oper_status != 1 or row.media_properties[1] not in leak_guard.PHYSICAL
                    or exit_check._windows_kind(row) != 'direct'):
                continue
            with _bound(index) as sock:
                sock.connect(DIRECT)  # Sends nothing. It only asks for the route.
                address = sock.getsockname()[0]
            if address != '0.0.0.0':
                found.append((index, address))
        except OSError:
            continue
    return found


class Counter:
    """Our own packets that really passed the adapter, by source port. Keeps nothing else."""

    def __init__(self, address):
        self.ports, self.done, self.broken = [], Event(), False
        self.address = socket.inet_aton(address)
        self.raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        try:
            self.raw.bind((address, 0))
            self.raw.settimeout(.3)
            self.raw.ioctl(socket.SIO_RCVALL, EVERY_PACKET)
        except BaseException:
            self.raw.close()
            raise
        self.thread = Thread(target=self._listen, daemon=True)
        self.thread.start()

    def _listen(self):
        while not self.done.is_set():
            try:
                self.note(self.raw.recv(65535))
            except TimeoutError:
                continue
            except OSError:
                self.broken = True  # A counter that broke is not a quiet adapter.
                return

    def note(self, packet):
        size = (packet[0] & 15) * 4 if packet else 0
        if size >= 20 and len(packet) >= size + 4 and packet[12:16] == self.address:
            self.ports.append((socket.inet_ntoa(packet[16:20]), *struct.unpack('!HH', packet[size:size + 4])))

    def seen(self, port, server):
        return (server[0], port, server[1]) in self.ports

    def close(self):
        self.done.set()
        self.thread.join(timeout=2)
        self.raw.close()


def _codes(error):
    return {error.errno, getattr(error, 'winerror', None)}


def _try(sock, server, data):
    """'out', 'blocked' when Windows refused it, 'none' without a route, else 'silent'."""
    try:
        if data is None:
            sock.connect(server)
            return 'out'
        sock.sendto(data, server)
        return 'out' if sock.recv(2048) else 'silent'
    except OSError as error:
        if _codes(error) & exit_check.BLOCKED:
            return 'blocked'
        return 'none' if _codes(error) & exit_check.NO_ROUTE else 'silent'


def _four(index, server, data=None):
    with _bound(index, kind=socket.SOCK_STREAM if data is None else socket.SOCK_DGRAM) as sock:
        port = sock.getsockname()[1]
        return _try(sock, server, data), port


def _six(index):
    try:
        with _bound(index, socket.AF_INET6, socket.SOCK_STREAM) as sock:
            return _try(sock, DIRECT6, None)
    except OSError:
        return 'none'  # IPv6 is switched off on this adapter.


def _control(address):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((address, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(address))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        for _ in range(4):
            sock.sendto(b'haven', CONTROL)
            time.sleep(.2)
        return sock.getsockname()[1]


def decide(answer, left, counting):
    """One IPv4 attempt. left: our packet was seen on the adapter. counting: the counter works."""
    if answer == 'out' or left:
        return 'out'  # Also without an answer. The address was already visible outside.
    if answer == 'silent' and counting:
        return 'blocked'
    return answer


def attempts(index, address):
    """Every way around the proxy at once, so that the cut stays short."""
    name = b'\x07example\x03com\x00\x00\x01\x00\x01'
    question = secrets.token_bytes(2) + bytes.fromhex('01000001000000000000') + name
    stun = bytes.fromhex('000100002112a442') + secrets.token_bytes(12)
    jobs = {'direct': (_four, index, DIRECT), 'lookup': (_four, index, LOOKUP, question),
            'udp': (_four, index, STUN, stun), 'ipv6': (_six, index), 'control': (_control, address),
            'page': (net_probe.probe,)}
    answers, servers = queue.Queue(), {'direct': DIRECT, 'lookup': LOOKUP, 'udp': STUN}
    counter = Counter(address)
    try:
        def work(name, job, *arguments):
            try:
                answers.put((name, job(*arguments)))
            except Exception:
                answers.put((name, None))
        for name, job in jobs.items():
            Thread(target=work, args=(name, *job), daemon=True).start()
        got, end = {}, time.monotonic() + WAIT
        while len(got) < len(jobs) and time.monotonic() < end:
            try:
                name, value = answers.get(timeout=max(.01, end - time.monotonic()))
                got[name] = value
            except queue.Empty:
                break
        time.sleep(.3)  # The last packets reach the counter a moment later.
        counting = bool(got.get('control')) and counter.seen(got['control'], CONTROL) and not counter.broken
        # A page that has not come after this long did not load.
        seen = {'page': 'out' if got.get('page') == 'ok' else 'blocked', 'ipv6': got.get('ipv6') or 'silent'}
        for name, server in servers.items():
            answer, port = got.get(name) or ('silent', None)
            # Without a known port the counter cannot speak about this attempt.
            seen[name] = decide(answer, counter.seen(port, server), counting and port is not None)
        return {name: seen[name] for name in ITEMS}
    finally:
        counter.close()


def verdict(seen):
    """(result, why) for what was seen on all adapters."""
    ways = [value for name, value in seen.items() if name != 'page']
    if 'out' in ways:
        return 'leaked', None
    if seen['page'] != 'blocked':
        return 'unclear', 'online'
    if seen['direct'] != 'blocked' or 'silent' in ways:
        return 'unclear', 'proof'
    return 'held', None


def _worst(rows):
    """Several adapters: the worst answer for each item counts."""
    order = ('out', 'silent', 'blocked', 'none')
    return {name: min((row[name] for row in rows), key=order.index) for name in ITEMS}


def reading():
    """(reason, core paths, cage) right now, from the same reader as the background program."""
    import network_recovery as nr
    inbox, stop = nr.Inbox(), Event()
    Thread(target=nr._produce, args=(inbox, stop), daemon=True).start()
    now, end = ('gap', (), None), time.monotonic() + 45
    try:
        while now[0] != 'ready' and time.monotonic() < end:
            _, row, _, _, _, paths, cage = inbox.get(timeout=max(.1, end - time.monotonic()))
            now = row.reason, paths, cage
    except queue.Empty:
        pass
    finally:
        stop.set()
    return now


def run():
    """The whole drill. Always returns a result, and never leaves the cut in place."""
    begun, result = time.monotonic(), dict(time=int(time.time()), result='refused', why=None, seen={}, cut=0, back=None)
    cores = None
    try:
        before = leak_guard.state()
        if before not in ('strict', 'open'):
            return {**result, 'why': 'closed' if before == 'closed' else 'off'}
        reason, paths, cage = reading()
        if cage is not False:
            return {**result, 'why': 'cage'}
        if reason != 'ready' or not paths:
            return {**result, 'why': 'proxy'}
        if net_probe.probe() != 'ok':
            return {**result, 'why': 'offline'}
        ways = adapters()
        if not ways:
            return {**result, 'why': 'adapter'}
        cores = leak_guard.core_files(paths)
        begun = time.monotonic()
        with proxy_gone(cores) as over, ThreadPoolExecutor(len(ways)) as pool:
            time.sleep(.5)  # Connections that were open are looked at again by Windows.
            rows = list(pool.map(lambda way: attempts(*way), ways))
            late = over.is_set()
        result['cut'] = round(time.monotonic() - begun)
        result['seen'] = _worst(rows)
        result['result'], result['why'] = verdict(result['seen'])
        if late:
            result.update(result='unclear', why='late')
        elif leak_guard.state() != before:
            result.update(result='unclear', why='changed')
    except Exception:
        if cores is None:
            return {**result, 'why': 'error'}
        result.update(result='unclear', why='error', cut=round(time.monotonic() - begun))
    begun = time.monotonic()
    while time.monotonic() - begun < RETURN:
        if net_probe.probe() == 'ok':
            result['back'] = round(time.monotonic() - begun)
            break
        time.sleep(1)
    return result


def last(files):
    """The stored result of the last drill, or None. Unknown words are never passed on."""
    row = files.read('drill.json', {})
    seen = row.get('seen')

    def known(value, words):
        return isinstance(value, str) and value in words
    if not (type(row.get('time')) is type(row.get('cut')) is int and known(row.get('result'), RESULTS)
            and (row.get('why') is None or known(row['why'], WHYS))
            and (row.get('back') is None or type(row['back']) is int)
            and isinstance(seen, dict) and all(k in ITEMS and known(v, SEEN) for k, v in seen.items())):
        return None
    return {k: row.get(k) for k in ('time', 'result', 'why', 'seen', 'cut', 'back')}


def text(row):
    """What the user reads at the end."""
    lines = [RESULTS[row['result']] + '。']
    if row['why']:
        lines.append(WHYS[row['why']] + '。')
    if row['seen']:
        lines.append('\n'.join(f'{ITEMS[name]}：{SEEN[value]}' for name, value in row['seen'].items()))
    if row['result'] != 'refused':
        lines.append(f"断开了约 {row['cut']} 秒。" + (
            f"{row['back']} 秒内恢复了上网。" if row['back'] is not None else
            '拦截已经撤掉，但代理还没有连回来。请看一下 v2rayN，或者点一次「重启服务」。'))
    if row['result'] == 'leaked':
        lines.append('请先不要依赖断网保护。可以点「恢复上网」，再重新打开它，然后再演练一次。')
    return '\n\n'.join(lines)


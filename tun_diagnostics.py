"""Bounded, passive Windows TUN diagnostics. No probes, changes or recovery."""
import argparse
from collections import Counter, deque
import ctypes
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
import queue
import re
import sys
from threading import Event, Thread
import time

if __name__ == '__main__':
    sys.dont_write_bytecode = True

import tun_observe as obs
from tun_tcp import pending_connections
import v2rayn_recovery as inventory


LABELS = {
    'client': '当前会话未见唯一客户端',
    'multiple': '其他客户端或隧道并存，或读数冲突，暂停归因',
    'cards': '网卡列表有编号重复，分不清目标网卡，暂停归因',
    'ownerUnknown': '内核归属不明',
    'unknown': '系统读数不完整',
    'routeOwner': '路由与网卡记录不一致',
    'uplink': '未见可确认的上行默认路由',
    'core': '未见代理内核',
    'tunnel': '未见已连接的目标网卡',
    'route': '未见完整的常用隧道路由',
    'proxy': '系统代理指向的本机端口未见监听',
    'counters': '目标网卡计数不可读',
    'gap': '采样缺口，暂停判断',
    'reset': '环境或计数变化，重新观察',
    'quiet': '暂未见持续异常，不能证明可用',
    'tcpUnknown': '待建连接数不可读，无法联合判断',
    'oneway': '连续有发送未见接收，仅作单向线索',
    'pending': '内核持续有多条连接等待建立',
    'partial': '网卡仍有接收，内核持续有多条连接等待建立',
    'stall': '疑似假在线，连续单向且内核持续有多条连接等待建立',
}
NEED_INTERVALS = 3
PENDING_MIN = 3


@dataclass(frozen=True)
class Reading:
    reason: str
    key: tuple | None = field(default=None, repr=False)
    sent: int = 0
    received: int = 0
    pending: int | None = None


def _uplinks(cards, paths):
    """Compare only the active upstream identities. No WLAN profile lookup."""
    read = obs.interfaces._entry_reader()
    keys = []
    for card in cards:
        i = card['id']
        if card['state'] != 'Up' or not paths.get(i, set()) & {'v4', 'v6'}:
            continue
        if card['kind'] == 'physical' or (card['kind'] == 'other' and card.get('virtualUplink') is True):
            row = obs.interfaces.interface_row(read, i, statistics=False)
            if row.oper_status != 1 or not row.luid or not any(row.guid):
                raise OSError
            keys.append((i, row.luid, bytes(row.guid), bytes(row.network_guid)))
    if not keys:
        raise OSError
    return tuple(sorted(keys))


def capture(data):
    """Consume one FAST inventory on the producer, never a stale index in the UI."""
    if data.get('samplingGap'):
        return Reading('gap')
    # Reuse only the pure inventory check. Do not create a recovery policy.
    reason = inventory.classify(data)
    if reason != 'ready':
        return Reading(reason)
    owned = data.get('ownedCores')
    ids = [app.get('id') for app in data['apps']]
    if (not owned or len(set(owned)) != len(owned) or None in ids or len(set(ids)) != len(ids)
            or any(app['name'] not in obs.watch.APPS for app in data['apps'])):
        return Reading('ownerUnknown')
    index, *_ = obs._links(data['cards'])
    if index is None:
        return Reading('unknown')
    counters = obs._counters(index)
    if not counters:
        return Reading('counters')
    _, paths = inventory._paths(data['routes'])
    try:
        upstream = _uplinks(data['cards'], paths)
    except (AttributeError, OSError, ValueError, ctypes.ArgumentError):
        return Reading('unknown')
    owners = tuple(sorted(owned))
    identity, sent, received = counters
    routes = frozenset((i, frozenset(kinds)) for i, kinds in paths.items())
    key = (inventory.single_client(data), owners, identity, routes, upstream)
    return Reading('ready', key, sent, received, pending_connections(owners))


class History:
    """Keep only a comparison pair, fixed counts and the latest state transitions."""
    def __init__(self, start):
        self.start = self.last = start
        self.wall = datetime.now(obs.TAIPEI)
        self.previous = self.state = None
        self.timeline = deque(maxlen=120)
        self.episodes = Counter()
        self.samples = self.comparable = self.combined = 0
        self.paired = self.windows = 0
        self.tx = self.rx = self.waiting = 0

    def stamp(self, now):
        return (self.wall + timedelta(seconds=now-self.start)).strftime('%Y-%m-%d %H:%M:%S')

    def change(self, now, state):
        if state != self.state:
            self.episodes[state] += 1
            self.timeline.append(f'{self.stamp(now)}  {LABELS[state]}')
            self.state = state

    def reset(self, now, state):
        self.tx = self.rx = self.waiting = self.paired = 0
        self.previous = None
        self.change(now, state)

    def add(self, now, row):
        elapsed = now - self.last
        if elapsed > obs.GAP_SECONDS:
            self.reset(self.last + obs.GAP_SECONDS, 'gap')
        self.last = now
        if row.reason != 'gap':
            self.samples += 1
        if row.reason != 'ready':
            self.reset(now, row.reason)
            return
        old = self.previous
        if old is None or elapsed <= 0 or row.key != old.key or row.sent < old.sent or row.received < old.received:
            self.reset(now, 'reset')
        else:
            self.comparable += elapsed
            self.paired = self.paired + 1 if row.pending is not None else 0
            if self.paired >= NEED_INTERVALS:
                self.windows += 1
            if row.pending is not None:
                self.combined += elapsed
            self.change(now, self.classify(old, row))
        self.previous = row

    def classify(self, old, row):
        receiving = row.received > old.received
        self.tx = self.tx + 1 if row.sent > old.sent and not receiving else 0
        self.rx = self.rx + 1 if receiving else 0
        self.waiting = self.waiting + 1 if (row.pending or 0) >= PENDING_MIN else 0
        if self.waiting >= NEED_INTERVALS:
            if self.tx >= NEED_INTERVALS:
                return 'stall'
            if self.rx >= NEED_INTERVALS:
                return 'partial'
            return 'pending'
        if self.tx >= NEED_INTERVALS:
            return 'oneway'
        return 'quiet' if row.pending is not None else 'tcpUnknown'

    def insufficient(self, end):
        return not self.windows or self.combined < (end - self.start) / 2

    def progress(self, now):
        return (f'{self.stamp(now)}  采样 {self.samples} 次，收发可比 {self.comparable:.1f} 秒，'
                f'可联合判断 {self.combined:.1f} 秒，疑似假在线 {self.episodes["stall"]} 段')

    def render(self, end):
        if end - self.last > obs.GAP_SECONDS:
            self.reset(self.last + obs.GAP_SECONDS, 'gap')
        lines = [
            f'Windows TUN 被动观察（台北时间）  {self.stamp(self.start)} 开始',
            self.progress(end),
            f'不可比较或未覆盖 {max(0, end-self.start-self.comparable):.1f} 秒，包含换网、缺测和首尾间隔。',
            '连续 3 段只发未收，同时每次至少有 3 条内核 TCP 连接待建立，才提示疑似假在线。',
            '每次等待建立的连接可能不同。被动观察无法确认网卡与单条连接的对应关系。',
            '计数反映采样时的现象，不能确认请求超时、网页可用性、故障原因或持续时长。',
            '没有进行联网测试或自动恢复。下面按状态进入次数统计，互相切换可能属于同一次故障。',
        ]
        if self.insufficient(end):
            lines.append('有效数据不足，联合读数未覆盖一半时间或没有连续 3 段。请核对归属、路由和计数权限。')
        if not self.episodes['stall']:
            lines.append('没有观察到联合线索，不能据此认定长期正常。')
        for state, count in self.episodes.items():
            lines.append(f'{count} 次  {LABELS[state]}')
        lines.extend(['', '最近的状态变化（最多 120 条，时间为采样发现时间）', *self.timeline])
        return '\n'.join(lines) + '\n'


def save_report(folder, wall, text):
    try:
        with (folder / f'TUN-report-{wall:%Y%m%d-%H%M%S}.txt').open('x', encoding='utf-8-sig') as out:
            out.write(text)
        return True
    except OSError:
        return False


class Inbox(queue.Queue):
    """One producer. A blocked console cannot fill memory or join dropped samples."""
    def __init__(self):
        super().__init__(maxsize=64)
        self.dropped = False
        self.stopped_at = None

    def put(self, item):
        _, data = item
        start = time.monotonic()
        row = capture(data) if data is not None else None
        now = time.monotonic()
        if row is None:
            self.stopped_at = now  # Even when the queue is full.
        if row is not None and (self.dropped or now - start > obs.GAP_SECONDS):
            row = Reading('gap')
        try:
            super().put((now, row), block=False)
            self.dropped = False
        except queue.Full:
            self.dropped = True


def run(seconds, save):
    inbox, stop = Inbox(), Event()
    worker = Thread(target=obs._local, args=(inbox, stop), daemon=True)
    start = progress = time.monotonic()
    deadline = start + seconds
    history = History(start)
    print(f'只读观察 {seconds // 60} 分钟，约每 4 秒采样。不发起网络请求，不重启代理。')
    print('请保持窗口打开，Ctrl+C 提前结束。' +
          ('结束时在工具目录保存一份脱敏摘要。' if save else '只在窗口显示。'), flush=True)
    status, outcome = 0, '到达时限'
    worker.start()
    try:
        while True:
            now = time.monotonic()
            if now >= deadline:
                stop.set()
            try:
                when, row = inbox.get(timeout=min(.5, max(0, deadline-now)))
            except queue.Empty:
                if now >= deadline:
                    break
                if worker.is_alive() or not inbox.empty():
                    continue
                when, row = now, None
            if when >= deadline:
                break
            if row is None:
                status, outcome = 2, '采样中止'
                break
            previous = history.state
            history.add(when, row)
            if history.state != previous:
                print(history.timeline[-1], flush=True)
            if when - progress >= 300:
                print(history.progress(when), flush=True)
                progress = when
    except KeyboardInterrupt:
        status, outcome = 130, '手动结束'
    finally:
        stop.set()
        end = min(deadline, time.monotonic())
        worker.join(timeout=3)
    if status == 0 and inbox.stopped_at is not None and inbox.stopped_at < deadline:
        status, outcome = 2, '采样中止'
    if status == 0 and history.insufficient(end):
        status, outcome = 2, '到达时限，有效数据不足'
    summary = outcome + '\n' + history.render(end)
    if save:
        if save_report(Path(__file__).parent, history.wall, summary):
            print('已保存本地摘要 TUN-report-*.txt，分享前请检查时间信息。')
        else:
            print('无法新建摘要，可能是目录不可写或同名文件已存在。请保留窗口内容。')
            status = status or 2
    print(summary, flush=True)
    return status or (0 if history.samples else 2)


def main(argv=None):
    obs.tolerate_unencodable_output()
    parser = argparse.ArgumentParser(description='Windows 虚拟网卡被动观察', allow_abbrev=False)
    parser.add_argument('--minutes', default='4320', help='观察 1 到 4320 分钟，默认三天')
    parser.add_argument('--save-report', action='store_true', help='结束时在工具目录新建一份脱敏摘要')
    args = parser.parse_args(argv)
    if not re.fullmatch('[0-9]{1,4}', args.minutes) or not 1 <= int(args.minutes) <= 4320:
        parser.error('请输入 1 到 4320 之间的整数分钟数。')
    if sys.platform != 'win32':
        print('请在 Windows 本机运行。')
        return 2
    return run(int(args.minutes)*60, args.save_report)


if __name__ == '__main__':
    raise SystemExit(main())

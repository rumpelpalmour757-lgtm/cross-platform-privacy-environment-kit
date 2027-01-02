#!/usr/bin/env python3
"""Read-only Windows TUN observations. No file reports or automatic recovery."""
import argparse
import ctypes
from datetime import datetime, timedelta, timezone
import queue
import re
import sys
from threading import Event, Thread
import time

if __name__ == '__main__':
    sys.dont_write_bytecode = True

import haven_guard as guard
import v2rayn_recovery as recovery
import v2rayn_watch as watch
import wifi_observation as interfaces
from config_snapshot import tolerate_unencodable_output


TAIPEI = timezone(timedelta(hours=8), 'Asia/Taipei')
SAMPLE_SECONDS = 4
GAP_SECONDS = 6
PROBE_TIMEOUT = guard.TIMEOUT + 2
TARGET = re.compile(r'(?i)(?:^|[\s_.-])(?:sing[-_]?box|xray|v2rayn)[0-9]*(?:$|[\s_.-])|^haven-tun$')


def _counters(index):
    """Read a single MIB_IF_ROW2 with statistics. Do not retain adapter names."""
    try:
        row = interfaces.interface_row(interfaces._entry_reader(), index, statistics=True)
        if row.oper_status != 1 or row.flags & 1 or not row.luid or not any(row.guid):
            return None
        if not interfaces.interface_matches(row, TARGET):
            return None
        # The fixed-width array starts with TransmitLinkSpeed, ReceiveLinkSpeed,
        # InOctets ... OutOctets. Keep the interface identity in memory only.
        return (index, row.luid, bytes(row.guid)), row.speeds_and_counters[11], row.speeds_and_counters[2]
    except (AttributeError, OSError, ValueError, ctypes.ArgumentError):
        return None


def _links(cards):
    _, by_id = recovery._cards(cards)
    if by_id is None:
        return None, watch.UNKNOWN, watch.UNKNOWN
    physical = [c['state'] for c in cards if c['kind'] == 'physical']
    uplink = watch.UNKNOWN
    if 'Up' in physical:
        uplink = '有连接'
    elif physical and set(physical) <= recovery._TUN_DOWN:
        uplink = '未见连接'
    targets = {i: c['state'] for i, c in by_id.items() if c['kind'] == 'tun' and c.get('target') is True}
    up = [i for i, state in targets.items() if state == 'Up']
    if len(up) > 1:
        return None, '多个目标 Up', uplink
    # Missing ownership is not evidence that a candidate is a different VPN.
    # Do not join counter deltas across an ambiguous inventory.
    if any(c['kind'] == 'tun' and type(c.get('target')) is not bool
           and (not up or c['state'] not in recovery._TUN_DOWN) for c in cards):
        return None, watch.UNKNOWN, uplink
    if up:
        return up[0], 'Up', uplink
    if not targets:
        return None, '未见目标', uplink
    return None, '未连接' if set(targets.values()) <= recovery._TUN_DOWN else watch.UNKNOWN, uplink


def _sample(data):
    """Keep independent evidence even if one Windows inventory was unreadable."""
    index, link, physical = _links(data.get('cards'))
    routes = '无法归属'
    if index is not None:
        _, paths = recovery._paths(data.get('routes'))
        routes = watch.UNKNOWN
        if paths is not None:
            families = recovery._families(paths.get(index, set()))
            routes = '+'.join(f.replace('ipv', 'IPv') for f in sorted(families)) or '未见完整路由'
    core = '归属不明'
    if (recovery.single_client(data) and isinstance(data.get('sessionCores'), list)
            and 'ownedCores' in data and recovery._valid_apps(data.get('apps'))
            and not recovery._owner_error(data)):
        owned = data['ownedCores']
        core = f'本客户端 {len(owned)} 个' if owned else '未见本客户端内核'
    counters = _counters(index) if index is not None else None
    proxy = data.get('proxy')
    listener = watch.PROXY.get(proxy, watch.UNKNOWN) if isinstance(proxy, str) else watch.UNKNOWN
    label = (f'目标网卡 {link} | 内核 {core} | 路由 {routes} | 计数{"可读" if counters else "未知"}'
             f' | 物理网卡 {physical} | 系统代理 {listener}')
    return label, counters


class _Events(queue.Queue):
    def put(self, item):
        tag, value = item
        started = time.monotonic()
        if tag == 'fast' and value is not None:
            # Pair counters with the producer's reading, never with an old
            # adapter index after the console or another consumer has stalled.
            value = 'gap' if value.get('samplingGap') else _sample(value)
        super().put((started, tag, value))

    def _put(self, item):
        # Queue holds the lock only for publication, never for native I/O.
        # A sleep during the counter read invalidates the older inventory.
        started, tag, value = item
        when = time.monotonic()
        if tag == 'fast' and value is not None and when - started > GAP_SECONDS:
            value = 'gap'
        super()._put((when, tag, value))


def _local(events, stop):
    try:
        watch.start_worker(watch.FAST, 'fast', events, stop, SAMPLE_SECONDS)
    except Exception:
        events.put(('fast', None))


def _probe(events, stop, port, deadline):
    if stop.is_set():
        return
    if time.monotonic() >= deadline:
        events.put(('https', None))
        return
    try:
        guard._read_exit(port)  # One loopback CONNECT. Discard the returned IP.
        success = True
    except Exception:
        success = False
    events.put(('https', success))


class _Report:
    def __init__(self, start):
        self.start = self.last = self.changed = self.summary_at = start
        self.wall = datetime.now(TAIPEI)
        self.local = '等待本机读数'
        self.previous = self.failed_at = None
        self.flow = '未知'
        self.streak = self.samples = self.failures = self.checks = self.clues = 0

    def log(self, now, text):
        stamp = self.wall + timedelta(seconds=now-self.start)
        print(f'{stamp:%Y-%m-%d %H:%M:%S}  {text}', flush=True)

    def sample(self, now, value):
        if value == 'gap':
            label, counters = '本机采样缺口，网卡状态未知', None
        else:
            label, counters = value
            self.samples += 1
        if label != self.local:
            duration = f'（上一状态观测 {now-self.changed:.1f} 秒）' if self.local != '等待本机读数' else ''
            self.log(now, label + duration)
            self.local, self.changed = label, now
        self.traffic(now, counters)
        self.last = now

    def traffic(self, now, counters):
        old, self.previous = self.previous, counters
        self.flow = '未知' if not counters else '等待可比读数'
        if old and counters and now > self.last:
            identity, sent, received = counters
            if identity != old[0] or sent < old[1] or received < old[2]:
                self.log(now, '接口变化或计数重置，重新观察。')
            elif received > old[2]:
                self.flow = '有接收'
            elif sent > old[1]:
                self.flow = '有发送未见接收'
                if not self.streak:
                    self.since = self.last
                self.streak += 1
                if self.streak == 3:
                    self.clues += 1
                    self.log(now, f'连续 {now-self.since:.1f} 秒有发送未见接收，仅作停流线索。{self.local}')
                return
            else:
                self.flow = '空闲'
        if self.streak >= 3:
            self.log(now, f'单向计数观测 {self.last-self.since:.1f} 秒，本次{self.flow}。')
        self.streak = 0

    def probe(self, now, outcome):
        self.checks += 1
        if outcome is True:
            if self.failed_at is not None:
                self.log(now, f'HTTPS 探测成功，距首次失败 {now-self.failed_at:.1f} 秒。{self.local}')
            elif self.checks == 1:
                self.log(now, f'HTTPS 探测成功。{self.local}')
            self.failed_at = None
        else:
            if self.failed_at is None:
                self.failed_at = now
            self.failures += 1
            reason = '超时' if outcome is None else '失败'
            elapsed = f'，距首次失败 {now-self.failed_at:.1f} 秒' if now > self.failed_at else ''
            self.log(now, f'HTTPS 探测{reason}{elapsed}。{self.local}')

    def summary(self, now):
        line = f'本机 {self.samples} 次 | 最近收发 {self.flow} | 单向线索 {self.clues} 段'
        if self.streak >= 3:
            line += f'（至最近读数连续 {self.last-self.since:.1f} 秒）'
        if self.checks:
            line += f' | HTTPS 探测 {self.checks} 次，失败或超时 {self.failures} 次'
        if self.failed_at is not None:
            line += f' | 首次失败后 {now-self.failed_at:.1f} 秒，尚未观察到探测恢复'
        self.log(now, line)
        self.summary_at = now


def run(seconds, proxy_port=None):
    events, stop = _Events(), Event()
    worker = Thread(target=_local, args=(events, stop), daemon=True)
    start = next_probe = time.monotonic()
    until = start + seconds
    report = _Report(start)
    report.log(start, '台北时间 UTC+8，约每 4 秒只读采样。按 Ctrl+C 结束，不保存文件。')
    report.log(start, '连续 3 段有发送未见接收才提示，空闲不算失败。观测结果不能证明 TUN 实际断流时长。')
    if proxy_port is None:
        report.log(start, '本次未联网，仅观察本机状态。')
    else:
        report.log(start, f'已选择每 {guard.INTERVAL} 秒经指定本机 HTTP 代理访问 {guard.PROBE_HOST}，'
                          f'超过 {PROBE_TIMEOUT} 秒记为超时，上一请求未结束时不再发起新请求。'
                          '该站可见出口地址。结果只反映代理到测试站的路径，不能证明 TUN 可用。')
    busy, timeout_at = False, None
    status = 0
    worker.start()
    try:
        # Drain samples published before the deadline even if printing stalled.
        while True:
            current = time.monotonic()
            timeout = min(.25, max(0, until-current))
            if current >= until:
                stop.set()
            try:
                when, tag, data = events.get(timeout=timeout)
            except queue.Empty:
                # A stalled consumer knows only that this poll was empty.
                when, tag, data = current + timeout, None, None
            now = min(when, until)
            if now - report.last > GAP_SECONDS:
                report.sample(report.last + GAP_SECONDS, 'gap')
            if timeout_at is not None and now >= timeout_at:
                report.probe(timeout_at, None)
                timeout_at = None  # Reject late results. Do not stack blocked readers.
            if now >= until:
                break
            if tag == 'fast':
                if data is None:
                    report.log(now, '本机采样已中止，结束观察。')
                    status = 2
                    break
                report.sample(now, data)
            elif tag == 'https' and busy:
                if timeout_at is not None:
                    report.probe(now, data)
                busy, timeout_at = False, None
            if now-report.summary_at >= 60:
                report.summary(now)
            current = time.monotonic()
            if proxy_port is not None and report.samples and not busy and next_probe <= current < until:
                busy = True
                next_probe, timeout_at = current + guard.INTERVAL, current + PROBE_TIMEOUT
                Thread(target=_probe, args=(events, stop, proxy_port, min(until, timeout_at)), daemon=True).start()
    except KeyboardInterrupt:
        status = 130
    finally:
        stop.set()
        end = min(until, time.monotonic())
        report.summary(end)
        worker.join(timeout=3)
    return status or (0 if report.samples else 2)


def main(argv=None):
    tolerate_unencodable_output()
    parser = argparse.ArgumentParser(description='默认离线观察 Windows 目标网卡收发、内核和路由。', allow_abbrev=False)
    parser.add_argument('--minutes', default='120', help='观察分钟数，默认 120')
    parser.add_argument('--allow-https', action='store_true',
                        help=f'同意每 {guard.INTERVAL} 秒通过指定代理访问 {guard.PROBE_HOST}，对方可见出口地址')
    parser.add_argument('--proxy-port', help='仅限本机 127.0.0.1 的 HTTP 代理端口，与 --allow-https 同用')
    args = parser.parse_args(argv)
    if not re.fullmatch('[0-9]{1,9}', args.minutes) or int(args.minutes) == 0:
        parser.error('请用 1 到 9 位数字指定正整数分钟数。')
    if args.allow_https != (args.proxy_port is not None):
        parser.error('联网检测必须同时指定 --allow-https 和 --proxy-port。')
    port = None
    if args.allow_https:
        if not re.fullmatch('[0-9]{1,5}', args.proxy_port) or not 1 <= int(args.proxy_port) <= 65535:
            parser.error('请指定有效的本机 HTTP 代理端口。')
        port = int(args.proxy_port)
    if sys.platform != 'win32':
        print('请在 Windows 本机运行。')
        return 2
    return run(int(args.minutes)*60, port)


if __name__ == '__main__':
    raise SystemExit(main())

"""Optional background recovery for the whole computer. Off until the user turns it on.

One loop watches the tunnel, asks "can an ordinary program get out?" when something
looks wrong, and only then takes the smallest step that can help. It never opens a
direct way out, never touches firewall rules and never changes lines or routing.
See docs/NETWORK-RECOVERY.md for the states, the history and the commands.
"""
import json
import os
from pathlib import Path
import queue
import re
import sys
import tempfile
from threading import Event, Thread
import time

import net_probe
import tun_diagnostics as diag
import v2rayn_recovery as v2rayn

CAUSES = {
    'offline': '电脑没连上 Wi-Fi 或网线',
    'core': '代理内核停了',
    'tunnel': '虚拟网卡掉了',
    'route': '流量没有走虚拟网卡',
    'proxy': '系统代理指向的本机端口没有在工作',
    'dns': '域名解析不出来',
    'line': '线路或节点没有回应',
    'stuck': '虚拟网卡显示在线，但没有数据回来，分不清是线路还是代理内核',
}
GAP_ROW, DAMAGED = 'gap', 'damaged'  # Kept beside the outages in the same file, never counted as one.
LIMIT = 1 << 20  # Bytes. 200 entries with every step they can hold need less than a third of it.
ACTIONS = {
    'none': '只记录，没有操作',
    'flush': '清除了域名缓存',
    'reload': '请 v2rayN 重启了一次服务',
    'manual': '没能操作 v2rayN，需要你点一次「重启服务」',
    'rules': '没有重启。电脑里开着环境包的断网规则，可能是它拦住了代理，要由你来改',
}
RESULTS = {
    'ongoing': '还没恢复',
    'recovered': '操作后恢复',
    'self': '自己恢复，期间没有任何操作',
    'unclear': '恢复了，说不准是不是操作起的作用',
    'user': '虚拟网卡被关掉，或 v2rayN 退出了',
    'unknown': '待核实，中途睡眠、中断或读不到状态',
}
STATES = {
    'off': '没有开启', 'stopped': '已开启，但没有在运行', 'waiting': '等待第一次正常',
    'ok': '正常', 'checking': '发现异常，正在确认', 'down': '已断流', 'paused': '暂停判断',
    'unknown': '读不到状态，待核实',
    'multiple': '有其他代理或虚拟网卡在用，自动恢复暂停',
    'cards': 'Windows 的网卡列表有编号重复，分不清哪张是虚拟网卡，正在重新读取',
    'settings': '设置文件读不出来，不知道原来选了什么。请重新选一次',
}
MODES = ('watch', 'recover')  # Record only, or also act.

SAMPLE = 10          # Seconds between local readings.
GAP = 60             # Without a usable reading for longer, nothing is known: sleep, stall, no access.
CONFIRM = 20         # A fault must last this long, over at least three readings.
FLOWING = 20_000     # Bytes in one interval. Something works, so there is no hurry to act.
PROBE_EVERY = 60     # At most one connection test a minute,
HURRY = 60           # except for this long after a fault appears or a step was taken, if we may act.
SETTLE = 45          # After the network came back, the client gets this long to reconnect by itself.
CREDIT = 120         # Healthy this soon after a step counts as recovered by it.
COOLDOWN = 300       # After one attempt. Doubles up to an hour while attempts keep failing.
CALM = 1800          # Healthy for this long forgets earlier failed attempts.


class Recovery:
    """Decide from readings. Every effect is passed in, so a test can replay a month."""

    def __init__(self, mode, *, probe, guard, flush, reload, journal, gap=lambda start, seconds: None,
                 wall=time.time):
        self.mode, self.probe, self.guard, self.flush = mode, probe, guard, flush
        self.reload, self.journal, self.gap, self.wall = reload, journal, gap, wall
        self.state, self.cause = 'waiting', None
        self.valid = self.previous = self.bad_since = self.healthy_since = self.outage = None
        self.began = self.asked = None
        self.armed = self.flowing = self.offline = False
        self.families = frozenset()
        self.bad = self.tries = self.seen = self.rivals = self.unclear = 0
        self.probed = -PROBE_EVERY
        self.quiet_until = self.hurry_until = self.settled = self.next_try = 0

    def step(self, now, row, families=frozenset(), pid=None, own=False):
        if row.reason not in ('ready', 'client', 'multiple', 'uplink', 'core', 'tunnel', 'route', 'proxy'):
            self._again()  # "Three failures in a row" means without a missed reading between them.
            self.idle(now)
            self.unclear = self.unclear + 1 if row.reason == 'cards' else 0
            if self.unclear >= 3 and not self.outage:
                self.state, self.cause = 'cards', None
            return
        self.unclear = 0
        silence = 0 if self.valid is None else now - self.valid
        if silence < 0 or silence > GAP:
            # Readings from before a sleep prove nothing, and Wi-Fi needs a moment after waking.
            self.idle(now)
            self._moved(now)
            self.previous = self.healthy_since = None
            self.quiet_until = now + 15
            if silence > GAP:
                self.gap(int(self.wall() - silence), int(silence))
        elif silence >= 2 * SAMPLE:
            self._again()  # A slow reading arrives earlier than this. Here a whole one is missing.
        self.valid = now
        if row.reason not in ('client', 'multiple') and (row.reason == 'uplink') != self.offline:
            self.offline = not self.offline
            self._moved(now)  # Counted from here, whatever the first readings after it say.
        self._restarted(row)
        verdict = self._judge(now, row, families)
        if verdict == 'ok':
            self._healthy(now, families)
        elif verdict:
            self._fault(now, verdict, row, pid, own)

    def idle(self, now):
        """Nothing usable was read. After a minute the last state is no longer the current one."""
        if self.valid is not None and not 0 <= now - self.valid <= GAP:
            self._close(self.valid, 'unknown')  # Only the part that was really seen is counted.
            self.state, self.cause = 'unknown', None

    def lost(self):
        """A step of our own failed. Until the next good one nothing is known."""
        self._again()
        self.state, self.cause = 'unknown', None

    def _again(self):
        self.bad, self.bad_since = 0, None

    def _judge(self, now, row, families):
        """'ok', a cause, or None when this reading proves nothing either way."""
        self.rivals = self.rivals + 1 if row.reason == 'multiple' else 0
        if row.reason in ('client', 'multiple'):
            # The user closed v2rayN or runs another tunnel. Not ours to judge.
            self._again()
            if self.rivals == 1:
                return None  # Windows can show a tunnel twice while it is replaced. Read again first.
            self._close(now, 'user' if row.reason == 'client' else 'unknown')
            self.state, self.cause = 'multiple' if self.rivals else 'paused', None
            self.armed, self.seen = False, 0
            return None
        if row.reason != 'ready':
            self.flowing = False  # Said about a tunnel that is gone by now.
            return 'offline' if row.reason == 'uplink' else row.reason
        old, self.previous = self.previous, row
        if old is not None and old.key != row.key:
            self._moved(now)
        if 'ipv4' in self.families and 'ipv4' not in families:
            return 'route'  # IPv6 alone is not enough. Losing only IPv6 is not an outage.
        same = old is not None and old.key == row.key and row.sent >= old.sent and row.received >= old.received
        self.flowing = same and row.received - old.received >= FLOWING
        self.seen += 1
        self.armed = self.armed or self.seen >= 3  # The tunnel is up, so the user wants it to work.
        worried = bool(self.bad or self.outage)
        hurry = worried and self.mode == 'recover' and (now < self.hurry_until or self.probed < self.next_try <= now)
        if now < self.quiet_until or now - self.probed < PROBE_EVERY and not hurry:
            return 'ok' if self.flowing and not worried else None
        # Ask only when somebody is sending, right after the network changed, or to leave a state
        # that says nothing is known.
        unsure = self.state in ('unknown', 'cards', 'multiple')
        if not worried and not unsure and same and row.sent == old.sent:
            return None
        result, self.probed = self.probe(), now
        if result == 'ok':
            return 'ok'
        if (row.pending or 0) >= diag.PENDING_MIN:
            return 'line'
        return 'dns' if result == 'dns' else 'stuck'

    def _moved(self, now):
        """Another network, or the same one back. What failed before says nothing about now."""
        self._again()
        self.settled = now + SETTLE
        self.hurry_until = now + SETTLE + HURRY

    def _healthy(self, now, families):
        self._close(now, None)
        self._again()
        self.armed, self.state, self.cause = True, 'ok', None
        self.families = families or self.families
        if self.healthy_since is None:
            self.healthy_since = now
        elif now - self.healthy_since >= CALM:
            self.tries = self.next_try = 0

    def _fault(self, now, cause, row, pid, own):
        if not self.armed:
            self.state, self.cause = 'waiting', cause
            return
        self.healthy_since = None
        offline = cause == 'offline'
        self.bad += 1
        if self.bad_since is None:
            self.bad_since = now
            self.hurry_until = max(self.hurry_until, now + HURRY)
        lasted = now - self.bad_since
        sure = self.bad >= 3 and lasted >= CONFIRM
        if self.outage and self.outage['cause'] == 'offline' and not offline and sure:
            self._close(self.bad_since, None)  # The network did come back. This is something else.
        if not self.outage:
            if not sure:
                self.state, self.cause = 'checking', cause
                return
            self.began = self.bad_since
            self.outage = dict(start=int(self.wall() - lasted), cause=cause, action='none', seconds=0,
                               result='ongoing', steps=[])
        elif not offline and self.outage['cause'] != 'offline' and not self.outage['steps']:
            self.outage['cause'] = cause
        self.state, self.cause = 'down', cause if offline else self.outage['cause']
        self.outage['seconds'] = int(now - self.began)
        self.journal(self.outage)
        # A dead line is rarely fixed by a restart, and a restart would cut what still flows.
        patience = 180 if cause == 'line' or self.flowing else CONFIRM
        if (self.mode == 'recover' and not offline and sure and lasted >= patience
                and now >= max(self.next_try, self.settled)):
            self._act(now, cause, row, pid, own)
            if self.outage:
                self.journal(self.outage)

    def _act(self, now, cause, row, pid, own):
        self.hurry_until = now + HURRY
        if cause == 'dns':
            self._did(now, 'flush', self.flush())
            if self.probe() == 'ok':
                return  # The next reading confirms it.
        if cause in ('dns', 'stuck', 'line') and not row.pending and self.guard():
            # The core does not even try to connect, and our own old rules are on. They are only
            # suspected. A restart would lose the cached node address, so say what to look at.
            self.outage['action'] = 'rules'
            self.next_try = now + COOLDOWN
            return
        sent = self.reload(pid, own)
        if sent == 'toggle':
            self._close(now, 'user')
            self._again()
            self.armed, self.state, self.cause, self.seen = False, 'paused', None, 0
        elif sent in ('requested', 'hidden', 'owner', 'unsupported', 'unavailable'):
            # A sent click is not yet a restart. _restarted() looks for the proof.
            self._did(now, *(('reload', None) if sent == 'requested' else ('manual', False)))
            if sent == 'requested':
                self.asked = now, row.reason in ('core', 'tunnel'), row if row.reason == 'ready' else self.previous
            self.next_try = now + min(3600, COOLDOWN * 2 ** min(self.tries, 4))
            self.tries += 1

    def _did(self, now, action, done):
        """One more step: seconds since the start, what, and whether it was seen to happen."""
        self.outage['action'] = action
        self.outage['steps'] = [*self.outage['steps'], [int(now - self.began), action, done]][-50:]

    def _restarted(self, row):
        if not self.asked or not self.outage or self.valid - self.asked[0] > 60:
            self.asked = None  # Whatever happens later was not this click.
            return
        _, down, before = self.asked
        fresh = row.reason == 'ready' and before is not None and (row.key != before.key or row.sent < before.sent)
        if fresh or down != (row.reason in ('core', 'tunnel')):
            self.asked = None
            steps = [list(s) for s in self.outage['steps']]
            next(s for s in reversed(steps) if s[1] == 'reload')[2] = True
            self.outage['steps'] = steps

    def _close(self, now, result):
        """End the outage. Without a given result, healthy again: say honestly after what."""
        if self.outage:
            seconds, steps = int(now - self.began), self.outage['steps']
            if result is None:
                result = 'self'
                if steps:
                    at, action, _ = steps[-1]
                    result = 'recovered' if action in ('flush', 'reload') and seconds - at <= CREDIT else 'unclear'
            self.outage.update(seconds=seconds, result=result)
            self.journal(self.outage)
            self.outage = None


def _twins(data):
    """Adapters that shared one index, as fixed words and a short hash. Nothing that names them."""
    rows = data.get('twins') if isinstance(data, dict) else None
    return [[r.get('id'), r.get('kind'), r.get('state'), r.get('hidden') is True, r.get('ref')]
            for r in (rows if isinstance(rows, list) else [])[:8]
            if isinstance(r, dict) and type(r.get('id')) is int and r.get('kind') in ('physical', 'tun', 'other')
            and re.fullmatch('[A-Za-z ]{1,20}', str(r.get('state'))) and re.fullmatch('[0-9a-f]{8}', str(r.get('ref')))]


class Inbox(queue.Queue):
    """Read the counters on the producer, next to the inventory they belong to."""
    twins = ()

    def put(self, item):
        _, data = item
        self.twins = _twins(data)
        if data is None:  # The reader failed. That is a missed reading, not a quiet moment.
            return super().put((time.monotonic(), diag.Reading('gap'), frozenset(), None, False))
        data, own = own_tunnel(data)
        row = diag.capture(data)
        super().put((time.monotonic(), row, frozenset(v2rayn.routed_families(data)),
                     v2rayn.single_client(data), own))


def own_tunnel(data):
    """With the workbench tunnel up, its core runs beside v2rayN's. It is known, not a rival."""
    own = any(c.get('own') is True and c.get('state') == 'Up' for c in data.get('cards') or ())
    owned, cores, apps = (data.get(k) for k in ('ownedCores', 'sessionCores', 'apps'))
    if own and all(isinstance(x, list) for x in (owned, cores, apps)):
        other = {a.get('id') for a in apps if a.get('name') == 'sing-box'} & set(cores) - set(owned)
        if len(other) == 1:
            data = {**data, 'sessionCores': [i for i in cores if i not in other],
                    'apps': [a for a in apps if a.get('id') not in other]}
    return data, own


def _produce(inbox, stop):
    """The reader gives up after a few failures in a row. This service does not."""
    pause = 5
    while not stop.is_set():
        begin = time.monotonic()
        try:
            v2rayn.watch.start_worker(v2rayn.watch.FAST, 'fast', inbox, stop, SAMPLE)
        except Exception:
            inbox.put(('fast', None))
        pause = 5 if time.monotonic() - begin > 600 else min(300, pause * 2)
        stop.wait(pause)


def _rules_on():
    answer = v2rayn._powershell(v2rayn._GUARD).split()
    return answer[:1] == ['guard'] and answer[1:] != ['0', '0']


def _reload(pid, own):
    # The older two-hour window holds the same lock. Never press the button twice for one fault.
    with v2rayn.recovery_lock(pid) as free:
        return v2rayn.request_reload(pid, not own) if free else 'busy'


def home():
    import haven_service
    return haven_service._known(0x26) / 'Claude Haven Recovery'


class Files:
    """Settings, current state and history. Administrators write, everybody may read."""

    def __init__(self, folder):
        self.folder = folder
        self.waiting = []  # Entries that could not be stored yet.

    def read(self, name, default):
        try:
            data = json.loads((self.folder / name).read_bytes())
            return data if type(data) is type(default) else default
        except (OSError, ValueError):
            return default

    def write(self, name, data):
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(dir=self.folder, prefix='.', delete=False) as output:
                temporary = output.name
                output.write(json.dumps(data).encode('ascii'))
            os.replace(temporary, self.folder / name)
            return True
        except OSError:  # A reader can hold the old file for a moment, or the disk is full.
            if temporary:
                Path(temporary).unlink(missing_ok=True)
            return False

    def gap(self, start, seconds):
        self.journal(dict(start=start, cause=GAP_ROW, action='none', seconds=seconds, result='unknown', steps=[]))

    def note_twins(self, twins):
        """Keep the last twenty different cases, to find out one day why Windows does this."""
        rows = self.read('adapters.json', [])
        if not rows or rows[-1][1:] != [twins]:
            self.write('adapters.json', [*rows, [int(time.time()), twins]][-20:])

    def _load(self):
        """Every well-formed entry, oldest first, and how many were damaged. One damaged entry must
        not hide or stop the rest. Raises OSError if the file is there but cannot be read now."""
        try:
            data = json.loads((self.folder / 'history.json').read_bytes())
        except FileNotFoundError:
            return [], 0
        except ValueError:
            return [], 1
        if not isinstance(data, list):
            return [], 1
        good, bad = [], 0
        for r in data:
            if (isinstance(r, dict) and _one_of(r.get('cause'), (*CAUSES, GAP_ROW, DAMAGED))
                    and _one_of(r.get('action'), ACTIONS) and _one_of(r.get('result'), RESULTS)
                    and type(r.get('start')) is int and type(r.get('seconds')) is int):
                steps = r.get('steps', [])
                fine = isinstance(steps, list) and all(
                    isinstance(x, list) and len(x) == 3 and type(x[0]) is int and _one_of(x[1], ACTIONS)
                    and (x[2] is None or type(x[2]) is bool) for x in steps)
                bad += not fine
                good.append({**{k: r[k] for k in ('start', 'cause', 'action', 'seconds', 'result')},
                             'steps': steps if fine else []})
            else:
                bad += 1
        return good, bad

    def rows(self):
        try:
            return self._load()[0]
        except OSError:
            return []

    def journal(self, outage):
        """Store one entry, or the newer state of the same one."""
        self.waiting = [r for r in self.waiting if not _same(r, outage)] + [dict(outage)]
        self.flush()

    def flush(self):
        """Entries wait here while the file cannot be read or written, so none of them is lost."""
        if not self.waiting:
            return
        try:
            rows, bad = self._load()
        except OSError:
            return  # Writing now would throw away everything that is in it.
        if bad:  # Leave a mark that something is missing. seconds holds how many.
            rows.append(dict(start=int(time.time()), cause=DAMAGED, action='none', seconds=bad, result='unknown',
                             steps=[]))
        for new in self.waiting:
            place = next((i for i, r in enumerate(rows) if _same(r, new)), len(rows))
            rows[place:place + 1] = [new]
        rows = rows[-200:]
        while len(json.dumps(rows)) > LIMIT:
            rows = rows[len(rows) // 10 + 1:]
        if self.write('history.json', rows):
            self.waiting = []


def _one_of(value, names):
    return isinstance(value, str) and value in names


def _same(a, b):
    """Two states of one entry. The cause of an outage may still change, its start does not."""
    kinds = [r['cause'] if r['cause'] in APART else None for r in (a, b)]
    return a['start'] == b['start'] and kinds[0] == kinds[1] != GAP_ROW


APART = (GAP_ROW, DAMAGED)


_UNREADABLE = ('自动恢复没有启动，因为它的设置文件损坏或者读不出来。\n\n没有改动网络。'
               '请在 Claude Haven 里重新选一次，或者点关闭。')


def _mode(files):
    """The mode on record, 'off', or None when the settings are damaged or cannot be read."""
    try:
        mode = json.loads((files.folder / 'settings.json').read_bytes()).get('mode', 'off')
    except FileNotFoundError:
        return 'off'
    except (OSError, ValueError, AttributeError):
        return None
    return mode if _one_of(mode, (*MODES, 'off')) else None


def _readable(files, stopping, read):
    """The settings at start. A file that stays unreadable is said out loud, once, and left alone."""
    for _ in range(5):  # Another program can hold the file for a moment.
        chosen = read(files)
        if chosen is not None or stopping():
            return chosen
        time.sleep(1)

    def box():
        from machine_runtime import _box
        _box(_UNREADABLE, 0x30)
    told = Thread(target=box, daemon=True)
    told.start()
    while told.is_alive() and not stopping():
        told.join(1)
    return None


def run(files, stop):
    def stopping():
        return stop.is_set() or (files.folder / 'stop').exists()

    mode = _readable(files, stopping, _mode)
    if mode not in MODES:
        return 1
    for row in files.rows():
        if row['result'] == 'ongoing':  # Interrupted by a restart.
            files.journal({**row, 'result': 'unknown'})
    _expire(files.folder / 'stop')
    recovery = Recovery(mode, probe=net_probe.probe, guard=_rules_on, journal=files.journal, gap=files.gap,
                        flush=lambda: not stopping() and v2rayn._powershell(v2rayn._FLUSH) == 'cleared',
                        reload=lambda pid, own: 'stopped' if stopping() else _reload(pid, own))
    inbox = Inbox()
    Thread(target=_produce, args=(inbox, stop), daemon=True).start()
    done, written, shown = 0, 0, None
    while not stopping():
        try:
            item = inbox.get(timeout=5)
        except queue.Empty:
            item = None
        if stopping():
            break  # A reading that arrives together with the stop must not start anything.
        twins = getattr(inbox, 'twins', None)
        if twins:
            files.note_twins(twins)
        # Readings taken while a step was still working describe the time before it.
        if item and item[0] > done:
            known = recovery.valid
            try:
                recovery.step(*item)
            except Exception:  # One failed step must not end the watch, and must not look healthy either.
                recovery.lost()
                recovery.valid = known
            done = time.monotonic()
            if recovery.valid == item[0]:
                recovery.valid = done  # A step of our own that took long is not a silence.
        now = time.monotonic()
        recovery.idle(now)
        files.flush()
        current = recovery.state, recovery.cause
        if current != shown or now - written >= 20:
            # time: this program is alive. seen: the last time it really learned something.
            seen = None if recovery.valid is None else int(time.time() - (now - recovery.valid))
            if files.write('state.json', dict(state=current[0], cause=current[1], time=int(time.time()), seen=seen)):
                shown, written = current, now
    stop.set()
    return 0


def status(files=None):
    """For the window: what is switched on and what is going on. Needs no special rights."""
    files = files or Files(home())
    mode = _mode(files)
    if mode not in MODES:  # Damaged settings are not the same as switched off.
        return dict(mode=mode, state=mode or 'settings', cause=None, seen=None)
    now = files.read('state.json', {})
    fresh = type(now.get('time')) is int and -5 <= time.time() - now['time'] < 90
    state, cause = now.get('state'), now.get('cause')
    seen = now.get('seen') if type(now.get('seen')) is int else None
    if not fresh or not _one_of(state, STATES):
        return dict(mode=mode, state='stopped', cause=None, seen=seen)
    return dict(mode=mode, state=state, cause=cause if _one_of(cause, CAUSES) else None, seen=seen)


def history(files=None):
    """Outages, newest first: start (Unix time), cause, action (the last one), seconds, result and
    steps, each [seconds after the start, action, True if it was seen to happen, None if unproven]."""
    return [r for r in reversed((files or Files(home())).rows()) if r['cause'] not in (GAP_ROW, DAMAGED)]


def gaps(files=None):
    """Times without readings, newest first. Not known to be healthy, and not counted as outages."""
    return [dict(start=r['start'], seconds=r['seconds'])
            for r in reversed((files or Files(home())).rows()) if r['cause'] == GAP_ROW]


def damaged(files=None):
    """How many entries could not be read and are missing from the lists above."""
    try:
        rows, bad = (files or Files(home()))._load()
    except OSError:
        return 1
    return bad + sum(r['seconds'] for r in rows if r['cause'] == DAMAGED)


TASK = 'ClaudeHavenRecovery'
RUN = '--recovery-run'
COMMANDS = {'--recovery-on': 'recover', '--recovery-watch': 'watch', '--recovery-off': None, RUN: RUN}
_ASK = {
    'recover': '开启自动恢复？\n\n以后登录电脑就在后台看着网络。确认断流后，先清域名缓存，'
               '还不行就点 v2rayN 自己的「重启服务」，每次至少隔 5 分钟。重启会让网络断几秒。\n\n'
               '它不换节点，不改分流，不关断网保护，也不会让流量直连。'
               '有程序在联网时，最多每分钟访问一次 example.com 确认网络是通的。'
               '刚出现异常或刚处理过的一分钟里，每 10 秒访问一次。',
    'watch': '开启断流记录？\n\n以后登录电脑就在后台看着网络，只记下断流的时间和原因，不做任何操作。'
             '有程序在联网时，最多每分钟访问一次 example.com 确认网络是通的。',
}


def _task(exe, action):
    import machine_runtime
    record = dict(owner=machine_runtime.windows_haven.current_sid(), nonce=machine_runtime.identity(exe))
    return machine_runtime.task(exe, record, action, TASK, RUN)


def enable(exe, mode):
    """Switch on, or change the mode of, the login task. The caller has already asked the user."""
    if mode not in MODES:
        raise ValueError
    files = Files(home())
    old = files.read('settings.json', {})
    files.folder.mkdir(exist_ok=True)
    try:
        _stop(exe)
        _start(exe, files, {'mode': mode})
    except BaseException:
        _undo(exe, files, old)
        raise


def _tried(step, *args):
    try:
        return step(*args) is not False
    except Exception:
        return False


def _undo(exe, files, old):
    """After a failed change: back to what worked.

    Every step stands alone, so one that fails again does not keep the next ones from running. The
    old choice goes on record first: whatever still starts reads it there, and status() is honest
    about the rest.
    """
    kept = _tried(files.write, 'settings.json', old)
    _tried(_stop, exe) or _tried(_ended, exe)
    if old.get('mode') not in MODES:
        _tried(disable, exe, True)
    else:
        kept or _tried(files.write, 'settings.json', old)
        _tried(_start, exe, files, old) or _tried(_task, exe, 'run')  # The task may still be there.


def _start(exe, files, chosen):
    _task(exe, 'absent')
    if not files.write('settings.json', chosen):
        raise OSError
    _task(exe, 'register')
    _task(exe, 'run')


def _ended(exe):
    """The task could not be removed. Once its program is gone, the mark must not stop the next one."""
    for _ in range(20):
        if _task(exe, 'active') != b'yes':
            (home() / 'stop').unlink(missing_ok=True)
            return
        time.sleep(1)
    raise TimeoutError


def _expire(mark):
    """A mark that a failed change left behind is no order for a program that starts much later."""
    try:
        if time.time() - mark.stat().st_mtime > 60:
            mark.unlink()
    except OSError:
        pass


def _stop(exe):
    """End and remove the task. The settings and the history stay."""
    from config_snapshot import check_ancestors
    folder = home()
    check_ancestors(folder)
    (folder / 'stop').write_bytes(b'stop')
    _task(exe, 'remove')
    for left in (folder / 'state.json', folder / 'stop', *folder.glob('.*')):
        left.unlink(missing_ok=True)


def disable(exe, keep_history=False):
    """Stop the task and remove everything it owns."""
    folder = home()
    if not os.path.lexists(folder):
        return
    _stop(exe)
    for name in ('settings.json', *(() if keep_history else ('history.json', 'adapters.json'))):
        (folder / name).unlink(missing_ok=True)
    if not any(folder.iterdir()):
        folder.rmdir()


def main(command):
    if sys.platform != 'win32' or command not in COMMANDS:
        return 1
    import machine_runtime
    import workbench_deploy
    exe = workbench_deploy.runtime_paths()[1]
    if command == RUN:
        return run(Files(home()), Event())
    mode = COMMANDS[command]
    if mode and machine_runtime._box(_ASK[mode], 0x124) != 6:  # Yes or No, No is the default.
        return 2
    try:
        enable(exe, mode) if mode else disable(exe)
    except Exception:
        now = status()
        machine_runtime._box('没有完成，网络设置没有变动。' + (
            '自动恢复现在没有开启。' if now['mode'] == 'off' else
            '设置文件读不出来，自动恢复没有在运行。' if now['mode'] is None else
            '原来的设置还在，但后台没有在运行。' if now['state'] == 'stopped' else '原来的设置还在继续运行。')
            + '请重试一次。', 0x30)
        return 1
    return 0

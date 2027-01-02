"""Phase 2. Measure one workload per fresh process, entirely on loopback or in memory."""

import argparse
import asyncio
from collections import Counter
from contextlib import AsyncExitStack, suppress
import hashlib
import json
import math
from pathlib import Path
import platform
import struct
import sys
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

import haven_guard as guard
import v2rayn_recovery as recovery
import v2rayn_watch as watch


CORE = ("haven_guard.py", "v2rayn_recovery.py", "v2rayn_watch.py", "network_monitor.py", "taipei_time.py")
REQUEST = b"CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"
TIMEOUT = 3


def peak_rss():
    """Peak working set of the process, in bytes. No external monitor required."""
    if sys.platform == "win32":
        import ctypes as c
        from ctypes import wintypes as w

        class Counters(c.Structure):
            _fields_ = [("cb", w.DWORD), ("faults", w.DWORD), ("peak", c.c_size_t),
                        ("remaining", c.c_size_t * 7)]
        data = Counters()
        data.cb = c.sizeof(data)
        get = c.WinDLL("psapi").GetProcessMemoryInfo
        get.argtypes = [w.HANDLE, c.POINTER(Counters), w.DWORD]
        get.restype = w.BOOL
        if not get(w.HANDLE(-1), c.byref(data), data.cb):
            raise OSError("cannot measure process working set")
        return data.peak
    import resource
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024)


def percentile99(histogram):
    """Nearest rank. Round every measured RTT up to the next microsecond."""
    rank = (99 * sum(histogram.values()) + 99) // 100
    for micros, count in sorted(histogram.items()):
        rank -= count
        if rank <= 0:
            return micros
    return None


def summarize(histogram, elapsed):
    count = sum(histogram.values())
    return {"seconds": round(elapsed, 6), "completed": count,
            "per_second": round(count / elapsed, 2), "p99_us": percentile99(histogram),
            "max_us": max(histogram, default=None), "peak_rss_bytes": peak_rss()}


def effective_lines(source):
    """Physical lines with Python tokens, excluding comments and real docstrings."""
    import ast
    from io import StringIO
    import tokenize
    tree = ast.parse(source)
    docs = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if ast.get_docstring(node, clean=False) is not None:
                expr = node.body[0].value
                docs.add((expr.lineno, expr.col_offset))
    used = set()
    for token in tokenize.generate_tokens(StringIO(source).readline):
        if token.type in (tokenize.COMMENT, tokenize.ENDMARKER, tokenize.INDENT,
                          tokenize.DEDENT, tokenize.NL, tokenize.NEWLINE):
            continue
        if token.type == tokenize.STRING and token.start in docs:
            continue
        used.update(range(token.start[0], token.end[0] + 1))
    return len(used)


def sample_workload(mode, count):
    """Keep independent collector/decision consumers separate. Neither starts PowerShell."""
    row = {"apps": [{"name": "v2rayn", "id": 81}, {"name": "sing-box", "id": 82}],
           "sessionApps": [81], "sessionCores": [82], "ownedCores": [82],
           "cards": [{"id": 1, "state": "Up", "kind": "physical"},
                     {"id": 7, "state": "Up", "kind": "tun", "target": True}],
           "routes": [{"id": 1, "route": "v4"}, {"id": 7, "route": "lo4"}, {"id": 7, "route": "hi4"}],
           "proxy": "listening"}
    fixtures = [(row, "ready")] * 13 + [(dict(row, ownedCores=None), "ownerUnknown"),
               (dict(row, routes=row["routes"][:1]), "route"), (dict(row, cards=None), "unknown")]
    raw = [(json.dumps(data, separators=(",", ":")).encode("ascii"), state) for data, state in fixtures]
    values = Counter()
    timings = Counter()
    policy = recovery.RecoveryPolicy(81)
    redactor = watch.Redactor()
    started = time.perf_counter()
    for i in range(count):
        buf, state = raw[i % len(raw)]
        before = time.perf_counter_ns()
        data = json.loads(buf)
        if mode == "policy":
            action = policy.observe(i * 4, data)
            value = policy.state(data)
            if value != state or action != "wait":
                raise AssertionError("incorrect recovery state")
        else:
            value = redactor.format("fast", data)
            if not value or "系统代理" not in value:
                raise AssertionError("missing redacted status")
        timings[(time.perf_counter_ns() - before + 999) // 1000] += 1
        values[value] += 1
    result = summarize(timings, time.perf_counter() - started)
    result.update(distinct_outputs=len(values), ok=sum(values.values()) == count and len(values) == 4)
    return result


async def close(writer):
    writer.close()
    with suppress(OSError, asyncio.TimeoutError):
        await asyncio.wait_for(writer.wait_closed(), TIMEOUT)


async def exchange(reader, writer, frame):
    writer.write(frame)
    await writer.drain()
    if await reader.readexactly(len(frame)) != frame:
        raise ValueError("payload mismatch")


async def loopback(seconds, connections, size, interval):
    """Verify every frame over real persistent sockets. No fallback or reconnection."""
    times = Counter()
    errors = Counter()
    checks = accepted = missed = 0
    peers = set()
    counts = [0] * connections
    payload = bytes(range(256)) * math.ceil(size / 256)
    tail = payload[:size - 16]
    fixture = "8.8.8.8"  # Synthetic returned value only, never a socket destination.

    async def exit_check(port):
        nonlocal checks
        if port != upstream_port:
            raise AssertionError("unexpected proxy port")
        checks += 1
        return fixture

    async def echo(reader, writer):
        nonlocal accepted
        task = asyncio.current_task()
        peers.add(task)
        try:
            if await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), TIMEOUT) != REQUEST:
                raise ValueError("unexpected upstream request")
            accepted += 1
            writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
            await writer.drain()
            while part := await reader.read(65536):
                writer.write(part)
                await writer.drain()
        except Exception as exc:
            errors["upstream_" + type(exc).__name__] += 1
        finally:
            await close(writer)
            peers.discard(task)

    async def drive(index, reader, writer):
        nonlocal missed
        slot = 0
        try:
            while True:
                due = started + slot * interval
                if due >= deadline or (not interval and time.perf_counter() >= deadline):
                    return
                if interval:
                    delay = due - time.perf_counter()
                    if delay > 0:
                        await asyncio.sleep(delay)
                    # A scheduling pause must not be concealed by a burst of catch-up frames.
                    if time.perf_counter() >= due + interval:
                        skipped = min(math.ceil(seconds / interval) - slot,
                                      int((time.perf_counter() - due) / interval))
                        missed += skipped
                        slot += skipped
                        continue
                frame = struct.pack("!QQ", index, slot) + tail
                before = time.perf_counter_ns()
                await asyncio.wait_for(exchange(reader, writer, frame), TIMEOUT)
                times[(time.perf_counter_ns() - before + 999) // 1000] += 1
                counts[index] += 1
                slot += 1
        except Exception as exc:
            errors["client_" + type(exc).__name__] += 1

    async with AsyncExitStack() as stack:
        server = await asyncio.start_server(echo, guard.LOOPBACK, 0)
        await stack.enter_async_context(server)
        upstream_port = server.sockets[0].getsockname()[1]
        stack.enter_context(patch.object(guard.taipei_time, "check", new=lambda: {"matched": True}))
        stack.enter_context(patch.object(guard, "probe_exit", new=exit_check))
        options = dict(proxy_port=upstream_port, expected_ip=fixture, listen_port=0)
        service = await stack.enter_async_context(guard.Guard(**options))
        clients = []
        for _ in range(connections):
            reader, writer = await asyncio.wait_for(asyncio.open_connection(guard.LOOPBACK, service.port), TIMEOUT)
            stack.push_async_callback(close, writer)
            writer.write(REQUEST)
            await writer.drain()
            header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), TIMEOUT)
            if not header.startswith(b"HTTP/1.1 200 "):
                raise RuntimeError("guard refused handshake")
            clients.append((reader, writer))

        started = time.perf_counter()
        deadline = started + seconds
        await asyncio.gather(*(drive(i, *pair) for i, pair in enumerate(clients)))
        if interval and not errors:
            await asyncio.sleep(max(0, deadline - time.perf_counter()))
        elapsed = time.perf_counter() - started
        if any(reader.at_eof() for reader, _ in clients):
            errors["unexpected_eof"] += 1
        if not service._allowed() or any(task.done() for task in service._background):
            errors["monitor_stopped"] += 1
        if accepted != connections or not all(counts):
            errors["connection_count"] += 1

    if peers:
        await asyncio.wait_for(asyncio.gather(*peers), TIMEOUT)
    if service._sessions:
        errors["session_not_closed"] += 1
    if interval and sum(counts) + missed != connections * math.ceil(seconds / interval):
        errors["missing_frames"] += 1
    result = summarize(times, elapsed)
    result.update(connections=connections, accepted=accepted, frame_bytes=size,
                  interval_ms=int(interval * 1000), missed_slots=missed, synthetic_checks=checks,
                  min_frames_per_client=min(counts), errors=dict(errors),
                  payload_mib_s=round(result["completed"] * size / (2**20 * elapsed), 4),
                  ok=not errors and not missed)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=["stream", "soak", "policy", "record", "lines"])
    parser.add_argument("--samples", type=int, default=100000)
    parser.add_argument("--seconds", type=int, default=15)
    parser.add_argument("--connections", type=int, default=16)
    parser.add_argument("--bytes", type=int, default=8192)
    args = parser.parse_args(argv)
    if not (1 <= args.seconds <= 86400 and 1 <= args.connections <= guard.MAX_TUNNELS and 16 <= args.bytes <= 65536):
        parser.error("seconds 1..86400, connections 1..128, bytes 16..65536")
    if not 16 <= args.samples <= 10000000:
        parser.error("samples 16..10000000")
    if args.mode == "lines":
        data = {"ok": True, "lines": {name: effective_lines((ROOT/name).read_text(encoding="utf-8"))
                                      for name in CORE}}
    elif args.mode in ("policy", "record"):
        data = sample_workload(args.mode, args.samples)
    else:
        data = asyncio.run(loopback(args.seconds, args.connections, args.bytes, 0 if args.mode == "stream" else 0.25))
        data["wall_target_s"] = args.seconds
    data.update(mode=args.mode, system=platform.system(),
                python=platform.python_version(), real_tun=False,
                sha256={name: hashlib.sha256((ROOT/name).read_bytes()).hexdigest() for name in CORE},
                benchmark_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    print(json.dumps(data, sort_keys=True, allow_nan=False))
    return 0 if data["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

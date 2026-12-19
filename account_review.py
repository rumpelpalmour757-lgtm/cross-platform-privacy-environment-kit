"""Independent, user-confirmed TCP checks for two local OS accounts.

The operator runs each phase in each account. A short-lived local receipt plus
a separate random code let the same user retry exactly the baseline targets
after a reboot without a new DNS lookup during the restricted phase.
"""

import argparse
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import stat
import sys
import time

import config_snapshot as storage
import live_network as live


TTL = 24 * 60 * 60
PHASES = {"before": "启用前", "during": "限制期间", "recheck": "限制期间复测", "after": "撤回后"}
ROLES = {"main": "主账户", "work": "工作账户"}


def _identity():
    # Bind to the caller's token, never USERNAME, a supplied name or an elevated helper.
    if sys.platform == "win32":
        import ctypes
        if ctypes.WinDLL("shell32.dll").IsUserAnAdmin():
            raise ValueError
        return storage._windows_current_user_sid()
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise ValueError
    return str(os.getuid())


def _receipt_path(key):
    home = storage.local_path(Path.home())
    storage.check_ancestors(home)
    if os.name == "posix" and home.stat().st_uid != os.getuid():
        raise ValueError
    if sys.platform == "win32" and not storage._windows_volume_supports_acls(home.drive + "\\"):
        raise ValueError
    tag = hashlib.sha256(key).hexdigest()[:20]
    return home / f".cppek-review-{tag}.json"


def _sign(payload, role, owner, key):
    # The separate key is shown once and never saved beside the receipt.
    message = json.dumps(["review.v1", live.HOST, role, owner, payload],
                         sort_keys=True, separators=(",", ":")).encode("ascii")
    return hmac.digest(key, message, "sha256").hex()


def _check_targets(targets):
    if not isinstance(targets, dict) or not targets or not set(targets) <= set(live.FAMILIES):
        raise ValueError
    for name, value in targets.items():
        ip = live._public_ip(value)
        if ip is None or str(ip) != value or f"ipv{ip.version}" != name:
            raise ValueError


def _save(path, key, role, owner, targets):
    _check_targets(targets)
    data = {"created": int(time.time()), "targets": targets}
    blob = json.dumps({"data": data, "mac": _sign(data, role, owner, key)}).encode("ascii")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
        storage.restrict_private_permissions(path)
        stream.write(blob)
        stream.flush()
        os.fsync(stream.fileno())


def _load(path, key, role, owner):
    info = storage.checked_stat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_size > 1024:
        raise ValueError
    if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
             | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(info, opened) or opened.st_nlink != 1:
            raise ValueError
        blob = stream.read(1025)
    if len(blob) > 1024:
        raise ValueError
    record = json.loads(blob.decode("ascii"))
    if not isinstance(record, dict) or set(record) != {"data", "mac"}:
        raise ValueError
    data = record["data"]
    if not isinstance(data, dict) or set(data) != {"created", "targets"}:
        raise ValueError
    if not isinstance(record["mac"], str) or not hmac.compare_digest(
            record["mac"].encode("utf-8"), _sign(data, role, owner, key).encode("ascii")):
        raise ValueError
    if type(data["created"]) is not int or not 0 <= time.time() - data["created"] < TTL:
        raise ValueError
    _check_targets(data["targets"])
    return data["targets"]


def _verdict(rows, restricted):
    expected = "denied" if restricted else "tls"
    if len(rows) != (2 if restricted else 1) or not all(live._valid(row) for row in rows):
        return 2
    # A TLS error can follow successful TCP setup. It must stop the trial,
    # but the shared probe can also report an error in its own TLS context.
    alerts = ("tls", "unverified") if restricted else ("denied",)
    if any(v in alerts for row in rows for v in row.values()):
        return 1
    return 0 if all(all(v == expected for v in row.values()) for row in rows) else 2


def _run(role, stage):
    owner = _identity()
    if not owner or not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ValueError
    before = stage == "before"
    restricted = role == "work" and stage in ("during", "recheck")
    if before:
        key = secrets.token_bytes(12)
    else:
        entered = getpass.getpass("请输入本账户本轮启用前的 24 位复测码（不回显）› ").strip()
        key = bytes.fromhex(entered)
        if len(key) != 12:
            raise ValueError
    path = _receipt_path(key)
    if not before:
        targets = _load(path, key, role, owner)
    print(ROLES[role], PHASES[stage], "预期两轮明确拒绝" if restricted else "预期正常联网",
          file=sys.stderr)
    print("两个账户须由本人分别在本机普通终端运行。请勿远程演练。", file=sys.stderr)
    if before:
        print("将通过系统 DNS 查询 example.com，并在主目录创建本轮私有记录，"
              "仅含已验证的目标公网地址、时间和校验值。", file=sys.stderr)
    else:
        print("仅复测原记录的目标，不重新查询测试域名。", file=sys.stderr)
    print("向 example.com 发起 TLS/443 连接。站点可能看到来源地址，即使预期断网也有此风险。"
          "同意请输入 1，其余取消。", file=sys.stderr, flush=True)
    if input().strip() != "1":
        print("已取消，未发起测试。")
        return 2
    # Recheck age and binding after a potentially long interactive pause.
    targets = live._resolve() if before else _load(path, key, role, _identity())
    rows = [live._sample(targets, alert_on_tls_error=restricted) for _ in range(2 if restricted else 1)]
    if not before and _load(path, key, role, _identity()) != targets:
        raise ValueError
    for i, row in enumerate(rows, 1):
        for _, label in live.stage_labels({"schema": 1, "baseline": row}):
            print(f"{ROLES[role]} · {PHASES[stage]} · 第 {i} 轮   {label}")
    code = _verdict(rows, restricted)
    if before:
        available = {f: targets[f] for f in live.FAMILIES if rows[0][f] == "tls"}
        if not available:
            print("没有可用的 TLS 基线，未生成复测码。请先核实原有网络。")
            return 2
        _save(path, key, role, owner, available)
        print("请单独记下本账户复测码，24 小时内有效。不要转发或放入脚本。", file=sys.stderr)
        print(key.hex(), file=sys.stderr)
        print("结束后可在主目录删除本轮记录", path.name, file=sys.stderr)
    if code == 0:
        print("仅本阶段双栈目标符合预期。请与另一账户的独立结果对照。")
    elif code == 1 and restricted and not any("tls" in row.values() for row in rows):
        print("工作账户 TLS 未验证，可能已经建立 TCP 连接。请暂停使用并核实。")
    elif code == 1:
        print("工作账户仍能完成测试连接，暂停使用并检查限制。" if restricted
              else "本机明确拒绝了应当可用的连接，请核实权限和网络状态。")
    else:
        print("待核实。超时、缺少双栈证据或无法完成 TLS 均不能证明阻断或恢复成功。")
    # An address family absent at baseline is missing evidence, not a regression.
    if role == "main" and not before and any(rows[0].get(f) != "tls" for f in targets):
        print("主账户对照异常，请暂停测试。若仍有限制，先用原管理工具撤回，再复查日常应用与 VPN。")
    print("只测本进程当前新建的连接。未验证其他应用、已有连接、实际出口或重启、换网过程。")
    return code


def main(argv=None):
    parser = argparse.ArgumentParser(description="主账户和工作账户分别复测，不修改系统网络。")
    parser.add_argument("--role", choices=ROLES, required=True, help="main 日常主账户，work 独立工作账户")
    parser.add_argument("--stage", choices=PHASES, required=True,
                        help="before 启用前，during 限制期间，recheck 重启、唤醒或切网后仍有限制，after 撤回后")
    args = parser.parse_args(argv)
    try:
        return _run(args.role, args.stage)
    except (EOFError, KeyboardInterrupt):
        print("已中止，未得到完整证据。")
    except (storage.SnapshotError, OSError, ValueError, RuntimeError):
        print("待核实。请使用同一普通账户的本机交互终端，核对角色、复测码、私有记录和有效期。")
    if args.stage != "before":
        print("如主账户受影响，请先用原管理工具撤回并复查。")
    return 2


if __name__ == "__main__":
    storage.tolerate_unencodable_output()
    raise SystemExit(main())

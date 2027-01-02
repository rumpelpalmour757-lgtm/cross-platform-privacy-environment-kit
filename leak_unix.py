"""Leak protection for Mac and Linux, with the filters the system already has: PF and nftables.

The same three levels as on Windows, see leak_guard. Everything that runs with administrator
rights is the short shell script below. It is stored where only root can write, and it uses
nothing but programs of the system. No Python and no part of this kit stays running as root.

What differs from Windows: these systems cannot tell programs apart in a filter, only the accounts
they run under. Proxy clients run their core as root or as an account of its own while the tunnel
is on. That account may use the cable or Wi-Fi, nobody else may. If the core runs under the user's
own account, protection is refused, because every other program would get out the same way.
No routing, DNS setting or configuration of the system or the proxy is changed.
"""
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time

MAC = sys.platform == 'darwin'
FOLDER = Path('/Library/Application Support/Claude Haven Protection' if MAC else '/var/lib/claude-haven-protection')
LEVELS = ('normal', 'strict', 'gate')
STATES = ('off', 'normal', 'strict', 'closed', 'open')
FRESH = 60  # Seconds. The script writes its state every five, later only while it tests a page.

HOLDS = {
    'proxy': '代理现在没有接管网络，保护先不打开，连上后自动打开',
    'account': '代理内核用你自己的账户在运行，系统分不清它和别的程序，没有打开保护。请在代理软件里用服务模式打开虚拟网卡',
    'cage': 'Cage 正在运行，保护先不打开，退出 Cage 后自动打开',
    'broken': '打开以后普通网页打不开，已经撤回，现在没有保护。常见原因是系统的 DNS 还指向路由器，'
              '请在代理软件里打开 DNS 接管，再重新选一次',
    'refused': '系统没有接受保护的规则，现在没有保护，后台会继续重试',
    'stopped': '后台没有在运行，读不到现在有没有保护',
    'settings': '设置读不出来，不知道原来选了哪种保护。请重新选一次',
}

# Every path that is ever deleted is written out in full, so an empty variable can delete nothing.
SCRIPT = r"""#!/bin/sh
# Claude Haven leak protection. Runs as root, so it only calls programs of the system.
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
LC_ALL=C; export LC_ALL
umask 022

PAGE=https://www.iana.org/
CORES=' sing-box sing_box singbox xray v2ray mihomo verge-mihomo clash clash-meta hysteria hysteria2 tuic-client naive juicity-client '
LAN4='10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255'
LAN6='fe80::/10, fc00::/7, ff00::/8'
if [ "$(uname)" = Darwin ]; then
    MAC=1 PEOPLE=500 DIR='/Library/Application Support/Claude Haven Protection'
    JOB=org.claudehaven.protection PLIST=/Library/LaunchDaemons/org.claudehaven.protection.plist
    ANCHOR=com.apple/zz.ClaudeHaven  # The stock rules look at com.apple/*. No system file is edited.
else
    MAC='' PEOPLE=1000 DIR=/var/lib/claude-haven-protection
    UNIT=claude-haven-protection UNITS=/etc/systemd/system
    TABLE='inet claude_haven_protection'
fi

# Account and name of everything that really runs. One that has ended can stay listed for a while (Z).
programs() { ps -axo stat=,uid=,comm= | awk '$1 !~ /^Z/ { uid = $2; $1 = $2 = ""; sub(/^ +/, ""); sub(/.*\//, ""); print uid, $0 }'; }

# The accounts the proxy cores run under, leaving out accounts of people.
core_accounts() {
    programs | awk -v names="$CORES" -v people="$PEOPLE" '
        NF == 2 && index(names, " " $2 " ") && $1 >= 0 && $1 < people { print $1 }' | sort -nu | tr '\n' ' ' | sed 's/ $//'
}
core_running() { programs | awk -v names="$CORES" 'NF == 2 && index(names, " " $2 " ") { found = 1 } END { exit !found }'; }
cage_running() { programs | grep -Eiq '^[0-9]+ (claude[ _-]?cage|cage$|haven[ _-]?cage)'; }

# The adapter an ordinary program would use. Only the routing table is asked, nothing is sent.
way() {
    if [ "$MAC" ]; then
        case $1 in *:*) route -n get -inet6 "$1" ;; *) route -n get "$1" ;; esac 2>/dev/null | awk '$1 == "interface:" { print $2 }'
    else
        ip route get "$1" uid 65534 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }'
    fi
}
is_tunnel() {
    if [ "$MAC" ]; then case $1 in utun[0-9]*) return 0 ;; esac; return 1; fi
    [ -n "$1" ] && [ -e "/sys/class/net/$1/tun_flags" ]
}
# Both halves of the address space, because some clients install two routes.
tunnel_up() { is_tunnel "$(way 1.1.1.1)" && is_tunnel "$(way 208.67.222.222)"; }
six_covered() { six=$(way 2606:4700:4700::1111); [ -z "$six" ] || [ "$six" = lo ] || [ "$six" = lo0 ] || is_tunnel "$six"; }

# $1: open or closed. $2: accounts that may use the cable or Wi-Fi.
rules() {
    list=$(echo $2 | sed 's/ /, /g')
    [ -n "$list" ] || return 1
    # Closed: also root, whose page test decides when to open.
    [ "$1" = closed ] && case " $2 " in *' 0 '*) ;; *) list="0, $list" ;; esac
    if [ "$MAC" ]; then
        echo 'pass out quick on lo0 all no state'
        if [ "$1" = open ]; then echo 'pass out quick on utun all no state'
        else echo 'pass out quick on utun proto { tcp, udp } from any to any port { 53, 853 } no state'; fi
        echo "pass out quick proto { tcp, udp } all user { $list } no state"
        echo 'pass out quick inet proto udp from any port 68 to any port 67 no state'
        echo 'pass out quick inet6 proto udp from any port 546 to any port 547 no state'
        echo 'pass out quick inet6 proto ipv6-icmp all icmp6-type { 133, 135, 136 } no state'
        if [ "$1" = open ]; then
            echo 'block return out quick proto { tcp, udp } from any to any port { 53, 853 }'
            echo "pass out quick inet from any to { $LAN4 } no state"
            echo "pass out quick inet6 from any to { $LAN6 } no state"
        fi
        echo 'block return out quick all'
    else
        cat <<END
add table $TABLE
delete table $TABLE
table $TABLE {
    chain haven {
        meta oiftype 772 accept
        ip daddr 127.0.0.0/8 accept
        ip6 daddr ::1 accept
END
        # A tunnel has no hardware type. Some mobile modems do not either.
        # Closed, only lookups may use it: the system asks them under an account of its own, and the
        # page test needs them.
        if [ "$1" = open ]; then echo '        oifname != "ww*" meta oiftype 65534 accept'
        else echo '        oifname != "ww*" meta oiftype 65534 meta l4proto { tcp, udp } th dport { 53, 853 } accept'; fi
        cat <<END
        meta skuid { $list } accept
        udp sport 68 udp dport 67 accept
        udp sport 546 udp dport 547 accept
        icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept
END
        if [ "$1" = open ]; then
            echo '        meta l4proto { tcp, udp } th dport { 53, 853 } reject with icmpx type admin-prohibited'
            echo "        ip daddr { $LAN4 } accept"
            echo "        ip6 daddr { $LAN6 } accept"
        fi
        cat <<END
        reject with icmpx type admin-prohibited
    }
    chain output {
        type filter hook output priority 300; policy accept;
        jump haven
    }
    chain forward {
        type filter hook forward priority 300; policy accept;
        jump haven
    }
}
END
    fi
}

in_force() {
    if [ "$MAC" ]; then
        pfctl -s info 2>/dev/null | grep -q '^Status: Enabled' &&
            pfctl -s rules 2>/dev/null | grep -q '^anchor "com.apple/\*"' &&
            pfctl -a "$ANCHOR" -s rules 2>/dev/null | grep -q '^block return out quick all'
    else
        nft list chain $TABLE output 2>/dev/null | grep -q 'jump haven'
    fi
}
is_closed() {  # Only the open rules mention the local network.
    if [ "$MAC" ]; then ! pfctl -a "$ANCHOR" -s rules 2>/dev/null | grep -q '192\.168\.'
    else ! nft list chain $TABLE haven 2>/dev/null | grep -q '192\.168\.'; fi
}

release() {
    if [ "$MAC" ]; then
        pfctl -q -a "$ANCHOR" -F rules 2>/dev/null
        # Only our own reference. Another program may still need PF.
        if [ -s "$DIR/token" ]; then
            pfctl -q -X "$(cat "$DIR/token")" 2>/dev/null
            : > "$DIR/token"
        fi
        ! pfctl -a "$ANCHOR" -s rules 2>/dev/null | grep -q .
    else
        nft delete table $TABLE 2>/dev/null
        ! nft list table $TABLE >/dev/null 2>&1
    fi
}

load() {  # Rules from standard input, all at once.
    if [ "$MAC" ]; then
        pfctl -q -a "$ANCHOR" -f - 2>/dev/null || return 1
        if [ ! -s "$DIR/token" ] || ! pfctl -s info 2>/dev/null | grep -q '^Status: Enabled'; then
            pfctl -E 2>&1 | sed -n 's/^Token : *//p' > "$DIR/token"
        fi
    else
        nft -f - 2>/dev/null || return 1
    fi
    in_force
}

as_nobody() { if [ "$MAC" ]; then sudo -n -u nobody "$@"; else runuser -u nobody -- "$@"; fi; }
page() { "$@" curl --noproxy '*' -sf -m 8 -o /dev/null "$PAGE"; }
ordinary_page() { page as_nobody || page as_nobody; }

# What an ordinary program needs has to keep working. Otherwise take it back at once.
apply() {  # $1: accounts
    rules open "$1" | load || { release; HOLD=refused; return 1; }
    ordinary_page && return 0
    release
    HOLD=broken
    return 1
}
store() {  # What is loaded at the next start, before anything else.
    kind=open; [ "$LEVEL" = gate ] && kind=closed
    rules "$kind" "$1" > "$DIR/rules.new" && mv -f "$DIR/rules.new" "$DIR/rules" && echo "$1" > "$DIR/accounts"
}

say() {
    now=off
    if in_force; then
        case $LEVEL in normal) now=normal ;; gate) now=open; is_closed && now=closed ;; *) now=strict ;; esac
    fi
    echo "$(date +%s) $now ${HOLD:--}" > "$DIR/state.new" && mv -f "$DIR/state.new" "$DIR/state"
}

turn() {
    accounts=$(core_accounts)
    up=''; [ -n "$accounts" ] && tunnel_up && up=1
    if in_force; then
        HOLD=''
        if [ -z "$up" ]; then
            # Never cut without a proxy, and never open up where that was asked for.
            [ "$LEVEL" = normal ] && { release; HOLD=proxy; }
            return
        fi
        known=$(cat "$DIR/accounts" 2>/dev/null)
        all=$(echo $known $accounts | tr ' ' '\n' | sort -nu | tr '\n' ' ' | sed 's/ $//')
        if [ "$all" != "$known" ]; then  # The client uses another core now.
            kind=open; is_closed && kind=closed
            rules "$kind" "$all" | load && store "$all"
        fi
        if [ "$LEVEL" = gate ] && is_closed && six_covered && page env; then
            rules open "$all" | load
        fi
        return
    fi
    # Not in force. HOLD=broken stays until the user chooses again.
    [ "$HOLD" = broken ] && return
    if cage_running; then HOLD=cage
    elif [ -z "$up" ]; then
        HOLD=proxy
        [ -z "$accounts" ] && core_running && tunnel_up && HOLD=account
    elif ! ordinary_page; then HOLD=proxy
    else
        HOLD=''
        if apply "$accounts"; then store "$accounts"; fi
    fi
}

watch() {
    LEVEL=$(cat "$DIR/level") HOLD=''
    case $LEVEL in
        normal) in_force && release ;;  # Left over from a program that was killed. Look first.
        strict|gate) in_force || { [ -s "$DIR/rules" ] && load < "$DIR/rules"; } ;;
        *) exit 1 ;;
    esac
    trap 'ended; exit 0' TERM INT HUP
    while [ "$(cat "$DIR/level" 2>/dev/null)" = "$LEVEL" ]; do
        turn
        say
        sleep 5 & wait $!
    done
    ended
}
ended() {
    [ "$(cat "$DIR/level" 2>/dev/null)" = normal ] && release
    [ ! -e "$DIR/state" ] || : > "$DIR/state"  # Nobody knows from here on, and the window says so.
}

boot() {  # Linux: before the network comes up.
    case $(cat "$DIR/level") in strict|gate) [ -s "$DIR/rules" ] && load < "$DIR/rules" ;; esac
    return 0
}

stop_job() {
    if [ "$MAC" ]; then
        launchctl bootout "system/$JOB" 2>/dev/null
        for _ in 1 2 3 4 5 6 7 8 9 10; do launchctl print "system/$JOB" >/dev/null 2>&1 || break; sleep 1; done
        rm -f /Library/LaunchDaemons/org.claudehaven.protection.plist
        ! launchctl print "system/$JOB" >/dev/null 2>&1
    else
        systemctl disable --now "$UNIT.service" >/dev/null 2>&1
        systemctl disable "$UNIT-boot.service" >/dev/null 2>&1
        rm -f /etc/systemd/system/claude-haven-protection.service /etc/systemd/system/claude-haven-protection-boot.service
        systemctl daemon-reload
        ! systemctl is-active -q "$UNIT.service"
    fi
}

start_job() {
    if [ "$MAC" ]; then
        cat > "$PLIST" <<END
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$JOB</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>$DIR/protect.sh</string><string>watch</string></array>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>10</integer>
</dict></plist>
END
        launchctl bootstrap system "$PLIST"
    else
        cat > "$UNITS/$UNIT.service" <<END
[Unit]
Description=Claude Haven leak protection
[Service]
ExecStart=/bin/sh $DIR/protect.sh watch
ExecStopPost=/bin/sh $DIR/protect.sh ended
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
END
        cat > "$UNITS/$UNIT-boot.service" <<END
[Unit]
Description=Claude Haven leak protection, before the network
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target
[Service]
Type=oneshot
ExecStart=/bin/sh $DIR/protect.sh boot
[Install]
WantedBy=sysinit.target
END
        systemctl daemon-reload && systemctl enable -q "$UNIT-boot.service" && systemctl enable -q --now "$UNIT.service"
    fi
}

# Our folder, a real one, and nobody but root can write in it.
mine() { [ ! -L "$DIR" ] && [ "$(ls -ldn "$DIR" | awk '{ print substr($1, 1, 10), $3 }')" = 'drwxr-xr-x 0' ]; }

install() {  # $1: level, $2: the text of this script
    for tool in curl awk sed ps $([ "$MAC" ] && echo pfctl launchctl sudo || echo nft ip systemctl runuser); do
        command -v "$tool" >/dev/null || return 3
    done
    [ "$MAC" ] || [ -d /run/systemd/system ] || return 3
    case $1 in normal|strict|gate) ;; *) return 1 ;; esac
    [ -e "$DIR" ] || [ -L "$DIR" ] || mkdir -m 755 "$DIR" || return 1
    mine || return 1
    stop_job || return 1
    LEVEL=$1
    # Going down to normal gives the network back first. Otherwise what is in force stays.
    if [ "$LEVEL" = normal ]; then release || return 1; fi
    if in_force && [ -s "$DIR/accounts" ]; then
        kept=$(cat "$DIR/accounts")
        # From the gate to plain strict it opens. Choosing the gate again does not open it.
        [ "$LEVEL" = gate ] || { rules open "$kept" | load; } || return 1
        store "$kept" || return 1
    else
        : > "$DIR/rules"; : > "$DIR/accounts"
    fi
    printf '%s\n' "$2" > "$DIR/protect.sh" && echo "$LEVEL" > "$DIR/level" && : > "$DIR/state" || return 1
    start_job
}

remove() {
    [ -e "$DIR" ] || [ -L "$DIR" ] || { release; return; }
    mine || return 1
    : > "$DIR/level"  # Even a program that cannot be stopped ends by itself now.
    release
    stop_job; stopped=$?
    release || return 1  # Once more, in case it was switching on in that moment.
    [ $stopped = 0 ] || return 1
    if [ "$MAC" ]; then
        rm -f '/Library/Application Support/Claude Haven Protection/protect.sh' \
            '/Library/Application Support/Claude Haven Protection/rules' \
            '/Library/Application Support/Claude Haven Protection/rules.new' \
            '/Library/Application Support/Claude Haven Protection/accounts' \
            '/Library/Application Support/Claude Haven Protection/token' \
            '/Library/Application Support/Claude Haven Protection/state' \
            '/Library/Application Support/Claude Haven Protection/state.new' \
            '/Library/Application Support/Claude Haven Protection/level'
        rmdir '/Library/Application Support/Claude Haven Protection'
    else
        rm -f /var/lib/claude-haven-protection/protect.sh \
            /var/lib/claude-haven-protection/rules \
            /var/lib/claude-haven-protection/rules.new \
            /var/lib/claude-haven-protection/accounts \
            /var/lib/claude-haven-protection/token \
            /var/lib/claude-haven-protection/state \
            /var/lib/claude-haven-protection/state.new \
            /var/lib/claude-haven-protection/level
        rmdir /var/lib/claude-haven-protection
    fi
}

[ "$(id -u)" = 0 ] || exit 1
case $1 in
    install) install "$2" "$3" ;;
    remove|watch|boot|ended) "$1" ;;
    *) exit 1 ;;
esac
"""


def supported():
    """Can this computer do it at all? Mac, or a Linux with systemd and nftables."""
    if MAC:
        return True
    return (sys.platform.startswith('linux') and os.path.isdir('/run/systemd/system')
            and any(os.access(f'{folder}/nft', os.X_OK) for folder in ('/usr/sbin', '/sbin', '/usr/bin')))


def _read(name):
    """Text of one of our files, None when it is missing. Raises OSError if it cannot be read."""
    try:
        return (FOLDER / name).read_text('ascii').strip()
    except FileNotFoundError:
        return None
    except UnicodeError:
        raise OSError from None


def status():
    """For the window, without special rights. The same words as network_recovery.status().

    leak is what the system really enforces, None when that is not known. Never show None as off.
    """
    try:
        level, text = _read('level'), _read('state')
    except OSError:
        return dict(protect=None, leak=None, hold='settings')
    if level is None and not FOLDER.exists():
        return dict(protect='off', leak='off', hold=None)
    if level not in LEVELS:
        return dict(protect=None, leak=None, hold='settings')
    words = (text or '').split()
    fresh = len(words) == 3 and words[0].isdigit() and -5 <= time.time() - int(words[0]) < FRESH
    if not fresh or words[1] not in STATES:
        return dict(protect=level, leak=None, hold='stopped')
    return dict(protect=level, leak=words[1], hold=words[2] if words[2] in HOLDS else None)


def _command(*arguments):
    return ['/bin/sh', '-c', SCRIPT, 'claude-haven', *arguments]


def _elevated(command):
    if os.geteuid() == 0:
        return command
    if MAC:
        # As one argument, so that AppleScript has nothing to interpret.
        return ['/usr/bin/osascript', '-e', 'on run words', '-e',
                'do shell script (item 1 of words) with administrator privileges', '-e', 'end run', shlex.join(command)]
    return ['/usr/bin/pkexec', *command]


def change(level):
    """Switch to 'normal', 'strict', 'gate' or 'off'. The system asks for the password itself.

    0 done, 1 failed, 2 the user cancelled, 3 not possible on this computer. The caller has already
    explained it and asked. Afterwards status() tells when it is really in force.
    """
    if level not in (*LEVELS, 'off'):
        raise ValueError
    if not supported():
        return 3
    command = _command('remove') if level == 'off' else _command('install', level, SCRIPT)
    try:
        done = subprocess.run(_elevated(command), stdin=subprocess.DEVNULL, capture_output=True, timeout=300)
    except (OSError, subprocess.SubprocessError):
        return 1
    if os.geteuid() and (b'-128' in done.stderr if MAC else done.returncode in (126, 127)):
        return 2
    if MAC and os.geteuid() and done.returncode:  # AppleScript puts the number into its message.
        return 3 if b'(3)' in done.stderr else 1
    return done.returncode if done.returncode in (0, 3) else 1


COMMANDS = {'--protect-normal': 'normal', '--protect-strict': 'strict', '--protect-gate': 'gate', '--protect-off': 'off'}


def main(argv=None):
    words = sys.argv[1:] if argv is None else argv
    if words == ['--protect-status']:
        print(json.dumps(status()))
        return 0
    if len(words) != 1 or words[0] not in COMMANDS:
        print('用法：leak_unix.py --protect-normal | --protect-strict | --protect-gate | --protect-off | --protect-status',
              file=sys.stderr)
        return 1
    return change(COMMANDS[words[0]])


if __name__ == '__main__':
    raise SystemExit(main())

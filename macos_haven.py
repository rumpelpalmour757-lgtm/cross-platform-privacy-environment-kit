"""Which network this Mac is on, without keeping an address."""
import hashlib
import ipaddress
import os
import re
import subprocess
import sys

ERRORS = (OSError, ValueError, KeyError, subprocess.SubprocessError)


def _run(*args, data=b''):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          cwd='/', check=True, timeout=5, env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin',
                                                            'LC_ALL': 'C'}).stdout


# Deliberately scoped to one supervisor process. Never persist addresses or
# carry a cross-boot network identifier in the listener's approval stream.
_NETWORK_KEY = os.urandom(16)


def _unicast(raw, version, *, gateway=False):
    try:
        ip = ipaddress.ip_address(raw.decode('ascii'))
    except ValueError:
        return None
    if (ip.version != version or ip.is_unspecified or ip.is_loopback or ip.is_multicast
            or (ip.is_link_local and not (gateway and version == 6))
            or (version == 4 and ip.is_reserved) or (version == 6 and ip.ipv4_mapped)):
        return None
    return ip.packed


def _uplinks(cards, routes):
    # USB tethering, Wi-Fi and Ethernet use en*. Cellular data can also be
    # point-to-point. Ignore utun, loopback, peer-to-peer and virtual bridges.
    point_to_point, addresses, temporary = {}, {}, {}
    for block in re.split(rb'(?m)(?=^[^\s:]+: flags=)', cards):
        entry = re.match(rb'((?:en|pdp_ip|wwan)\d+): flags=[\da-fA-F]+<([^>\r\n]+)>', block)
        if not entry:
            continue
        name, flags = entry[1], entry[2].split(b',')
        if name in point_to_point:
            return None
        point_to_point[name] = not name.startswith(b'en') and b'POINTOPOINT' in flags
        if b'UP' not in flags or b'RUNNING' not in flags or b'LOOPBACK' in flags:
            continue
        status = re.findall(rb'(?m)^\s*status:\s*(\S+)', block)
        if status != [b'active'] and (status or not point_to_point[name]):
            continue
        for row in block.splitlines():
            fields = row.split()
            if len(fields) < 2 or fields[0] not in (b'inet', b'inet6'):
                continue
            if {b'tentative', b'duplicated', b'deprecated', b'detached'}.intersection(fields):
                continue
            version = 4 if fields[0] == b'inet' else 6
            ip = _unicast(fields[1], version)
            if ip:
                # IPv6 privacy addresses rotate independently of the uplink.
                if version == 6 and b'temporary' in fields:
                    temporary.setdefault((name, version), set()).add(ip[:8])
                else:
                    addresses.setdefault((name, version), set()).add(ip)

    paths = set()
    version = column = None
    for row in routes.splitlines():
        fields = row.split()
        if row.strip() in (b'Internet:', b'Internet6:'):
            version, column = (4 if row.strip() == b'Internet:' else 6), None
        elif fields[:3] == [b'Destination', b'Gateway', b'Flags']:
            column = fields.index(b'Netif') if b'Netif' in fields else None
        elif version and column and len(fields) > column and fields[0] in (
                b'default', b'0.0.0.0/0' if version == 4 else b'::/0'):
            name, flags = fields[column], fields[2]
            local = addresses.get((name, version)) or temporary.get((name, version))
            if not local or b'U' not in flags or b'R' in flags or b'B' in flags:
                continue
            raw, sep, scope = fields[1].partition(b'%')
            gateway = _unicast(raw, version, gateway=True)
            if sep and scope != name:
                continue
            if point_to_point[name] and re.fullmatch(rb'link#[1-9]\d*', fields[1]):
                gateway = raw
            if gateway:
                paths.add((name, version, gateway, tuple(sorted(local))))
    if paths:
        return hashlib.blake2s(repr(sorted(paths)).encode('ascii'), key=_NETWORK_KEY, digest_size=16).digest()
    return None


def network_token():
    """Local uplink hint only. Public egress still requires a separate check."""
    if sys.platform == 'darwin':
        try:
            return _uplinks(_run('/sbin/ifconfig', '-a'), _run('/usr/sbin/netstat', '-rn'))
        except ERRORS:
            pass
    return None

"""Fixed, separately obtained Windows runtime. No shell or client profiles."""
import hashlib
import io
import ipaddress
import json
import re
import ssl
import urllib.request
import zipfile

import build_routing
import haven_guard

VERSION = '1.14.13'
DIST = f'sing-box-{VERSION}-windows-amd64'
ADAPTER = 'Haven-TUN'
# No "latest" links. Validate each complete download before extracting or running.
FILES = {
    'sing-box.exe': (
        f'https://github.com/SagerNet/sing-box/releases/download/v{VERSION}/{DIST}.zip',
        '1f26cda2c91e9b295ca9d19d593bfa31cc42265638c36df7c0d24400d22eab11'),
    'geoip-cn.srs': (
        'https://raw.githubusercontent.com/SagerNet/sing-geoip/c948ee42f8a031c96bda72b172dc97a9906083d5/geoip-cn.srs',
        'd6e50145ad38551756968453daa4477a4b8446870db93d4720fe1a2e5a390592'),
    'geosite-cn.srs': (
        'https://raw.githubusercontent.com/SagerNet/sing-geosite/93a5b1b7f18eec31dcbe6e3d2ae1cf0cb34caaa9/geosite-cn.srs',
        '5d731027d8893aaaf0224e378e958dbfa5846f17d8ecb1dd21f1e4f0d36e0b27'),
}


def fetch(name, port=None):
    url, expected = FILES[name]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    proxies = {}
    if port is not None:
        upstream(haven_guard.LOOPBACK, port)
        proxies['https'] = f'http://{haven_guard.LOOPBACK}:{port}'
    client = urllib.request.build_opener(urllib.request.ProxyHandler(proxies),
                                         urllib.request.HTTPSHandler(context=context))
    with client.open(url, timeout=60) as response:
        if not response.url.startswith('https://'):
            raise ValueError
        data = response.read(40 * 1024 * 1024 + 1)
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('Runtime digest mismatch')
    if name == 'sing-box.exe':
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            item = archive.getinfo(DIST + '/sing-box.exe')
            if not 0 < item.file_size < 160 * 1024 * 1024:
                raise ValueError
            data = archive.read(item)
    return data


def upstream(address, port, name='', username='', password=''):
    """A loopback HTTP CONNECT listener or a TLS CONNECT server with a literal bootstrap IP."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError
    outbound = dict(type='http', tag='proxy', server=address, server_port=port)
    if address == haven_guard.LOOPBACK:
        if name or username or password or port == haven_guard.DEFAULT_PORT:
            raise ValueError
        return outbound
    ip = ipaddress.IPv4Address(address)
    if not ip.is_global or ip.is_multicast or str(ip) != address:
        raise ValueError
    if len(name) > 253 or not re.fullmatch(r'(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}', name):
        raise ValueError
    if bool(username) != bool(password) or ':' in username or any(
            len(x) > 512 or not x.isprintable() for x in (username, password)):
        raise ValueError
    outbound['tls'] = {'enabled': True, 'server_name': name}
    if username:
        outbound.update(username=username, password=password)
    return outbound


def configuration(proxy, core=None):
    # Keep Claude rules before regional matches. The loopback client must
    # reach its own server via the physical uplink, never its own listener.
    route = build_routing.build_singbox_route()['route']
    route.update(auto_detect_interface=True)
    first = [{'port': 53, 'action': 'hijack-dns'}]
    if core:
        first.append({'process_path': [core], 'outbound': 'direct'})
    first.append({'domain': [haven_guard.PROBE_HOST], 'outbound': 'proxy'})
    route['rules'][:0] = first
    # A CONNECT upstream carries TCP only. There is no public direct
    # fallback on proxy failure. LAN and mainland rules remain earlier.
    route['rules'].append({'network': 'udp', 'action': 'reject'})
    # Names get IPv4 answers only. Programs try IPv6 first, and the tunnel accepts that connection
    # before the proxy has tried it. On a line without IPv6 every dual-stack site would then fail
    # and no program would fall back. The IPv6 routes stay captured, so nothing leaves around them.
    return {
        'log': {'disabled': True},
        'dns': {'servers': [{
            'type': 'https', 'tag': 'secure', 'server': '1.1.1.1', 'server_port': 443,
            'tls': {'enabled': True, 'server_name': 'cloudflare-dns.com'}, 'detour': 'proxy',
        }], 'final': 'secure', 'strategy': 'ipv4_only', 'reverse_mapping': True},
        'inbounds': [{'type': 'tun', 'interface_name': ADAPTER, 'stack': 'mixed', 'mtu': 1400,
                      'address': ['172.29.249.1/30', 'fd92:35e1:72df::1/126'],
                      'auto_route': True, 'strict_route': True, 'dns_mode': 'hijack'}],
        'outbounds': [proxy, {'type': 'direct', 'tag': 'direct'}],
        'route': route,
    }


def encode(config):
    return json.dumps(config, ensure_ascii=False, separators=(',', ':')).encode('utf-8')

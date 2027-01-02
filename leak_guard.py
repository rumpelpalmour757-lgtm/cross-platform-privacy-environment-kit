"""Keep this computer's traffic inside the tunnel, with one set of Windows filters.

The same filters live for three different lengths of time:
  normal  while the tunnel runs (layers 1 to 3). They vanish with the program that holds them.
  strict  until switched off (layer 4). If the tunnel drops, nothing leaves directly.
  gate    strict, and after every start closed until the checks pass once (layer 5).

They only look at the physical adapters. The proxy core may use them, so what goes direct by
the existing routing keeps going direct. Every other program has to go through the tunnel.
No routing, DNS setting or firewall rule is changed. Requires elevation to change anything.
"""
from contextlib import contextmanager
import ctypes as C
from pathlib import Path
import sys
import uuid

import windows_haven as wfp

NAME = 'Claude Haven leak protection'
SUBLAYER = '2f0f5c1e-6a0d-4f0b-9f55-6f2b1a9e7d41'
GATE = '8b6c3d52-1e0a-4c7f-8d39-0c5a7be4f6a2'
LAYERS = {'v4': wfp.ALE_V4, 'v6': wfp.ALE_V6}
# Windows SDK fwpmu.h.
APP, FLAGS = 'd78e1e87-8644-4ea5-9437-d809ecefc971', '632ce23b-5167-435c-86d7-e903684aa80c'
INTERFACE_TYPE = 'daf8cd14-e09e-4c93-a5ae-c5c13b73ffca'
PERMIT, BLOB, LOOPBACK, ALL_SET = 0x1002, 12, 1, 6
V4_SUBNET, V6_SUBNET = 0x100, 0x101
PHYSICAL = (6, 71, 243, 244)  # Cable, Wi-Fi and mobile. A tunnel adapter reports another type.
# Printers, file shares and the router itself. Never lookups: port 53 is refused before this.
LAN = {'v4': (('10.0.0.0', 8), ('172.16.0.0', 12), ('192.168.0.0', 16), ('169.254.0.0', 16),
              ('224.0.0.0', 4), ('255.255.255.255', 32)),
       'v6': (('fe80::', 10), ('fc00::', 7), ('ff00::', 8))}
CORES = ('sing-box', 'sing_box', 'singbox', 'xray', 'v2ray', 'mihomo', 'hysteria', 'hysteria2',
         'tuic-client', 'naive', 'juicity-client')


class _Subnet4(C.Structure):
    _fields_ = [('address', C.c_uint32), ('mask', C.c_uint32)]


class _Subnet6(C.Structure):
    _fields_ = [('address', C.c_uint8 * 16), ('prefix', C.c_uint8)]


def _term(field, kind, match=wfp.EQUAL, **value):
    return wfp._Condition(wfp._Guid(field), match, wfp._Value(kind, wfp._Payload(**value)))


def _pointer(kind, field, data):
    """A condition whose value is stored elsewhere. The caller keeps data alive."""
    term = _term(field, kind)
    term.value.payload.descriptor = C.cast(C.pointer(data), C.POINTER(wfp._Blob))
    return term


def _subnet(family, address, prefix):
    import ipaddress
    packed = ipaddress.ip_address(address).packed
    if family == 'v4':
        mask = 0xffffffff << (32 - prefix) & 0xffffffff
        return _pointer(V4_SUBNET, wfp.ADDRESS, _Subnet4(int.from_bytes(packed, 'big'), mask))
    return _pointer(V6_SUBNET, wfp.ADDRESS, _Subnet6((C.c_uint8 * 16)(*packed), prefix))


def rules(app_ids):
    """(name, layer, permit, weight, conditions). Conditions on one field are alternatives."""
    physical = [_term(INTERFACE_TYPE, 3, u32=kind) for kind in PHYSICAL]
    out = []
    for family, layer in LAYERS.items():
        def add(name, permit, weight, conditions, family=family, layer=layer):
            out.append((f'{family} {name}', layer, permit, weight, conditions))
        add('this computer', True, 15, [_term(FLAGS, 3, ALL_SET, u32=LOOPBACK)])
        for number, app in enumerate(app_ids):
            blob = wfp._Blob(len(app), C.cast(C.create_string_buffer(app, len(app)), wfp.PTR))
            add(f'core {number}', True, 14, [_pointer(BLOB, APP, blob)])
        ports = (67, 68) if family == 'v4' else (546, 547)
        add('address lease', True, 13, [_term(wfp.PROTOCOL, 1, u8=17)]
            + [_term(wfp.REMOTE_PORT, 2, u16=port) for port in ports])
        add('lookups', False, 12, physical + [_term(wfp.REMOTE_PORT, 2, u16=port) for port in (53, 853)])
        for address, prefix in LAN[family]:
            add(f'local {address}', True, 11, [_subnet(family, address, prefix)])
        add('everything else', False, 1, physical)
    return out


def gate_rules(app_ids, checker):
    """Closed for everything but the proxy core and our own check. open_gate() adds the way out."""
    out = []
    for family, layer in LAYERS.items():
        out.append((f'{family} this computer', layer, True, 14, [_term(FLAGS, 3, ALL_SET, u32=LOOPBACK)]))
        for number, app in enumerate([checker, *app_ids]):
            blob = wfp._Blob(len(app), C.cast(C.create_string_buffer(app, len(app)), wfp.PTR))
            out.append((f'{family} core {number}', layer, True, 13, [_pointer(BLOB, APP, blob)]))
        ports = (67, 68) if family == 'v4' else (546, 547)
        out.append((f'{family} address lease', layer, True, 12, [_term(wfp.PROTOCOL, 1, u8=17)]
                    + [_term(wfp.REMOTE_PORT, 2, u16=port) for port in ports]))
        out.append((f'{family} closed', layer, False, 1, []))
    return out


def _opened():
    return [(f'{family} opened', layer, True, 15, []) for family, layer in LAYERS.items()]


class _Engine(wfp._Engine):
    def __init__(self, dynamic=False):
        self.api, self.handle = wfp._dll('fwpuclnt'), wfp.PTR()
        session = _Session(flags=1) if dynamic else None  # FWPM_SESSION_FLAG_DYNAMIC
        wfp._status(self.api.FwpmEngineOpen0(None, 10, None, C.byref(session) if dynamic else None,
                                             C.byref(self.handle)))

    def close(self):
        if self.handle:
            self.api.FwpmEngineClose0(self.handle)
            self.handle = None


class _Session(C.Structure):
    _fields_ = [('key', wfp.U32 * 4), ('display', wfp._Display), ('flags', wfp.U32), ('wait', wfp.U32),
                ('process', wfp.U32), ('sid', wfp.PTR), ('user', wfp.TEXT), ('kernel', wfp.U32)]


def app_id(path):
    """The name Windows itself uses for this program in filters."""
    api, result = wfp._dll('fwpuclnt'), C.POINTER(wfp._Blob)()
    wfp._status(api.FwpmGetAppIdFromFileName0(str(path), C.byref(result)))
    try:
        return C.string_at(result.contents.data, result.contents.size)
    finally:
        api.FwpmFreeMemory0(C.byref(result))


def _add(engine, sublayer, weight, plan, flags, layer_exists=False):
    acl = C.create_string_buffer(wfp._descriptor(wfp.READ_POLICY))
    if not layer_exists:
        sub = wfp._SubLayer(wfp._Guid(sublayer), wfp._Display(NAME, None), flags & wfp.PERSISTENT, weight=weight)
        wfp._status(engine.api.FwpmSubLayerAdd0(engine.handle, C.byref(sub), acl))
    for name, layer, permit, rank, terms in plan:
        item = wfp._Filter(wfp._Guid(_key(sublayer, name)), wfp._Display(f'{NAME}: {name}', None), flags,
                           layer=wfp._Guid(layer), sublayer=wfp._Guid(sublayer), count=len(terms),
                           conditions=(wfp._Condition * len(terms))(*terms) if terms else None,
                           action=wfp._Action(PERMIT if permit else wfp.BLOCK))
        item.weight = wfp._Value(1, wfp._Payload(u8=rank))
        wfp._status(engine.api.FwpmFilterAdd0(engine.handle, C.byref(item), acl, None))


def _key(sublayer, name):
    return str(uuid.uuid5(uuid.UUID(sublayer), name))


def _clear(engine, sublayer, names):
    """Delete by our own fixed keys. Missing ones are fine, anything else stops the change."""
    for name in names:
        code = engine.api.FwpmFilterDeleteByKey0(engine.handle, C.byref(wfp._Guid(_key(sublayer, name)))) & 0xffffffff
        if code != wfp.FILTER_MISSING:
            wfp._status(code)
    code = engine.api.FwpmSubLayerDeleteByKey0(engine.handle, C.byref(wfp._Guid(sublayer))) & 0xffffffff
    if code != wfp.SUBLAYER_MISSING:
        wfp._status(code)


def _clear_all(engine):
    # Up to 16 cores, so a later change of their number still removes every old filter.
    many = [b'x'] * 16
    _clear(engine, GATE, [r[0] for r in (*gate_rules(many, b'x'), *_opened())])
    _clear(engine, SUBLAYER, [r[0] for r in rules(many)])


@contextmanager
def _transaction(engine):
    wfp._status(engine.api.FwpmTransactionBegin0(engine.handle, 0))
    try:
        yield
        wfp._status(engine.api.FwpmTransactionCommit0(engine.handle))
    except BaseException:
        engine.api.FwpmTransactionAbort0(engine.handle)
        raise


def _found(engine, item, key):
    """Flags of one of our objects, or None."""
    sub = item is wfp._SubLayer
    get = engine.api.FwpmSubLayerGetByKey0 if sub else engine.api.FwpmFilterGetByKey0
    result = C.POINTER(item)()
    code = get(engine.handle, C.byref(wfp._Guid(key)), C.byref(result)) & 0xffffffff
    if code == (wfp.SUBLAYER_MISSING if sub else wfp.FILTER_MISSING):
        return None
    wfp._status(code)
    try:
        return result.contents.flags
    finally:
        engine.api.FwpmFreeMemory0(C.byref(result))


@contextmanager
def _open(dynamic=False):
    engine = _Engine(dynamic)
    try:
        yield engine
    finally:
        engine.close()


def core_files(paths):
    """The running cores, and their siblings in the same client, which it may switch to."""
    found = []
    for path in map(Path, paths):
        found.append(path)
        if path.parent.parent.name.lower() == 'bin':
            found += [p for p in sorted(path.parent.parent.glob('*/*.exe')) if p.stem.lower() in CORES]
    return list(dict.fromkeys(found))[:15]


def normal(cores):
    """Layers 1 to 3. Hold the result while the tunnel runs, then close() it.

    If this process dies, Windows drops the filters by itself. None when strict is on.
    """
    engine = _Engine(dynamic=True)
    try:
        if _found(engine, wfp._SubLayer, SUBLAYER) is not None:
            engine.close()
            return None
        with _transaction(engine):
            _add(engine, SUBLAYER, 0x8200, rules([app_id(p) for p in core_files(cores)]), 0)
        return engine
    except BaseException:
        engine.close()
        raise


def strict(cores, gate=False):
    """Layer 4, and with gate also layer 5. Survives restarts until release()."""
    ids = [app_id(p) for p in core_files(cores)]
    if not ids:
        raise ValueError('No proxy core to keep connected')
    with _open() as engine, _transaction(engine):
        opened = _found(engine, wfp._Filter, _key(GATE, 'v4 opened')) is not None
        _clear_all(engine)
        _add(engine, SUBLAYER, 0x8200, rules(ids), wfp.PERSISTENT)
        if gate:
            _add(engine, GATE, 0x8300, gate_rules(ids, app_id(sys.executable)), wfp.PERSISTENT)
            if opened:  # Only the list of cores changed. Never cut what already passed.
                _add(engine, GATE, 0, _opened(), 0, layer_exists=True)


def open_gate():
    """The checks passed once. Not stored for the next start, which begins closed again."""
    with _open() as engine, _transaction(engine):
        if _found(engine, wfp._Filter, _key(GATE, 'v4 opened')) is None:
            _add(engine, GATE, 0, _opened(), 0, layer_exists=True)


def release():
    """Give the network back: every filter of ours, in one step."""
    with _open() as engine, _transaction(engine):
        _clear_all(engine)


def state():
    """'off', 'normal', 'strict', 'closed' (waiting for the checks) or 'open' (they passed)."""
    if sys.platform != 'win32':
        return 'off'
    with _open() as engine:
        flags = _found(engine, wfp._SubLayer, SUBLAYER)
        if flags is None:
            return 'off'
        if not flags & wfp.PERSISTENT:
            return 'normal'
        if _found(engine, wfp._SubLayer, GATE) is None:
            return 'strict'
        return 'closed' if _found(engine, wfp._Filter, _key(GATE, 'v4 opened')) is None else 'open'


def covers(cores):
    """Do the filters in force let these cores out? Read from Windows, not remembered."""
    with _open() as engine:
        known = {_app_of(engine, _key(SUBLAYER, f'v4 core {number}')) for number in range(16)}
    return {app_id(path) for path in cores} <= known


def _app_of(engine, key):
    result = C.POINTER(wfp._Filter)()
    code = engine.api.FwpmFilterGetByKey0(engine.handle, C.byref(wfp._Guid(key)), C.byref(result)) & 0xffffffff
    if code == wfp.FILTER_MISSING:
        return None
    wfp._status(code)
    try:
        blob = result.contents.conditions[0].value.payload.descriptor.contents
        return C.string_at(blob.data, blob.size)
    finally:
        engine.api.FwpmFreeMemory0(C.byref(result))


def process_path(pid):
    """Full path of a running program, or None."""
    api, size, text = wfp._dll('kernel32'), wfp.U32(32768), C.create_unicode_buffer(32768)
    api.OpenProcess.restype = wfp.PTR
    handle = api.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        return text.value if api.QueryFullProcessImageNameW(wfp.PTR(handle), 0, text, C.byref(size)) else None
    finally:
        api.CloseHandle(wfp.PTR(handle))


def checks():
    """General questions only: does traffic use the tunnel, do lookups, is there a way around."""
    import exit_check
    import net_probe
    v4, v6 = (exit_check._family(name) for name in ('ipv4', 'ipv6'))
    servers = [exit_check.path(s) for s in exit_check._servers()]
    filtered = state() != 'off'
    return {
        'traffic': v4 == 'tunnel' and net_probe.reach_address(),
        # The router may stay listed. With the filters on, a lookup sent there is refused.
        'lookups': 'tunnel' in servers and (filtered or 'direct' not in servers),
        'ipv6': v6 in ('tunnel', 'none', 'blocked'),
        # WebRTC and other direct UDP can pick the physical adapter on their own. Only the filters stop that.
        'around': filtered,
    }


CHECKS = {'traffic': '流量走代理', 'lookups': '域名查询走代理', 'ipv6': 'IPv6 没有绕过代理',
          'around': '程序不能绕开虚拟网卡（含 WebRTC）'}
STATES = {'off': '没有开启', 'normal': '防泄漏已开', 'strict': '防泄漏已开，代理断了就断网',
          'closed': '正在检查，通过前不联网', 'open': '检查已通过，代理断了就断网'}

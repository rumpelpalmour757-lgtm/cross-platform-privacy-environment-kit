"""Windows calls that several parts share: packet filter types, who is signed in, and which network this is."""
import ctypes as C
import hashlib
import ipaddress
import re
import secrets
import sys
import uuid
from functools import cache

# Windows SDK fwpmu.h, fwpmtypes.h and fwptypes.h. Use fixed-width Windows types
# so the serialized plan and its regression tests work on non-Windows hosts too.
U32, U16, U8, PTR, TEXT = C.c_uint32, C.c_uint16, C.c_uint8, C.c_void_p, C.c_wchar_p
ALE_V4 = "c38d57d1-05a7-4c33-904f-7fbceee60e82"
ALE_V6 = "4a72393b-319f-44bc-84c3-ba54dcb3b6b4"
ADDRESS = "b235ae9a-1d64-49b8-a44c-5ff3d9095045"
REMOTE_PORT = "c35a604d-d22b-4e1a-91b4-68f674ee674b"
PROTOCOL = "3971ef2b-623e-4f9a-8cb1-6e79b806b9a7"
SUBLAYER = "5d20125f-f82c-482d-9436-60a697c47bd4"
PERSISTENT, DISABLED = 1, 32
BLOCK, SECURITY_DESCRIPTOR = 0x1001, 14
EQUAL, NOT_EQUAL = 0, 10
FILTER_MISSING, SUBLAYER_MISSING = 0x80320003, 0x80320007
# Read only for authenticated callers and Local Service. No writes to the
# engine ACL, parent containers, or policies owned by other applications.
READ_POLICY = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x80;;;AU)(A;;0x80;;;LS)"


class _Guid(C.Structure):
    _fields_ = [("parts", U32 * 4)]

    def __init__(self, key):
        super().__init__()
        C.memmove(C.byref(self), uuid.UUID(key).bytes_le, 16)


class _Display(C.Structure):
    _fields_ = [("name", TEXT), ("description", TEXT)]


class _Blob(C.Structure):
    _fields_ = [("size", U32), ("data", PTR)]


class _SubLayer(C.Structure):
    _fields_ = [("key", _Guid), ("display", _Display), ("flags", U32),
                ("provider", PTR), ("data", _Blob), ("weight", U16)]


class _Payload(C.Union):
    _fields_ = [("u8", U8), ("u16", U16), ("u32", U32), ("descriptor", C.POINTER(_Blob))]


class _Value(C.Structure):
    _fields_ = [("kind", U32), ("payload", _Payload)]


class _Condition(C.Structure):
    _fields_ = [("key", _Guid), ("match", U32), ("value", _Value)]


class _Action(C.Structure):
    _fields_ = [("kind", U32), ("key", _Guid)]


class _Context(C.Union):
    _fields_ = [("raw", C.c_uint64), ("key", _Guid)]


class _Filter(C.Structure):
    _fields_ = [("key", _Guid), ("display", _Display), ("flags", U32),
                ("provider", PTR), ("data", _Blob), ("layer", _Guid), ("sublayer", _Guid),
                ("weight", _Value), ("count", U32), ("conditions", C.POINTER(_Condition)),
                ("action", _Action), ("context", _Context), ("reserved", PTR),
                ("id", C.c_uint64), ("effective", _Value)]


# Cache only the system library bindings, never account or filter state.
@cache
def _dll(name):
    if sys.platform != "win32" or C.sizeof(PTR) != 8:
        raise OSError("64-bit Windows Python required")
    return C.WinDLL(name + ".dll", winmode=0x800, use_last_error=True)  # SYSTEM32


def _require(result):
    if not result:
        raise C.WinError(C.get_last_error())


def _status(code):
    if code:
        raise OSError(f"Windows API status 0x{code & 0xffffffff:08x}")


# MIB_IPFORWARD_ROW2, with SOCKADDR_INET unions stored inline. Addresses
# are consulted only for equality during one process, never sent or saved.
class _Route(C.Structure):
    _fields_ = [("luid", C.c_uint64), ("index", U32), ("destination", U8 * 28),
                ("prefix", U8), ("padding", U8 * 3), ("gateway", U8 * 28), ("site", U8),
                ("valid", U32), ("preferred", U32), ("metric", U32), ("protocol", U32),
                ("loopback", U8), ("auto", U8), ("publish", U8), ("immortal", U8),
                ("age", U32), ("origin", U32)]


class _Table(C.Structure):
    _fields_ = [("count", U32), ("rows", _Route * 1)]


_LINK_KEY = secrets.token_bytes(32)


def _uplink(row):
    kind, tunnel = row.media_properties[1:3]
    if (row.oper_status != 1 or list(row.admin_and_media) != [1, 1] or row.flags & ~5
            or not any(row.guid) or tunnel or kind not in (6, 62, 69, 71, 117, 160, 243, 244)):
        return False
    if row.flags & 1:  # HardwareInterface, including USB tethering and mobile broadband.
        return True
    # Same narrowly identified external switch exception as v2rayn_watch.
    alias, description = (bytes(text).decode("utf-16-le").partition("\0")[0]
                          for text in (row.alias, row.description))
    return (kind == 6 and re.fullmatch(r"vEthernet(?:\s+\(.+\))?(?:\s+#?\d+)?", alias, re.I)
            and re.fullmatch(r"Hyper-V Virtual Ethernet Adapter(?: #\d+)?", description, re.I))


def _network_token(routes, lookup):
    links, evidence = {}, set()
    for route in routes:
        if route.prefix or route.loopback or not route.valid or not route.luid:
            continue
        family = bytes(route.destination[:2])
        if family != bytes(route.gateway[:2]) or family not in (b"\x02\x00", b"\x17\x00"):
            continue
        field = slice(4, 8) if family == b"\x02\x00" else slice(8, 24)
        if any(route.destination[field]):
            continue
        if route.index not in links:
            links[route.index] = lookup(route.index)
        row = links[route.index]
        if row.luid != route.luid or row.index != route.index:
            return None  # Interface was replaced during this read.
        if not _uplink(row):
            continue
        hop = ipaddress.ip_address(bytes(route.gateway[field]))
        if hop.is_loopback or hop.is_multicast or (hop.version == 4 and hop.is_reserved):
            continue
        # Cellular point-to-point interfaces can have an on-link default.
        if hop.is_unspecified and not (row.media_properties[1] in (243, 244) and row.media_properties[5] == 3):
            continue
        evidence.add(bytes(row.guid) + bytes(row.network_guid) + family + hop.packed)
    if not evidence:
        return None
    return hashlib.blake2s(b"".join(sorted(evidence)), key=_LINK_KEY, digest_size=16).digest()


def network_token():
    """Read live local IPv4/IPv6 defaults. Internet reachability still needs the exit check."""
    try:
        import wifi_observation as interfaces
        if C.sizeof(_Route) != 104 or _Table.rows.offset != 8:
            return None
        api, table = _dll("iphlpapi"), C.POINTER(_Table)()
        _status(api.GetIpForwardTable2(0, C.byref(table)))  # AF_UNSPEC
        try:
            read = interfaces._entry_reader()
            count = table.contents.count
            if not 0 < count <= 262144:
                return None
            routes = (_Route * count).from_address(C.addressof(table.contents.rows))
            return _network_token(routes, lambda i: interfaces.interface_row(read, i, statistics=False))
        finally:
            api.FreeMibTable(table)
    except (ImportError, AttributeError, OSError, ValueError, C.ArgumentError):
        return None


def _sid_text(sid):
    result = TEXT()
    _require(_dll("advapi32").ConvertSidToStringSidW(PTR(sid), C.byref(result)))
    try:
        return result.value
    finally:
        _dll("kernel32").LocalFree(result)


def current_sid():
    # GetCurrentProcessToken() pseudo-handle, TokenUser = 1.
    result, used = C.create_string_buffer(512), U32()
    _require(_dll("advapi32").GetTokenInformation(PTR(-4), 1, result, len(result), C.byref(used)))
    return _sid_text(PTR.from_buffer(result).value)


def _descriptor(sddl):
    ptr, size = PTR(), U32()
    _require(_dll("advapi32").ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, C.byref(ptr), C.byref(size)))
    try:
        return C.string_at(ptr, size.value)
    finally:
        _dll("kernel32").LocalFree(ptr)

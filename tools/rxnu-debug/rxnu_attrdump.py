#!/usr/local/bin/python3
"""rxnu-attrdump: issue a raw getattrlist() with explicit bitmaps and decode the packed reply.

Useful to check exactly what the RXNU kernel returns for the large attribute requests that
CoreFoundation/CoreServices issue (ATTR_CMN_RETURNED_ATTRS + FSOPT_PACK_INVAL_ATTRS).

usage: rxnu-attrdump <path> [cmn=0xd7dfde0d] [dir=0x5] [file=0x3601] [fork=0x350] [opts=0x25]
"""
import ctypes
import struct
import sys

CMN = [  # (bit, name, fixed size or 'ref')
    (0x1, "NAME", "ref"), (0x2, "DEVID", 4), (0x4, "FSID", 8), (0x8, "OBJTYPE", 4), (0x10, "OBJTAG", 4),
    (0x20, "OBJID", 8), (0x40, "OBJPERMANENTID", 8), (0x80, "PAROBJID", 8), (0x100, "SCRIPT", 4),
    (0x200, "CRTIME", 16), (0x400, "MODTIME", 16), (0x800, "CHGTIME", 16), (0x1000, "ACCTIME", 16),
    (0x2000, "BKUPTIME", 16), (0x4000, "FNDRINFO", 32), (0x8000, "OWNERID", 4), (0x10000, "GRPID", 4),
    (0x20000, "ACCESSMASK", 4), (0x40000, "FLAGS", 4), (0x80000, "GEN_COUNT", 4),
    (0x100000, "DOCUMENT_ID", 4), (0x200000, "USERACCESS", 4), (0x400000, "EXTENDED_SECURITY", "ref"),
    (0x800000, "UUID", 16), (0x1000000, "GRPUUID", 16), (0x2000000, "FILEID", 8), (0x4000000, "PARENTID", 8),
    (0x8000000, "FULLPATH", "ref"), (0x10000000, "ADDEDTIME", 16), (0x40000000, "DATA_PROTECT_FLAGS", 4),
]
DIR = [(0x1, "LINKCOUNT", 4), (0x2, "ENTRYCOUNT", 4), (0x4, "MOUNTSTATUS", 4), (0x8, "ALLOCSIZE", 8),
       (0x10, "IOBLOCKSIZE", 4), (0x20, "DATALENGTH", 8)]
FILE = [(0x1, "LINKCOUNT", 4), (0x2, "TOTALSIZE", 8), (0x4, "ALLOCSIZE", 8), (0x8, "IOBLOCKSIZE", 4),
        (0x10, "CLUMPSIZE", 4), (0x20, "DEVTYPE", 4), (0x200, "FORKCOUNT", 4), (0x400, "FORKLIST", "ref"),
        (0x1000, "DATALENGTH", 8), (0x2000, "DATAALLOCSIZE", 8), (0x4000, "DATAEXTENTS", 8),
        (0x8000, "RSRCLENGTH", 8), (0x10000, "RSRCALLOCSIZE", 8), (0x20000, "RSRCEXTENTS", 8)]
FORK = [(0x40, "SYSTEM_FLAGS?", 4), (0x80, "?", 4), (0x200, "RSRCLENGTH(ext)", 8), (0x100, "?", 8)]


class AttrList(ctypes.Structure):
    _fields_ = [("bitmapcount", ctypes.c_ushort), ("reserved", ctypes.c_ushort), ("commonattr", ctypes.c_uint),
                ("volattr", ctypes.c_uint), ("dirattr", ctypes.c_uint), ("fileattr", ctypes.c_uint),
                ("forkattr", ctypes.c_uint)]


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    path = sys.argv[1].encode()
    kv = {"cmn": 0xD7DFDE0D, "dir": 0x5, "file": 0x3601, "fork": 0x350, "opts": 0x25}
    for a in sys.argv[2:]:
        k, v = a.split("=")
        kv[k] = int(v, 0)
    libc = ctypes.CDLL(None, use_errno=True)
    al = AttrList(5, 0, kv["cmn"] | 0x80000000, 0, kv["dir"], kv["file"], kv["fork"])
    buf = ctypes.create_string_buffer(4096)
    r = libc.getattrlist(path, ctypes.byref(al), buf, 4096, kv["opts"])
    if r != 0:
        print("getattrlist failed errno", ctypes.get_errno())
        return 1
    raw = buf.raw
    total = struct.unpack_from("<I", raw, 0)[0]
    rc, rv, rd, rf, rk = struct.unpack_from("<5I", raw, 4)
    print(f"len={total} returned cmn=0x{rc:08x} vol=0x{rv:x} dir=0x{rd:x} file=0x{rf:x} fork=0x{rk:x}")
    off = 24
    objtype = None
    for group, req, ret in (("cmn", CMN, rc), ("dir", DIR, rd), ("file", FILE, rf)):
        if group == "dir" and objtype != 2:
            continue
        if group == "file" and objtype == 2:
            continue
        for bit, name, size in req:
            if not (ret & bit) or bit == 0x80000000:
                continue
            if size == "ref":
                o, ln = struct.unpack_from("<iI", raw, off)
                val = raw[off + o: off + o + ln].rstrip(b"\0")
                print(f"  {group}.{name:20s} @{off:3d} ref(off={o},len={ln}) {val[:80]!r}")
                off += 8
            else:
                data = raw[off:off + size]
                if size == 4:
                    v = struct.unpack("<I", data)[0]
                    if name == "OBJTYPE":
                        objtype = v
                    print(f"  {group}.{name:20s} @{off:3d} 0x{v:x}")
                elif size == 8:
                    print(f"  {group}.{name:20s} @{off:3d} 0x{struct.unpack('<Q', data)[0]:x}")
                else:
                    print(f"  {group}.{name:20s} @{off:3d} {data.hex()}")
                off += size
    print(f"parsed up to offset {off} of {total}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

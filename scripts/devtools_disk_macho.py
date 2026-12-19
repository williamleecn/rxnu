#!/usr/bin/env python3
"""Mach-O Relocation, Ad-hoc Code-Signing & Cross-Toolchain Helpers (Re-exports `devtools_disk_archives`)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
from pathlib import Path
import shutil
import struct

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from devtools_disk_archives import (  # noqa: E402,F401
    APPLE_SDK_URL,
    GHCR_BOTTLES,
    GO_URL,
    HTTP_TIMEOUT_SECS,
    NIX_ARCHIVES,
    NIX_CACHE_BASE,
    NIX_DYLIB_SELECT,
    PYTHON_URL,
    USER_AGENT,
    _read_nar_str,
    curl_bytes,
    download_cached,
    download_ghcr_bottle,
    parse_nix_nar,
)

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC_BE = 0xCAFEBABE
CPU_TYPE_X86_64 = 0x01000007

LC_LOAD_DYLIB = 0x0000000C
LC_ID_DYLIB = 0x0000000D
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_RPATH = 0x8000001C
LC_REEXPORT_DYLIB = 0x8000001F
LC_CODE_SIGNATURE = 0x0000001D

CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_BLOBWRAPPER = 0xFADE0B01
CSMAGIC_SUPERBLOB = 0xFADE0CC0
CSSLOT_CODEDIRECTORY = 0
CSSLOT_ALTERNATE_CODEDIRECTORIES = 0x1000
CSSLOT_SIGNATURESLOT = 0x10000
CS_ADHOC = 0x00000002
CS_HASHTYPE_SHA1 = 1
CS_HASHTYPE_SHA256 = 2


def extract_x86_64_macho(raw: bytes) -> bytes:
    """Unwraps an `x86_64` (`0x01000007`) thin `0xFEEDFACF` slice from thin or Universal Mach-O."""
    if len(raw) < 32:
        raise ValueError("File too small to be a 64-bit Mach-O binary")
    be_magic = struct.unpack(">I", raw[:4])[0]
    if be_magic == FAT_MAGIC_BE:
        nfat = struct.unpack(">I", raw[4:8])[0]
        for idx in range(nfat):
            cputype, _sub, off, sz, _align = struct.unpack(">IIIII", raw[8 + idx * 20 : 28 + idx * 20])
            if cputype == CPU_TYPE_X86_64:
                raw = raw[off : off + sz]
                break
        else:
            raise ValueError("Universal Fat Mach-O contains no CPU_TYPE_X86_64 slice")
    magic, cputype = struct.unpack("<II", raw[:8])
    if magic != MH_MAGIC_64 or cputype != CPU_TYPE_X86_64:
        raise ValueError(f"Expected x86_64 MH_MAGIC_64 (0xfeedfacf/0x1000007), got {hex(magic)}/{hex(cputype)}")
    return raw


def inspect_macho(raw: bytes) -> dict:
    """Parses 64-bit `x86_64` Mach-O header, load commands, dylibs, rpaths, and `LC_CODE_SIGNATURE`."""
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack("<IIIIIIII", raw[:32])
    if magic != MH_MAGIC_64 or cputype != CPU_TYPE_X86_64:
        raise ValueError(f"Not an x86_64 64-bit Mach-O: magic={hex(magic)} cputype={hex(cputype)}")
    pos = 32
    dylibs: list[str] = []
    rpaths: list[str] = []
    id_dylib: str | None = None
    codesig: tuple[int, int] | None = None

    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", raw[pos : pos + 8])
        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB):
            so = struct.unpack("<I", raw[pos + 8 : pos + 12])[0]
            dylibs.append(raw[pos + so : pos + cmdsize].split(b"\x00", 1)[0].decode("utf-8", errors="replace"))
        elif cmd == LC_ID_DYLIB:
            so = struct.unpack("<I", raw[pos + 8 : pos + 12])[0]
            id_dylib = raw[pos + so : pos + cmdsize].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        elif cmd == LC_RPATH:
            so = struct.unpack("<I", raw[pos + 8 : pos + 12])[0]
            rpaths.append(raw[pos + so : pos + cmdsize].split(b"\x00", 1)[0].decode("utf-8", errors="replace"))
        elif cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            codesig = struct.unpack("<II", raw[pos + 8 : pos + 16])
        pos += cmdsize

    return {
        "magic": f"0x{magic:08x}", "cputype": f"0x{cputype:08x}", "cpusubtype": f"0x{cpusubtype:08x}",
        "filetype": filetype, "size_bytes": len(raw), "ncmds": ncmds, "sizeofcmds": sizeofcmds,
        "flags": f"0x{flags:08x}", "id_dylib": id_dylib, "load_dylibs": dylibs, "rpaths": rpaths, "codesig": codesig,
    }


def refresh_adhoc_codesignature_inplace(buf: bytearray, sig_off: int, sig_sz: int) -> None:
    """Recomputes all `CS_CodeDirectory` page digests (SHA-256/SHA-1) and marks ad-hoc signature valid."""
    if sig_off + 12 > len(buf) or sig_sz < 12:
        return
    sb_magic, sb_len, sb_count = struct.unpack(">III", buf[sig_off : sig_off + 12])
    if sb_magic != CSMAGIC_SUPERBLOB:
        return
    total_end = min(len(buf), sig_off + min(sig_sz, sb_len))

    for i in range(sb_count):
        idx_off = sig_off + 12 + i * 8
        if idx_off + 8 > total_end:
            break
        slot_type, rel_off = struct.unpack(">II", buf[idx_off : idx_off + 8])
        abs_off = sig_off + rel_off
        if abs_off + 8 > total_end:
            continue
        sub_magic, sub_len = struct.unpack(">II", buf[abs_off : abs_off + 8])
        if abs_off + sub_len > total_end:
            continue

        if slot_type == CSSLOT_SIGNATURESLOT and sub_magic == CSMAGIC_BLOBWRAPPER and sub_len > 8:
            struct.pack_into(">I", buf, abs_off + 4, 8)
            for z in range(abs_off + 8, abs_off + sub_len):
                buf[z] = 0
        elif (
            slot_type == CSSLOT_CODEDIRECTORY
            or (CSSLOT_ALTERNATE_CODEDIRECTORIES <= slot_type < CSSLOT_ALTERNATE_CODEDIRECTORIES + 8)
        ) and sub_magic == CSMAGIC_CODEDIRECTORY and sub_len >= 44:
            cd_ver, cd_flags, hash_off, _id_off, _n_spec, n_code, cl32 = struct.unpack(
                ">IIIIIII", buf[abs_off + 8 : abs_off + 36]
            )
            hash_sz, hash_tp, page_shift = buf[abs_off + 36], buf[abs_off + 37], buf[abs_off + 39]
            page_sz = 1 << page_shift if page_shift < 30 else 4096
            code_limit = cl32
            if cd_ver >= 0x00020300 and sub_len >= 64:
                cl64 = struct.unpack(">Q", buf[abs_off + 56 : abs_off + 64])[0]
                if cl64 != 0:
                    code_limit = cl64
            struct.pack_into(">I", buf, abs_off + 12, cd_flags | CS_ADHOC)
            if hash_tp == CS_HASHTYPE_SHA256 and hash_sz == 32:
                hasher = hashlib.sha256
            elif hash_tp == CS_HASHTYPE_SHA1 and hash_sz == 20:
                hasher = hashlib.sha1
            else:
                continue
            for slot in range(n_code):
                p_start = slot * page_sz
                p_end = min(p_start + page_sz, code_limit)
                if p_start >= code_limit:
                    break
                dst_h = abs_off + hash_off + slot * hash_sz
                if dst_h + hash_sz <= abs_off + sub_len:
                    buf[dst_h : dst_h + hash_sz] = hasher(buf[p_start:p_end]).digest()


def relocate_macho_for_usr_local(raw: bytes, loader_lib_prefix: str, dylib_install_name: str | None = None) -> bytes:
    """Rewrites `/nix/store/...` and `@@HOMEBREW_...@@` load commands in-place to `@loader_path` and re-signs."""
    buf = bytearray(extract_x86_64_macho(raw))
    ncmds = struct.unpack("<I", buf[16:20])[0]
    pos, modified, codesig = 32, False, None

    def rewrite_cmd_str(cmd_pos: int, cmd_sz: int, new_s: str) -> None:
        nonlocal modified
        so = struct.unpack("<I", buf[cmd_pos + 8 : cmd_pos + 12])[0]
        avail, enc = cmd_sz - so, new_s.encode("utf-8")
        if len(enc) + 1 > avail:
            raise ValueError(f"Replacement Mach-O path {new_s!r} exceeds cmdsize slot ({avail}B)")
        buf[cmd_pos + so : cmd_pos + cmd_sz] = enc + b"\x00" * (avail - len(enc))
        modified = True

    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", buf[pos : pos + 8])
        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB):
            so = struct.unpack("<I", buf[pos + 8 : pos + 12])[0]
            cur = buf[pos + so : pos + cmdsize].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if cur.startswith(("/nix/store/", "@@HOMEBREW_PREFIX@@/", "@@HOMEBREW_CELLAR@@/")):
                rewrite_cmd_str(pos, cmdsize, f"{loader_lib_prefix}/{Path(cur).name}")
        elif cmd == LC_ID_DYLIB:
            so = struct.unpack("<I", buf[pos + 8 : pos + 12])[0]
            cur = buf[pos + so : pos + cmdsize].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if dylib_install_name and cur.startswith(("/nix/store/", "@@HOMEBREW_", "/install/")):
                target_id = f"/usr/local/lib/{dylib_install_name}"
                if len(target_id.encode("utf-8")) + 1 <= (cmdsize - so):
                    rewrite_cmd_str(pos, cmdsize, target_id)
        elif cmd == LC_RPATH:
            so = struct.unpack("<I", buf[pos + 8 : pos + 12])[0]
            cur = buf[pos + so : pos + cmdsize].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if cur.startswith(("/nix/store/", "@@HOMEBREW_")):
                rewrite_cmd_str(pos, cmdsize, loader_lib_prefix)
        elif cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            codesig = struct.unpack("<II", buf[pos + 8 : pos + 16])
        pos += cmdsize

    if modified and codesig is not None:
        refresh_adhoc_codesignature_inplace(buf, codesig[0], codesig[1])
    return bytes(buf)


def verify_codesig_page0(raw: bytes) -> bool:
    info = inspect_macho(raw)
    if info["codesig"] is None:
        return True
    sig_off, _sig_sz = info["codesig"]
    if struct.unpack(">I", raw[sig_off : sig_off + 4])[0] != CSMAGIC_SUPERBLOB:
        return True
    _, _sb_len, sb_count = struct.unpack(">III", raw[sig_off : sig_off + 12])
    for i in range(sb_count):
        slot_type, rel_off = struct.unpack(">II", raw[sig_off + 12 + i * 8 : sig_off + 20 + i * 8])
        abs_off = sig_off + rel_off
        sub_magic, _sub_len = struct.unpack(">II", raw[abs_off : abs_off + 8])
        if slot_type == CSSLOT_CODEDIRECTORY and sub_magic == CSMAGIC_CODEDIRECTORY:
            hash_off, _id, _ns, n_code, cl32 = struct.unpack(">IIIII", raw[abs_off + 16 : abs_off + 36])
            hash_sz, hash_tp, page_sz = raw[abs_off + 36], raw[abs_off + 37], 1 << raw[abs_off + 39]
            if n_code > 0 and hash_tp == CS_HASHTYPE_SHA256 and hash_sz == 32:
                expected = raw[abs_off + hash_off : abs_off + hash_off + 32]
                return expected == hashlib.sha256(raw[0 : min(page_sz, cl32)]).digest()
    return True


def verify_codesig_all_pages(raw: bytes) -> bool:
    """Verifies SHA-256 `CS_CodeDirectory` across every 4 KiB page (`0 .. nCodeSlots-1`)."""
    info = inspect_macho(raw)
    if info["codesig"] is None:
        return False
    sig_off, sig_sz = info["codesig"]
    sb = raw[sig_off : sig_off + sig_sz]
    if len(sb) < 12 or struct.unpack(">I", sb[:4])[0] != CSMAGIC_SUPERBLOB:
        return False
    _, _sb_len, sb_count = struct.unpack(">III", sb[:12])
    checked = 0
    for i in range(sb_count):
        slot_type, rel_off = struct.unpack(">II", sb[12 + i * 8 : 20 + i * 8])
        if slot_type not in (CSSLOT_CODEDIRECTORY, CSSLOT_ALTERNATE_CODEDIRECTORIES):
            continue
        cd = sb[rel_off:]
        if len(cd) < 40 or struct.unpack(">I", cd[:4])[0] != CSMAGIC_CODEDIRECTORY:
            return False
        hash_off, _ident_off, _n_spec, n_code, code_limit = struct.unpack(">IIIII", cd[16:36])
        hash_sz, hash_tp, page_sz = cd[36], cd[37], 1 << cd[39]
        if hash_tp != CS_HASHTYPE_SHA256 or hash_sz != 32:
            continue
        for slot in range(n_code):
            p_start, p_end = slot * page_sz, min((slot + 1) * page_sz, code_limit)
            if hashlib.sha256(raw[p_start:p_end]).digest() != cd[hash_off + slot * 32 : hash_off + (slot + 1) * 32]:
                return False
        checked += 1
    return checked > 0


def extract_macho_exports_trie_symbols(raw: bytes) -> set[str]:
    """Walks `LC_DYLD_EXPORTS_TRIE` (`0x80000033`) or `LC_DYLD_INFO_ONLY` (`0x80000022`) ULEB128 exports trie."""
    ncmds = struct.unpack("<I", raw[16:20])[0]
    pos = trie_off = trie_sz = 0
    pos = 32
    for _ in range(ncmds):
        cmd, csz = struct.unpack("<II", raw[pos : pos + 8])
        if cmd == 0x80000033 and csz >= 16:
            trie_off, trie_sz = struct.unpack("<II", raw[pos + 8 : pos + 16])
            break
        if cmd in (0x22, 0x80000022) and csz >= 48:
            trie_off, trie_sz = struct.unpack("<II", raw[pos + 40 : pos + 48])
        pos += csz
    if trie_sz == 0:
        return set()
    trie = raw[trie_off : trie_off + trie_sz]

    def read_uleb(p: int) -> tuple[int, int]:
        res = sh = 0
        while True:
            byte = trie[p]
            p += 1
            res |= (byte & 0x7F) << sh
            if not (byte & 0x80):
                return res, p
            sh += 7

    found: set[str] = set()

    def walk(node_off: int, prefix: str) -> None:
        tsz, p = read_uleb(node_off)
        if tsz > 0:
            found.add(prefix)
        p += tsz
        ccnt, p = trie[p], p + 1
        for _ in range(ccnt):
            end = trie.index(0, p)
            edge = trie[p:end].decode("utf-8", errors="replace")
            coff, p = read_uleb(end + 1)
            walk(coff, prefix + edge)

    walk(0, "")
    return found


def resolve_host_darwin_cross_toolchain() -> tuple[str, list[str]]:
    """Resolves host `clang` and Mach-O `ld64.lld` / `rust-lld -flavor darwin` linker."""
    clang_bin = next(
        (shutil.which(c) for c in ("clang", "clang-18", "clang-17", "clang-16", "clang-15", "clang-14") if shutil.which(c)),
        None,
    )
    if not clang_bin:
        raise RuntimeError("Host `clang` is required to cross-compile x86_64-apple-darwin24 standalone dylibs")
    ld_cmd: list[str] | None = None
    for cand in ("ld64.lld", "ld64.lld-18", "ld64.lld-17", "ld64.lld-16", "ld64.lld-15", "ld64.lld-14", "/usr/lib/llvm-14/bin/ld64.lld"):
        if resolved := (cand if Path(cand).is_file() else shutil.which(cand)):
            ld_cmd = [resolved]
            break
    if ld_cmd is None:
        for fc in (shutil.which("lld"), "/usr/local/rustup/toolchains/stable-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"):
            if fc and Path(fc).is_file():
                ld_cmd = [fc, "-flavor", "darwin"]
                break
    if ld_cmd is None:
        raise RuntimeError("Host `ld64.lld` / `lld` is required to link x86_64-apple-darwin24 standalone dylibs")
    return clang_bin, ld_cmd

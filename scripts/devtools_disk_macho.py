#!/usr/bin/env python3
"""Upstream Archive Fetchers, Nix NAR Parser, Mach-O Relocation & Ad-hoc Code-Signing."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess

USER_AGENT = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)
HTTP_TIMEOUT_SECS = 60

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

GO_URL = "https://dl.google.com/go/go1.23.6.darwin-amd64.tar.gz"
PYTHON_URL = (
    "https://github.com/astral-sh/python-build-standalone/releases/download/"
    "20250115/cpython-3.12.8+20250115-x86_64-apple-darwin-install_only.tar.gz"
)
APPLE_SDK_URL = (
    "https://swcdn.apple.com/content/downloads/61/45/072-44426-A_16242I3TPF/"
    "74lkhd4yt26hcrwgpibrqtltf7yth9kc5w/CLTools_macOSNMOS_SDK.pkg"
)

NIX_CACHE_BASE = "https://cache.nixos.org"
NIX_ARCHIVES = {
    "top-139.40.2": "nar/10bhcxp09gjsyy1yhx1ggvpdv5qq8ian3p4aibz9ja9cdgf57dms.nar.xz",
    "clang-18.1.8": "nar/1pwza18q2jk7w16r01z27imc1m9ivc4wlfrgay6papdc7fwzaps1.nar.xz",
    "lld-18.1.8": "nar/1f8n2s3yh2823xfimwyjbjnf803kgsb4r3hli109gbsmdw27s7p1.nar.xz",
    "llvm-18.1.8-lib": "nar/0dipph4ap72zcg5pwppisim4q23rz48b0ayswncjsb744wqg8vx9.nar.xz",
    "clang-18.1.8-lib": "nar/1di3zljv0vm2b16zq2p05i2625d4l4yp6pa6d5ajsq3hxacq5dad.nar.xz",
    "libcxx-16.0.6": "nar/12950hfazh61v23p9binlcrgb9jv38ar24vl1kxjy3y83jgarwzb.nar.xz",
    "zlib-1.3.1": "nar/0kpqammdxfiwji35mqkr1kdgpk7c2f6vjxzgrdlxpvapmydylsqf.nar.xz",
    "libutil-72": "nar/12v7606p74ldzzdk1clgl7x9pg7zfg9nlnncf3hff65xwm95shnw.nar.xz",
    "ncurses-6.4": "nar/0ziqhd9mp7b7ljdbiqllg8d1bnkp0c1c7dxs19rxs01njfcajpkz.nar.xz",
    "libxml2-2.13.8": "nar/0zzsaxdhhclmknsrk53h099bxz7jjibkhp61mcwr3vgg0g28pkmw.nar.xz",
    "libffi-3.4.6": "nar/0sj3iyq7lkw43f458bxr55p1x0bfnqawcp0wns87bhghrhq99492.nar.xz",
    "libiconv-109": "nar/1rs1ypl88rph3akpnjgwlcpxly8zpz9661g1vjg059h0b53r8qpb.nar.xz",
}

GHCR_BOTTLES = [
    ("git-2.49.0.sonoma", "homebrew/core/git", "2.49.0", "sonoma"),
    ("pcre2-10.47_1.sonoma", "homebrew/core/pcre2", "10.47_1-1", "sonoma"),
    ("gettext-1.0.sonoma", "homebrew/core/gettext", "1.0-1", "sonoma"),
]

NIX_DYLIB_SELECT = {
    "llvm-18.1.8-lib": [("/lib/libLLVM.dylib", "libLLVM.dylib")],
    "clang-18.1.8-lib": [("/lib/libclang-cpp.dylib", "libclang-cpp.dylib")],
    "libcxx-16.0.6": [
        ("/lib/libc++.1.0.dylib", "libc++.1.0.dylib"),
        ("/lib/libc++abi.1.0.dylib", "libc++abi.1.dylib"),
    ],
    "zlib-1.3.1": [("/lib/libz.1.3.1.dylib", "libz.dylib")],
    "libutil-72": [("/lib/libutil.dylib", "libutil.dylib")],
    "ncurses-6.4": [
        ("/lib/libncursesw.6.dylib", "libncursesw.6.dylib"),
        ("/lib/libpanelw.6.dylib", "libpanelw.6.dylib"),
    ],
    "libxml2-2.13.8": [("/lib/libxml2.2.dylib", "libxml2.2.dylib")],
    "libffi-3.4.6": [("/lib/libffi.8.dylib", "libffi.8.dylib")],
    "libiconv-109": [
        ("/lib/libiconv.2.dylib", "libiconv.2.dylib"),
        ("/lib/libcharset.1.dylib", "libcharset.1.dylib"),
    ],
}


def curl_bytes(url: str, headers: tuple[str, ...] = ()) -> bytes:
    cmd = ["curl", "-fsSL", "--max-time", str(HTTP_TIMEOUT_SECS), "-A", USER_AGENT]
    for h in headers:
        cmd.extend(["-H", h])
    cmd.append(url)
    return subprocess.check_output(cmd)


def download_cached(url: str, dst: Path, headers: tuple[str, ...] = ()) -> Path:
    if dst.exists() and dst.stat().st_size > 0:
        return dst
    dst.parent.mkdir(parents=True, exist_ok=True)
    part = dst.with_suffix(dst.suffix + ".part")
    cmd = ["curl", "-fsSL", "--max-time", str(HTTP_TIMEOUT_SECS), "-A", USER_AGENT]
    for h in headers:
        cmd.extend(["-H", h])
    cmd.extend(["-o", str(part), url])
    subprocess.run(cmd, check=True)
    part.rename(dst)
    return dst


def download_ghcr_bottle(cache_dir: Path, label: str, repo: str, tag: str, os_tag: str) -> Path:
    dst = cache_dir / f"{label}.bottle.tar.gz"
    if dst.exists() and dst.stat().st_size > 0:
        return dst
    tok_json = json.loads(
        curl_bytes(f"https://ghcr.io/token?service=ghcr.io&scope=repository:{repo}:pull").decode("utf-8")
    )
    token = tok_json["token"]
    idx = json.loads(
        curl_bytes(
            f"https://ghcr.io/v2/{repo}/manifests/{tag}",
            headers=(
                f"Authorization: Bearer {token}",
                "Accept: application/vnd.oci.image.index.v1+json",
            ),
        ).decode("utf-8")
    )
    mf_digest = None
    for m in idx.get("manifests", []):
        plat = m.get("platform", {})
        ref = m.get("annotations", {}).get("org.opencontainers.image.ref.name", "")
        if plat.get("os") == "darwin" and plat.get("architecture") == "amd64" and os_tag in ref:
            mf_digest = m["digest"]
            break
    if not mf_digest:
        raise RuntimeError(f"No darwin/amd64 {os_tag} bottle found in GHCR {repo}:{tag}")
    mf = json.loads(
        curl_bytes(
            f"https://ghcr.io/v2/{repo}/manifests/{mf_digest}",
            headers=(
                f"Authorization: Bearer {token}",
                "Accept: application/vnd.oci.image.manifest.v1+json",
            ),
        ).decode("utf-8")
    )
    blob_digest = mf["layers"][0]["digest"]
    return download_cached(
        f"https://ghcr.io/v2/{repo}/blobs/{blob_digest}",
        dst,
        headers=(f"Authorization: Bearer {token}",),
    )


def _read_nar_str(buf: bytes, pos: int) -> tuple[bytes, int]:
    ln = struct.unpack("<Q", buf[pos : pos + 8])[0]
    pos += 8
    s = buf[pos : pos + ln]
    pad = (8 - (ln % 8)) % 8
    return s, pos + ln + pad


def parse_nix_nar(nar_bytes: bytes) -> dict[str, tuple[bytes, bool, str | None]]:
    """Parses a `nix-archive-1` stream into `{path: (data, is_exec, symlink_target)}`."""
    files: dict[str, tuple[bytes, bool, str | None]] = {}
    magic, pos = _read_nar_str(nar_bytes, 0)
    if magic != b"nix-archive-1":
        raise RuntimeError(f"Invalid NAR magic: {magic!r}")

    def walk(cur_pos: int, cur_path: str) -> int:
        tok, cur_pos = _read_nar_str(nar_bytes, cur_pos)
        assert tok == b"("
        _, cur_pos = _read_nar_str(nar_bytes, cur_pos)
        tp, cur_pos = _read_nar_str(nar_bytes, cur_pos)
        if tp == b"regular":
            nxt, cur_pos = _read_nar_str(nar_bytes, cur_pos)
            is_exec = False
            if nxt == b"executable":
                _, cur_pos = _read_nar_str(nar_bytes, cur_pos)
                is_exec = True
                nxt, cur_pos = _read_nar_str(nar_bytes, cur_pos)
            assert nxt == b"contents"
            data, cur_pos = _read_nar_str(nar_bytes, cur_pos)
            end_tok, cur_pos = _read_nar_str(nar_bytes, cur_pos)
            assert end_tok == b")"
            files[cur_path] = (data, is_exec, None)
            return cur_pos
        if tp == b"symlink":
            _, cur_pos = _read_nar_str(nar_bytes, cur_pos)
            tgt, cur_pos = _read_nar_str(nar_bytes, cur_pos)
            end_tok, cur_pos = _read_nar_str(nar_bytes, cur_pos)
            assert end_tok == b")"
            files[cur_path] = (b"", False, tgt.decode("utf-8", errors="replace"))
            return cur_pos
        if tp == b"directory":
            while True:
                nxt, cur_pos = _read_nar_str(nar_bytes, cur_pos)
                if nxt == b")":
                    return cur_pos
                assert nxt == b"entry"
                _, cur_pos = _read_nar_str(nar_bytes, cur_pos)
                _, cur_pos = _read_nar_str(nar_bytes, cur_pos)
                nm, cur_pos = _read_nar_str(nar_bytes, cur_pos)
                _, cur_pos = _read_nar_str(nar_bytes, cur_pos)
                cur_pos = walk(cur_pos, f"{cur_path}/{nm.decode('utf-8', errors='replace')}")
                _, cur_pos = _read_nar_str(nar_bytes, cur_pos)
        raise RuntimeError(f"Unsupported NAR entry type: {tp!r}")

    walk(pos, "")
    return files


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
            s = raw[pos + so : pos + cmdsize].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            dylibs.append(s)
        elif cmd == LC_ID_DYLIB:
            so = struct.unpack("<I", raw[pos + 8 : pos + 12])[0]
            id_dylib = raw[pos + so : pos + cmdsize].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        elif cmd == LC_RPATH:
            so = struct.unpack("<I", raw[pos + 8 : pos + 12])[0]
            s = raw[pos + so : pos + cmdsize].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            rpaths.append(s)
        elif cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            doff, dsz = struct.unpack("<II", raw[pos + 8 : pos + 16])
            codesig = (doff, dsz)
        pos += cmdsize

    return {
        "magic": f"0x{magic:08x}",
        "cputype": f"0x{cputype:08x}",
        "cpusubtype": f"0x{cpusubtype:08x}",
        "filetype": filetype,
        "size_bytes": len(raw),
        "ncmds": ncmds,
        "sizeofcmds": sizeofcmds,
        "flags": f"0x{flags:08x}",
        "id_dylib": id_dylib,
        "load_dylibs": dylibs,
        "rpaths": rpaths,
        "codesig": codesig,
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
            hash_sz = buf[abs_off + 36]
            hash_tp = buf[abs_off + 37]
            page_shift = buf[abs_off + 39]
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
                digest = hasher(buf[p_start:p_end]).digest()
                dst_h = abs_off + hash_off + slot * hash_sz
                if dst_h + hash_sz <= abs_off + sub_len:
                    buf[dst_h : dst_h + hash_sz] = digest


def relocate_macho_for_usr_local(raw: bytes, loader_lib_prefix: str, dylib_install_name: str | None = None) -> bytes:
    """Rewrites `/nix/store/...` and `@@HOMEBREW_...@@` load commands in-place to `@loader_path` and re-signs."""
    thin = extract_x86_64_macho(raw)
    buf = bytearray(thin)
    ncmds = struct.unpack("<I", buf[16:20])[0]
    pos = 32
    modified = False
    codesig: tuple[int, int] | None = None

    def rewrite_cmd_str(cmd_pos: int, cmd_sz: int, new_s: str) -> None:
        nonlocal modified
        so = struct.unpack("<I", buf[cmd_pos + 8 : cmd_pos + 12])[0]
        avail = cmd_sz - so
        enc = new_s.encode("utf-8")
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
                soname = Path(cur).name
                rewrite_cmd_str(pos, cmdsize, f"{loader_lib_prefix}/{soname}")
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
            doff, dsz = struct.unpack("<II", buf[pos + 8 : pos + 16])
            codesig = (doff, dsz)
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
            hash_off = struct.unpack(">I", raw[abs_off + 16 : abs_off + 20])[0]
            n_code = struct.unpack(">I", raw[abs_off + 28 : abs_off + 32])[0]
            cl32 = struct.unpack(">I", raw[abs_off + 32 : abs_off + 36])[0]
            hash_sz = raw[abs_off + 36]
            hash_tp = raw[abs_off + 37]
            page_sz = 1 << raw[abs_off + 39]
            if n_code > 0 and hash_tp == CS_HASHTYPE_SHA256 and hash_sz == 32:
                expected = raw[abs_off + hash_off : abs_off + hash_off + 32]
                actual = hashlib.sha256(raw[0 : min(page_sz, cl32)]).digest()
                return expected == actual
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
        hash_sz = cd[36]
        hash_tp = cd[37]
        page_sz = 1 << cd[39]
        if hash_tp != CS_HASHTYPE_SHA256 or hash_sz != 32:
            continue
        for slot in range(n_code):
            p_start = slot * page_sz
            p_end = min(p_start + page_sz, code_limit)
            if hashlib.sha256(raw[p_start:p_end]).digest() != cd[hash_off + slot * 32 : hash_off + (slot + 1) * 32]:
                return False
        checked += 1
    return checked > 0


def extract_macho_exports_trie_symbols(raw: bytes) -> set[str]:
    """Walks `LC_DYLD_EXPORTS_TRIE` (`0x80000033`) or `LC_DYLD_INFO_ONLY` (`0x80000022`) ULEB128 exports trie."""
    ncmds = struct.unpack("<I", raw[16:20])[0]
    pos = 32
    trie_off = trie_sz = 0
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
        tstart = p
        if tsz > 0:
            found.add(prefix)
        p = tstart + tsz
        ccnt = trie[p]
        p += 1
        for _ in range(ccnt):
            end = trie.index(0, p)
            edge = trie[p:end].decode("utf-8", errors="replace")
            p = end + 1
            coff, p = read_uleb(p)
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
        resolved = cand if Path(cand).is_file() else shutil.which(cand)
        if resolved:
            ld_cmd = [resolved]
            break
    if ld_cmd is None:
        for flavor_cand in (
            shutil.which("lld"),
            "/usr/local/rustup/toolchains/stable-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld",
        ):
            if flavor_cand and Path(flavor_cand).is_file():
                ld_cmd = [flavor_cand, "-flavor", "darwin"]
                break
    if ld_cmd is None:
        raise RuntimeError("Host `ld64.lld` / `lld` is required to link x86_64-apple-darwin24 standalone dylibs")
    return clang_bin, ld_cmd

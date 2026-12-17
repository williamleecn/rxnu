#!/usr/bin/env python3
"""Reproducible External `RXNUDEV1` macOS `x86_64` Developer Toolchain Disk Builder.

Wave 1 Track A2 + Wave 4 Track 1 (`scripts/build_macos_devtools_disk.py`):
Downloads, verifies, relocates (`@loader_path`), ad-hoc SHA-256 `CS_CodeDirectory`
re-signs, and packs genuine native `x86_64-apple-darwin` (`0xFEEDFACF`,
`CPU_TYPE_X86_64 = 0x01000007`) CLI & developer toolchains into a mountable
CRC32-signed UEFI GPT + FAT32 VFAT (`RXNUDEV1`) `/usr/local` disk image:
  1. `top`     — Apple open-source `top-139.40.2` (`x86_64-apple-darwin`)
  2. `clang`   — LLVM/Clang `18.1.8` + `lld` / `ld64.lld` Mach-O linker + Tahoe-native `MacOSX26.7.sdk` (`x86_64-apple-macos26.0`)
  3. `go`      — Official Go `1.23.6` `darwin-amd64` (`go`, `gofmt`, `compile`, `link`, `asm`, `pkg/include/*`, stdlib)
  4. `git`     — Homebrew GHCR `git 2.49.0` (`sonoma` `x86_64`) + `git-remote-https` + `/usr/local/{opt/git/,}share/git-core/templates`
  5. `python3` — `astral-sh/python-build-standalone` CPython `3.12.8` (`x86_64-apple-darwin`)
  6. Standalone Darwin overlays in `/usr/local/lib`:
       - `libsbuf.dylib` (`/usr/lib/libsbuf.dylib` `1.0.0`, 29/29 SDK exports for `uptime`, `w`, `apply`)
       - `libpanel.5.4.dylib` (`/usr/lib/libpanel.5.4.dylib` `5.4.0`, 15/15 SDK exports for `python3` / `libpython3.12.dylib`)

Rule 5 compliant: zero binary blobs committed to git; caches upstream archives in
`<tempdir>/rxnu_macos_devtools_cache` (or `--cache-dir`).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import lzma
import os
import shutil
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import xml.etree.ElementTree as ET
import zlib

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

SECTOR_SIZE = 512
GPT_PART1_FIRST_LBA = 2048
VOLUME_LABEL = "RXNUDEV1"

# Mixed-endian Microsoft Basic Data Partition Type GUID: EBD0A0A2-B9E5-4433-87C0-68B6B72699C7
MSFT_BASIC_DATA_PART_TYPE_GUID = bytes([
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
    0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
])
DISK_GUID_RXNUDEV1 = bytes([
    0x52, 0x58, 0x4E, 0x55, 0x44, 0x45, 0x56, 0x31,
    0x86, 0x64, 0x00, 0x15, 0x02, 0x24, 0xC1, 0x01,
])
PART_GUID_RXNUDEV1 = bytes([
    0x52, 0x58, 0x4E, 0x55, 0x55, 0x53, 0x52, 0x4C,
    0x4F, 0x43, 0x41, 0x4C, 0x00, 0x00, 0x00, 0x01,
])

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

# Complete closed-world dylibs installed into `/lib/` on the `RXNUDEV1` (`/usr/local`) disk image:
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
    cmd = [
        "curl",
        "-fsSL",
        "--max-time",
        str(HTTP_TIMEOUT_SECS),
        "-A",
        USER_AGENT,
    ]
    for h in headers:
        cmd.extend(["-H", h])
    cmd.append(url)
    return subprocess.check_output(cmd)


def download_cached(url: str, dst: Path, headers: tuple[str, ...] = ()) -> Path:
    if dst.exists() and dst.stat().st_size > 0:
        return dst
    dst.parent.mkdir(parents=True, exist_ok=True)
    part = dst.with_suffix(dst.suffix + ".part")
    cmd = [
        "curl",
        "-fsSL",
        "--max-time",
        str(HTTP_TIMEOUT_SECS),
        "-A",
        USER_AGENT,
    ]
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
        _, cur_pos = _read_nar_str(nar_bytes, cur_pos)  # "type"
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
            _, cur_pos = _read_nar_str(nar_bytes, cur_pos)  # "target"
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
                _, cur_pos = _read_nar_str(nar_bytes, cur_pos)  # "("
                _, cur_pos = _read_nar_str(nar_bytes, cur_pos)  # "name"
                nm, cur_pos = _read_nar_str(nar_bytes, cur_pos)
                _, cur_pos = _read_nar_str(nar_bytes, cur_pos)  # "node"
                cur_pos = walk(cur_pos, f"{cur_path}/{nm.decode('utf-8', errors='replace')}")
                _, cur_pos = _read_nar_str(nar_bytes, cur_pos)  # ")"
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


LIBSBUF_TBD_EXPORTS = (
    "_usbuf_bcat",
    "_usbuf_bcpy",
    "_usbuf_cat",
    "_usbuf_clear",
    "_usbuf_clear_flags",
    "_usbuf_count_drain",
    "_usbuf_cpy",
    "_usbuf_data",
    "_usbuf_delete",
    "_usbuf_done",
    "_usbuf_drain",
    "_usbuf_end_section",
    "_usbuf_error",
    "_usbuf_finish",
    "_usbuf_get_flags",
    "_usbuf_hexdump",
    "_usbuf_len",
    "_usbuf_new",
    "_usbuf_nl_terminate",
    "_usbuf_printf",
    "_usbuf_printf_drain",
    "_usbuf_putbuf",
    "_usbuf_putc",
    "_usbuf_set_drain",
    "_usbuf_set_flags",
    "_usbuf_setpos",
    "_usbuf_start_section",
    "_usbuf_trim",
    "_usbuf_vprintf",
)

LIBPANEL_INSTALL_NAME = "/usr/lib/libpanel.5.4.dylib"
LIBPANEL_VERSION = "5.4.0"

# Exact 15 symbols exported by MacOSX26.7.sdk/usr/lib/libpanel.5.4.tbd
# (covers all 14 symbols imported by CPython 3.12.8 `libpython3.12.dylib` + `_panel_window`).
LIBPANEL_TBD_EXPORTS = (
    "_bottom_panel",
    "_del_panel",
    "_hide_panel",
    "_move_panel",
    "_new_panel",
    "_panel_above",
    "_panel_below",
    "_panel_hidden",
    "_panel_userptr",
    "_panel_window",
    "_replace_panel",
    "_set_panel_userptr",
    "_show_panel",
    "_top_panel",
    "_update_panels",
)

_TBD_HEADER = ("-" * 3) + " !tapi-tbd\n"

MINIMAL_LIBSYSTEM_TBD = _TBD_HEADER + """tbd-version:     4
targets:         [ x86_64-macos ]
install-name:    '/usr/lib/libSystem.B.dylib'
current-version: 1351.0.0
compatibility-version: 1.0.0
exports:
  - targets:         [ x86_64-macos ]
    symbols:         [ ___error, ___stack_chk_fail, ___stack_chk_guard, _calloc, _free,
                       _malloc, _memcpy, _memset, _printf, _realloc, _strlen, _vsnprintf,
                       dyld_stub_binder ]
...
"""

MINIMAL_LIBNCURSES_54_TBD = _TBD_HEADER + """tbd-version:     4
targets:         [ x86_64-macos ]
install-name:    '/usr/lib/libncurses.5.4.dylib'
current-version: 5.4
compatibility-version: 5.4
exports:
  - targets:         [ x86_64-macos ]
    symbols:         [ _getbegx, _getbegy, _getmaxx, _getmaxy,
                       _is_linetouched, _mvwin, _stdscr,
                       _touchline, _touchwin, _wnoutrefresh, _wtouchln ]
...
"""

SUBR_SBUF_C_SOURCE = r"""
/*
 * FreeBSD / Apple Darwin 24 (`MacOSX26.7.sdk/usr/include/usbuf.h`) standalone `libsbuf.dylib`
 * (`install_name = /usr/lib/libsbuf.dylib`, `current_version = 1.0.0`, `compat = 1.0.0`).
 * Matches the exact 72-byte LP64 `struct usbuf` ABI and exports all 29 `_usbuf_*` symbols
 * from `MacOSX26.7.sdk/usr/lib/libsbuf.tbd` plus `_usbuf_new_auto` and `_sbuf_*` aliases.
 */
typedef __SIZE_TYPE__ size_t;
typedef long ssize_t;
typedef __builtin_va_list va_list;
#define va_start(ap, last) __builtin_va_start(ap, last)
#define va_end(ap)         __builtin_va_end(ap)
#define va_copy(dst, src)  __builtin_va_copy(dst, src)

#define NULL ((void *)0)
#define EINVAL 22
#define ENOMEM 12

extern int *__error(void);
#define SBUF_ERRNO (*__error())

extern void *malloc(size_t size);
extern void *calloc(size_t count, size_t size);
extern void *realloc(void *ptr, size_t size);
extern void free(void *ptr);
extern void *memcpy(void *dst, const void *src, size_t n);
extern void *memset(void *b, int c, size_t len);
extern size_t strlen(const char *s);
extern int vsnprintf(char *str, size_t size, const char *format, va_list ap);
extern int printf(const char *format, ...);

typedef int (usbuf_drain_func)(void *, const char *, int);

struct usbuf {
    char             *s_buf;
    usbuf_drain_func *s_drain_func;
    void             *s_drain_arg;
    int               s_error;
    ssize_t           s_size;
    ssize_t           s_len;
    int               s_flags;
    ssize_t           s_sect_len;
    ssize_t           s_rec_off;
};

_Static_assert(sizeof(struct usbuf) == 72, "Darwin LP64 struct usbuf must be 72 bytes");

#define USBUF_FIXEDLEN    0x00000000
#define USBUF_AUTOEXTEND  0x00000001
#define USBUF_INCLUDENUL  0x00000002
#define USBUF_DRAINTOEOR  0x00000004
#define USBUF_NOWAIT      0x00000008
#define USBUF_USRFLAGMSK  0x0000ffff
#define USBUF_DYNAMIC     0x00010000
#define USBUF_FINISHED    0x00020000
#define USBUF_DYNSTRUCT   0x00080000
#define USBUF_INSECTION   0x00100000
#define USBUF_DRAINATEOL  0x00200000

#define HD_COLUMN_MASK    0xff
#define HD_DELIM_MASK     0xff00
#define HD_OMIT_COUNT     (1 << 16)
#define HD_OMIT_HEX       (1 << 17)
#define HD_OMIT_CHARS     (1 << 18)

#define SBUF_MINEXTENDSIZE 16
#define SBUF_MAXEXTENDSIZE 4096
#define SBUF_MAXEXTENDINC  4096

static inline ssize_t sbuf_freespace(const struct usbuf *s) {
    return (s->s_size <= s->s_len + 1) ? 0 : (s->s_size - (s->s_len + 1));
}

static ssize_t sbuf_extendsize(ssize_t size) {
    ssize_t newsize = SBUF_MINEXTENDSIZE;
    while (newsize < size) {
        newsize = (newsize < SBUF_MAXEXTENDSIZE) ? (newsize * 2) : (newsize + SBUF_MAXEXTENDINC);
    }
    return newsize;
}

static int sbuf_extend(struct usbuf *s, ssize_t addlen) {
    if ((s->s_flags & USBUF_AUTOEXTEND) == 0 || addlen < 0) return -1;
    ssize_t newsize = sbuf_extendsize(s->s_size + addlen);
    if (newsize < s->s_len + 1 + addlen) {
        newsize = sbuf_extendsize(s->s_len + 1 + addlen);
    }
    char *newbuf;
    if ((s->s_flags & USBUF_DYNAMIC) != 0) {
        newbuf = (char *)realloc(s->s_buf, (size_t)newsize);
        if (newbuf == NULL) return -1;
    } else {
        newbuf = (char *)malloc((size_t)newsize);
        if (newbuf == NULL) return -1;
        if (s->s_buf != NULL && s->s_len > 0) {
            memcpy(newbuf, s->s_buf, (size_t)s->s_len);
        }
        s->s_flags |= USBUF_DYNAMIC;
    }
    s->s_buf = newbuf;
    s->s_size = newsize;
    return 0;
}

int usbuf_drain(struct usbuf *s);

static int sbuf_ensure_room(struct usbuf *s, ssize_t addlen) {
    if (s->s_error != 0) return -1;
    while (sbuf_freespace(s) < addlen) {
        if (s->s_drain_func != NULL && s->s_len > 0) {
            ssize_t prev_len = s->s_len;
            if (usbuf_drain(s) != 0) return -1;
            if (s->s_len < prev_len) continue;
        }
        if (sbuf_extend(s, addlen - sbuf_freespace(s)) != 0) {
            s->s_error = ENOMEM;
            return -1;
        }
    }
    return 0;
}

struct usbuf *usbuf_new(struct usbuf *s, char *buf, int length, int flags) {
    if (length < 0 || (flags & ~USBUF_USRFLAGMSK) != 0) {
        SBUF_ERRNO = EINVAL;
        return NULL;
    }
    flags &= USBUF_USRFLAGMSK;
    int dynstruct = 0;
    if (s == NULL) {
        s = (struct usbuf *)calloc(1, sizeof(*s));
        if (s == NULL) return NULL;
        dynstruct = USBUF_DYNSTRUCT;
    } else {
        memset(s, 0, sizeof(*s));
    }
    s->s_flags = flags | dynstruct;
    if (buf != NULL) {
        s->s_buf = buf;
        s->s_size = (ssize_t)length;
        return s;
    }
    ssize_t alloc_sz;
    if ((flags & USBUF_AUTOEXTEND) != 0) {
        alloc_sz = sbuf_extendsize(length > 0 ? (ssize_t)length : SBUF_MINEXTENDSIZE);
    } else if (length <= 0) {
        if (dynstruct) free(s);
        SBUF_ERRNO = EINVAL;
        return NULL;
    } else {
        alloc_sz = (ssize_t)length;
    }
    s->s_buf = (char *)malloc((size_t)alloc_sz);
    if (s->s_buf == NULL) {
        if (dynstruct) free(s);
        return NULL;
    }
    s->s_size = alloc_sz;
    s->s_flags |= USBUF_DYNAMIC;
    return s;
}

struct usbuf *usbuf_new_auto(void) { return usbuf_new(NULL, NULL, 0, USBUF_AUTOEXTEND); }
int usbuf_get_flags(struct usbuf *s) { return s->s_flags & USBUF_USRFLAGMSK; }
void usbuf_clear_flags(struct usbuf *s, int flags) { s->s_flags &= ~(flags & USBUF_USRFLAGMSK); }
void usbuf_set_flags(struct usbuf *s, int flags) { s->s_flags |= (flags & USBUF_USRFLAGMSK); }

void usbuf_clear(struct usbuf *s) {
    s->s_flags &= ~(USBUF_FINISHED | USBUF_INSECTION | USBUF_DRAINATEOL);
    s->s_error = 0;
    s->s_len = 0;
    s->s_sect_len = 0;
    s->s_rec_off = 0;
}

int usbuf_setpos(struct usbuf *s, ssize_t pos) {
    if (pos < 0 || pos > s->s_len) return -1;
    s->s_flags &= ~USBUF_FINISHED;
    if ((s->s_flags & USBUF_INSECTION) != 0) {
        ssize_t delta = s->s_len - pos;
        s->s_sect_len = (s->s_sect_len > delta) ? (s->s_sect_len - delta) : 0;
    }
    s->s_len = pos;
    return 0;
}

int usbuf_bcat(struct usbuf *s, const void *ptr, size_t len) {
    s->s_flags &= ~USBUF_FINISHED;
    if (s->s_error != 0) return -1;
    if (len == 0) return 0;
    const char *src = (const char *)ptr;
    size_t rem = len;
    while (rem > 0) {
        ssize_t space = sbuf_freespace(s);
        if (space <= 0) {
            if (sbuf_ensure_room(s, (ssize_t)(rem < 4096 ? rem : 4096)) != 0) return -1;
            space = sbuf_freespace(s);
            if (space <= 0) { s->s_error = ENOMEM; return -1; }
        }
        size_t take = (rem < (size_t)space) ? rem : (size_t)space;
        memcpy(s->s_buf + s->s_len, src, take);
        s->s_len += (ssize_t)take;
        if ((s->s_flags & USBUF_INSECTION) != 0) s->s_sect_len += (ssize_t)take;
        src += take;
        rem -= take;
    }
    return 0;
}

int usbuf_bcpy(struct usbuf *s, const void *ptr, size_t len) { usbuf_clear(s); return usbuf_bcat(s, ptr, len); }
int usbuf_cat(struct usbuf *s, const char *str) { return (str == NULL) ? 0 : usbuf_bcat(s, str, strlen(str)); }
int usbuf_cpy(struct usbuf *s, const char *str) { usbuf_clear(s); return usbuf_cat(s, str); }

int usbuf_putc(struct usbuf *s, int c) {
    unsigned char ch = (unsigned char)c;
    return usbuf_bcat(s, &ch, 1);
}

int usbuf_nl_terminate(struct usbuf *s) {
    s->s_flags &= ~USBUF_FINISHED;
    if (s->s_error != 0) return -1;
    if (s->s_len == 0) return ((s->s_flags & USBUF_DRAINATEOL) != 0) ? 0 : usbuf_putc(s, '\n');
    return (s->s_buf[s->s_len - 1] != '\n') ? usbuf_putc(s, '\n') : 0;
}

int usbuf_vprintf(struct usbuf *s, const char *fmt, va_list ap) {
    s->s_flags &= ~USBUF_FINISHED;
    if (s->s_error != 0) return -1;
    if (fmt == NULL) return 0;
    for (;;) {
        ssize_t space = sbuf_freespace(s);
        va_list ap_copy;
        va_copy(ap_copy, ap);
        char scratch[2];
        char *dst = (space > 0 && s->s_buf != NULL) ? (s->s_buf + s->s_len) : scratch;
        size_t cap = (space > 0 && s->s_buf != NULL) ? (size_t)(space + 1) : 1;
        int needed = vsnprintf(dst, cap, fmt, ap_copy);
        va_end(ap_copy);
        if (needed < 0) {
            s->s_error = SBUF_ERRNO ? SBUF_ERRNO : EINVAL;
            return -1;
        }
        if ((ssize_t)needed <= space && s->s_buf != NULL) {
            s->s_len += (ssize_t)needed;
            if ((s->s_flags & USBUF_INSECTION) != 0) s->s_sect_len += (ssize_t)needed;
            return 0;
        }
        if (sbuf_ensure_room(s, (ssize_t)needed) != 0) {
            if (space > 0 && s->s_buf != NULL) s->s_len += space;
            return -1;
        }
    }
}

int usbuf_printf(struct usbuf *s, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int res = usbuf_vprintf(s, fmt, ap);
    va_end(ap);
    return res;
}

void usbuf_set_drain(struct usbuf *s, usbuf_drain_func *func, void *arg) {
    s->s_drain_func = func;
    s->s_drain_arg = arg;
}

int usbuf_drain(struct usbuf *s) {
    if (s->s_len == 0) return 0;
    if (s->s_error != 0) return -1;
    if (s->s_drain_func == NULL) { s->s_error = ENOMEM; return -1; }
    ssize_t drain_len = ((s->s_flags & USBUF_DRAINTOEOR) != 0 && s->s_rec_off > 0) ? s->s_rec_off : s->s_len;
    if (drain_len <= 0) { s->s_error = ENOMEM; return -1; }
    int r = s->s_drain_func(s->s_drain_arg, s->s_buf, (int)drain_len);
    if (r <= 0) { s->s_error = (r < 0) ? (-r) : ENOMEM; return -1; }
    if (r > (int)s->s_len) r = (int)s->s_len;
    if (s->s_buf[r - 1] == '\n') s->s_flags |= USBUF_DRAINATEOL;
    else s->s_flags &= ~USBUF_DRAINATEOL;
    ssize_t rem = s->s_len - (ssize_t)r;
    for (ssize_t i = 0; i < rem; i++) s->s_buf[i] = s->s_buf[i + r];
    s->s_len = rem;
    s->s_rec_off = (s->s_rec_off >= r) ? (s->s_rec_off - r) : 0;
    return 0;
}

int usbuf_trim(struct usbuf *s) {
    s->s_flags &= ~USBUF_FINISHED;
    if (s->s_error != 0) return -1;
    while (s->s_len > 0) {
        unsigned char c = (unsigned char)s->s_buf[s->s_len - 1];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v') {
            s->s_len--;
            if ((s->s_flags & USBUF_INSECTION) != 0 && s->s_sect_len > 0) s->s_sect_len--;
        } else {
            break;
        }
    }
    return 0;
}

int usbuf_error(const struct usbuf *s) { return s->s_error; }

int usbuf_finish(struct usbuf *s) {
    if (s->s_drain_func != NULL) {
        while (s->s_len > 0 && s->s_error == 0) {
            if (usbuf_drain(s) != 0) break;
        }
    }
    if (s->s_buf != NULL && s->s_size > 0) {
        ssize_t term_idx = (s->s_len < s->s_size) ? s->s_len : (s->s_size - 1);
        s->s_buf[term_idx] = '\0';
    }
    if ((s->s_flags & USBUF_INCLUDENUL) != 0 && s->s_error == 0) {
        if (s->s_len < s->s_size) s->s_len++;
        else s->s_error = ENOMEM;
    }
    if (s->s_error != 0) {
        SBUF_ERRNO = s->s_error;
        return -1;
    }
    s->s_flags |= USBUF_FINISHED;
    return 0;
}

char *usbuf_data(struct usbuf *s) { return s->s_buf; }
ssize_t usbuf_len(struct usbuf *s) { return (s->s_error != 0) ? -1 : s->s_len; }
int usbuf_done(const struct usbuf *s) { return (s->s_flags & USBUF_FINISHED) != 0; }

void usbuf_delete(struct usbuf *s) {
    if (s == NULL) return;
    int isdyn = (s->s_flags & USBUF_DYNSTRUCT);
    if ((s->s_flags & USBUF_DYNAMIC) != 0 && s->s_buf != NULL) free(s->s_buf);
    memset(s, 0, sizeof(*s));
    if (isdyn != 0) free(s);
}

void usbuf_start_section(struct usbuf *s, ssize_t *old_lenp) {
    if ((s->s_flags & USBUF_INSECTION) == 0) {
        s->s_sect_len = 0;
        s->s_flags |= USBUF_INSECTION;
        if (old_lenp != NULL) *old_lenp = -1;
    } else {
        if (old_lenp != NULL) *old_lenp = s->s_sect_len;
        s->s_sect_len = 0;
    }
}

ssize_t usbuf_end_section(struct usbuf *s, ssize_t old_len, size_t pad, int c) {
    ssize_t len = s->s_sect_len;
    if (pad > 1) {
        size_t rem = (size_t)len % pad;
        if (rem != 0) {
            size_t need = pad - rem;
            for (size_t i = 0; i < need && s->s_error == 0; i++) usbuf_putc(s, c);
            len = s->s_sect_len;
        }
    }
    if (old_len == -1) {
        s->s_sect_len = 0;
        s->s_flags &= ~USBUF_INSECTION;
        s->s_rec_off = s->s_len;
    } else {
        s->s_sect_len = old_len + len;
    }
    return (s->s_error != 0) ? -1 : len;
}

void usbuf_hexdump(struct usbuf *s, const void *ptr, int length, const char *hdr, int flags) {
    const unsigned char *buf = (const unsigned char *)ptr;
    int cols = (flags & HD_COLUMN_MASK) ? (flags & HD_COLUMN_MASK) : 16;
    int delim = ((flags & HD_DELIM_MASK) >> 8) ? ((flags & HD_DELIM_MASK) >> 8) : ' ';
    for (int i = 0; i < length; i += cols) {
        if (hdr != NULL) usbuf_cat(s, hdr);
        if ((flags & HD_OMIT_COUNT) == 0) usbuf_printf(s, "%04x  ", i);
        if ((flags & HD_OMIT_HEX) == 0) {
            for (int j = 0; j < cols; j++) {
                int k = i + j;
                if (k < length) usbuf_printf(s, "%c%02x", (j == 0 ? ' ' : delim), buf[k]);
                else usbuf_cat(s, "   ");
            }
        }
        if ((flags & HD_OMIT_CHARS) == 0) {
            usbuf_cat(s, "  |");
            for (int j = 0; j < cols && (i + j) < length; j++) {
                unsigned char ch = buf[i + j];
                usbuf_putc(s, (ch >= 0x20 && ch <= 0x7e) ? (int)ch : '.');
            }
            usbuf_putc(s, '|');
        }
        usbuf_putc(s, '\n');
    }
}

int usbuf_count_drain(void *arg, const char *data, int len) {
    (void)data;
    if (arg != NULL) *(size_t *)arg += (size_t)len;
    return len;
}

int usbuf_printf_drain(void *arg, const char *data, int len) {
    printf("%.*s", len, data);
    if (arg != NULL) *(size_t *)arg += (size_t)len;
    return len;
}

void usbuf_putbuf(struct usbuf *s) {
    if (s != NULL && s->s_buf != NULL) printf("%s", s->s_buf);
}

struct usbuf *sbuf_new(struct usbuf *s, char *buf, int length, int flags) { return usbuf_new(s, buf, length, flags); }
struct usbuf *sbuf_new_auto(void) { return usbuf_new_auto(); }
int sbuf_get_flags(struct usbuf *s) { return usbuf_get_flags(s); }
void sbuf_clear_flags(struct usbuf *s, int flags) { usbuf_clear_flags(s, flags); }
void sbuf_set_flags(struct usbuf *s, int flags) { usbuf_set_flags(s, flags); }
void sbuf_clear(struct usbuf *s) { usbuf_clear(s); }
int sbuf_setpos(struct usbuf *s, ssize_t pos) { return usbuf_setpos(s, pos); }
int sbuf_bcat(struct usbuf *s, const void *ptr, size_t len) { return usbuf_bcat(s, ptr, len); }
int sbuf_bcpy(struct usbuf *s, const void *ptr, size_t len) { return usbuf_bcpy(s, ptr, len); }
int sbuf_cat(struct usbuf *s, const char *str) { return usbuf_cat(s, str); }
int sbuf_cpy(struct usbuf *s, const char *str) { return usbuf_cpy(s, str); }
int sbuf_vprintf(struct usbuf *s, const char *fmt, va_list ap) { return usbuf_vprintf(s, fmt, ap); }
int sbuf_printf(struct usbuf *s, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = usbuf_vprintf(s, fmt, ap);
    va_end(ap);
    return r;
}
int sbuf_nl_terminate(struct usbuf *s) { return usbuf_nl_terminate(s); }
int sbuf_putc(struct usbuf *s, int c) { return usbuf_putc(s, c); }
void sbuf_set_drain(struct usbuf *s, usbuf_drain_func *func, void *arg) { usbuf_set_drain(s, func, arg); }
int sbuf_drain(struct usbuf *s) { return usbuf_drain(s); }
int sbuf_trim(struct usbuf *s) { return usbuf_trim(s); }
int sbuf_error(const struct usbuf *s) { return usbuf_error(s); }
int sbuf_finish(struct usbuf *s) { return usbuf_finish(s); }
char *sbuf_data(struct usbuf *s) { return usbuf_data(s); }
ssize_t sbuf_len(struct usbuf *s) { return usbuf_len(s); }
int sbuf_done(const struct usbuf *s) { return usbuf_done(s); }
void sbuf_delete(struct usbuf *s) { usbuf_delete(s); }
void sbuf_start_section(struct usbuf *s, ssize_t *old_lenp) { usbuf_start_section(s, old_lenp); }
ssize_t sbuf_end_section(struct usbuf *s, ssize_t old_len, size_t pad, int c) { return usbuf_end_section(s, old_len, pad, c); }
void sbuf_hexdump(struct usbuf *s, const void *ptr, int length, const char *hdr, int flags) { usbuf_hexdump(s, ptr, length, hdr, flags); }
int sbuf_count_drain(void *arg, const char *data, int len) { return usbuf_count_drain(arg, data, len); }
int sbuf_printf_drain(void *arg, const char *data, int len) { return usbuf_printf_drain(arg, data, len); }
void sbuf_putbuf(struct usbuf *s) { usbuf_putbuf(s); }
"""

LIBPANEL_C_SOURCE = r"""
/*
 * Apple Darwin 24 (`MacOSX26.7.sdk/usr/include/panel.h`) standalone `libpanel.5.4.dylib`
 * (`install_name = /usr/lib/libpanel.5.4.dylib`, `current_version = 5.4.0`, `compat = 5.4.0`).
 *
 * Implements the full ncurses 5.4 doubly-linked `PANEL` z-order stack ABI (32-byte LP64
 * `struct panel`: `win`, `below`, `above`, `user`) using public `libncurses.5.4.dylib`
 * geometry/refresh entry points (`getbegy`, `getbegx`, `getmaxy`, `getmaxx`, `mvwin`,
 * `wtouchln`, `is_linetouched`, `wnoutrefresh`, `stdscr`) so zero private `WINDOW` field
 * offsets are hardcoded.
 */

typedef __SIZE_TYPE__ size_t;
typedef _Bool bool;

#define NULL  ((void *)0)
#define ERR   (-1)
#define OK    (0)
#define FALSE (0)
#define TRUE  (1)

extern void *malloc(size_t size);
extern void free(void *ptr);

typedef struct _win_st WINDOW;

typedef struct panel {
    WINDOW       *win;
    struct panel *below;
    struct panel *above;
    const void   *user;
} PANEL;

#if defined(__LP64__)
_Static_assert(sizeof(PANEL) == 32, "Darwin LP64 struct panel must be 32 bytes");
#endif

extern WINDOW *stdscr;
extern int getbegx(const WINDOW *win);
extern int getbegy(const WINDOW *win);
extern int getmaxx(const WINDOW *win);
extern int getmaxy(const WINDOW *win);
extern int mvwin(WINDOW *win, int y, int x);
extern int wtouchln(WINDOW *win, int y, int n, int changed);
extern bool is_linetouched(WINDOW *win, int line);
extern int wnoutrefresh(WINDOW *win);

static PANEL *g_bottom_panel = NULL;
static PANEL *g_top_panel = NULL;

static int panel_is_linked(const PANEL *pan) {
    if (pan == NULL) {
        return 0;
    }
    for (const PANEL *p = g_bottom_panel; p != NULL; p = p->above) {
        if (p == pan) {
            return 1;
        }
    }
    return 0;
}

static int win_bounds(const WINDOW *w, int *y0, int *y1, int *x0, int *x1) {
    if (w == NULL) {
        return 0;
    }
    int by = getbegy(w);
    int bx = getbegx(w);
    int my = getmaxy(w);
    int mx = getmaxx(w);
    if (my <= 0 || mx <= 0) {
        return 0;
    }
    *y0 = by;
    *y1 = by + my - 1;
    *x0 = bx;
    *x1 = bx + mx - 1;
    return 1;
}

static void touch_entire_window(WINDOW *w) {
    if (w == NULL) {
        return;
    }
    int my = getmaxy(w);
    if (my > 0) {
        (void)wtouchln(w, 0, my, 1);
    }
}

static void touch_overlap_on_target(WINDOW *target, int ry0, int ry1, int rx0, int rx1) {
    int ty0, ty1, tx0, tx1;
    if (!win_bounds(target, &ty0, &ty1, &tx0, &tx1)) {
        return;
    }
    int oy0 = (ry0 > ty0) ? ry0 : ty0;
    int oy1 = (ry1 < ty1) ? ry1 : ty1;
    int ox0 = (rx0 > tx0) ? rx0 : tx0;
    int ox1 = (rx1 < tx1) ? rx1 : tx1;
    if (oy0 <= oy1 && ox0 <= ox1) {
        (void)wtouchln(target, oy0 - ty0, oy1 - oy0 + 1, 1);
    }
}

static void touch_obscured_below(const PANEL *upper_bound, const WINDOW *region_win) {
    int ry0, ry1, rx0, rx1;
    if (!win_bounds(region_win, &ry0, &ry1, &rx0, &rx1)) {
        return;
    }
    if (stdscr != NULL && stdscr != region_win) {
        touch_overlap_on_target(stdscr, ry0, ry1, rx0, rx1);
    }
    const PANEL *start = (upper_bound != NULL) ? upper_bound->below : g_top_panel;
    for (const PANEL *p = start; p != NULL; p = p->below) {
        if (p->win != NULL && p->win != region_win) {
            touch_overlap_on_target(p->win, ry0, ry1, rx0, rx1);
        }
    }
}

static void unlink_visible_panel(PANEL *pan) {
    PANEL *prev = pan->below;
    PANEL *next = pan->above;
    if (prev != NULL) {
        prev->above = next;
    } else {
        g_bottom_panel = next;
    }
    if (next != NULL) {
        next->below = prev;
    } else {
        g_top_panel = prev;
    }
    pan->below = NULL;
    pan->above = NULL;
}

WINDOW *panel_window(const PANEL *pan) {
    return (pan != NULL) ? pan->win : NULL;
}

int show_panel(PANEL *pan) {
    if (pan == NULL || pan->win == NULL) {
        return ERR;
    }
    if (pan == g_top_panel) {
        touch_entire_window(pan->win);
        return OK;
    }
    if (panel_is_linked(pan)) {
        unlink_visible_panel(pan);
    }
    pan->above = NULL;
    pan->below = g_top_panel;
    if (g_top_panel != NULL) {
        g_top_panel->above = pan;
    } else {
        g_bottom_panel = pan;
    }
    g_top_panel = pan;
    touch_entire_window(pan->win);
    return OK;
}

int top_panel(PANEL *pan) {
    return show_panel(pan);
}

int hide_panel(PANEL *pan) {
    if (pan == NULL) {
        return ERR;
    }
    if (panel_is_linked(pan)) {
        touch_obscured_below(pan, pan->win);
        unlink_visible_panel(pan);
    } else {
        pan->below = NULL;
        pan->above = NULL;
    }
    return OK;
}

int bottom_panel(PANEL *pan) {
    if (pan == NULL || pan->win == NULL) {
        return ERR;
    }
    if (pan == g_bottom_panel) {
        return OK;
    }
    if (panel_is_linked(pan)) {
        int ry0, ry1, rx0, rx1;
        if (win_bounds(pan->win, &ry0, &ry1, &rx0, &rx1)) {
            for (const PANEL *p = pan->below; p != NULL; p = p->below) {
                if (p->win != NULL) {
                    touch_overlap_on_target(p->win, ry0, ry1, rx0, rx1);
                }
            }
        }
        unlink_visible_panel(pan);
    }
    pan->below = NULL;
    pan->above = g_bottom_panel;
    if (g_bottom_panel != NULL) {
        g_bottom_panel->below = pan;
    } else {
        g_top_panel = pan;
    }
    g_bottom_panel = pan;
    touch_entire_window(pan->win);
    return OK;
}

PANEL *new_panel(WINDOW *win) {
    if (win == NULL) {
        return NULL;
    }
    PANEL *pan = (PANEL *)malloc(sizeof(PANEL));
    if (pan == NULL) {
        return NULL;
    }
    pan->win = win;
    pan->below = NULL;
    pan->above = NULL;
    pan->user = NULL;
    (void)show_panel(pan);
    return pan;
}

int del_panel(PANEL *pan) {
    if (pan == NULL) {
        return ERR;
    }
    (void)hide_panel(pan);
    free(pan);
    return OK;
}

int move_panel(PANEL *pan, int starty, int startx) {
    if (pan == NULL || pan->win == NULL) {
        return ERR;
    }
    int vis = panel_is_linked(pan);
    if (vis) {
        touch_obscured_below(pan, pan->win);
    }
    if (mvwin(pan->win, starty, startx) == ERR) {
        return ERR;
    }
    if (vis) {
        touch_entire_window(pan->win);
    }
    return OK;
}

int replace_panel(PANEL *pan, WINDOW *win) {
    if (pan == NULL || win == NULL) {
        return ERR;
    }
    int vis = panel_is_linked(pan);
    if (vis) {
        touch_obscured_below(pan, pan->win);
    }
    pan->win = win;
    if (vis) {
        touch_entire_window(pan->win);
    }
    return OK;
}

PANEL *panel_above(const PANEL *pan) {
    if (pan == NULL) {
        return g_bottom_panel;
    }
    return panel_is_linked(pan) ? pan->above : NULL;
}

PANEL *panel_below(const PANEL *pan) {
    if (pan == NULL) {
        return g_top_panel;
    }
    return panel_is_linked(pan) ? pan->below : NULL;
}

int set_panel_userptr(PANEL *pan, const void *uptr) {
    if (pan == NULL) {
        return ERR;
    }
    pan->user = uptr;
    return OK;
}

const void *panel_userptr(const PANEL *pan) {
    return (pan != NULL) ? pan->user : NULL;
}

int panel_hidden(const PANEL *pan) {
    if (pan == NULL) {
        return ERR;
    }
    return panel_is_linked(pan) ? FALSE : TRUE;
}

static void propagate_touched_lines_upward(WINDOW *lower_win, const PANEL *first_upper) {
    int ly0, ly1, lx0, lx1;
    if (!win_bounds(lower_win, &ly0, &ly1, &lx0, &lx1)) {
        return;
    }
    int lrows = ly1 - ly0 + 1;
    for (int line = 0; line < lrows; line++) {
        if (!is_linetouched(lower_win, line)) {
            continue;
        }
        int screen_y = ly0 + line;
        for (const PANEL *up = first_upper; up != NULL; up = up->above) {
            int uy0, uy1, ux0, ux1;
            if (!win_bounds(up->win, &uy0, &uy1, &ux0, &ux1)) {
                continue;
            }
            int ox0 = (lx0 > ux0) ? lx0 : ux0;
            int ox1 = (lx1 < ux1) ? lx1 : ux1;
            if (screen_y >= uy0 && screen_y <= uy1 && ox0 <= ox1) {
                (void)wtouchln(up->win, screen_y - uy0, 1, 1);
            }
        }
    }
}

void update_panels(void) {
    if (stdscr != NULL) {
        propagate_touched_lines_upward(stdscr, g_bottom_panel);
    }
    for (PANEL *p = g_bottom_panel; p != NULL; p = p->above) {
        if (p->win != NULL) {
            propagate_touched_lines_upward(p->win, p->above);
        }
    }
    if (stdscr != NULL) {
        (void)wnoutrefresh(stdscr);
    }
    for (PANEL *p = g_bottom_panel; p != NULL; p = p->above) {
        if (p->win != NULL) {
            (void)wnoutrefresh(p->win);
        }
    }
}
"""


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
        (
            shutil.which(c)
            for c in ("clang", "clang-18", "clang-17", "clang-16", "clang-15", "clang-14")
            if shutil.which(c)
        ),
        None,
    )
    if not clang_bin:
        raise RuntimeError("Host `clang` is required to cross-compile x86_64-apple-darwin24 standalone dylibs")

    ld_cmd: list[str] | None = None
    for cand in (
        "ld64.lld",
        "ld64.lld-18",
        "ld64.lld-17",
        "ld64.lld-16",
        "ld64.lld-15",
        "ld64.lld-14",
        "/usr/lib/llvm-14/bin/ld64.lld",
    ):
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


def build_standalone_libsbuf_dylib(cache_dir: Path) -> bytes:
    """Compiles & links genuine `x86_64-apple-darwin24.2` `MH_DYLIB` `/usr/lib/libsbuf.dylib` (`1.0.0`) with ad-hoc SHA-256 `CS_CodeDirectory`."""
    cached_p = cache_dir / "libsbuf-1.0.0-x86_64-darwin24.dylib"
    src_digest = hashlib.sha256(SUBR_SBUF_C_SOURCE.encode("utf-8")).hexdigest()[:16]
    stamp_p = cache_dir / "libsbuf-1.0.0-x86_64-darwin24.dylib.sha256"
    if cached_p.exists() and stamp_p.exists() and stamp_p.read_text(encoding="utf-8").strip() == src_digest:
        raw = cached_p.read_bytes()
        if verify_codesig_all_pages(raw) and set(LIBSBUF_TBD_EXPORTS).issubset(extract_macho_exports_trie_symbols(raw)):
            return raw

    clang_bin, ld_cmd = resolve_host_darwin_cross_toolchain()

    with tempfile.TemporaryDirectory(prefix="rxnu_libsbuf_build_") as td:
        td_p = Path(td)
        c_file = td_p / "subr_sbuf.c"
        o_file = td_p / "subr_sbuf.o"
        out_dylib = td_p / "libsbuf.dylib"
        sdk_lib = td_p / "usr" / "lib"
        sdk_lib.mkdir(parents=True, exist_ok=True)
        c_file.write_text(SUBR_SBUF_C_SOURCE, encoding="utf-8")
        (sdk_lib / "libSystem.tbd").write_text(MINIMAL_LIBSYSTEM_TBD, encoding="utf-8")
        (sdk_lib / "libSystem.B.tbd").write_text(MINIMAL_LIBSYSTEM_TBD, encoding="utf-8")

        subprocess.run(
            [
                clang_bin,
                "--target=x86_64-apple-darwin24.2",
                "-mmacosx-version-min=15.0",
                "-O2",
                "-fPIC",
                "-fno-stack-protector",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(c_file),
                "-o",
                str(o_file),
            ],
            check=True,
        )
        subprocess.run(
            [
                *ld_cmd,
                "-arch",
                "x86_64",
                "-platform_version",
                "macos",
                "15.0.0",
                "26.7.3",
                "-dylib",
                "-install_name",
                "/usr/lib/libsbuf.dylib",
                "-current_version",
                "1.0.0",
                "-compatibility_version",
                "1.0.0",
                "-adhoc_codesign",
                "-syslibroot",
                str(td_p),
                "-L",
                str(sdk_lib),
                "-lSystem",
                str(o_file),
                "-o",
                str(out_dylib),
            ],
            check=True,
        )
        raw = out_dylib.read_bytes()

    info = inspect_macho(raw)
    if info["filetype"] != 6 or info["id_dylib"] != "/usr/lib/libsbuf.dylib" or info["codesig"] is None:
        raise RuntimeError(f"Unexpected libsbuf.dylib Mach-O metadata: {info}")
    if not verify_codesig_all_pages(raw):
        raise RuntimeError("Ad-hoc CS_CodeDirectory SHA-256 verification failed on libsbuf.dylib")
    exported = extract_macho_exports_trie_symbols(raw)
    missing_syms = sorted(set(LIBSBUF_TBD_EXPORTS) - exported)
    if missing_syms:
        raise RuntimeError(f"libsbuf.dylib missing required MacOSX26.7.sdk exports: {missing_syms}")

    cached_p.write_bytes(raw)
    stamp_p.write_text(src_digest + "\n", encoding="utf-8")
    return raw


def build_standalone_libpanel_dylib(cache_dir: Path) -> bytes:
    """Compiles & links genuine `x86_64-apple-darwin24.2` `MH_DYLIB` `/usr/lib/libpanel.5.4.dylib` (`5.4.0`) with ad-hoc SHA-256 `CS_CodeDirectory`."""
    cached_p = cache_dir / "libpanel-5.4.0-x86_64-darwin24.dylib"
    src_digest = hashlib.sha256(LIBPANEL_C_SOURCE.encode("utf-8")).hexdigest()[:16]
    stamp_p = cache_dir / "libpanel-5.4.0-x86_64-darwin24.dylib.sha256"
    if cached_p.exists() and stamp_p.exists() and stamp_p.read_text(encoding="utf-8").strip() == src_digest:
        raw = cached_p.read_bytes()
        if verify_codesig_all_pages(raw) and set(LIBPANEL_TBD_EXPORTS).issubset(extract_macho_exports_trie_symbols(raw)):
            return raw

    clang_bin, ld_cmd = resolve_host_darwin_cross_toolchain()

    with tempfile.TemporaryDirectory(prefix="rxnu_libpanel_build_") as td:
        td_p = Path(td)
        c_file = td_p / "panel_darwin.c"
        o_file = td_p / "panel_darwin.o"
        out_dylib = td_p / "libpanel.5.4.dylib"
        sdk_lib = td_p / "usr" / "lib"
        sdk_lib.mkdir(parents=True, exist_ok=True)
        c_file.write_text(LIBPANEL_C_SOURCE, encoding="utf-8")
        (sdk_lib / "libSystem.tbd").write_text(MINIMAL_LIBSYSTEM_TBD, encoding="utf-8")
        (sdk_lib / "libSystem.B.tbd").write_text(MINIMAL_LIBSYSTEM_TBD, encoding="utf-8")
        (sdk_lib / "libncurses.5.4.tbd").write_text(MINIMAL_LIBNCURSES_54_TBD, encoding="utf-8")
        (sdk_lib / "libncurses.tbd").write_text(MINIMAL_LIBNCURSES_54_TBD, encoding="utf-8")

        subprocess.run(
            [
                clang_bin,
                "--target=x86_64-apple-darwin24.2",
                "-mmacosx-version-min=15.0",
                "-O2",
                "-fPIC",
                "-fno-stack-protector",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(c_file),
                "-o",
                str(o_file),
            ],
            check=True,
        )
        subprocess.run(
            [
                *ld_cmd,
                "-arch",
                "x86_64",
                "-platform_version",
                "macos",
                "15.0.0",
                "26.7.3",
                "-dylib",
                "-install_name",
                LIBPANEL_INSTALL_NAME,
                "-current_version",
                LIBPANEL_VERSION,
                "-compatibility_version",
                LIBPANEL_VERSION,
                "-adhoc_codesign",
                "-syslibroot",
                str(td_p),
                "-L",
                str(sdk_lib),
                "-lncurses.5.4",
                "-lSystem",
                str(o_file),
                "-o",
                str(out_dylib),
            ],
            check=True,
        )
        raw = out_dylib.read_bytes()

    info = inspect_macho(raw)
    if info["filetype"] != 6 or info["id_dylib"] != LIBPANEL_INSTALL_NAME or info["codesig"] is None:
        raise RuntimeError(f"Unexpected libpanel.5.4.dylib Mach-O metadata: {info}")
    if set(info["load_dylibs"]) != {"/usr/lib/libncurses.5.4.dylib", "/usr/lib/libSystem.B.dylib"}:
        raise RuntimeError(f"Unexpected libpanel.5.4.dylib LC_LOAD_DYLIB list: {info['load_dylibs']}")
    if not verify_codesig_all_pages(raw):
        raise RuntimeError("Ad-hoc CS_CodeDirectory SHA-256 verification failed on libpanel.5.4.dylib")
    exported = extract_macho_exports_trie_symbols(raw)
    missing_syms = sorted(set(LIBPANEL_TBD_EXPORTS) - exported)
    if missing_syms:
        raise RuntimeError(f"libpanel.5.4.dylib missing required MacOSX26.7.sdk exports: {missing_syms}")

    cached_p.write_bytes(raw)
    stamp_p.write_text(src_digest + "\n", encoding="utf-8")
    return raw


TAHOE_SDK_NAME = "MacOSX26.7.sdk"
TAHOE_TARGET_TRIPLE = "x86_64-apple-macos26.0"
TAHOE_AVAILABILITY_APPEND = (
    "#ifndef __MAC_26_0\n"
    "#define __MAC_26_0 260000\n"
    "#endif\n"
    "#ifndef __MAC_26_7\n"
    "#define __MAC_26_7 260700\n"
    "#endif\n"
)


def patch_tahoe_sdk_metadata(sdk_dst: Path) -> None:
    """Patches `SDKSettings.json` and `AvailabilityVersions.h` in-place for `MacOSX26.7.sdk` (`x86_64-apple-macos26.0`)."""
    settings_p = sdk_dst / "SDKSettings.json"
    if not settings_p.is_file():
        raise RuntimeError(f"Missing SDKSettings.json in staged SDK: {settings_p}")
    settings = json.loads(settings_p.read_text(encoding="utf-8"))
    tahoe_valid = [f"26.{minor}" for minor in range(8)]

    settings["Version"] = "26.7"
    settings["CanonicalName"] = "macosx26.7"
    settings["DisplayName"] = "macOS 26.7"
    settings["MinimalDisplayName"] = "26.7"
    settings["DefaultDeploymentTarget"] = "26.0"
    settings["MaximumDeploymentTarget"] = "26.7.99"

    default_props = settings.setdefault("DefaultProperties", {})
    default_props["MACOSX_DEPLOYMENT_TARGET"] = "26.0"
    suggested = default_props.get("DEPLOYMENT_TARGET_SUGGESTED_VALUES")
    if isinstance(suggested, list):
        for ver in tahoe_valid:
            if ver not in suggested:
                suggested.append(ver)

    macosx_target = settings.setdefault("SupportedTargets", {}).setdefault("macosx", {})
    macosx_target["DefaultDeploymentTarget"] = "26.0"
    macosx_target["MaximumDeploymentTarget"] = "26.7.99"
    valid_targets = macosx_target.setdefault("ValidDeploymentTargets", [])
    for ver in tahoe_valid:
        if ver not in valid_targets:
            valid_targets.append(ver)

    variants = settings.get("Variants")
    if isinstance(variants, list) and variants and isinstance(variants[0], dict):
        variants[0].setdefault("BuildSettings", {})["LLVM_TARGET_TRIPLE_OS_VERSION_YES"] = "macos26.0"

    settings_p.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")

    avail_h = sdk_dst / "usr" / "include" / "AvailabilityVersions.h"
    if avail_h.is_file():
        cur_txt = avail_h.read_text(encoding="utf-8", errors="replace")
        if "#define __MAC_26_0 260000" not in cur_txt or "#define __MAC_26_7 260700" not in cur_txt:
            if not cur_txt.endswith("\n"):
                cur_txt += "\n"
            avail_h.write_text(cur_txt + TAHOE_AVAILABILITY_APPEND, encoding="utf-8")


def extract_apple_sdk_headers_and_tbds(pkg_path: Path, sdk_dst: Path) -> int:
    """Extracts C/C++ headers and `.tbd` stubs from `CLTools_macOSNMOS_SDK.pkg` and patches `MacOSX26.7.sdk`."""
    data = pkg_path.read_bytes()
    magic, hdr_sz, _ver, toc_comp, _toc_uncomp, _ck = struct.unpack(">4sHHQQI", data[:28])
    if magic != b"xar!":
        raise RuntimeError("Invalid Apple SDK XAR package")
    toc = ET.fromstring(zlib.decompress(data[hdr_sz : hdr_sz + toc_comp]))
    heap_base = hdr_sz + toc_comp
    payload_off = payload_len = 0
    for f in toc.findall(".//file"):
        if f.findtext("name") == "Payload":
            payload_off = int(f.findtext("data/offset") or "0")
            payload_len = int(f.findtext("data/length") or "0")
            break
    pbzx = data[heap_base + payload_off : heap_base + payload_off + payload_len]
    if pbzx[:4] != b"pbzx":
        raise RuntimeError("Invalid pbzx payload stream")

    pos = 12
    chunks: list[bytes] = []
    while pos < len(pbzx):
        uncomp_sz, comp_sz = struct.unpack(">QQ", pbzx[pos : pos + 16])
        pos += 16
        c = pbzx[pos : pos + comp_sz]
        pos += comp_sz
        chunks.append(c if comp_sz == uncomp_sz else lzma.decompress(c))
    cpio = b"".join(chunks)

    prefix = "./Library/Developer/CommandLineTools/SDKs/MacOSX26.7.sdk/"
    reg_files: dict[str, bytes] = {}
    symlinks: list[tuple[str, str]] = []
    cpos = 0
    while cpos + 76 <= len(cpio) and cpio[cpos : cpos + 6] == b"070707":
        mode = int(cpio[cpos + 18 : cpos + 24], 8)
        namesize = int(cpio[cpos + 59 : cpos + 65], 8)
        filesize = int(cpio[cpos + 65 : cpos + 76], 8)
        name = cpio[cpos + 76 : cpos + 76 + namesize - 1].decode("utf-8", errors="replace")
        fstart = cpos + 76 + namesize
        body = cpio[fstart : fstart + filesize]
        cpos = fstart + filesize
        if name == "TRAILER!!!":
            break
        if not name.startswith(prefix):
            continue
        rel = name[len(prefix) :]
        if not (
            rel == "SDKSettings.json"
            or rel.startswith("usr/include/")
            or (rel.startswith("usr/lib/") and (rel.endswith(".tbd") or rel.endswith(".o")))
        ):
            continue
        ftype = mode & 0o170000
        if ftype == 0o100000:
            reg_files[rel] = body
        elif ftype == 0o120000:
            symlinks.append((rel, body.decode("utf-8", errors="replace")))

    written = 0
    for rel, body in reg_files.items():
        out_p = sdk_dst / rel
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(body)
        written += 1

    for rel, tgt in symlinks:
        resolved = os.path.normpath(os.path.join(os.path.dirname(rel), tgt))
        if resolved in reg_files:
            out_p = sdk_dst / rel
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_bytes(reg_files[resolved])
            written += 1
    patch_tahoe_sdk_metadata(sdk_dst)
    return written


def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def write_gpt_headers_around_partition(
    img_path: Path,
    total_sectors: int,
    part_first_lba: int,
    part_last_lba: int,
    part_name: str,
) -> None:
    """Writes Protective MBR, Primary GPT (LBA 1..33), and Backup GPT around Partition 1."""
    entries = bytearray(128 * 128)
    name_utf16 = part_name.encode("utf-16le")[:72]
    name_padded = name_utf16 + b"\x00" * (72 - len(name_utf16))
    struct.pack_into(
        "<16s16sQQQ72s",
        entries,
        0,
        MSFT_BASIC_DATA_PART_TYPE_GUID,
        PART_GUID_RXNUDEV1,
        part_first_lba,
        part_last_lba,
        0,
        name_padded,
    )
    entries_crc = crc32_ieee(entries)

    first_usable_lba = 34
    last_usable_lba = total_sectors - 34
    backup_entries_lba = total_sectors - 33
    backup_hdr_lba = total_sectors - 1

    def build_gpt_hdr(my_lba: int, alt_lba: int, part_arr_lba: int) -> bytes:
        hdr = bytearray(SECTOR_SIZE)
        struct.pack_into(
            "<8sIIIIQQQQ16sQIII",
            hdr,
            0,
            b"EFI PART",
            0x00010000,
            92,
            0,
            0,
            my_lba,
            alt_lba,
            first_usable_lba,
            last_usable_lba,
            DISK_GUID_RXNUDEV1,
            part_arr_lba,
            128,
            128,
            entries_crc,
        )
        hdr_crc = crc32_ieee(hdr[:92])
        struct.pack_into("<I", hdr, 16, hdr_crc)
        return bytes(hdr)

    pmbr = bytearray(SECTOR_SIZE)
    pmbr_secs = min(0xFFFFFFFF, total_sectors - 1)
    struct.pack_into("<BBBBBBBBII", pmbr, 446, 0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF, 1, pmbr_secs)
    struct.pack_into("<H", pmbr, 510, 0xAA55)

    with open(img_path, "r+b") as f:
        f.seek(0)
        f.write(pmbr)
        f.seek(1 * SECTOR_SIZE)
        f.write(build_gpt_hdr(1, backup_hdr_lba, 2))
        f.seek(2 * SECTOR_SIZE)
        f.write(entries)
        f.seek(backup_entries_lba * SECTOR_SIZE)
        f.write(entries)
        f.seek(backup_hdr_lba * SECTOR_SIZE)
        f.write(build_gpt_hdr(backup_hdr_lba, 1, backup_entries_lba))


def stage_toolchains(cache_dir: Path, stage_dir: Path, include_sdk: bool = True) -> dict:
    """Downloads/caches all 5 x86_64-apple-darwin toolchains and stages `/usr/local` layout."""
    bin_dir = stage_dir / "bin"
    lib_dir = stage_dir / "lib"
    libexec_git = stage_dir / "libexec" / "git-core"
    bin_dir.mkdir(parents=True, exist_ok=True)
    lib_dir.mkdir(parents=True, exist_ok=True)
    libexec_git.mkdir(parents=True, exist_ok=True)

    # 1. Stage Nix x86_64-apple-darwin `top`, `clang-18`, `lld-18`, and transitive `.dylib`s
    nar_cache: dict[str, dict[str, tuple[bytes, bool, str | None]]] = {}
    for pkg_name, nar_rel in NIX_ARCHIVES.items():
        nar_xz = download_cached(f"{NIX_CACHE_BASE}/{nar_rel}", cache_dir / f"{pkg_name}.nar.xz")
        nar_cache[pkg_name] = parse_nix_nar(lzma.decompress(nar_xz.read_bytes()))

    top_raw = nar_cache["top-139.40.2"]["/bin/top"][0]
    (bin_dir / "top").write_bytes(relocate_macho_for_usr_local(top_raw, "@loader_path/../lib"))

    clang_raw = nar_cache["clang-18.1.8"]["/bin/clang-18"][0]
    clang_reloc = relocate_macho_for_usr_local(clang_raw, "@loader_path/../lib")
    (bin_dir / "clang").write_bytes(clang_reloc)
    (bin_dir / "clang++").write_bytes(clang_reloc)

    for path_k, (fbytes, _ex, sym) in nar_cache["clang-18.1.8-lib"].items():
        if path_k.startswith("/lib/clang/") and "/include/" in path_k and sym is None:
            dst_inc = stage_dir / path_k.lstrip("/")
            dst_inc.parent.mkdir(parents=True, exist_ok=True)
            dst_inc.write_bytes(fbytes)

    lld_raw = nar_cache["lld-18.1.8"]["/bin/lld"][0]
    lld_reloc = relocate_macho_for_usr_local(lld_raw, "@loader_path/../lib")
    (bin_dir / "lld").write_bytes(lld_reloc)
    (bin_dir / "ld64.lld").write_bytes(lld_reloc)

    for pkg_name, pairs in NIX_DYLIB_SELECT.items():
        for src_k, out_soname in pairs:
            raw_d = nar_cache[pkg_name][src_k][0]
            (lib_dir / out_soname).write_bytes(
                relocate_macho_for_usr_local(raw_d, "@loader_path", dylib_install_name=out_soname)
            )
    nar_cache.clear()

    # 1b. Build & stage standalone Darwin 24 overlays in `/usr/local/lib`:
    #   - `libsbuf.dylib` (`/usr/lib/libsbuf.dylib` `1.0.0`) for BaseSystem `/usr/bin/{uptime,w,apply}`
    #   - `libpanel.5.4.dylib` (`/usr/lib/libpanel.5.4.dylib` `5.4.0`) for CPython `python3` / `libpython3.12.dylib`
    (lib_dir / "libsbuf.dylib").write_bytes(build_standalone_libsbuf_dylib(cache_dir))
    (lib_dir / "libpanel.5.4.dylib").write_bytes(build_standalone_libpanel_dylib(cache_dir))

    # 2. Stage Homebrew GHCR `git 2.49.0` (`sonoma` `x86_64`) + `pcre2` + `gettext`
    git_tgz = download_ghcr_bottle(cache_dir, *GHCR_BOTTLES[0])
    pcre2_tgz = download_ghcr_bottle(cache_dir, *GHCR_BOTTLES[1])
    gettext_tgz = download_ghcr_bottle(cache_dir, *GHCR_BOTTLES[2])

    with tarfile.open(pcre2_tgz, "r:gz") as tf:
        for m in tf.getmembers():
            if m.isfile() and m.name.endswith("/lib/libpcre2-8.0.dylib"):
                (lib_dir / "libpcre2-8.0.dylib").write_bytes(
                    relocate_macho_for_usr_local(
                        tf.extractfile(m).read(), "@loader_path", dylib_install_name="libpcre2-8.0.dylib"
                    )
                )
    with tarfile.open(gettext_tgz, "r:gz") as tf:
        for m in tf.getmembers():
            if m.isfile() and m.name.endswith("/lib/libintl.8.dylib"):
                (lib_dir / "libintl.8.dylib").write_bytes(
                    relocate_macho_for_usr_local(
                        tf.extractfile(m).read(), "@loader_path", dylib_install_name="libintl.8.dylib"
                    )
                )
    # Homebrew compiles Intel Sonoma `git` with `--prefix=/usr/local/opt/git`, so `git init` resolves
    # `git_system_path("share/git-core/templates")` to `/usr/local/opt/git/share/git-core/templates`.
    # Stage templates under both `/usr/local/share/git-core/templates` and `/usr/local/opt/git/share/git-core/templates`.
    git_template_roots = (
        stage_dir / "share" / "git-core" / "templates",
        stage_dir / "opt" / "git" / "share" / "git-core" / "templates",
    )
    with tarfile.open(git_tgz, "r:gz") as tf:
        for m in tf.getmembers():
            if m.isfile() and m.name.endswith("/bin/git"):
                git_reloc = relocate_macho_for_usr_local(tf.extractfile(m).read(), "@loader_path/../lib")
                (bin_dir / "git").write_bytes(git_reloc)
            elif m.isfile() and m.name.endswith("/libexec/git-core/git-remote-http"):
                http_reloc = relocate_macho_for_usr_local(
                    tf.extractfile(m).read(), "@loader_path/../../lib"
                )
                (libexec_git / "git-remote-http").write_bytes(http_reloc)
                (libexec_git / "git-remote-https").write_bytes(http_reloc)
            elif "/share/git-core/templates/" in m.name:
                rel_t = m.name.split("/share/git-core/templates/", 1)[1]
                if not rel_t:
                    continue
                if m.isdir():
                    for tmpl_root in git_template_roots:
                        (tmpl_root / rel_t).mkdir(parents=True, exist_ok=True)
                elif m.isfile():
                    raw_t = tf.extractfile(m).read()
                    for tmpl_root in git_template_roots:
                        out_t = tmpl_root / rel_t
                        out_t.parent.mkdir(parents=True, exist_ok=True)
                        out_t.write_bytes(raw_t)

    # 3. Stage Official Go 1.23.6 `darwin-amd64` (`bin/go`, `bin/gofmt`, `pkg/include/*`, `pkg/tool/darwin_amd64/*`, core `src/`)
    go_tgz = download_cached(GO_URL, cache_dir / "go1.23.6.darwin-amd64.tar.gz")
    keep_go_tools = {"compile", "link", "asm", "cgo", "pack", "vet", "buildid"}
    go_pkg_include_files: list[str] = []
    with tarfile.open(go_tgz, "r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            if m.name in ("go/VERSION", "go/go.env"):
                (stage_dir / Path(m.name).name).write_bytes(tf.extractfile(m).read())
            elif m.name in ("go/bin/go", "go/bin/gofmt"):
                (bin_dir / Path(m.name).name).write_bytes(extract_x86_64_macho(tf.extractfile(m).read()))
            elif m.name.startswith("go/pkg/include/"):
                rel_inc = m.name[len("go/") :]
                dst_inc = stage_dir / rel_inc
                dst_inc.parent.mkdir(parents=True, exist_ok=True)
                dst_inc.write_bytes(tf.extractfile(m).read())
                go_pkg_include_files.append(rel_inc)
            elif m.name.startswith("go/pkg/tool/darwin_amd64/"):
                tname = Path(m.name).name
                if tname in keep_go_tools:
                    dst_t = stage_dir / "pkg" / "tool" / "darwin_amd64" / tname
                    dst_t.parent.mkdir(parents=True, exist_ok=True)
                    dst_t.write_bytes(extract_x86_64_macho(tf.extractfile(m).read()))
            elif m.name.startswith("go/src/"):
                rel_s = m.name[len("go/") :]
                if "/testdata/" in rel_s or rel_s.endswith("_test.go") or rel_s.startswith("src/cmd/"):
                    continue
                dst_s = stage_dir / rel_s
                dst_s.parent.mkdir(parents=True, exist_ok=True)
                dst_s.write_bytes(tf.extractfile(m).read())

    # 4. Stage `astral-sh/python-build-standalone` CPython 3.12.8 (`x86_64-apple-darwin`)
    py_tgz = download_cached(PYTHON_URL, cache_dir / "cpython-3.12.8-x86_64-apple-darwin.tar.gz")
    skip_py_prefixes = (
        "python/lib/python3.12/test/",
        "python/lib/python3.12/idlelib/",
        "python/lib/python3.12/tkinter/",
        "python/lib/python3.12/turtledemo/",
        "python/lib/python3.12/ensurepip/",
        "python/lib/python3.12/site-packages/pip/",
    )
    with tarfile.open(py_tgz, "r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            if m.name == "python/bin/python3.12":
                py_bin = extract_x86_64_macho(tf.extractfile(m).read())
                (bin_dir / "python3").write_bytes(py_bin)
            elif m.name == "python/lib/libpython3.12.dylib":
                py_lib = relocate_macho_for_usr_local(
                    tf.extractfile(m).read(), "@loader_path", dylib_install_name="libpython3.12.dylib"
                )
                (lib_dir / "libpython3.12.dylib").write_bytes(py_lib)
            elif m.name.startswith("python/lib/python3.12/"):
                if (
                    "__pycache__/" in m.name
                    or m.name.endswith((".pyc", ".a"))
                    or m.name.startswith(skip_py_prefixes)
                ):
                    continue
                rel_p = m.name[len("python/") :]
                dst_p = stage_dir / rel_p
                dst_p.parent.mkdir(parents=True, exist_ok=True)
                raw_p = tf.extractfile(m).read()
                if m.name.endswith(".so"):
                    raw_p = extract_x86_64_macho(raw_p)
                dst_p.write_bytes(raw_p)

    # 5. Optional Tahoe-native `MacOSX26.7.sdk` C/C++ headers & `.tbd` stubs for self-hosted `clang` builds
    sdk_files_count = 0
    if include_sdk:
        sdk_pkg = download_cached(APPLE_SDK_URL, cache_dir / "CLTools_macOSNMOS_SDK.pkg")
        sdk_files_count = extract_apple_sdk_headers_and_tbds(
            sdk_pkg, stage_dir / "sdk" / TAHOE_SDK_NAME
        )

    return verify_staged_machos(stage_dir, sdk_files_count, sorted(go_pkg_include_files))


def verify_staged_machos(stage_dir: Path, sdk_files_count: int, go_pkg_include_files: list[str]) -> dict:
    """Audits every primary tool & bundled `.dylib` for `0xFEEDFACF` `x86_64`, closed dylibs, & Page-0 SHA-256."""
    primary_tools = ["top", "clang", "clang++", "lld", "go", "git", "python3"]
    report: dict = {
        "volume_label": VOLUME_LABEL,
        "target_triple": TAHOE_TARGET_TRIPLE,
        "sdk": TAHOE_SDK_NAME if sdk_files_count > 0 else None,
        "sdk_files_count": sdk_files_count,
        "go_pkg_include_files": go_pkg_include_files,
        "tools": {},
        "bundled_dylibs": {},
        "basesystem_usr_lib_overlays": {
            "/usr/lib/libsbuf.dylib": {
                "rxnudev1_path": "/lib/libsbuf.dylib",
                "mounted_usr_local_path": "/usr/local/lib/libsbuf.dylib",
                "install_name": "/usr/lib/libsbuf.dylib",
                "current_version": "1.0.0",
                "compatibility_version": "1.0.0",
                "unblocks_basesystem_tools": [
                    "/usr/bin/apply",
                    "/usr/bin/uptime",
                    "/usr/bin/w",
                ],
            },
            "/usr/lib/libpanel.5.4.dylib": {
                "rxnudev1_path": "/lib/libpanel.5.4.dylib",
                "mounted_usr_local_path": "/usr/local/lib/libpanel.5.4.dylib",
                "install_name": "/usr/lib/libpanel.5.4.dylib",
                "current_version": "5.4.0",
                "compatibility_version": "5.4.0",
                "unblocks_tools": [
                    "/usr/local/bin/python3",
                    "/usr/local/lib/libpython3.12.dylib",
                ],
            },
        },
    }

    lib_dir = stage_dir / "lib"
    for dylib_p in sorted(lib_dir.glob("*.dylib")):
        raw = dylib_p.read_bytes()
        info = inspect_macho(raw)
        if not verify_codesig_page0(raw):
            raise RuntimeError(f"CS_CodeDirectory Page-0 SHA-256 mismatch on {dylib_p.name}")
        for dep in info["load_dylibs"]:
            if dep.startswith(("/nix/store/", "@@HOMEBREW_")):
                raise RuntimeError(f"Unrelocated dylib path {dep!r} in {dylib_p.name}")
            if dep.startswith("@loader_path/"):
                target = lib_dir / dep[len("@loader_path/") :]
                if not target.exists():
                    raise RuntimeError(f"Missing bundled transitive dylib {target} needed by {dylib_p.name}")
        report["bundled_dylibs"][dylib_p.name] = info

    for tname in primary_tools:
        tp = stage_dir / "bin" / tname
        if not tp.exists():
            raise RuntimeError(f"Missing required primary tool: {tp}")
        raw = tp.read_bytes()
        info = inspect_macho(raw)
        if not verify_codesig_page0(raw):
            raise RuntimeError(f"CS_CodeDirectory Page-0 SHA-256 mismatch on bin/{tname}")
        for dep in info["load_dylibs"]:
            if dep.startswith(("/nix/store/", "@@HOMEBREW_")):
                raise RuntimeError(f"Unrelocated dylib path {dep!r} in bin/{tname}")
            if dep.startswith(("@loader_path/../lib/", "@executable_path/../lib/")):
                soname = Path(dep).name
                if not (lib_dir / soname).exists():
                    raise RuntimeError(f"Missing bundled dylib lib/{soname} needed by bin/{tname}")
            elif not dep.startswith(("/usr/lib/", "/System/Library/Frameworks/")):
                raise RuntimeError(f"Unexpected non-BaseSystem dylib dependency {dep!r} in bin/{tname}")
        report["tools"][tname] = info

    if "libsbuf.dylib" not in report["bundled_dylibs"]:
        raise RuntimeError("Missing standalone /lib/libsbuf.dylib in staged RXNUDEV1 image")
    if "libpanel.5.4.dylib" not in report["bundled_dylibs"]:
        raise RuntimeError("Missing standalone /lib/libpanel.5.4.dylib in staged RXNUDEV1 image")
    if not (stage_dir / "pkg" / "include" / "textflag.h").is_file():
        raise RuntimeError("Missing Go assembler header /pkg/include/textflag.h in staged RXNUDEV1 image")
    if not (stage_dir / "pkg" / "tool" / "darwin_amd64" / "compile").is_file():
        raise RuntimeError("Missing Go compiler /pkg/tool/darwin_amd64/compile in staged RXNUDEV1 image")
    if sdk_files_count > 0:
        sdk_settings_p = stage_dir / "sdk" / TAHOE_SDK_NAME / "SDKSettings.json"
        if not sdk_settings_p.is_file():
            raise RuntimeError(f"Missing staged SDKSettings.json: {sdk_settings_p}")
        sdk_meta = json.loads(sdk_settings_p.read_text(encoding="utf-8"))
        if sdk_meta.get("Version") != "26.7" or sdk_meta.get("CanonicalName") != "macosx26.7":
            raise RuntimeError(f"Unexpected staged SDKSettings.json metadata: {sdk_meta.get('CanonicalName')}")
    for tmpl_check in (
        stage_dir / "share" / "git-core" / "templates" / "description",
        stage_dir / "opt" / "git" / "share" / "git-core" / "templates" / "description",
    ):
        if not tmpl_check.is_file():
            raise RuntimeError(f"Missing staged git template file: {tmpl_check}")
    return report


def _populate_fat32_macos_native(
    stage_dir: Path,
    out_img: Path,
    fmt: str,
    part_first_lba: int,
    part_last_lba: int,
    part_sectors: int,
    total_sectors: int,
) -> None:
    """macOS-native FAT32 partition builder using `hdiutil`, `newfs_msdos`, and `mount -t msdos`."""
    with tempfile.TemporaryDirectory(prefix="rxnu_vfat_macos_") as td:
        td_path = Path(td)
        part_img = td_path / "rxnudev1_part.img"
        mnt_dir = td_path / "mnt"
        mnt_dir.mkdir()
        with open(part_img, "wb") as f:
            f.truncate(part_sectors * SECTOR_SIZE)

        attach_out = subprocess.check_output(
            [
                "hdiutil",
                "attach",
                "-imagekey",
                "diskimage-class=CRawDiskImage",
                "-nomount",
                str(part_img),
            ],
            text=True,
        ).strip()
        disk_dev = attach_out.splitlines()[0].split()[0]
        raw_dev = disk_dev.replace("/dev/disk", "/dev/rdisk", 1)
        mounted = False
        try:
            subprocess.run(
                [
                    "/sbin/newfs_msdos",
                    "-F",
                    "32",
                    "-c",
                    "8",
                    "-v",
                    VOLUME_LABEL,
                    raw_dev,
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ["/sbin/mount", "-t", "msdos", "-o", "nobrowse", disk_dev, str(mnt_dir)],
                check=True,
            )
            mounted = True

            # Pure-Python copy dereferencing symlinks and avoiding macOS `._*` AppleDouble files.
            for cur_root, dirs, files in os.walk(stage_dir, followlinks=False):
                rel = Path(cur_root).relative_to(stage_dir)
                dst_root = mnt_dir / rel
                dst_root.mkdir(parents=True, exist_ok=True)
                for dname in sorted(dirs):
                    src_d = Path(cur_root) / dname
                    if src_d.is_symlink() and src_d.is_dir():
                        shutil.copytree(src_d, dst_root / dname, symlinks=False, dirs_exist_ok=True)
                    else:
                        (dst_root / dname).mkdir(parents=True, exist_ok=True)
                for fname in sorted(files):
                    src_f = Path(cur_root) / fname
                    dst_f = dst_root / fname
                    if src_f.is_file():
                        shutil.copyfile(src_f, dst_f)

            # Verify staged artifacts directly on the mounted FAT32 filesystem before unmounting.
            for tool in ("top", "clang", "lld", "go", "git", "python3"):
                chk = inspect_macho((mnt_dir / "bin" / tool).read_bytes())
                assert chk["magic"] == "0xfeedfacf" and chk["cputype"] == "0x01000007"
            for dylib_name, expected_id in (
                ("libsbuf.dylib", "/usr/lib/libsbuf.dylib"),
                ("libpanel.5.4.dylib", "/usr/lib/libpanel.5.4.dylib"),
            ):
                d_raw = (mnt_dir / "lib" / dylib_name).read_bytes()
                d_chk = inspect_macho(d_raw)
                assert d_chk["id_dylib"] == expected_id and verify_codesig_all_pages(d_raw)
            assert b"NOSPLIT" in (mnt_dir / "pkg" / "include" / "textflag.h").read_bytes()
            assert (mnt_dir / "opt" / "git" / "share" / "git-core" / "templates" / "description").stat().st_size > 0
        finally:
            if mounted:
                subprocess.run(["/sbin/umount", str(mnt_dir)], check=False)
            subprocess.run(["hdiutil", "detach", "-force", disk_dev], check=False, stdout=subprocess.DEVNULL)

        if fmt == "gpt-vfat":
            with open(out_img, "wb") as out_f:
                out_f.truncate(total_sectors * SECTOR_SIZE)
                out_f.seek(part_first_lba * SECTOR_SIZE)
                with open(part_img, "rb") as src_f:
                    shutil.copyfileobj(src_f, out_f, length=4 * 1024 * 1024)
            write_gpt_headers_around_partition(
                out_img, total_sectors, part_first_lba, part_last_lba, VOLUME_LABEL
            )
        else:
            shutil.move(str(part_img), str(out_img))


def build_disk_image(stage_dir: Path, out_img: Path, fmt: str, size_mib: int, manifest: dict) -> dict:
    """Packs `stage_dir` into a GPT-partitioned (`gpt-vfat`) or superfloppy (`raw-vfat`) `RXNUDEV1` FAT32 disk."""
    manifest_json = json.dumps(manifest, indent=2) + "\n"
    (stage_dir / "RXNUDEV1_MANIFEST.JSON").write_text(manifest_json, encoding="utf-8")
    (stage_dir / "manifest.json").write_text(manifest_json, encoding="utf-8")
    out_img.parent.mkdir(parents=True, exist_ok=True)
    if out_img.exists():
        out_img.unlink()

    part_sectors = ((size_mib * 1024 * 1024) // SECTOR_SIZE // 8) * 8
    env = os.environ.copy()
    env["MTOOLS_SKIP_CHECK"] = "1"

    mkfs_vfat = shutil.which("mkfs.vfat") or ("/usr/sbin/mkfs.vfat" if Path("/usr/sbin/mkfs.vfat").exists() else None)
    has_mcopy = shutil.which("mcopy") is not None

    if fmt == "gpt-vfat":
        part_first_lba = GPT_PART1_FIRST_LBA
        part_last_lba = part_first_lba + part_sectors - 1
        total_sectors = part_last_lba + 1 + 64
    elif fmt == "raw-vfat":
        part_first_lba = 0
        part_last_lba = part_sectors - 1
        total_sectors = part_sectors
    else:
        raise ValueError(f"Unsupported format: {fmt}")

    if not mkfs_vfat or not has_mcopy:
        if Path("/sbin/newfs_msdos").exists() and shutil.which("hdiutil"):
            _populate_fat32_macos_native(
                stage_dir, out_img, fmt, part_first_lba, part_last_lba, part_sectors, total_sectors
            )
            return {
                "image_path": str(out_img),
                "format": fmt,
                "logical_bytes": total_sectors * SECTOR_SIZE,
                "partition_first_lba": part_first_lba,
                "partition_sectors": part_sectors,
            }
        raise RuntimeError("Requires either `mkfs.vfat`+`mcopy` (Linux) or `/sbin/newfs_msdos`+`hdiutil` (macOS)")

    if fmt == "gpt-vfat":
        with open(out_img, "wb") as f:
            f.truncate(total_sectors * SECTOR_SIZE)
        subprocess.run(
            [
                mkfs_vfat,
                "-F",
                "32",
                "-s",
                "8",
                "--offset",
                str(part_first_lba),
                "-n",
                VOLUME_LABEL,
                str(out_img),
                str(part_sectors // 2),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        write_gpt_headers_around_partition(
            out_img, total_sectors, part_first_lba, part_last_lba, VOLUME_LABEL
        )
        mtools_spec = f"{out_img}@@{part_first_lba * SECTOR_SIZE}"
    else:
        with open(out_img, "wb") as f:
            f.truncate(total_sectors * SECTOR_SIZE)
        subprocess.run(
            [
                mkfs_vfat,
                "-F",
                "32",
                "-s",
                "8",
                "-n",
                VOLUME_LABEL,
                str(out_img),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        mtools_spec = str(out_img)

    for child in sorted(stage_dir.iterdir()):
        subprocess.run(
            ["mcopy", "-s", "-i", mtools_spec, str(child), "::/"],
            env=env,
            check=True,
        )

    with tempfile.TemporaryDirectory() as verify_td:
        vdir = Path(verify_td)
        for tool in ("top", "clang", "clang++", "lld", "go", "git", "python3"):
            extracted = vdir / tool
            subprocess.run(
                ["mcopy", "-i", mtools_spec, f"::/bin/{tool}", str(extracted)],
                env=env,
                check=True,
            )
            chk = inspect_macho(extracted.read_bytes())
            assert chk["magic"] == "0xfeedfacf" and chk["cputype"] == "0x01000007"
        for dylib_name, expected_id in (
            ("libsbuf.dylib", "/usr/lib/libsbuf.dylib"),
            ("libpanel.5.4.dylib", "/usr/lib/libpanel.5.4.dylib"),
        ):
            d_ext = vdir / dylib_name
            subprocess.run(
                ["mcopy", "-i", mtools_spec, f"::/lib/{dylib_name}", str(d_ext)],
                env=env,
                check=True,
            )
            d_raw = d_ext.read_bytes()
            d_chk = inspect_macho(d_raw)
            assert d_chk["id_dylib"] == expected_id and verify_codesig_all_pages(d_raw)
        tf_ext = vdir / "textflag.h"
        subprocess.run(
            ["mcopy", "-i", mtools_spec, "::/pkg/include/textflag.h", str(tf_ext)],
            env=env,
            check=True,
        )
        assert b"NOSPLIT" in tf_ext.read_bytes()
        gt_ext = vdir / "git_template_description"
        subprocess.run(
            ["mcopy", "-i", mtools_spec, "::/opt/git/share/git-core/templates/description", str(gt_ext)],
            env=env,
            check=True,
        )
        assert gt_ext.stat().st_size > 0
        gc_ext = vdir / "go_compile"
        subprocess.run(
            ["mcopy", "-i", mtools_spec, "::/pkg/tool/darwin_amd64/compile", str(gc_ext)],
            env=env,
            check=True,
        )
        gc_chk = inspect_macho(gc_ext.read_bytes())
        assert gc_chk["magic"] == "0xfeedfacf" and gc_chk["cputype"] == "0x01000007"
        if manifest.get("sdk_files_count", 0) > 0:
            sdk_ext = vdir / "SDKSettings.json"
            subprocess.run(
                ["mcopy", "-i", mtools_spec, f"::/sdk/{TAHOE_SDK_NAME}/SDKSettings.json", str(sdk_ext)],
                env=env,
                check=True,
            )
            sdk_json = json.loads(sdk_ext.read_bytes().decode("utf-8"))
            assert sdk_json["Version"] == "26.7" and sdk_json["CanonicalName"] == "macosx26.7"

    return {
        "image_path": str(out_img),
        "format": fmt,
        "logical_bytes": total_sectors * SECTOR_SIZE,
        "partition_first_lba": part_first_lba,
        "partition_sectors": part_sectors,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=Path(tempfile.gettempdir()) / "rxnu_macos_devtools_cache",
        help="Download cache directory for upstream x86_64-apple-darwin archives",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output mountable GPT+FAT32 (or raw FAT32) disk image path (defaults to <cache-dir>/rxnu_macos_devtools_v1.img)",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Output JSON Mach-O & dylib verification manifest path (defaults to <cache-dir>/rxnu_macos_devtools_manifest.json)",
    )
    parser.add_argument(
        "--format",
        choices=("gpt-vfat", "raw-vfat"),
        default="gpt-vfat",
        help="Disk partition layout (`gpt-vfat` UEFI GPT + FAT32 RXNUDEV1, or `raw-vfat` LBA-0 FAT32)",
    )
    parser.add_argument(
        "--size-mib",
        type=int,
        default=640,
        help="Logical FAT32 partition capacity in MiB (sparse file)",
    )
    parser.add_argument(
        "--no-sdk",
        action="store_true",
        help="Skip bundling Tahoe MacOSX26.7.sdk C/C++ headers & .tbd stubs",
    )
    args = parser.parse_args()
    out_path = args.out if args.out is not None else (args.cache_dir / "rxnu_macos_devtools_v1.img")
    manifest_path = (
        args.manifest if args.manifest is not None else (args.cache_dir / "rxnu_macos_devtools_manifest.json")
    )

    args.cache_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rxnu_devtools_stage_") as stage_tmp:
        stage_dir = Path(stage_tmp)
        report = stage_toolchains(args.cache_dir, stage_dir, include_sdk=not args.no_sdk)
        disk_info = build_disk_image(stage_dir, out_path, args.format, args.size_mib, report)
        report["disk"] = disk_info

    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"[build_macos_devtools_disk] Built {disk_info['format']} image '{out_path}' ({VOLUME_LABEL}):")
    for tname, tinfo in report["tools"].items():
        print(
            f"  bin/{tname:8s} | magic={tinfo['magic']} cputype={tinfo['cputype']} "
            f"size={tinfo['size_bytes']:10,d} B | ncmds={tinfo['ncmds']:2d} | dylibs={tinfo['load_dylibs']}"
        )
    print(f"  bundled_dylibs ({len(report['bundled_dylibs'])}): {sorted(report['bundled_dylibs'].keys())}")
    print(f"  go_pkg_include ({len(report['go_pkg_include_files'])}): {report['go_pkg_include_files']}")
    print(f"  {TAHOE_SDK_NAME} ({TAHOE_TARGET_TRIPLE}) files: {report['sdk_files_count']}")


if __name__ == "__main__":
    main()

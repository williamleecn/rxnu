#!/usr/bin/env python3
"""Upstream Archive Fetchers, GHCR Bottle Downloader & Nix NAR Stream Parser.

Extracted from `devtools_disk_macho.py` for Phase LXIII `< 500`-line Python modularity (`v62.0.0` GA).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
from pathlib import Path
import struct
import subprocess

USER_AGENT = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)
HTTP_TIMEOUT_SECS = 60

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
            headers=(f"Authorization: Bearer {token}", "Accept: application/vnd.oci.image.index.v1+json"),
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
            headers=(f"Authorization: Bearer {token}", "Accept: application/vnd.oci.image.manifest.v1+json"),
        ).decode("utf-8")
    )
    blob_digest = mf["layers"][0]["digest"]
    return download_cached(
        f"https://ghcr.io/v2/{repo}/blobs/{blob_digest}", dst, headers=(f"Authorization: Bearer {token}",)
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

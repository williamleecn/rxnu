#!/usr/bin/env python3
"""Standalone Darwin `libsbuf.dylib` (`1.0.0`) Cross-Compiler (Re-exports `devtools_disk_sbuf_src`)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
from pathlib import Path
import subprocess
import tempfile

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from devtools_disk_macho import (  # noqa: E402
    extract_macho_exports_trie_symbols,
    inspect_macho,
    resolve_host_darwin_cross_toolchain,
    verify_codesig_all_pages,
)
from devtools_disk_sbuf_src import (  # noqa: E402
    LIBSBUF_TBD_EXPORTS,
    MINIMAL_LIBSYSTEM_TBD,
    SUBR_SBUF_C_SOURCE,
    _TBD_HEADER,
)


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
                clang_bin, "--target=x86_64-apple-darwin24.2", "-mmacosx-version-min=15.0",
                "-O2", "-fPIC", "-fno-stack-protector", "-Wall", "-Wextra", "-Werror",
                "-c", str(c_file), "-o", str(o_file),
            ],
            check=True,
        )
        subprocess.run(
            [
                *ld_cmd, "-arch", "x86_64", "-platform_version", "macos", "15.0.0", "26.7.3",
                "-dylib", "-install_name", "/usr/lib/libsbuf.dylib",
                "-current_version", "1.0.0", "-compatibility_version", "1.0.0",
                "-adhoc_codesign", "-syslibroot", str(td_p), "-L", str(sdk_lib),
                "-lSystem", str(o_file), "-o", str(out_dylib),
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


__all__ = [
    "LIBSBUF_TBD_EXPORTS",
    "MINIMAL_LIBSYSTEM_TBD",
    "SUBR_SBUF_C_SOURCE",
    "_TBD_HEADER",
    "build_standalone_libsbuf_dylib",
]

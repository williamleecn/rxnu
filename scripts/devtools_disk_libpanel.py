#!/usr/bin/env python3
"""Standalone Darwin 24 `libpanel.5.4.dylib` (`5.4.0`) Cross-Compiler & `panel_darwin.c` Re-Exports."""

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

from devtools_disk_libpanel_c import (  # noqa: E402
    LIBPANEL_C_SOURCE,
    LIBPANEL_INSTALL_NAME,
    LIBPANEL_TBD_EXPORTS,
    LIBPANEL_VERSION,
    MINIMAL_LIBNCURSES_54_TBD,
)
from devtools_disk_macho import (  # noqa: E402
    extract_macho_exports_trie_symbols,
    inspect_macho,
    resolve_host_darwin_cross_toolchain,
    verify_codesig_all_pages,
)
from devtools_disk_sbuf import MINIMAL_LIBSYSTEM_TBD, _TBD_HEADER  # noqa: E402,F401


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
        c_file, o_file, out_dylib = td_p / "panel_darwin.c", td_p / "panel_darwin.o", td_p / "libpanel.5.4.dylib"
        sdk_lib = td_p / "usr" / "lib"
        sdk_lib.mkdir(parents=True, exist_ok=True)
        c_file.write_text(LIBPANEL_C_SOURCE, encoding="utf-8")
        (sdk_lib / "libSystem.tbd").write_text(MINIMAL_LIBSYSTEM_TBD, encoding="utf-8")
        (sdk_lib / "libSystem.B.tbd").write_text(MINIMAL_LIBSYSTEM_TBD, encoding="utf-8")
        (sdk_lib / "libncurses.5.4.tbd").write_text(MINIMAL_LIBNCURSES_54_TBD, encoding="utf-8")
        (sdk_lib / "libncurses.tbd").write_text(MINIMAL_LIBNCURSES_54_TBD, encoding="utf-8")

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
                "-dylib", "-install_name", LIBPANEL_INSTALL_NAME,
                "-current_version", LIBPANEL_VERSION, "-compatibility_version", LIBPANEL_VERSION,
                "-adhoc_codesign", "-syslibroot", str(td_p), "-L", str(sdk_lib),
                "-lncurses.5.4", "-lSystem", str(o_file), "-o", str(out_dylib),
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
    missing_syms = sorted(set(LIBPANEL_TBD_EXPORTS) - extract_macho_exports_trie_symbols(raw))
    if missing_syms:
        raise RuntimeError(f"libpanel.5.4.dylib missing required MacOSX26.7.sdk exports: {missing_syms}")

    cached_p.write_bytes(raw)
    stamp_p.write_text(src_digest + "\n", encoding="utf-8")
    return raw


__all__ = [
    "LIBPANEL_C_SOURCE",
    "LIBPANEL_INSTALL_NAME",
    "LIBPANEL_TBD_EXPORTS",
    "LIBPANEL_VERSION",
    "MINIMAL_LIBNCURSES_54_TBD",
    "build_standalone_libpanel_dylib",
]

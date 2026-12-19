#!/usr/bin/env python3
"""Mach-O Verification Helpers for `devtools_disk_staging.py` (`Phase LXV` / `M325`)."""

from __future__ import annotations
import sys
sys.dont_write_bytecode = True
import json
from pathlib import Path
from devtools_disk_macho import inspect_macho, verify_codesig_page0

VOLUME_LABEL = "RXNUDEV1"
TAHOE_SDK_NAME = "MacOSX26.7.sdk"
TAHOE_TARGET_TRIPLE = "x86_64-apple-macos26.0"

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
                "unblocks_basesystem_tools": ["/usr/bin/apply", "/usr/bin/uptime", "/usr/bin/w"],
            },
            "/usr/lib/libpanel.5.4.dylib": {
                "rxnudev1_path": "/lib/libpanel.5.4.dylib",
                "mounted_usr_local_path": "/usr/local/lib/libpanel.5.4.dylib",
                "install_name": "/usr/lib/libpanel.5.4.dylib",
                "current_version": "5.4.0",
                "compatibility_version": "5.4.0",
                "unblocks_tools": ["/usr/local/bin/python3", "/usr/local/lib/libpython3.12.dylib"],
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

__all__ = ["verify_staged_machos"]

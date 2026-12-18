#!/usr/bin/env python3
"""Tahoe `MacOSX26.7.sdk` Extractor & `RXNUDEV1` `/usr/local` Toolchain Stager/Verifier."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import lzma
import os
from pathlib import Path
import struct
import tarfile
import xml.etree.ElementTree as ET
import zlib

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from devtools_disk_libpanel import build_standalone_libpanel_dylib  # noqa: E402
from devtools_disk_macho import (  # noqa: E402
    APPLE_SDK_URL, GHCR_BOTTLES, GO_URL, NIX_ARCHIVES, NIX_CACHE_BASE,
    NIX_DYLIB_SELECT, PYTHON_URL, download_cached, download_ghcr_bottle,
    extract_x86_64_macho, inspect_macho, parse_nix_nar,
    relocate_macho_for_usr_local, verify_codesig_page0,
)
from devtools_disk_sbuf import build_standalone_libsbuf_dylib  # noqa: E402

VOLUME_LABEL = "RXNUDEV1"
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


def stage_toolchains(cache_dir: Path, stage_dir: Path, include_sdk: bool = True) -> dict:
    """Downloads/caches all 5 x86_64-apple-darwin toolchains and stages `/usr/local` layout."""
    bin_dir = stage_dir / "bin"
    lib_dir = stage_dir / "lib"
    libexec_git = stage_dir / "libexec" / "git-core"
    bin_dir.mkdir(parents=True, exist_ok=True)
    lib_dir.mkdir(parents=True, exist_ok=True)
    libexec_git.mkdir(parents=True, exist_ok=True)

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

    (lib_dir / "libsbuf.dylib").write_bytes(build_standalone_libsbuf_dylib(cache_dir))
    (lib_dir / "libpanel.5.4.dylib").write_bytes(build_standalone_libpanel_dylib(cache_dir))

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
                http_reloc = relocate_macho_for_usr_local(tf.extractfile(m).read(), "@loader_path/../../lib")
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
                (bin_dir / "python3").write_bytes(extract_x86_64_macho(tf.extractfile(m).read()))
            elif m.name == "python/lib/libpython3.12.dylib":
                (lib_dir / "libpython3.12.dylib").write_bytes(
                    relocate_macho_for_usr_local(
                        tf.extractfile(m).read(), "@loader_path", dylib_install_name="libpython3.12.dylib"
                    )
                )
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

    sdk_files_count = 0
    if include_sdk:
        sdk_pkg = download_cached(APPLE_SDK_URL, cache_dir / "CLTools_macOSNMOS_SDK.pkg")
        sdk_files_count = extract_apple_sdk_headers_and_tbds(sdk_pkg, stage_dir / "sdk" / TAHOE_SDK_NAME)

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

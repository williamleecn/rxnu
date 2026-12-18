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
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import zlib

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from devtools_disk_libpanel import (  # noqa: E402
    LIBPANEL_C_SOURCE, LIBPANEL_INSTALL_NAME, LIBPANEL_TBD_EXPORTS,
    LIBPANEL_VERSION, MINIMAL_LIBNCURSES_54_TBD, build_standalone_libpanel_dylib,
)
from devtools_disk_macho import (  # noqa: E402
    APPLE_SDK_URL, CPU_TYPE_X86_64, CSMAGIC_BLOBWRAPPER, CSMAGIC_CODEDIRECTORY,
    CSMAGIC_SUPERBLOB, CSSLOT_ALTERNATE_CODEDIRECTORIES, CSSLOT_CODEDIRECTORY,
    CSSLOT_SIGNATURESLOT, CS_ADHOC, CS_HASHTYPE_SHA1, CS_HASHTYPE_SHA256,
    FAT_MAGIC_BE, GHCR_BOTTLES, GO_URL, HTTP_TIMEOUT_SECS, LC_CODE_SIGNATURE,
    LC_ID_DYLIB, LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB,
    LC_RPATH, MH_MAGIC_64, NIX_ARCHIVES, NIX_CACHE_BASE, NIX_DYLIB_SELECT,
    PYTHON_URL, USER_AGENT, _read_nar_str, curl_bytes, download_cached,
    download_ghcr_bottle, extract_macho_exports_trie_symbols,
    extract_x86_64_macho, inspect_macho, parse_nix_nar,
    refresh_adhoc_codesignature_inplace, relocate_macho_for_usr_local,
    resolve_host_darwin_cross_toolchain, verify_codesig_all_pages,
    verify_codesig_page0,
)
from devtools_disk_sbuf import (  # noqa: E402
    LIBSBUF_TBD_EXPORTS, MINIMAL_LIBSYSTEM_TBD, SUBR_SBUF_C_SOURCE,
    _TBD_HEADER, build_standalone_libsbuf_dylib,
)
from devtools_disk_staging import (  # noqa: E402
    TAHOE_AVAILABILITY_APPEND, TAHOE_SDK_NAME, TAHOE_TARGET_TRIPLE,
    VOLUME_LABEL, extract_apple_sdk_headers_and_tbds, patch_tahoe_sdk_metadata,
    stage_toolchains, verify_staged_machos,
)

SECTOR_SIZE = 512
GPT_PART1_FIRST_LBA = 2048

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
            ["hdiutil", "attach", "-imagekey", "diskimage-class=CRawDiskImage", "-nomount", str(part_img)],
            text=True,
        ).strip()
        disk_dev = attach_out.splitlines()[0].split()[0]
        raw_dev = disk_dev.replace("/dev/disk", "/dev/rdisk", 1)
        mounted = False
        try:
            subprocess.run(
                ["/sbin/newfs_msdos", "-F", "32", "-c", "8", "-v", VOLUME_LABEL, raw_dev],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                ["/sbin/mount", "-t", "msdos", "-o", "nobrowse", disk_dev, str(mnt_dir)],
                check=True,
            )
            mounted = True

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
                mkfs_vfat, "-F", "32", "-s", "8", "--offset", str(part_first_lba),
                "-n", VOLUME_LABEL, str(out_img), str(part_sectors // 2),
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        write_gpt_headers_around_partition(
            out_img, total_sectors, part_first_lba, part_last_lba, VOLUME_LABEL
        )
        mtools_spec = f"{out_img}@@{part_first_lba * SECTOR_SIZE}"
    else:
        with open(out_img, "wb") as f:
            f.truncate(total_sectors * SECTOR_SIZE)
        subprocess.run(
            [mkfs_vfat, "-F", "32", "-s", "8", "-n", VOLUME_LABEL, str(out_img)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        mtools_spec = str(out_img)

    for child in sorted(stage_dir.iterdir()):
        subprocess.run(["mcopy", "-s", "-i", mtools_spec, str(child), "::/"], env=env, check=True)

    with tempfile.TemporaryDirectory() as verify_td:
        vdir = Path(verify_td)
        for tool in ("top", "clang", "clang++", "lld", "go", "git", "python3"):
            extracted = vdir / tool
            subprocess.run(["mcopy", "-i", mtools_spec, f"::/bin/{tool}", str(extracted)], env=env, check=True)
            chk = inspect_macho(extracted.read_bytes())
            assert chk["magic"] == "0xfeedfacf" and chk["cputype"] == "0x01000007"
        for dylib_name, expected_id in (
            ("libsbuf.dylib", "/usr/lib/libsbuf.dylib"),
            ("libpanel.5.4.dylib", "/usr/lib/libpanel.5.4.dylib"),
        ):
            d_ext = vdir / dylib_name
            subprocess.run(["mcopy", "-i", mtools_spec, f"::/lib/{dylib_name}", str(d_ext)], env=env, check=True)
            d_raw = d_ext.read_bytes()
            d_chk = inspect_macho(d_raw)
            assert d_chk["id_dylib"] == expected_id and verify_codesig_all_pages(d_raw)
        tf_ext = vdir / "textflag.h"
        subprocess.run(["mcopy", "-i", mtools_spec, "::/pkg/include/textflag.h", str(tf_ext)], env=env, check=True)
        assert b"NOSPLIT" in tf_ext.read_bytes()
        gt_ext = vdir / "git_template_description"
        subprocess.run(
            ["mcopy", "-i", mtools_spec, "::/opt/git/share/git-core/templates/description", str(gt_ext)],
            env=env, check=True,
        )
        assert gt_ext.stat().st_size > 0
        gc_ext = vdir / "go_compile"
        subprocess.run(["mcopy", "-i", mtools_spec, "::/pkg/tool/darwin_amd64/compile", str(gc_ext)], env=env, check=True)
        gc_chk = inspect_macho(gc_ext.read_bytes())
        assert gc_chk["magic"] == "0xfeedfacf" and gc_chk["cputype"] == "0x01000007"
        if manifest.get("sdk_files_count", 0) > 0:
            sdk_ext = vdir / "SDKSettings.json"
            subprocess.run(
                ["mcopy", "-i", mtools_spec, f"::/sdk/{TAHOE_SDK_NAME}/SDKSettings.json", str(sdk_ext)],
                env=env, check=True,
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
        "--cache-dir", type=Path,
        default=Path(tempfile.gettempdir()) / "rxnu_macos_devtools_cache",
        help="Download cache directory for upstream x86_64-apple-darwin archives",
    )
    parser.add_argument(
        "--out", type=Path, default=None,
        help="Output mountable GPT+FAT32 (or raw FAT32) disk image path (defaults to <cache-dir>/rxnu_macos_devtools_v1.img)",
    )
    parser.add_argument(
        "--manifest", type=Path, default=None,
        help="Output JSON Mach-O & dylib verification manifest path (defaults to <cache-dir>/rxnu_macos_devtools_manifest.json)",
    )
    parser.add_argument(
        "--format", choices=("gpt-vfat", "raw-vfat"), default="gpt-vfat",
        help="Disk partition layout (`gpt-vfat` UEFI GPT + FAT32 RXNUDEV1, or `raw-vfat` LBA-0 FAT32)",
    )
    parser.add_argument(
        "--size-mib", type=int, default=640,
        help="Logical FAT32 partition capacity in MiB (sparse file)",
    )
    parser.add_argument(
        "--no-sdk", action="store_true",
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

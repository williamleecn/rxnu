#!/usr/bin/env python3
"""
`build_rxnu_rootfs_img.py` — Cross-Platform (Linux & macOS) Pure-Python
Dual-Partition UEFI GPT (`Apple_APFS` / `Apple_HFS` + `RXNUOVL1`) RootFS Image Builder.

Zero `hdiutil`, zero `mount`, zero `sudo`, zero third-party packages — runs
identically inside unprivileged Linux CI/agent sandboxes and on macOS:

  - GPT Partition 1 (`Apple_APFS` `7C3457EF-0000-11AA-AA11-00306543ECAC` or
    `Apple_HFS` `48465300-0000-11AA-AA11-00306543ECAC`):
    Byte-for-byte intact official Apple `BaseSystem_26.7.3` APFS root volume
    (all `com.apple.decmpfs` compressed Mach-O binaries untouched).
  - GPT Partition 2 (`RXNU_OVERLAY`, `52584E55-4F56-4C59-8000-000000000001`,
    magic `RXNUOVL1`): Declarative overlay partition packed from `rootfs_26/`
    (`overlay.json`, `common/`, `profiles/cli/`, `profiles/gui/`) into the
    free tail space of Apple's GPT (auto-expanding up to 4 GiB if needed).
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import os
from pathlib import Path
from typing import List

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import rxnu_sysmond_builder  # noqa: E402,F401
from rxnu_rootfs_overlay import (  # noqa: E402,F401
    APPLE_APFS_TYPE_GUID, APPLE_HFSPLUS_TYPE_GUID, DEFAULT_ROOTFS_DIR,
    ENTRY_KIND_DIR, ENTRY_KIND_EXIT0_STUB, ENTRY_KIND_FILE,
    ENTRY_KIND_PRUNE_DIR_EXCEPT, ENTRY_KIND_SYMLINK, ENTRY_KIND_WHITEOUT,
    FLAG_EAGER, PROFILE_CLI, PROFILE_COMMON, PROFILE_GUI, PROFILE_MAP,
    RXNU_MAX_SATA_SECTORS, RXNU_OVERLAY_MAGIC, RXNU_OVERLAY_TYPE_GUID,
    RXNU_OVERLAY_UNIQUE_GUID, RXNU_OVERLAY_VERSION_V1, SECTOR_SIZE, SKIP_NAMES,
    align_up, build_rxnuovl1_partition, clone_or_copy_file,
    collect_tree_entries, crc32_ieee, fnv1a64,
)
from rxnu_rootfs_gpt import (  # noqa: E402
    extract_dmg_to_raw,
    format_fs_summary,
    inject_rxnuovl1_into_gpt_image,
    verify_rxnu_rootfs_image,
)


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Cross-platform (Linux & macOS) pure-Python RXNU GPT (APFS/HFS+ + RXNUOVL1) RootFS builder."
    )
    src_grp = ap.add_mutually_exclusive_group(required=True)
    src_grp.add_argument("--base-dmg", type=Path, help="Path to official Apple BaseSystem_26.7.3_25G342.dmg")
    src_grp.add_argument("--base-img", type=Path, help="Path to an already-extracted BaseSystem_26.7.3 GPT + APFS .img")
    src_grp.add_argument(
        "--update-in-place", type=Path,
        help="Fast in-place update of Partition 2 (RXNUOVL1) on an existing .img (< 0.2s)",
    )
    src_grp.add_argument(
        "--verify-only", "--verify",
        dest="verify_only", nargs="?", const=True, default=None,
        help="Verify GPT CRCs, APFS/HFS+ Partition 1, and RXNUOVL1 Partition 2 on an existing .img (or --output path)",
    )
    ap.add_argument(
        "--output", "-o", type=Path, default=None,
        help="Output path for rebuilt BaseSystem_26.7.3_rxnu.img (required for --base-dmg / --base-img)",
    )
    ap.add_argument(
        "--rootfs-dir", type=Path, default=DEFAULT_ROOTFS_DIR,
        help=f"Declarative rootfs directory containing overlay.json (default: {DEFAULT_ROOTFS_DIR})",
    )
    ap.add_argument(
        "--overlay", type=Path, action="append", default=[],
        help="Additional common overlay directory to merge onto '/' (repeatable)",
    )
    vim_grp = ap.add_mutually_exclusive_group()
    vim_grp.add_argument(
        "--with-host-vim", action="store_true", default=None,
        help="Bundle host /usr/share/vim/vim91 runtime demand-paged (default: auto if present)",
    )
    vim_grp.add_argument(
        "--no-host-vim", action="store_true",
        help="Skip host /usr/share/vim/vim91 (use repo minimal vimrc + defaults.vim only)",
    )
    ap.add_argument(
        "--force-size", action="store_true",
        help="Allow total image size above RXNU's default 4 GiB SATA window",
    )
    return ap.parse_args()


def main() -> None:
    args = parse_args()

    if args.verify_only is not None:
        verify_target = Path(args.verify_only) if isinstance(args.verify_only, str) else args.output
        if verify_target is None:
            print("Error: --verify-only requires an image path argument or --output <IMG>", file=sys.stderr)
            sys.exit(1)
        info = verify_rxnu_rootfs_image(verify_target)
        total_sectors, ovl_sectors = int(info["total_sectors"]), int(info["ovl_sectors"])
        print(
            f"[build_rxnu_rootfs_img] VALID '{verify_target}': "
            f"{(total_sectors * SECTOR_SIZE) / (1024 ** 3):.2f} GiB, "
            f"{format_fs_summary(info)}, "
            f"RXNUOVL1={info['ovl_entries']} entries ({(ovl_sectors * SECTOR_SIZE) / (1024 ** 2):.2f} MiB @ LBA {info['ovl_first_lba']})"
        )
        return

    extra_overlays: List[Path] = []
    for ov in args.overlay:
        if not ov.is_dir():
            print(f"Error: overlay directory not found: {ov}", file=sys.stderr)
            sys.exit(1)
        extra_overlays.append(ov.resolve())

    host_vim_dir = Path("/usr/share/vim/vim91")
    if args.no_host_vim:
        use_host_vim = False
    elif args.with_host_vim:
        if not host_vim_dir.is_dir():
            print(f"Error: --with-host-vim requested but {host_vim_dir} does not exist", file=sys.stderr)
            sys.exit(1)
        use_host_vim = True
    else:
        use_host_vim = host_vim_dir.is_dir()

    if args.update_in_place is not None:
        target = args.update_in_place.resolve()
        if not target.is_file():
            raise FileNotFoundError(f"Image not found: {target}")
        ovl_bytes, counts = build_rxnuovl1_partition(
            args.rootfs_dir.resolve(), extra_overlays, use_host_vim, target.name
        )
        inject_rxnuovl1_into_gpt_image(target, ovl_bytes, force_size=args.force_size)
        info = verify_rxnu_rootfs_image(target)
        total_sectors, ovl_sectors = int(info["total_sectors"]), int(info["ovl_sectors"])
        print(
            f"[build_rxnu_rootfs_img] UPDATED '{target}' in-place: "
            f"{(total_sectors * SECTOR_SIZE) / (1024 ** 3):.2f} GiB, "
            f"RXNUOVL1={info['ovl_entries']} entries ({(ovl_sectors * SECTOR_SIZE) / (1024 ** 2):.2f} MiB @ LBA {info['ovl_first_lba']}, "
            f"eager={counts['eager_files']}, lazy={counts['lazy_files']}, dirs={counts['dirs']}, whiteouts={counts['whiteouts']})"
        )
        return

    if args.output is None:
        print("Error: --output is required with --base-dmg or --base-img", file=sys.stderr)
        sys.exit(1)

    out_path = args.output.resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_img = out_path.parent / f".{out_path.name}.tmp.{os.getpid()}"

    try:
        if args.base_dmg is not None:
            if not args.base_dmg.is_file():
                raise FileNotFoundError(f"Base DMG not found: {args.base_dmg}")
            base_label = args.base_dmg.name
            print(f"[build_rxnu_rootfs_img] Extracting '{args.base_dmg}' -> '{tmp_img.name}'...")
            extract_dmg_to_raw(args.base_dmg, tmp_img)
        else:
            if not args.base_img.is_file():
                raise FileNotFoundError(f"Base image not found: {args.base_img}")
            base_label = args.base_img.name
            print(f"[build_rxnu_rootfs_img] Cloning '{args.base_img}' -> '{tmp_img.name}'...")
            clone_or_copy_file(args.base_img, tmp_img)

        ovl_bytes, counts = build_rxnuovl1_partition(
            args.rootfs_dir.resolve(), extra_overlays, use_host_vim, base_label
        )
        inject_rxnuovl1_into_gpt_image(tmp_img, ovl_bytes, force_size=args.force_size)
        info = verify_rxnu_rootfs_image(tmp_img)
        os.replace(tmp_img, out_path)
        total_sectors, ovl_sectors = int(info["total_sectors"]), int(info["ovl_sectors"])
        print(
            f"[build_rxnu_rootfs_img] READY '{out_path}': "
            f"{(total_sectors * SECTOR_SIZE) / (1024 ** 3):.2f} GiB "
            f"({format_fs_summary(info)}, "
            f"RXNUOVL1={info['ovl_entries']} entries / {(ovl_sectors * SECTOR_SIZE) / (1024 ** 2):.2f} MiB @ LBA {info['ovl_first_lba']}, "
            f"eager={counts['eager_files']}, lazy={counts['lazy_files']}, dirs={counts['dirs']}, whiteouts={counts['whiteouts']})"
        )
        print(f"[build_rxnu_rootfs_img] Verify with: python3 scripts/verify_macos26_gui.py --stages 36 --basesystem {out_path}")
    finally:
        if tmp_img.exists():
            try:
                tmp_img.unlink()
            except OSError:
                pass


if __name__ == "__main__":
    main()

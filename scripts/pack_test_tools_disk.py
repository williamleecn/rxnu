#!/usr/bin/env python3
"""Incremental Builder & `RXNUTD01` External Test-Tools Disk Image Packer (`v56.0.0`).

Decouples all 144+ `*ctl.macho` Ring 3 verification binaries from `KERNEL.ELF` onto an external
read-only SATA Port 4 (`bus=ide.4`) disk image (`rxnu_test_tools.img`):
  - `--ensure-core`: Incrementally builds the 4 core Darwin utilities (`codesign_allocate`,
    `vm_stat`, `xattr`, `sandbox_exec`) into `target/rkext_build/*.macho`.
  - `--profile fast`: Incrementally builds & packs ONLY the requested milestone verification tools
    (defaulting to the active phase's tools, < 150 KiB guest RAM!).
  - `--profile full`: Incrementally builds & packs ALL 144+ verification tools in `userspace/Cargo.toml`.
"""

import argparse
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
USERSPACE_DIR = ROOT / "userspace"
RKEXT_BUILD_DIR = ROOT / "target" / "rkext_build"
ELF2MACHO = ROOT / "target" / "release" / "elf2macho"

RXTD_MAGIC = b"RXNUTD01"
RXTD_VERSION_V1 = 1
SECTOR_BYTES = 512
ENTRY_BYTES = 64
NAME_MAX_BYTES = 40

CORE_DARWIN_TOOLS = [
    ("bin-codesign-allocate", "codesign_allocate", "codesign_allocate.macho"),
    ("bin-vm-stat", "vm_stat", "vm_stat.macho"),
    ("bin-xattr", "xattr", "xattr.macho"),
    ("bin-sandbox-exec", "sandbox-exec", "sandbox_exec.macho"),
]

DEFAULT_FAST_CRATES = [
    "bin-machqlimctl",
    "bin-tcptfoctl",
    "bin-iodmasgctl",
    "bin-v9pctl",
    "bin-rxnu40ctl",
]


def fnv1a64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x00000100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def discover_all_test_crates() -> list[tuple[str, str, str]]:
    """Discovers all verification `bin-*` crates listed after `bin-sandbox-exec` in `userspace/Cargo.toml`."""
    toml_txt = (USERSPACE_DIR / "Cargo.toml").read_text(encoding="utf-8")
    members = re.findall(r'"(bin-[a-z0-9_-]+)"', toml_txt)
    assert "bin-sandbox-exec" in members, "Expected bin-sandbox-exec anchor in userspace/Cargo.toml"
    idx = members.index("bin-sandbox-exec")
    out: list[tuple[str, str, str]] = []
    for pkg in members[idx + 1 :]:
        install_name = pkg.removeprefix("bin-").replace("-", "_")
        out.append((pkg, install_name, f"{install_name}.macho"))
    return out


def crate_needs_rebuild(pkg: str, macho_path: Path) -> bool:
    if not macho_path.exists() or macho_path.stat().st_size == 0:
        return True
    macho_mtime = macho_path.stat().st_mtime
    pkg_dir = USERSPACE_DIR / pkg
    for src_f in [pkg_dir / "Cargo.toml", *pkg_dir.rglob("*.rs")]:
        if src_f.exists() and src_f.stat().st_mtime > macho_mtime:
            return True
    return False


def ensure_built(items: list[tuple[str, str, str]], force: bool = False) -> list[tuple[str, Path]]:
    RKEXT_BUILD_DIR.mkdir(parents=True, exist_ok=True)
    if not ELF2MACHO.exists():
        env = os.environ.copy()
        env["RUSTFLAGS"] = "-D warnings"
        subprocess.run(
            ["cargo", "build", "--release", "-p", "elf2macho"],
            cwd=str(ROOT),
            env=env,
            check=True,
        )

    stale = [it for it in items if force or crate_needs_rebuild(it[0], RKEXT_BUILD_DIR / it[2])]
    if stale:
        env = os.environ.copy()
        # Build stale PIC PIE crates in clean batches of 16 to bound peak linker memory
        for start in range(0, len(stale), 16):
            batch = stale[start : start + 16]
            for pkg, _, macho_file in batch:
                env_one = env.copy()
                env_one["RUSTFLAGS"] = "-D warnings -C debuginfo=0"
                subprocess.run(
                    [
                        "cargo",
                        "rustc",
                        "--release",
                        "-p",
                        pkg,
                        "--target",
                        "x86_64-unknown-none",
                        "--",
                        "-C",
                        "relocation-model=pic",
                        "-C",
                        "link-arg=-Tuser_pie.ld",
                        "-C",
                        "link-arg=--no-rosegment",
                    ],
                    cwd=str(USERSPACE_DIR),
                    env=env_one,
                    check=True,
                )
                elf_in = USERSPACE_DIR / "target" / "x86_64-unknown-none" / "release" / pkg
                macho_out = RKEXT_BUILD_DIR / macho_file
                subprocess.run(
                    [
                        str(ELF2MACHO),
                        "--mode",
                        "static-pie-exe",
                        "--entry",
                        "main",
                        "--in",
                        str(elf_in),
                        "--out",
                        str(macho_out),
                    ],
                    cwd=str(ROOT),
                    check=True,
                )

    return [(install_name, RKEXT_BUILD_DIR / macho_file) for _, install_name, macho_file in items]


def write_rxtd_image(out_path: Path, entries: list[tuple[str, Path]], extra_blobs: list[tuple[str, bytes]] | None = None) -> tuple[int, int]:
    payloads: list[tuple[bytes, bytes]] = []
    for name, mpath in entries:
        nb = name.encode("utf-8")
        assert 1 <= len(nb) <= NAME_MAX_BYTES, f"Invalid tool name length: {name}"
        data = mpath.read_bytes()
        assert len(data) > 0, f"Empty Mach-O binary: {mpath}"
        payloads.append((nb, data))
    for name, data in (extra_blobs or []):
        nb = name.encode("utf-8")
        assert 1 <= len(nb) <= NAME_MAX_BYTES, f"Invalid blob name: {name}"
        payloads.append((nb, data))

    dir_sectors = max(1, (len(payloads) * ENTRY_BYTES + SECTOR_BYTES - 1) // SECTOR_BYTES)
    cur_lba = 1 + dir_sectors
    dir_buf = bytearray(dir_sectors * SECTOR_BYTES)

    for idx, (nb, data) in enumerate(payloads):
        name_padded = nb + b"\x00" * (NAME_MAX_BYTES - len(nb))
        off = idx * ENTRY_BYTES
        struct.pack_into(
            "<40sQQQ",
            dir_buf,
            off,
            name_padded,
            cur_lba,
            len(data),
            fnv1a64(data),
        )
        cur_lba += (len(data) + SECTOR_BYTES - 1) // SECTOR_BYTES

    total_sectors = max(cur_lba, 64)  # minimum 32 KiB raw SATA disk image
    used_dir_bytes = len(payloads) * ENTRY_BYTES
    dir_hash = fnv1a64(bytes(dir_buf[:used_dir_bytes]))

    sb = bytearray(SECTOR_BYTES)
    sb[0:8] = RXTD_MAGIC
    struct.pack_into(
        "<IIIIQQ",
        sb,
        8,
        RXTD_VERSION_V1,
        len(payloads),
        1,
        dir_sectors,
        total_sectors,
        dir_hash,
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("wb") as f:
        f.truncate(total_sectors * SECTOR_BYTES)
        f.seek(0)
        f.write(sb)
        f.write(dir_buf)
        write_lba = 1 + dir_sectors
        for _, data in payloads:
            f.seek(write_lba * SECTOR_BYTES)
            f.write(data)
            write_lba += (len(data) + SECTOR_BYTES - 1) // SECTOR_BYTES

    total_payload_bytes = sum(len(d) for _, d in payloads)
    return len(payloads), total_payload_bytes


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ensure-core", action="store_true", help="Ensure 4 core Darwin utilities are built")
    ap.add_argument("--profile", choices=["none", "fast", "full"], default="fast")
    ap.add_argument("--tools", default="", help="Optional comma-separated extra tool names or bin-* crates")
    ap.add_argument("--out", default="", help="Output RXNUTD01 disk image path")
    ap.add_argument("--force-build", action="store_true")
    ap.add_argument("--enable-gui", action="store_true", help="Pack rxnu_gui_mode sentinel for WindowServer -> Recovery Springboard GUI boot")
    ap.add_argument("--no-cs-verify", action="store_true", help="Pack rxnu_no_cs_verify sentinel to bypass SHA-256 code-signature verification at boot (fast dev mode)")
    args = ap.parse_args()

    if args.ensure_core or args.enable_gui or args.no_cs_verify:
        ensure_built(CORE_DARWIN_TOOLS, force=args.force_build)

    if args.profile == "none" or not args.out:
        return

    all_test = discover_all_test_crates()
    by_pkg = {p: (p, n, m) for p, n, m in all_test}
    by_name = {n: (p, n, m) for p, n, m in all_test}

    if args.profile == "full":
        selected = all_test
    else:
        wanted: list[str] = list(DEFAULT_FAST_CRATES)
        extra_raw = args.tools or os.environ.get("RXNU_FAST_TOOLS", "")
        if extra_raw:
            for tok in extra_raw.split(","):
                tok = tok.strip()
                if tok:
                    wanted.append(tok)
        selected = []
        seen = set()
        for tok in wanted:
            item = by_pkg.get(tok) or by_name.get(tok)
            if item is None:
                raise SystemExit(f"Unknown RXNU test tool: {tok}")
            if item[0] not in seen:
                seen.add(item[0])
                selected.append(item)

    built_entries = ensure_built(selected, force=args.force_build)
    extra = []
    if args.enable_gui:
        extra.append(("rxnu_gui_mode", (RKEXT_BUILD_DIR / "sandbox_exec.macho").read_bytes()))
    if args.no_cs_verify:
        extra.append(("rxnu_no_cs_verify", (RKEXT_BUILD_DIR / "sandbox_exec.macho").read_bytes()))
    count, total_bytes = write_rxtd_image(Path(args.out), built_entries, extra_blobs=extra)
    print(
        f"[RXNUTD01] Packed {count} test tools ({total_bytes // 1024} KiB payload) -> {args.out}"
    )


if __name__ == "__main__":
    main()

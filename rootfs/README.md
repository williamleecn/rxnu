# RXNU Custom RootFS Overlay (`BaseSystem_15.2_rxnu.img`)

All userland configuration files, `launchd` plists, daemon allowlists, whiteout
masks, and runtime defaults live here—not hardcoded inside `kernel/`.

## Cross-Platform Dual-Partition GPT Image (Linux & macOS)

[`scripts/build_rxnu_rootfs_img.py`](../scripts/build_rxnu_rootfs_img.py) builds
a single self-contained UEFI GPT disk image (`BaseSystem_15.2_rxnu.img`) using
**100% pure Python stdlib** (zero `hdiutil`, zero `mount`, zero `sudo`—works
identically on Linux CI/agents and macOS):

- **GPT Partition 1 (`Apple_HFS`)**: untouched official Apple `BaseSystem_15.2`
  HFS+ root volume (`LBA 409640..6026695`, `2.68 GiB`, all `decmpfs` binaries intact).
- **GPT Partition 2 (`RXNUOVL1`, Type GUID `52584E55-4F56-4C59-8000-000000000001`)**:
  declarative overlay partition packed into the free trailing GPT space
  (`LBA 6026696+`, auto-expanded if needed). Contains `common`, `cli`, and `gui`
  profiles, POSIX modes, whiteouts, `LaunchDaemons`/`LaunchAgents` pruning rules,
  and demand-paged runtime files (0 MiB upfront guest RAM).

## Directory Structure

- `rootfs/overlay.json`: declarative directory trees, POSIX modes, whiteouts,
  `prune_dirs` allowlists, and `exit0_stubs` for `common`, `cli`, and `gui`.
- `rootfs/common/`: files applied to every boot (`/private/etc/{hosts,resolv.conf,passwd,master.passwd,group,ssh/sshd_config_rxnu}`, `/usr/share/vim/*`, core `LaunchDaemons/*.plist`).
- `rootfs/profiles/cli/`: headless CLI/SSH `launchd` plists (`org.rxnu.console.plist`, `/Library/RXNU/com.apple.logd.plist`).
- `rootfs/profiles/gui/`: graphical RecoveryOS (`--enable-gui`) `launchd` plists.

## Building & Updating the Image (Linux & macOS)

From official Apple `BaseSystem_15.2_24C101.dmg`:
```bash
python3 scripts/build_rxnu_rootfs_img.py \
  --base-dmg /path/to/BaseSystem_15.2_24C101.dmg \
  --output ../macos15_base/BaseSystem_15.2_rxnu.img
```

Fast in-place overlay update (< 0.2 s, rewrites only Partition 2 + GPT headers):
```bash
python3 scripts/build_rxnu_rootfs_img.py \
  --update-in-place ../macos15_base/BaseSystem_15.2_rxnu.img
```

From an existing raw `BaseSystem_15.2_hfsplus.img`:
```bash
python3 scripts/build_rxnu_rootfs_img.py \
  --base-img ../macos15_base/BaseSystem_15.2_hfsplus.img \
  --output ../macos15_base/BaseSystem_15.2_rxnu.img
```

Booting (`run_qemu_v6_launchd.sh` defaults to `BaseSystem_15.2_rxnu.img`):
```bash
BASESYSTEM_HFS_IMG=../macos15_base/BaseSystem_15.2_rxnu.img \
  ./scripts/run_qemu_v6_launchd.sh --interactive
```

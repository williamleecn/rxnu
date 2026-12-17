# RXNU

RXNU is a pure-Rust `x86_64` Darwin/XNU **Framekernel** that executes unmodified official Apple
macOS userland directly on QEMU Q35 hardware with Intel VT-d IOMMU isolation. Booting via UEFI or
OpenCore, RXNU brings up unmodified Apple `PID 1 /sbin/launchd`, demand-pages the native `dyld`
shared cache, runs POSIX/BSD/Mach command-line utilities and `x86_64-apple-darwin` developer
toolchains, and drives Apple's `WindowServer` (`CARenderServer` / `CompositorSW`) Aqua graphical
desktop across **macOS 15.2 Sequoia** (`Darwin 24`) and **macOS 26.7.3 Tahoe** (`Darwin 25`).

## Supported macOS Baselines

| Baseline | RootFS & Overlay | Shared Cache & Crypto | CLI & Developer Toolchains | Aqua Graphical Desktop |
| :-- | :-- | :-- | :-- | :-- |
| **macOS 15.2 Sequoia** (`24C101` / Darwin 24) | `Apple_HFS` (`decmpfs` zlib/LZVN) + GPT Partition 2 `RXNUOVL1` (`rootfs/`) | `dyld-1241.17` Slide v2/v3 shared region + AMFI `CDHash` TrustCache | `bash`, `ps`, `pgrep`, `pkill`, `diskutil`, `top`, `sshd`, `curl` TLS 1.3 + `RXNUDEV1` (`clang 18`, `lld`, `python3`, `git`, `go`) | 10-stage RecoveryOS Aqua Desktop (`WindowServer`, `Recovery Springboard`, `Disk Utility`, `Safari`+`WebKit`, `Time Machine`, `Install macOS`, `Startup Disk`, `Startup Security Utility`, `Terminal` + loopback HTTP) |
| **macOS 26.7.3 Tahoe** (`25G342` / Darwin 25) | Native `Apple_APFS` (`decmpfs` 64 KiB chunked LZVN) + GPT Partition 2 `RXNUOVL1` (`rootfs_26/`) | Zero-copy demand-paged split `dyld_shared_cache_x86_64` + `.01` (`dyld-1387.2` Slide v2) + `corecrypto v26.0` post-quantum FIPS POST (`ML-KEM`/`ML-DSA`) | `bash`, `zsh 5.9`, `sw_vers`, `vm_stat`, `sshd`, `diskutil` + 55 native debugging/profiling tools (`lldb`, `samply`, `vmmap`, `hyperfine`, `atos`, `leaks`, `fs_usage`) | Darwin 25 Aqua GUI (`WindowServer` `CompositorSW`, RecoveryOS utilities, `TextEdit.app`, `Activity Monitor.app`, `Terminal.app`) |

Both baselines share RXNU's dual-partition GPT disk architecture: **Partition 1** preserves the
untouched official Apple `BaseSystem` volume (`Apple_HFS` or `Apple_APFS`), while **Partition 2
(`RXNUOVL1`)** supplies declarative userland configuration, `launchd` plists, whiteouts, and daemon
allowlists without hardcoding userland policy inside `kernel/`.

## Framekernel Architecture & Repository Layout

### Core TCB & Isolation Invariants

- **Strict TCB Hardware Isolation**: `100%` of hardware `unsafe` code (`CR3` page tables,
  `SYSCALL`/`swapgs` Ring-3 transitions, IDT/APIC, cross-core IPIs, MMIO, port I/O, and VT-d DMAR)
  is confined to `boot/` (`3` crates) and `tcb/rxnu-hal/` (`1` crate).
- **Safe-Rust Kernel & Driver Ring**: `#![forbid(unsafe_code)]` and zero compiler warnings
  (`-D warnings`) are enforced across all **`57` upper kernel (`14`) and hardware driver (`43`)
  crates** (`62` workspace crates total).
- **Complete Darwin/XNU ABI Surface**: Implements **`455 / 455` (`100%`) XNU BSD system calls**
  alongside Mach IPC (`ipc_kmsg`, MIG subsystems, `IOSurface`, `MachNamedMemoryEntry`),
  `kqueue`/`EVFILT_WORKLOOP`, 6-band Clutch/QoS SMP scheduling with Turnstile priority inheritance,
  `Commpage` v14, OpenBSM audit sessions, and AMFI/Seatbelt Sandbox enforcement.
- **Per-Device IOMMU DMA Protection**: Configures **`41` Intel VT-d IOMMU hardware protection
  domains** spanning `Bus 0` integrated Q35 endpoints and the 8-function PCIe root-port cluster
  (`00:1e.0..00:1e.7` -> `Bus 1..=8`, `bus-pcie` ECAM `Bus 0..=15`).
- **Zero-Bloat `0-ctl` Slim Kernel**: Produces a self-contained `KERNEL.ELF` with `0` embedded
  `*ctl.macho` helper binaries, demand-paged `FilePageSource` VFS/shared-region execution,
  `< 1,200` lines per Rust source file, and externalized `tests/*.rs` suites (`0` inline `#[test]`
  blocks).

### Repository Layout

- `boot/` — Dual-entry bootloaders and handoff protocol (`rxnu-boot-proto`, `rxnu-boot-uefi`,
  `rxnu-boot-oc-shim`).
- `tcb/rxnu-hal/` — Minimal Trusted Computing Base encapsulating `x86_64` CPU state, `UserPmap`
  `CR3` isolation, SMP AP bring-up, TLB shootdowns, and Intel VT-d IOMMU translation tables.
- `kernel/` — Safe-Rust Mach, IOKit, VFS, BSD, networking, and crypto subsystems (`rxnu-mach`,
  `rio-kit`, `rxnu-mig-iokit`, `rxnu-bsd`, `rxnu-apfs`, `rxnu-hfsplus`, `rxnu-fat32`,
  `rxnu-storage`, `rxnu-net`, `rxnu-crypto`, `rxnu-launchd`, `rxnu-osserialize`,
  `rxnu-rkext-loader`, `rxnu-kernel`).
- `drivers/` — Safe-Rust PCIe/USB buses and 41 isolated device drivers (`bus-pcie`, `bus-xhci`,
  AHCI `.rkext`, NVMe, `AppleGOPFramebuffer` / `drv-iographics`, `VirtIO-GPU`/Net/Blk/SCSI,
  `e1000e`/`igc`, `ICH9-HDA`, `HID`, CXL).
- `rootfs/` — Declarative `RXNUOVL1` overlay manifest (`overlay.json`, `common/`, `profiles/cli/`,
  `profiles/gui/`) for **macOS 15.2 Sequoia**.
- `rootfs_26/` — Declarative `RXNUOVL1` overlay manifest and profile configuration for
  **macOS 26.7.3 Tahoe**.
- `scripts/` — Pure-Python cross-platform image builders (`build_rxnu_rootfs_img.py`,
  `build_macos_devtools_disk.py`), QEMU Q35 runner (`run_qemu_v6_launchd.sh`), and QMP graphical
  desktop verifiers (`verify_graphical_recoveryos.py`, `verify_macos26_gui.py`,
  `verify_qemu_framebuffer.py`).
- `docs/` — Architectural blueprints, long-term engineering roadmap, and historical release
  changelog.

## Quick Start

### 1. RootFS Verification & Fast `< 0.2s` Declarative Overlay Updates

`scripts/build_rxnu_rootfs_img.py` runs on unprivileged Linux and macOS using 100% Python standard
library (zero `hdiutil`, `mount`, or `sudo`):

```bash
# macOS 15.2 Sequoia (Apple_HFS + RXNUOVL1 from rootfs/):
python3 scripts/build_rxnu_rootfs_img.py \
    --base-dmg ../macos15_base/BaseSystem_15.2_24C101.dmg \
    --output ../macos15_base/BaseSystem_15.2_rxnu.img

python3 scripts/build_rxnu_rootfs_img.py \
    --verify-only ../macos15_base/BaseSystem_15.2_rxnu.img

python3 scripts/build_rxnu_rootfs_img.py \
    --update-in-place ../macos15_base/BaseSystem_15.2_rxnu.img \
    --rootfs-dir rootfs

# Optional external SATA Port 5 RXNUDEV1 (/usr/local) developer toolchain disk:
python3 scripts/build_macos_devtools_disk.py \
    --out ../macos15_base/rxnu_macos_devtools_v1.img

# macOS 26.7.3 Tahoe (Apple_APFS + RXNUOVL1 from rootfs_26/):
python3 scripts/build_rxnu_rootfs_img.py \
    --verify-only ../macos26_base/BaseSystem_26.7.3_rxnu.img

python3 scripts/build_rxnu_rootfs_img.py \
    --update-in-place ../macos26_base/BaseSystem_26.7.3_rxnu.img \
    --rootfs-dir rootfs_26
```

### 2. Live QEMU Q35 CLI & Graphical Desktop Verification

`scripts/run_qemu_v6_launchd.sh` automatically selects hardware acceleration (`hvf` on macOS,
`kvm` on Linux) or multi-threaded `tcg` fallback:

```bash
# Fast 4-core, 9-bus, 41-VT-d-domain CLI verification gate (macOS 15.2):
BASESYSTEM_HFS_IMG=../macos15_base/BaseSystem_15.2_rxnu.img \
    ./scripts/run_qemu_v6_launchd.sh --verify-fast

# Interactive serial console supervised by Apple PID 1 /sbin/launchd (15.2 or 26.7.3):
BASESYSTEM_HFS_IMG=../macos15_base/BaseSystem_15.2_rxnu.img \
    ./scripts/run_qemu_v6_launchd.sh --interactive

BASESYSTEM_HFS_IMG=../macos26_base/BaseSystem_26.7.3_rxnu.img \
    ./scripts/run_qemu_v6_launchd.sh --interactive

# Automated Graphical Aqua desktop & loopback HTTP suites (15.2 10-stage & 26.7.3 12-stage):
python3 scripts/verify_graphical_recoveryos.py --stages 10
python3 scripts/verify_macos26_gui.py --stages 12
```

### 3. Workspace Host Test Suite

```bash
RUSTFLAGS="-D warnings" cargo test --workspace --tests \
    --exclude rxnu-boot-uefi --exclude rxnu-kernel --exclude drv-q35-ahci-rkext
```

## Documentation

- [`docs/ARCHITECTURE_AND_ROADMAP.md`](docs/ARCHITECTURE_AND_ROADMAP.md) — Core Framekernel TCB
  boundaries, memory model, and subsystem design.
- [`docs/RXNU_LONG_TERM_ROADMAP.md`](docs/RXNU_LONG_TERM_ROADMAP.md) — Detailed multi-phase
  engineering specifications and subsystem roadmaps.
- [`docs/CHANGELOG.md`](docs/CHANGELOG.md) — Archived milestone and major-release progression
  (Darwin 24 Sequoia and Darwin 25 Tahoe).
- [`rootfs/README.md`](rootfs/README.md) — Declarative `RXNUOVL1` overlay structure and build guide
  for macOS 15.2 Sequoia (`Apple_HFS`).
- [`rootfs_26/README.md`](rootfs_26/README.md) — Native `Apple_APFS` + `RXNUOVL1` root image layout,
  split `dyld` shared cache details, and bundled profiling tools for macOS 26.7.3 Tahoe.

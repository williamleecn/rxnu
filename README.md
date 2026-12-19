# RXNU

RXNU is a pure-Rust `x86_64` Darwin/XNU **Framekernel** that executes unmodified official Apple
**macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) userland directly on QEMU Q35 hardware with
Intel VT-d IOMMU isolation. Booting via UEFI or OpenCore, RXNU brings up unmodified Apple `PID 1
/sbin/launchd`, mounts native `Apple_APFS` (`decmpfs` 64 KiB chunked LZVN) root volumes,
demand-pages the split `dyld` shared cache, runs POSIX/BSD/Mach command-line utilities and
`x86_64-apple-darwin` developer toolchains, and drives Apple's `WindowServer` (`CARenderServer` /
`CompositorSW`) Aqua graphical desktop.

## macOS 26.7.3 Tahoe (`25G342` / Darwin 25) Target Architecture

| Subsystem | Implementation & Capabilities |
| :-- | :-- |
| **RootFS & Overlay** | Native `Apple_APFS` (`decmpfs` 64 KiB chunked LZVN, CoW `clonefileat`/`fclonefileat`, `volfs`/`F_PUNCHHOLE`, `fs_snapshot`, and `AppleAPFSUserClient`) on GPT Partition 1 + declarative `RXNUOVL1` overlay (`rootfs_26/`) on GPT Partition 2 |
| **Shared Cache & Crypto** | Zero-copy demand-paged split `dyld_shared_cache_x86_64` + `.01` (`dyld-1387.2` Slide v2), AMFI `CDHash` TrustCache, and `corecrypto` post-quantum FIPS POST (`ML-KEM`/`ML-DSA`) |
| **CLI & Developer Toolchains** | `78/78` verified Darwin 25 CLIs (`zsh 5.9`, `diskutil apfs list`, `vm_stat`, `lsmp`, `vmmap`, `heap`, `leaks`, `sample`, `top`, `zprint`, `atos`, `symbols`, `otool`, `nm`, `dyld_info`, `lipo`, `aa`, `ditto`, `xar`, `cpio`, `pax`, `derq`, `notifyutil`, `defaults`, `chflags`, `lockf`, `security`, `hdiutil`, `sandbox-exec`, `lsof`, `ioreg`, `vim`, `brew`, `sshd`, `codesign`/`xattr`, `volfs`/`F_PUNCHHOLE`, `TCP_CONNECTION_INFO`), `RXNUDEV1` (`clang`/`clang++` C++20, `ld64.lld`, `cmake`/`ninja`/`ctest`, `r2`, `python3`, `git`, `GOMAXPROCS=2` SMP `go build`), and IPv4/IPv6 (`[::1]`) HTTP `200 OK` |
| **Aqua Graphical Desktop** | 36-stage Darwin 25 `WindowServer` (`CompositorSW`, `gui/0`) pipeline on `AppleGOPFramebuffer@0` (`1280x800x32bpp`) and dirty-rect `VirtIO-GPU` (`4,142` dirty flushes, `16,551,432,536` B saved): `Language Chooser`, `Recovery Springboard`, `Recovery Log`, `Disk Utility`, `Web Browser` (`WebKit2` `ShareableBitmap` HTML5 DOM), `Time Machine`, `Install macOS Tahoe`, `Startup Disk`, `Startup Security Utility`, `TextEdit`, `Activity Monitor`, `Device Recovery Assistant`, `Share Disk`, `macOS Update Assistant`, `Recovery Diagnose`, `Installation Log`, `Boot Picker`, `macEACS`, `KeyRecoveryAssistant`, `Boot Recovery Assistant`, `Lock`, `FindMyMacMessenger`, `eaptlstrust`, `webdav_cert_ui`, `DiskImages UI Agent`, `WiFiAgent`, `AccessibilityVisualsAgent`, `DiskImageMounter`, `TextInputSwitcher`, `FontRegistryUIAgent`, `NetAuthAgent`, `Installer Progress`, `AppSSOAgent`, `FileSystemUIAgent`, `Dwell Control`, and `Terminal` |

RXNU's dual-partition GPT disk layout keeps **Partition 1** as the untouched official Apple
`BaseSystem` `Apple_APFS` container while **Partition 2 (`RXNUOVL1`)** supplies declarative
`rootfs_26/` configuration, `launchd` plists, whiteouts, and daemon allowlists without hardcoding
userland policy inside `kernel/`.

## Framekernel Architecture & Repository Layout

### Core TCB & Isolation Invariants

- **Strict TCB Hardware Isolation**: `100%` of hardware `unsafe` code (`CR3` page tables,
  `SYSCALL`/`swapgs` Ring-3 transitions, IDT/APIC, cross-core IPIs, MMIO, port I/O, and VT-d DMAR)
  is confined to `boot/` (`3` crates) and `tcb/rxnu-hal/` (`1` crate).
- **Safe-Rust Kernel & Driver Ring**: `#![forbid(unsafe_code)]` and zero compiler warnings
  (`-D warnings`) are enforced across all **`57` upper kernel (`14`) and hardware driver (`43`)
  crates** (`62` workspace crates total).
- **Complete Darwin 25 / XNU ABI Surface**: Implements **`455 / 455` (`100%`) XNU BSD system calls**
  (including APFS CoW `clonefileat`/`fclonefileat`, `volfs`/`F_PUNCHHOLE`, `fs_snapshot`, and
  `POSIX_SPAWN_CLOEXEC_DEFAULT`) alongside Mach IPC (`ipc_kmsg`, MIG subsystems, `IOSurface`,
  `MachNamedMemoryEntry` `4900..=4903`, `CoreSymbolication` `PROC_PIDREGIONPATHINFO*`), `TCP_CONNECTION_INFO`,
  `kqueue`/`EVFILT_WORKLOOP`/`EVFILT_PROC` (`NOTE_TRACK`), 6-band Clutch/QoS SMP scheduling with
  Turnstile priority inheritance, `Commpage` v14, OpenBSM audit sessions, and AMFI/Seatbelt Sandbox enforcement.
- **Per-Device IOMMU DMA Protection**: Configures **`41` Intel VT-d IOMMU hardware protection
  domains** spanning `Bus 0` integrated Q35 endpoints and the 8-function PCIe root-port cluster
  (`00:1e.0..00:1e.7` -> `Bus 1..=8`, `bus-pcie` ECAM `Bus 0..=15`).
- **Zero-Bloat `0-ctl` Slim Kernel**: Produces a self-contained `KERNEL.ELF` with `0` embedded
  `*ctl.macho` helper binaries, demand-paged `FilePageSource` VFS/shared-region execution,
  `< 450` lines per Rust source file and `scripts/*.py` module workspace-wide,
  and externalized `tests/*.rs` suites (`0` inline `#[test]` blocks).

### Repository Layout

- `boot/` — Dual-entry bootloaders and handoff protocol (`rxnu-boot-proto`, `rxnu-boot-uefi`,
  `rxnu-boot-oc-shim`).
- `tcb/rxnu-hal/` — Minimal Trusted Computing Base encapsulating `x86_64` CPU state, `UserPmap`
  `CR3` isolation, SMP AP bring-up, TLB shootdowns, and Intel VT-d IOMMU translation tables.
- `kernel/` — Safe-Rust Mach, IOKit, VFS, APFS, BSD, networking, and crypto subsystems (`rxnu-mach`,
  `rio-kit`, `rxnu-mig-iokit`, `rxnu-bsd`, `rxnu-apfs`, `rxnu-hfsplus`, `rxnu-fat32`,
  `rxnu-storage`, `rxnu-net`, `rxnu-crypto`, `rxnu-launchd`, `rxnu-osserialize`,
  `rxnu-rkext-loader`, `rxnu-kernel`).
- `drivers/` — Safe-Rust PCIe/USB buses and 41 isolated device drivers (`bus-pcie`, `bus-xhci`,
  AHCI `.rkext`, NVMe, `AppleGOPFramebuffer` / `drv-iographics`, `VirtIO-GPU`/Net/Blk/SCSI,
  `e1000e`/`igc`, `ICH9-HDA`, `HID`, CXL).
- `rootfs_26/` — Declarative `RXNUOVL1` overlay manifest (`overlay.json`, `common/`,
  `profiles/cli/`, `profiles/gui/`) for **macOS 26.7.3 Tahoe**.
- `scripts/` — Pure-Python image builders (`build_rxnu_rootfs_img.py`, `build_macos_devtools_disk.py`)
  and modular `< 450`-line Tahoe QMP verifiers (`verify_macos26_gui.py`,
  `macos26_gui_stages.py`, `macos26_gui_p64_stages.py`, `macos26_gui_p64_workloads.py`, `macos26_gui_terminal.py`, `verify_qemu_framebuffer.py`).
- `docs/` — Architectural blueprints, long-term engineering roadmap, and release changelog.

## Quick Start

### 1. macOS 26.7.3 Tahoe RootFS Verification & Fast `< 0.2s` Overlay Updates

`scripts/build_rxnu_rootfs_img.py` runs on unprivileged Linux and macOS using 100% Python standard
library (zero `hdiutil`, `mount`, or `sudo`):

```bash
# Verify Apple_APFS + RXNUOVL1 GPT Partition 2 integrity:
python3 scripts/build_rxnu_rootfs_img.py \
    --verify-only ../macos26_base/BaseSystem_26.7.3_rxnu.img

# Apply declarative rootfs_26/ overlay changes in place (< 0.2s):
python3 scripts/build_rxnu_rootfs_img.py \
    --update-in-place ../macos26_base/BaseSystem_26.7.3_rxnu.img \
    --rootfs-dir rootfs_26

# Optional external SATA Port 5 RXNUDEV1 (/usr/local) developer toolchain disk:
python3 scripts/build_macos_devtools_disk.py \
    --out ../macos26_base/rxnu_macos_devtools_v1.img
```

### 2. Live QEMU Q35 Tahoe Interactive Console & 36-Stage Aqua Desktop Suite

```bash
# Automated 36-stage macOS 26.7.3 Tahoe Aqua desktop, IPv4/IPv6 HTTP & 78/78-CLI verification suite:
python3 scripts/verify_macos26_gui.py --stages 36
```

### 3. Workspace Host Test Suite

```bash
RUSTFLAGS="-D warnings" cargo test --workspace --tests \
    --exclude rxnu-boot-uefi --exclude rxnu-kernel --exclude drv-q35-ahci-rkext
```

## Documentation

- [`docs/MACOS_26_7_3_TAHOE_STANDALONE_GUI_ARCHITECTURE.md`](docs/MACOS_26_7_3_TAHOE_STANDALONE_GUI_ARCHITECTURE.md) — Standalone 36-stage Tahoe Aqua
  desktop pipeline, dual-head scanout parity, and 78-CLI verification architecture.
- [`docs/ARCHITECTURE_AND_ROADMAP.md`](docs/ARCHITECTURE_AND_ROADMAP.md) — Core Framekernel TCB
  boundaries, memory model, and subsystem design.
- [`docs/RXNU_LONG_TERM_ROADMAP.md`](docs/RXNU_LONG_TERM_ROADMAP.md) — Detailed multi-phase
  engineering specifications and subsystem roadmaps.
- [`docs/CHANGELOG.md`](docs/CHANGELOG.md) — Archived milestone and major-release progression
  (focused on Darwin 25 macOS 26.7.3 Tahoe).
- [`rootfs_26/README.md`](rootfs_26/README.md) — Native `Apple_APFS` + `RXNUOVL1` root image layout,
  split `dyld` shared cache details, and bundled profiling tools for macOS 26.7.3 Tahoe.

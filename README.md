# RXNU (`x86_64` — v6.0.0 GA)

Pure-Rust modern **Framekernel** reimplementation of macOS XNU (`Mach` + `BSD` + `rio-kit` + `rxnu-storage` + `rxnu-hfsplus` + `rxnu-apfs` + `rxnu-fat32` + `rxnu-net` + `rxnu-crypto`), capable of **natively mounting Apple's official `BaseSystem_15.2_24C101.dmg` HFS+ v4 root volume (`54,920` files, `12,466` folders) and booting unmodified official Apple `/sbin/launchd` as `PID 1`** (spawned by `PID 0 kernel_task`) to supervise `.plist` LaunchDaemons via `/usr/libexec/xpcproxy`, `/bin/launchctl`, common shells (`/bin/bash` `3.2.57(1)-release`, `/bin/sh`, `/bin/dash`), and native macOS 15.2 utilities (`/bin/ps`, `/usr/bin/uname`, `/usr/bin/sw_vers`, `/bin/ls`, `grep`/`sed`/`awk`, `/usr/bin/vi`, `/usr/bin/tar`, `/usr/bin/find`, `/usr/bin/curl` over live Intel `e1000e` TCP HTTP/1.1 & ECDSA TLS 1.3 HTTPS, and `/sbin/reboot`), isolating **100% of hardware `unsafe` code inside `tcb/rxnu-hal` & `boot/`** while enforcing `#![forbid(unsafe_code)]` and **0 compiler warnings** across every upper kernel, driver, filesystem, network, crypto, and build-tool crate.

## Architecture & Milestone Docs (Stages M1–M35 Complete — `v6.0.0` GA)

- `docs/RXNU_LONG_TERM_ROADMAP.md` — Master long-term roadmap (`v3.0` → `v7.0`), covering completed **Phases V–VII (`v4.0.0` → `v6.0.0` GA, Stages M21–M35)** and future Phase VIII (`v7.0.0`)
- `docs/ARCHITECTURE_AND_ROADMAP.md` & `docs/RXNU_BLUEPRINT_AND_M1_PLAN.md` — Core Framekernel architecture & Stages M1–M20 blueprint (`v3.0.0` GA)
- **Phases I–IV (`v0.5.0` → `v3.0.0` GA, Stages M1–M20)**: Dual-entry UEFI/OpenCore TCB (`rxnu-hal`), isolated `CR3` `UserPmap`, ACPI MADT SMP, LAPIC preemption, `.rkext` SATA AHCI DMA, PCIe NVMe 1.4, Intel VT-d IOMMU, `bus-xhci` USB 3.0 HID, `drv-intel-e1000e` DHCPv4/TCP, `rxnu-apfs` CoW + Space Manager, `#PF` Demand/CoW, VT100 GOP, and pure-Rust Darwin userland
- **Phase V (`v4.0.0` GA, Stages M21–M26 — Official Unmodified `macOS 15.2` Bring-Up)**: 512-byte `FXSAVE64`/`FXRSTOR64`, 19-offset `Commpage` v14, VMA interval splitting + cross-process `SharedFilePageCache`, XNU dual-image `execve` (`/usr/lib/dyld` `dyld-1241.17`), 5 core Mach MIG subsystems, 648-byte `kinfo_proc`, and unmodified Apple `/bin/ps`, `/bin/bash`, & `/usr/bin/curl` HTTP/HTTPS
- **Phase VI (`v5.0.0` GA, Stages M27–M30 — 4-Core SMP, Universal Fat Mach-O, VFAT & USB 3.0 Mass Storage)**: Per-CPU GDT/TSS/`swapgs` & cross-core Vector `0x43` TLB shootdown IPI, `psynch_*` + `0xCAFEBABE` Universal `Fat Mach-O` + read-write `rxnu-fat32`, `EVFILT_WORKLOOP` + Mach Port Set + `rxnu-launchd`, `drv-usb-storage` (`BOT 1.0` / SCSI `SBC-3`), `drv-intel-igc` 2.5GbE, and `scripts/make_bootable_usb.sh`
- **Phase VII (`v6.0.0` GA, Stages M31–M35 — Architectural Hardening, HFS+ v4 BaseSystem & Unmodified `/sbin/launchd` as `PID 1`)**:
  - **Stage M31 (`v5.1.0`)**: TCB full-reclamation slab+free-list heap, Ring 3 `iretq`/`sysretq` canonical & `RFLAGS` sanitization, ChaCha20 CSPRNG, `EPERM` privilege checks, and `BootstrapSpace` namespace protection
  - **Stage M32 (`v5.2.0`)**: Deadline sleep/wakeup scheduler (`SleepingUntilNs` / `BlockedWait4` / `BlockedUlock`), two-level POSIX `FdTable -> Arc<OpenFile>`, multi-instance PTY, `O_CLOEXEC` + guarded FDs (`#441..#445`), full 1..=31 Darwin signal masks, process-tree `ppid` reparenting & `EVFILT_PROC`
  - **Stage M33 (`v5.3.0`)**: `rxnu-hfsplus` 100% `#![forbid(unsafe_code)]` Apple TN1150 HFS+ v4 read-only driver (`64 MiB` zero-copy block cache, Catalog/Extents Overflow B-Trees, UTF-16BE decomposition, hard links, deterministic cross-process `cache_id`), Darwin `SEEK_HOLE`/`SEEK_DATA`, and writable overlay/whiteout VFS root mount
  - **Stage M34 (`v5.4.0`)**: Cross-task `ipc_kmsg` port-right & OOL memory translation (`InFlightPortRight` RAII cleanup), non-destructive `MACH_RCV_LARGE` + exact `REQUESTED_TRAILER_SIZE`, `ipc_right_destruct` (`#25`), exit `DEAD_NAME`/`NO_SENDERS`, target-bound MIG `200/400/3200/3400/3600/4800`, and `/sbin/launchd` BSD/coalition/persona/fileport/memorystatus surface
  - **Stage M35 (`v6.0.0` GA)**: Production `PID 0 kernel_task -> PID 1 /sbin/launchd` bootstrap from `BaseSystem_15.2_24C101.dmg`, XPC `xpcproxy` `POSIX_SPAWN_SETEXEC` service activation (`org.rxnu.console.plist`), full `libdispatch` workqueue/workloop pthread TSD & special-reply-port concurrency, `/bin/launchctl`, `/bin/bash`/`/bin/sh`/`/bin/dash`, `/usr/bin/sw_vers` (`15.2` / `24C101`), `ls`/`grep`/`sed`/`awk`/`vi`/`tar`/`find`, and live `/usr/bin/curl` HTTP/1.1 & ECDSA TLS 1.3 HTTPS

## Quick Start & Verification Gates

### 1. Live `v6.0.0` GA Production Verification (Unmodified Apple `/sbin/launchd` PID 1 + `BaseSystem_15.2_24C101.dmg`)

```bash
# Build the cross-platform (Linux & macOS, pure Python) dual-partition BaseSystem_15.2_rxnu.img (`Apple_HFS` + `RXNUOVL1` overlay from `rootfs/`):
python3 scripts/build_rxnu_rootfs_img.py --base-dmg /path/to/BaseSystem_15.2_24C101.dmg --output /path/to/BaseSystem_15.2_rxnu.img

# Automated 4-Core QEMU Q35 verification (PID 1 /sbin/launchd -> xpcproxy -> /bin/bash, launchctl, sh/dash, sw_vers, ls/awk/vi/tar/find, curl HTTP & HTTPS TLS 1.3, /sbin/reboot -q -> exit code 33):
BASESYSTEM_HFS_IMG=/path/to/BaseSystem_15.2_rxnu.img ./scripts/run_qemu_v6_launchd.sh --verify

# Interactive serial console supervised by PID 1 /sbin/launchd:
BASESYSTEM_HFS_IMG=/path/to/BaseSystem_15.2_rxnu.img ./scripts/run_qemu_v6_launchd.sh --interactive
```

### 2. Workspace Host Integration Tests (`tests/` Only, 20 Crates, `-D warnings`) & Full M1–M30 Hardware Regression Suite

```bash
RUSTFLAGS="-D warnings" cargo test --workspace --tests \
    --exclude rxnu-boot-uefi --exclude rxnu-kernel --exclude drv-q35-ahci-rkext

./scripts/run_qemu_m30.sh
```

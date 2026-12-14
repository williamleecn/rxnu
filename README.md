# RXNU (`x86_64` — `v40.0.0+` Quadragesimal Major GA & Native macOS 15.2 CLI/GUI Architecture)

Pure-Rust modern **Framekernel** reimplementation of macOS XNU (`Darwin 24.2` / `macOS 15.2` `24C101` — `rxnu-mach` + `rxnu-bsd` + `rio-kit` + `rxnu-mig-iokit` + `rxnu-storage` + `rxnu-hfsplus` + `rxnu-apfs` + `rxnu-fat32` + `rxnu-net` + `rxnu-crypto` + `42` hardware & PCI/PCIe driver crates), delivering **`455 / 455` (`100%`) XNU BSD system calls**, **`41` Intel VT-d IOMMU hardware protection domains** across `Bus 0` and the full 8-function secondary PCIe root-port cluster (`00:1e.0..00:1e.7` → `Bus 1..=8`, `bus-pcie` `Bus 0..=15` ECAM), and native execution of **unmodified official Apple `macOS 15.2` (`24C101`) `PID 1 /sbin/launchd`**, native `x86_64-apple-darwin` developer toolchains (`bash`, `ps`, `uptime`, `top`, `clang 18.1.8` + `ld64.lld`, `python3 3.12.8`, `git 2.49.0`, `go 1.23.6`, `vim`, `curl` TLS 1.3, `sshd`), and the **official Graphical RecoveryOS `WindowServer` (`UID 88`) → `LoginWindow -> Aqua` (`gui/0`) → `recoveryosd` → `Language Chooser.app` / `Recovery Springboard.app` pipeline**.

RXNU isolates **100% of hardware `unsafe` code inside `tcb/rxnu-hal` & `boot/`** while enforcing `#![forbid(unsafe_code)]`, **`< 1,000` lines per Rust source file** (workspace max `994` lines), **`0` inline `#[test]` blocks** (`1,473` host unit & integration tests externalized under `tests/*.rs`), a slim **`0-ctl` `KERNEL.ELF` (`6.88 MiB` / `0` embedded `*ctl.macho` tools)**, declarative userland configuration via `rootfs/` (`RXNUOVL1`), and **`0` compiler warnings** (`-D warnings`) across all `62` workspace crates.

## Core Post-`v40.0.0` Native macOS 15.2 Architecture

- **Cross-Platform Pure-Python Dual-Partition RootFS (`BaseSystem_15.2_rxnu.img`)**: Built by `scripts/build_rxnu_rootfs_img.py` using **100% Python stdlib** (zero `hdiutil`, zero `mount`, zero `sudo` — byte-identical on unprivileged Linux CI/containers and macOS):
  - **GPT Partition 1 (`Apple_HFS`, LBA `409640..6026695`, `2.68 GiB`)**: Byte-for-byte untouched official Apple `BaseSystem_15.2_24C101.dmg` HFS+ v4 root volume (`54,920` files, `12,466` folders, transparent `com.apple.decmpfs` zlib/LZVN Mach-O decompression).
  - **GPT Partition 2 (`RXNUOVL1`, Type GUID `52584E55-4F56-4C59-8000-000000000001`)**: Declarative overlay partition packed from `rootfs/` (`rootfs/overlay.json`, `rootfs/common/`, `rootfs/profiles/cli/`, `rootfs/profiles/gui/`), decoupling all userland plists, whiteouts, daemon allowlists (`prune_dirs`), `exit0_stubs`, full **129-account** Apple `/private/etc/{passwd,master.passwd}` (`0600` on `master.passwd`) & **158-group** `/private/etc/group`, `/private/etc/ssh/sshd_config_rxnu`, and `/Library/Preferences/com.apple.CoreDisplay.plist` (`useGPUWrangler = false`) from `kernel/`. Loaded at boot by `kernel/rxnu-bsd/src/rootfs_overlay.rs` (`FLAG_EAGER` mutable hydration + zero-RAM demand-paged `OverlaySlicePageSource`), supporting `< 0.2 s` `--update-in-place` refreshes.
- **Demand-Paged External `RXNUDEV1` `/usr/local` Developer Toolchain Disk (`SATA Port 5`)**: Reproducibly built by `scripts/build_macos_devtools_disk.py` (zero binary blobs in Git) and demand-mounted at `/usr/local` via `Fat32ClusterPageSource` (`0 MiB` upfront guest RAM preload, automatic AMFI SHA-256 `CDHash` TrustCache pre-warming, `#322 iopolicysys` 12-byte `_iopol_param_t` stack-safe writeback, `SYS_KEVENT_ID` `wqthread == 0` isolation in `kq_sig.rs`, `NOTE_WL_END_OWNERSHIP` clearing sticky `NOTE_WL_SYNC_WAKE` in `kqueue.rs`, `CharConsole` multi-byte line/FIFO drain in `fd_table.rs`, and `/usr/lib/{libsbuf.dylib,libpanel.5.4.dylib}` Darwin 24 runtime bridges):
  - **System & Process Inspection**: Unmodified `/bin/ps`, `/usr/bin/uptime`, and Apple `top-139.40.2` (`/usr/bin/top -l 1 -n 8` → `RC=0` in `5.2s` via `MIG 4815/4816` `VM_REGION_TOP_INFO` `SM_PRIVATE`, `host_statistics64`, `task_info`, and `#336 proc_info`).
  - **Compilers, Languages & VCS**: Native `x86_64-apple-darwin` **LLVM/Clang `18.1.8` + `ld64.lld` + `MacOSX15.2.sdk`** (`clang -isysroot ... -fuse-ld=lld hi.c -o hi && ./hi` → `CLANG_RUN_OK=42`, `RC=0` in `22.7s`), **CPython `3.12.8`** (`RC=0`), **Git `2.49.0`** (`git init`/`add`/`commit`/`log` root-commit `b1df9b7` → `RC=0` in `26.2s`), and official **Go `1.23.6` (`darwin-amd64`)** (`go build` & execution → `GO_RUN_OK=42`, `RC=0` in `141.6s` via TSD-relative `%gs:0x18 = pthread+0xf8` `mach_thread_self_offset` and `fork`-fallback `pthread_reg` binding).
- **Graphical RecoveryOS `WindowServer` (`UID 88`) → `Recovery Springboard.app` Pipeline**:
  - **Display, Input, IORegistry & `IOSurface-372` Kernel Stack**: `drivers/drv-iographics` (`K_IO_RGB_DIRECT_PIXELS = 2` XNU direct-color encoding) + `AppleGOPFramebuffer@0` (`1280x800x32bpp`, `BAR0 = 0xc000_0000`) + `VirtIO-GPU 2D` (`1af4:1050` `1280x800`) + `VirtIO-Keyboard`/`VirtIO-Tablet`, `RegistryEntry::kobject_port` Mach service-port coalescing in `rio-kit`, `/IOResources/IOHIDSystem` (`MIG 2809`/`2817` BFS path lookup, `connect_type=0` `EvGlobals` shared ring, `HIDClickSpace` `[5, 5]` & `IOFBCursorInfo` `CFArray` serialization), and Darwin 24 `IOSurface-372` (`0x88`-byte 64-bit `ClientData` header, 20-plane `0x98` descriptors, `0xC68` lock payload, and Mach Trap `#100` `IOConnectTrap` indices `0..5` fast use-count/lock/unlock with user-pointer `seed` writeback).
  - **Wave 8 Process-Lifecycle `#336 proc_info`, `LoginWindow -> Aqua` (`gui/0`) Transition & Workloop Closure**: `#336 proc_info` process-lifecycle callnums (`PROC_INFO_CALL_TERMINATE = 0x7`, `PROC_INFO_CALL_DIRTYCONTROL = 0x8`, `PROC_INFO_CALL_TERMINATE_RSR = 0x10`, `PROC_INFO_CALL_SIGNAL_AUDITTOKEN = 0x11`, `PROC_INFO_CALL_TERMINATE_AUDITTOKEN = 0x12`, `PROC_INFO_CALL_DELEGATE_SIGNAL/TERMINATE = 0x13/0x14` in `proc_info_consts.rs` / `info_sync.rs` / `proc_info_fd.rs`) strictly preserving caller `const audit_token_t` (`32B`) & `proc_delegated_signal_info` (`64B`) stack buffers without writeback clobber + `SchedulerInner::reap_cross_proc_fatal_signals` (`sched/mod.rs`) reaping cross-process fatal signals on sleeping/blocked tasks to unblock `/sbin/launchd` `LoginWindow -> Aqua` (`gui/0`) domain cocooning & `recoveryosd` XPC routine `0x337` handoff; paired with `SYS_KEVENT_ID` `wqthread == 0` isolation (`kq_sig.rs`), `NOTE_WL_END_OWNERSHIP` clearing sticky `NOTE_WL_SYNC_WAKE` (`kqueue.rs`), and `CharConsole` multi-byte drain (`fd_table.rs`).
  - **Security, Live Audit Token Sync & Framebuffer Verification**: `/private/var/db/mds` (`040755` `stat64`) `securityd` MDS & Keychain DB bootstrap, live `MachTaskContext::audit_live` `MACH_RCV_TRAILER_AUDIT` session/credential synchronization, Darwin `/private/var/folders/<2>/<30>` per-UID directory buckets (`UID 0`, `55`, `65`, `88`, `89`, `200`, `202`, `205`, `242`, `501`), and live GUI bring-up: `WindowServer -daemon` (`UID 88`, live RSS `86,908 KiB`), `hidd`, `securityd`, `tccd`, `distnoted`, `iconservicesd`, and `recoveryosd` (OpenBSM Audit Session `100002`, `LoginWindow -> Aqua` `gui/0` transition & XPC routine `0x337` handoff) launching unmodified `Language Chooser.app` & `Recovery Springboard.app`, verified via QMP dual-head `screendump` (`AppleGOPFramebuffer@0` `1280x800x32bpp`: `41,454` non-black pixels / `4.05%`, `70` unique RGB colors; `VirtIO-GPU 2D` `vgpu0` `1280x800`: `0 / 1,024,000` `0.00%` non-black `RGB(78, 76, 76)` scanout).

## Milestone History & Documentation (`Stages M1–M205` + Post-`v40.0.0` Native CLI/GUI Complete)

- `docs/RXNU_LONG_TERM_ROADMAP.md` — Master engineering roadmap covering **Phases I–XLI (`v0.1.0` → `v40.0.0` Quadragesimal Major GA, Stages M1–M205)** and **Phases XLII–XLV (`M206–M225`) Post-`v40.0.0` Declarative `RXNUOVL1`, Native macOS 15.2 CLI/DevTools & Graphical RecoveryOS `WindowServer` Architecture**
- `rootfs/README.md` — Declarative `RXNUOVL1` dual-partition GPT RootFS overlay layout (`overlay.json`, `common/`, `profiles/cli/`, `profiles/gui/`)
- `docs/ARCHITECTURE_AND_ROADMAP.md` & `docs/RXNU_BLUEPRINT_AND_M1_PLAN.md` — Core Framekernel TCB architecture & foundational Stages M1–M20 blueprint
- **Phases I–VII (`v0.1.0` → `v6.0.0` GA, Stages M1–M35)**: Dual-entry UEFI/OpenCore TCB (`rxnu-hal`), isolated `CR3` `UserPmap`, 4-core ACPI MADT SMP + `swapgs` + Vector `0x43` TLB shootdown, `.rkext` SATA AHCI, NVMe 1.4, Intel VT-d IOMMU, xHCI USB 3.0, `e1000e`/`igc`, `rxnu-apfs` + `rxnu-hfsplus` + `rxnu-fat32`, `dyld-1241.17` dual-image `execve`, `Commpage` v14, cross-task `ipc_kmsg`, and unmodified Apple `PID 1 /sbin/launchd` bootstrap from `BaseSystem_15.2_24C101.dmg`
- **Phases VIII–XXIV (`v7.0.0` → `v23.0.0` GA, Stages M36–M120)**: HFS+ `decmpfs` (zlib/LZVN), Firmlinks & persistent CoW APFS `/System/Volumes/Data`, native `:22` `/usr/sbin/sshd` + dual-stack IPv4/IPv6 + `/dev/pf`, `VirtIO-GPU` 2D/EDID + `ICH9-HDA` audio, AMFI/`codesign`/Seatbelt `Sandbox`/`EndpointSecurity`, `dyld` Shared Region Slide v2/v3, `IODTNVRAM` `RXNV` persistence, Turnstile PI + Clutch/QoS 6-band scheduler + `psynch`/`ulock`, `necp`/Skywalk/`kdebug`, and **`455 / 455` (`100%`) XNU `syscalls.master` BSD syscall coverage**
- **Phases XXV–XLI (`v24.0.0` → `v40.0.0` Quadragesimal GA, Stages M121–M205)**: Complete Mach VM `4800` / `VM Compressor` (`WKdm`) / deferred reclamation / `IKOT_NAMED_ENTRY` / Port Guard / `TH_OPT_IPC_HANDOFF` / `EVFILT_MACHPORT` / `MACH_PORT_QLIMIT_MAX`, `DLIL` / `if_bridge` / `if_bond` LACP / `IPsec ESP` / `MPTCP` `BLEST` / `QUIC GSO` / `FQ-CoDel` / `L4S` / `CLAT46` / `BBRv3` / `TCP-AO` / `TCP Fast Open`, `Hypervisor.framework` (`/dev/hv`), `DriverKit` (`/dev/dext`), `TrustCache` / `TCC` `LWCR` / `LaunchConstraints` / `RunningBoard` / `KTRR` / `TXM & SPTM` (`/dev/txmguard`), external `RXNUTD01` `0-ctl` slim kernel architecture, and `41` VT-d IOMMU domains across `Bus 0` + `00:1e.0..00:1e.7` (`Bus 1..=8` `PVSCSI`, `CXL 2.0 Type-3`, `VirtIO-Mem`, `VirtIO-Pmem`, `i82559c`, `MPTSAS`, `82545EM`, `VirtIO-9P`)
- **Phases XLII–XLV (Post-`v40.0.0` Native macOS 15.2 CLI/DevTools & Graphical RecoveryOS Architecture)**: Declarative `rootfs/` → `RXNUOVL1` dual-partition `BaseSystem_15.2_rxnu.img` (129-account `passwd`, `CoreDisplay` `useGPUWrangler = false`), demand-paged `RXNUDEV1` `/usr/local` native macOS `x86_64` developer suite (`top` `5.2s`, `clang 18.1.8` + `ld64.lld` `22.7s`, `python3 3.12.8`, `git 2.49.0` `26.2s`, `go 1.23.6` `141.6s`), Wave 8 `#336 proc_info` (`0x7`/`0x8`/`0x10..0x14`) + `reap_cross_proc_fatal_signals` `LoginWindow -> Aqua` (`gui/0`) domain transition & `kq_sig`/`kqueue`/`CharConsole` fixes, and `WindowServer` (`UID 88`, `86,908 KiB` RSS) + `IOGraphics` (`K_IO_RGB_DIRECT_PIXELS = 2`) / `IOSurface-372` (`Trap #100`) / `/IOResources/IOHIDSystem` + `securityd` + `recoveryosd` (`0x337`) + `Language Chooser.app` / `Recovery Springboard.app` graphical pipeline

## Quick Start & Verification Gates

### 1. Build Declarative Dual-Partition `BaseSystem_15.2_rxnu.img` & External `RXNUDEV1` DevTools Disk (Linux & macOS)

```bash
# Build BaseSystem_15.2_rxnu.img (GPT Partition 1 Apple_HFS + Partition 2 RXNUOVL1 from rootfs/, pure Python, 0 sudo):
python3 scripts/build_rxnu_rootfs_img.py \
    --base-dmg /path/to/BaseSystem_15.2_24C101.dmg \
    --output ../macos15_base/BaseSystem_15.2_rxnu.img

# Fast in-place overlay update (< 0.2 s) after editing files under rootfs/:
python3 scripts/build_rxnu_rootfs_img.py \
    --update-in-place ../macos15_base/BaseSystem_15.2_rxnu.img

# Build external SATA Port 5 RXNUDEV1 (/usr/local) native x86_64-apple-darwin developer disk (top, clang 18.1.8, lld, python3 3.12.8, git 2.49.0, go 1.23.6):
python3 scripts/build_macos_devtools_disk.py \
    --out /tmp/rxnu_macos_devtools_cache/rxnu_macos_devtools_v1.img
```

### 2. Boot & Verify Live QEMU Q35 (`hvf` on macOS / `kvm` on Linux / Multi-Threaded `tcg` Fallback)

```bash
# Fast Quadragesimal v40.0.0 4-core, 9-bus, 41-VT-d-domain live verification gate (exit code 33):
BASESYSTEM_HFS_IMG=../macos15_base/BaseSystem_15.2_rxnu.img \
    ./scripts/run_qemu_v6_launchd.sh --verify-fast

# Full multi-phase production regression suite (PID 1 /sbin/launchd, bash/sh/dash, curl TLS 1.3, sshd, CoW APFS, NVRAM):
BASESYSTEM_HFS_IMG=../macos15_base/BaseSystem_15.2_rxnu.img \
    ./scripts/run_qemu_v6_launchd.sh --verify

# Interactive serial console supervised by unmodified Apple PID 1 /sbin/launchd:
BASESYSTEM_HFS_IMG=../macos15_base/BaseSystem_15.2_rxnu.img \
    ./scripts/run_qemu_v6_launchd.sh --interactive

# Pack GUI sentinel (`--enable-gui`) and inspect live WindowServer / RecoveryOS dual-head framebuffer via QMP screendump:
python3 scripts/pack_test_tools_disk.py --profile fast --enable-gui --out /tmp/rxnu_gui_tools.img
python3 scripts/verify_qemu_framebuffer.py --qmp /tmp/rxnu-qmp.sock --out-png /tmp/rxnu_fb.png --json-out /tmp/rxnu_fb.json
```

### 3. Workspace Host Integration Tests (`tests/` Only, `62` Crates, `1,473` Tests, `-D warnings`)

```bash
RUSTFLAGS="-D warnings" cargo test --workspace --tests \
    --exclude rxnu-boot-uefi --exclude rxnu-kernel --exclude drv-q35-ahci-rkext
```

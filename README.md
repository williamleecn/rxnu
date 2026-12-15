# RXNU (`x86_64` — `v40.0.0+` Quadragesimal Major GA & Native macOS 15.2 CLI/GUI Architecture)

Pure-Rust modern **Framekernel** reimplementation of macOS XNU (`Darwin 24.2` / `macOS 15.2` `24C101` — `rxnu-mach` + `rxnu-bsd` + `rio-kit` + `rxnu-mig-iokit` + `rxnu-storage` + `rxnu-hfsplus` + `rxnu-apfs` + `rxnu-fat32` + `rxnu-net` + `rxnu-crypto` + `42` hardware & PCI/PCIe driver crates), delivering **`455 / 455` (`100%`) XNU BSD system calls**, **`41` Intel VT-d IOMMU hardware protection domains** across `Bus 0` and the full 8-function secondary PCIe root-port cluster (`00:1e.0..00:1e.7` → `Bus 1..=8`, `bus-pcie` `Bus 0..=15` ECAM), and native execution of **unmodified official Apple `macOS 15.2` (`24C101`) `PID 1 /sbin/launchd`**, native `x86_64-apple-darwin` developer toolchains (`bash`, `ps`, `uptime`, `top`, `clang 18.1.8` + `ld64.lld`, `python3 3.12.8`, `git 2.49.0`, `go 1.23.6`, `vim`, `curl` TLS 1.3, `sshd`), and the **official Graphical RecoveryOS `WindowServer` (`UID 88`) → `CARenderServer` (`CompositorSW`) → `LoginWindow -> Aqua` (`gui/0`) → `recoveryosd` → `Language Chooser.app` / `Recovery Springboard.app` Aqua desktop pipeline**.

RXNU isolates **100% of hardware `unsafe` code inside `tcb/rxnu-hal` & `boot/`** while enforcing `#![forbid(unsafe_code)]`, **`< 1,000` lines per Rust source file** (workspace max `993` lines), **`0` inline `#[test]` blocks** (`1,482` host unit & integration tests externalized under `tests/*.rs`), a slim **`0-ctl` `KERNEL.ELF` (`7.06 MiB` / `0` embedded `*ctl.macho` tools)**, declarative userland configuration via `rootfs/` (`RXNUOVL1`), and **`0` compiler warnings** (`-D warnings`) across all `62` workspace crates.

## Core Post-`v40.0.0` Native macOS 15.2 Architecture

- **Cross-Platform Pure-Python Dual-Partition RootFS (`BaseSystem_15.2_rxnu.img`)**: Built by `scripts/build_rxnu_rootfs_img.py` using **100% Python stdlib** (zero `hdiutil`, zero `mount`, zero `sudo` — byte-identical on unprivileged Linux CI/containers and macOS):
  - **GPT Partition 1 (`Apple_HFS`, LBA `409640..6026695`, `2.68 GiB`)**: Byte-for-byte untouched official Apple `BaseSystem_15.2_24C101.dmg` HFS+ v4 root volume (`54,920` files, `12,466` folders, transparent `com.apple.decmpfs` zlib/LZVN Mach-O decompression).
  - **GPT Partition 2 (`RXNUOVL1`, Type GUID `52584E55-4F56-4C59-8000-000000000001`)**: Declarative overlay partition packed from `rootfs/` (`rootfs/overlay.json`, `rootfs/common/`, `rootfs/profiles/cli/`, `rootfs/profiles/gui/`), decoupling all userland plists (`com.apple.WindowServer.plist`, `/System/Library/xpc/{launchd.plist,extensions.plist}`), whiteouts, daemon allowlists (`prune_dirs`), `KeyRecoveryAssistant` exit `200` auth gate & `launchprogresswindow`/`mountrecursive` stubs, full **129-account** Apple `/private/etc/{passwd,master.passwd}` (`0600` on `master.passwd`) & **158-group** `/private/etc/group`, `/private/etc/ssh/sshd_config_rxnu`, and `/Library/Preferences/com.apple.CoreDisplay.plist` (`useGPUWrangler = false`) from `kernel/`. Loaded at boot by `kernel/rxnu-bsd/src/rootfs_overlay.rs` (`FLAG_EAGER` mutable hydration + zero-RAM demand-paged `OverlaySlicePageSource`), supporting `< 0.2 s` `--update-in-place` refreshes.
- **Demand-Paged External `RXNUDEV1` `/usr/local` Developer Toolchain Disk (`SATA Port 5`)**: Reproducibly built by `scripts/build_macos_devtools_disk.py` (zero binary blobs in Git) and demand-mounted at `/usr/local` via `Fat32ClusterPageSource` (`0 MiB` upfront guest RAM preload, automatic AMFI SHA-256 `CDHash` TrustCache pre-warming, `#322 iopolicysys` 12-byte `_iopol_param_t` stack-safe writeback, `attrlist.rs` omission of `ATTR_CMN_ERROR` when `error == 0`, `fd_table.rs` directory `read()`/`pread()` `EISDIR` & `CharConsole` multi-byte drain, and `/usr/lib/{libsbuf.dylib,libpanel.5.4.dylib}` Darwin 24 runtime bridges):
  - **System & Process Inspection**: Unmodified `/bin/ps`, `/usr/bin/uptime`, and Apple `top-139.40.2` (`/usr/bin/top -l 1 -n 8` → `RC=0` in `5.2s` via `MIG 4815/4816` `VM_REGION_TOP_INFO` `SM_PRIVATE`, `host_statistics64`, `task_info`, and `#336 proc_info`).
  - **Compilers, Languages & VCS**: Native `x86_64-apple-darwin` **LLVM/Clang `18.1.8` + `ld64.lld` + `MacOSX15.2.sdk`** (`clang -isysroot ... -fuse-ld=lld hi.c -o hi && ./hi` → `CLANG_RUN_OK=42`, `RC=0` in `22.7s`), **CPython `3.12.8`** (`RC=0`), **Git `2.49.0`** (`git init`/`add`/`commit`/`log` root-commit `b1df9b7` → `RC=0` in `26.2s`), and official **Go `1.23.6` (`darwin-amd64`)** (`go build` & execution → `GO_RUN_OK=42`, `RC=0` in `141.6s` via TSD-relative `%gs:0x18 = pthread+0xf8` `mach_thread_self_offset` and `fork`-fallback `pthread_reg` binding).
- **Graphical RecoveryOS `WindowServer` (`UID 88`) → `CARenderServer` → `Recovery Springboard.app` Aqua Pipeline**:
  - **Mach `ipc_object_copyin_type` Disposition, `IOSurface-372` & `CARenderServer` Software Rasterization**: `kmsg.rs` XNU `ipc_object_copyin_type` post-copyin disposition conversion (`COPY_SEND` `0x13` → `PORT_SEND` `0x11` even on `MACH_PORT_NULL` plus `task_name_for_pid`/`task_self` `send_urefs` retention, unblocking `QuartzCore` `__CASRegisterClient` `40202` registration with `WindowServer`'s `com.apple.CARenderServer` and `CompositorSW` + `CA::OGL::SWContext` software Aqua window rasterization onto `AppleGOPFramebuffer@0` at `0xc0000000`), `MACH_NOTIFY_PORT_DESTROYED` (`69`) `launchd` port rescue & isolated `SEND_POSSIBLE` (`66`) / `DEAD_NAME` (`72`) watchers (`pset_notify.rs`), `RegistryEntry::kobject_port` coalescing in `rio-kit`, and Darwin 24 `IOSurface-372` (`0x88`-byte 64-bit `ClientData`, 20-plane `0x98` descriptors, `0xC68` lock payload, Mach Trap `#100` `IOConnectTrap` indices `0..5`).
  - **GOP Save-Under Alpha-Blit Cursor, `IOHIDSystem` Scaling & Hardware-Driven `IODTNVRAM`**: `drivers/drv-iographics` (`K_IO_RGB_DIRECT_PIXELS = 2`) + `AppleGOPFramebuffer@0` (`1280x800x32bpp`, `BAR0 = 0xc000_0000`) conditional cursor save-under/restore (`cur_u32 == sp.drawn_u32` concurrent Ring-3 repaint guard) & premultiplied BGRA alpha-blit (`iographics_bridge.rs`), `StdFbShmemLayout` `frame != 0` slot indexing (`fb_user_client.rs`), `/IOResources/IOHIDSystem` (`MIG 2809`/`2817` BFS lookup, `connect_type=0` `EvGlobals` shared ring, `IOHIDSetCursorBounds` `{0,0,0,0}` unrestricted `1280x800` screen-scaling preservation in `hid_system.rs`, `NXEventData.mouse` `click=1`/`eventNum`/`pressure=255`, and `NX_SECONDARYFNMASK`/`NX_NUMERICPADMASK`), and hardware-driven `IODTNVRAM` `lca_has_mouse`/`lca_has_keyboard`.
  - **Wave 8 Process-Lifecycle `#336 proc_info`, `EventManager` QoS & Multi-Knote `kqueue` Closure**: `#336 proc_info` lifecycle callnums (`PROC_INFO_CALL_TERMINATE = 0x7`, `PROC_INFO_CALL_DIRTYCONTROL = 0x8`, `PROC_INFO_CALL_TERMINATE_RSR = 0x10`, `PROC_INFO_CALL_SIGNAL_AUDITTOKEN = 0x11`, `PROC_INFO_CALL_TERMINATE_AUDITTOKEN = 0x12`, `PROC_INFO_CALL_DELEGATE_SIGNAL/TERMINATE = 0x13/0x14`) preserving caller `const audit_token_t` (`32B`) stack buffers + `SchedulerInner::reap_cross_proc_fatal_signals` unblocking `/sbin/launchd` `LoginWindow -> Aqua` (`gui/0`) domain cocooning & `recoveryosd` XPC routine `0x337` handoff; `WorkqOwner::EventManager` (`0x0013_0000` `__dispatch_mgr_q` isolation) + `SYS_KEVENT_ID` `wqthread == 0` isolation (`kq_sig.rs`); and `kqueue.rs` multi-knote `(filter, ident, udata)` `EV_UDATA_SPECIFIC`, `EVFILT_WORKLOOP` `NOTE_WL_IGNORE_ESTALE | NOTE_WL_SYNC_WAKE` + `NOTE_WL_END_OWNERSHIP` / single-use `NOTE_WL_SYNC_WAIT | NOTE_WL_SYNC_WAKE` atomic consumption, `EVFILT_TIMER` `NOTE_MACHTIME = 0x0100` / `DISPATCH_CLOCK_WALL` + XNU `filt_timerattach` `NOTE_ABSOLUTE -> EV_ONESHOT` without bare `EV_ENABLE` spin, bounded `8`-page (`32 KiB`) eager `mmap` prefault, and `768 MiB` true-LRU HFS+ `DecmpfsLruCache`.
  - **Security, Live Audit Session Inheritance & Framebuffer/Cursor Verification**: `/private/var/db/mds` (`040755` `stat64`) `securityd` bootstrap, `MachTaskContext::audit_live` `MACH_RCV_TRAILER_AUDIT` sync & `PSPA_AU_SESSION`/`fork` `ASID 100002` propagation, `CS_OPS_DER_ENTITLEMENTS_BLOB` (`16`) + AMFI `#381` LWCR, `/private/var/folders/<2>/<30>` per-UID buckets, and live GUI verification: `WindowServer -daemon` (`UID 88`, live RSS `77,240 KiB`, `CARenderServer` `CompositorSW` + `CA::OGL::SWContext` software Aqua compositor), `hidd`, `securityd`, `tccd`, `distnoted`, `iconservicesd`, and `recoveryosd` (OpenBSM Audit Session `100002`, `LoginWindow -> Aqua` `gui/0` transition & XPC routine `0x337` handoff) rendering unmodified `Language Chooser.app` & `Recovery Springboard.app` Aqua windows and interactive cursor onto `AppleGOPFramebuffer@0` (`1280x800x32bpp`, `0xc000_0000`), passing QMP `screendump` gates (`classification = "gui_window"`, `1,023,963` non-black pixels / `100.00%`, `742` unique RGB colors, center window `[240..1040, 120..680]` `dominant_color_pct = 82.34%`, `luminance_stddev = 18.32`, `edge_density_pct = 3.054%`, `729` window colors; live QMP `input-send-event` `--cursor-diff`: `cursor_moved_ok = true`, `changed_pixels = 537` (`0.0524%`), `diff_bbox = [589, 6, 1232, 398]`).

## Milestone History & Documentation (`Stages M1–M205` + Post-`v40.0.0` Native CLI/GUI Complete)

- `docs/RXNU_LONG_TERM_ROADMAP.md` — Master engineering roadmap covering **Phases I–XLI (`v0.1.0` → `v40.0.0` Quadragesimal Major GA, Stages M1–M205)** and **Phases XLII–XLV (`M206–M225`) Post-`v40.0.0` Declarative `RXNUOVL1`, Native macOS 15.2 CLI/DevTools & Graphical RecoveryOS `WindowServer` Architecture**
- `rootfs/README.md` — Declarative `RXNUOVL1` dual-partition GPT RootFS overlay layout (`overlay.json`, `common/`, `profiles/cli/`, `profiles/gui/`)
- `docs/ARCHITECTURE_AND_ROADMAP.md` & `docs/RXNU_BLUEPRINT_AND_M1_PLAN.md` — Core Framekernel TCB architecture & foundational Stages M1–M20 blueprint
- **Phases I–VII (`v0.1.0` → `v6.0.0` GA, Stages M1–M35)**: Dual-entry UEFI/OpenCore TCB (`rxnu-hal`), isolated `CR3` `UserPmap`, 4-core ACPI MADT SMP + `swapgs` + Vector `0x43` TLB shootdown, `.rkext` SATA AHCI, NVMe 1.4, Intel VT-d IOMMU, xHCI USB 3.0, `e1000e`/`igc`, `rxnu-apfs` + `rxnu-hfsplus` + `rxnu-fat32`, `dyld-1241.17` dual-image `execve`, `Commpage` v14, cross-task `ipc_kmsg`, and unmodified Apple `PID 1 /sbin/launchd` bootstrap from `BaseSystem_15.2_24C101.dmg`
- **Phases VIII–XXIV (`v7.0.0` → `v23.0.0` GA, Stages M36–M120)**: HFS+ `decmpfs` (zlib/LZVN), Firmlinks & persistent CoW APFS `/System/Volumes/Data`, native `:22` `/usr/sbin/sshd` + dual-stack IPv4/IPv6 + `/dev/pf`, `VirtIO-GPU` 2D/EDID + `ICH9-HDA` audio, AMFI/`codesign`/Seatbelt `Sandbox`/`EndpointSecurity`, `dyld` Shared Region Slide v2/v3, `IODTNVRAM` `RXNV` persistence, Turnstile PI + Clutch/QoS 6-band scheduler + `psynch`/`ulock`, `necp`/Skywalk/`kdebug`, and **`455 / 455` (`100%`) XNU `syscalls.master` BSD syscall coverage**
- **Phases XXV–XLI (`v24.0.0` → `v40.0.0` Quadragesimal GA, Stages M121–M205)**: Complete Mach VM `4800` / `VM Compressor` (`WKdm`) / deferred reclamation / `IKOT_NAMED_ENTRY` / Port Guard / `TH_OPT_IPC_HANDOFF` / `EVFILT_MACHPORT` / `MACH_PORT_QLIMIT_MAX`, `DLIL` / `if_bridge` / `if_bond` LACP / `IPsec ESP` / `MPTCP` `BLEST` / `QUIC GSO` / `FQ-CoDel` / `L4S` / `CLAT46` / `BBRv3` / `TCP-AO` / `TCP Fast Open`, `Hypervisor.framework` (`/dev/hv`), `DriverKit` (`/dev/dext`), `TrustCache` / `TCC` `LWCR` / `LaunchConstraints` / `RunningBoard` / `KTRR` / `TXM & SPTM` (`/dev/txmguard`), external `RXNUTD01` `0-ctl` slim kernel architecture, and `41` VT-d IOMMU domains across `Bus 0` + `00:1e.0..00:1e.7` (`Bus 1..=8` `PVSCSI`, `CXL 2.0 Type-3`, `VirtIO-Mem`, `VirtIO-Pmem`, `i82559c`, `MPTSAS`, `82545EM`, `VirtIO-9P`)
- **Phases XLII–XLV (Post-`v40.0.0` Native macOS 15.2 CLI/DevTools & Graphical RecoveryOS Architecture)**: Declarative `rootfs/` → `RXNUOVL1` dual-partition `BaseSystem_15.2_rxnu.img` (129-account `passwd`, `CoreDisplay` `useGPUWrangler = false`, `KeyRecoveryAssistant` exit `200` auth gate), demand-paged `RXNUDEV1` `/usr/local` native macOS `x86_64` developer suite (`top` `5.2s`, `clang 18.1.8` + `ld64.lld` `22.7s`, `python3 3.12.8`, `git 2.49.0` `26.2s`, `go 1.23.6` `141.6s`), Wave 8A–8AI Mach `COPY_SEND -> PORT_SEND` `__CASRegisterClient` (`40202`) + `#336 proc_info` (`0x7`/`0x8`/`0x10..0x14`) + `EventManager` QoS + multi-knote `EV_UDATA_SPECIFIC` `kqueue` + GOP save-under alpha-blit cursor & `IOHIDSystem` scaling, and `WindowServer` (`UID 88`, `77,240 KiB` RSS) + `CARenderServer` (`CompositorSW`) + `recoveryosd` (`0x337`) + `Language Chooser.app` / `Recovery Springboard.app` Aqua desktop (`classification = "gui_window"`, `1,023,963` non-black pixels, `742` colors)

## Quick Start & Verification Gates

### 1. Build Declarative Dual-Partition `BaseSystem_15.2_rxnu.img` & External `RXNUDEV1` DevTools Disk (Linux & macOS)

```bash
# Build BaseSystem_15.2_rxnu.img (GPT Partition 1 Apple_HFS + Partition 2 RXNUOVL1 from rootfs/, pure Python, 0 sudo):
python3 scripts/build_rxnu_rootfs_img.py \
    --base-dmg ../macos15_base/BaseSystem_15.2_24C101.dmg \
    --output ../macos15_base/BaseSystem_15.2_rxnu.img

# Fast in-place overlay update (< 0.2 s) after editing files under rootfs/:
python3 scripts/build_rxnu_rootfs_img.py \
    --update-in-place ../macos15_base/BaseSystem_15.2_rxnu.img

# Build external SATA Port 5 RXNUDEV1 (/usr/local) native x86_64-apple-darwin developer disk (top, clang 18.1.8, lld, python3 3.12.8, git 2.49.0, go 1.23.6):
python3 scripts/build_macos_devtools_disk.py \
    --out ../macos15_base/rxnu_macos_devtools_v1.img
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

# Pack GUI sentinel (`--enable-gui`) and verify live WindowServer Aqua window & cursor movement via QMP:
python3 scripts/pack_test_tools_disk.py --profile fast --enable-gui --out target/rxnu_gui_tools.img
python3 scripts/verify_qemu_framebuffer.py --qmp target/rxnu-qmp.sock --cursor-diff \
    --assert-gui-window --assert-cursor-move --out-png target/rxnu_fb.png --json-out target/rxnu_fb.json
```

### 3. Workspace Host Integration Tests (`tests/` Only, `62` Crates, `1,482` Tests, `-D warnings`)

```bash
RUSTFLAGS="-D warnings" cargo test --workspace --tests \
    --exclude rxnu-boot-uefi --exclude rxnu-kernel --exclude drv-q35-ahci-rkext
```

# RXNU (`x86_64` — v5.0.0 GA)

Pure-Rust modern **Framekernel** reimplementation of macOS XNU (`Mach` + `BSD` + `rio-kit` + `rxnu-storage` + `rxnu-apfs` + `rxnu-net` + `rxnu-crypto`), capable of **natively booting and running unmodified official Apple `macOS 15.2 (Build 24C101)` `x86_64` userland binaries** — including `/usr/lib/dyld` (`dyld-1241.17`), `libSystem.B.dylib`, `libobjc.A.dylib`, `CoreFoundation.framework`, `Security.framework`, `/bin/ps`, `/bin/bash` (`3.2.57(1)-release`), and `/usr/bin/curl` (live hardware Intel `e1000e` TCP HTTP/1.1 & `LibreSSL` X.509 CA/SAN verified HTTPS) — alongside RXNU's pure-Rust Darwin userland (`rxsh`, `corebox`, `rxvi`, `netbox`, `rxsshd`), isolating **100% of hardware `unsafe` code inside `tcb/rxnu-hal`** while enforcing `#![forbid(unsafe_code)]` and **0 compiler warnings** across every upper kernel, driver, filesystem, network, crypto, and build-tool crate.

## Architecture & Milestone Docs (Stages M1–M30 Complete — `v5.0.0` GA)

- `docs/RXNU_LONG_TERM_ROADMAP.md` — Master long-term roadmap (`v3.0` → `v6.0`), covering completed **Phase V (`v5.0.0` GA, Stages M21–M26)** native `macOS 15.2` bring-up and Phases VI–VII (`v5.0`–`v6.0`)
- `docs/ARCHITECTURE_AND_ROADMAP.md` & `docs/RXNU_BLUEPRINT_AND_M1_PLAN.md` — Core Framekernel architecture & Stages M1–M20 blueprint (`v3.0.0` GA)
- `docs/M1_PLAN.md`..`docs/M5_PLAN.md` — Phase I (`v0.5.0`): Dual-entry UEFI/OpenCore TCB (`rxnu-hal`), Mach IPC, `OSSerialize`, `.rkext` loader, MIG `2800`, BSD/VFS, `Commpage`, `dyld`, `rxnu-apfs`, GOP & PID 1 `launchd`
- `docs/M6_PLAN.md`..`docs/M10_PLAN.md` — Phase II (`v1.0.0`): Isolated `CR3` `UserPmap`, ACPI MADT SMP, LAPIC preemption, SATA DMA/GPT/CoW APFS, `#PF` CoW/Demand, Signals/PTY/Threads, `LC_DYLD_EXPORTS_TRIE`/`CHAINED_FIXUPS`, Intel VT-d IOMMU, `drv-virtio-net` & TCP/IP Sockets
- `docs/M11_PLAN.md`..`docs/M14_PLAN.md` — Phase III (`v2.0.0`): Symmetric SMP Work-Stealing, `SleepMutex`/`WaitQueue`, PCIe MSI-X, `drv-nvme`, APFS Space Manager, 4KiB UBC, POSIX FS + `fork()` CoW, Production TCP (Window/OOO/RTO) & `/sbin/rxsshd`
- `docs/M15_PLAN.md`..`docs/M20_PLAN.md` — Phase IV (`v3.0.0` GA): Preemptive `fork` + `execve` + `wait4`, `ApfsStreamingVolume`, `drv-nvme` 64KiB SG-DMA, `bus-xhci` USB 3.0 HID, `drv-intel-e1000e` DHCPv4/ICMP/AIMD, 63-symbol `libSystem.B.dylib`, VT100 GOP, `/bin/rxsh` + `/bin/corebox` + `/bin/rxvi`, and `rxnu-crypto` `RXSSH-3.0`
- **Phase V (`v5.0.0` GA, Stages M21–M26 — Official Unmodified `macOS 15.2` Bring-Up)**:
  - **Stage M21 (`v3.1.0`)**: BSP+AP x87/SSE4.2 512-byte `FXSAVE64`/`FXRSTOR64` preemptive & signal context, XNU `SIDT` CPU numbering, 19-offset `Commpage` v14, and `1 GiB` physical RAM
  - **Stage M22 (`v3.2.0`)**: VMA interval splitting (`MAP_FIXED` / `mprotect` / `munmap`), demand-paged file `mmap` + cross-process `SharedFilePageCache`, `MountTable` + 16-hop `S_IFLNK` symlink resolution, 144-byte `stat64`, and 512 MiB streaming APFS `macOSBaseHD` (`0` upfront file-data frames)
  - **Stage M23 (`v3.3.0`)**: Native XNU dual-image demand-paged `execve` (`MH_EXECUTE` + `/usr/lib/dyld` `dyld-1241.17` -> `_dyld_start`, `8 MiB` lazy stack, 8-key `apple[]`) and `#520`/`#521` `abort_with_payload` diagnostics
  - **Stage M24 (`v3.4.0`)**: Official XNU `MACH_PORT_MAKE` (`osfmk/ipc/ipc_entry.h`), `_kernelrpc` Mach VM/Port traps (`#10..#50`), 5 core Mach MIG subsystems (`host`, `clock`, `mach_port`, `task` incl. `TASK_AUDIT_TOKEN`, `thread`, `mach_vm`), `ip_context` + `mach_msg_mac_trailer_t`, `#366 bsdthread_register`, and single-user `XPC_NULL_BOOTSTRAP` initialization through `libSystem` / `libobjc` / `CoreFoundation` / `libxpc`
  - **Stage M25 (`v3.5.0`)**: 16-byte Darwin `struct sigaction` `oact` ABI, 648-byte `struct kinfo_proc` `sysctl` + `KERN_PROCARGS2` + `#336 proc_info`, `#!` shebang activation, and unmodified Apple `/bin/ps -ax` & `/bin/bash` (`3.2.57(1)-release`) pipelines & `$(...)` command substitution
  - **Stage M26 (`v5.0.0` GA)**: Live `rxnu-net` `<->` `drv-intel-e1000e` BSD socket bridge (ARP reply, gateway routing, multi-MSS TCP segmentation, full-duplex `socketpair`, POSIX lowest-FD `fdalloc`, LP64 32-bit `timeval.tv_usec`, implicit `KEVENT_FLAG_WORKQ` `kqueue`), verifying unmodified Apple `/usr/bin/curl` over live `e1000e` HTTP/1.1 & `LibreSSL` X.509 CA/SAN verified HTTPS

## Quick Start

### 1. Full Stage M1..M30 `v5.0.0` GA Automated Verification Suite (with `macOS 15.2` Base System)

Runs all **52 host unit tests** across **13 testable crates**, builds all pure-Rust Darwin userland binaries, packs/mounts the 512 MiB streaming APFS `macOS 15.2` rootfs (`MACOS15_ROOTFS_DIR` or `MACOS15_DISK_IMG`), launches an ephemeral ECDSA P-256 Root CA + local UDP DNS/HTTP/HTTPS endpoint, and verifies all **26 hardware & userland test phases** inside Dual-Core `1 GiB` QEMU Q35 + Intel VT-d IOMMU:

```bash
./scripts/run_qemu_m26.sh
```

### 2. Self-Contained Stage M1..M20 Pure-Rust Userland Suite (No External macOS Rootfs Required)

```bash
./scripts/run_qemu_m20.sh
```

### 3. Interactive Serial Shell (`/bin/rxsh` or Official Apple `macOS 15.2` `/bin/bash`)

```bash
# Default pure-Rust /bin/rxsh interactive shell:
./scripts/run_qemu_shell.sh

# Official Apple macOS 15.2 /bin/bash interactive shell (with /bin/ps & /usr/bin/curl over live e1000e):
./scripts/run_qemu_shell.sh --macos-bash
```

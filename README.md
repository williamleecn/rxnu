# RXNU (`x86_64` — v1.0.0)

Pure-Rust modern Framekernel reimplementation of macOS XNU (`Mach` + `BSD` + `rio-kit` + `rxnu-storage` + `rxnu-apfs` + `rxnu-net`), binary-compatible with macOS `x86_64` user-space `Mach-O` (`0xFEEDFACF`), `/usr/lib/dyld`, `LC_LOAD_DYLIB` + `LC_DYLD_EXPORTS_TRIE` + `LC_DYLD_CHAINED_FIXUPS`, `/usr/lib/libSystem.B.dylib`, `Commpage` v14 (`0x0000_7FFF_FFE0_0000`), `dyld_shared_cache` (`#294`/`#536`), `kqueue`/`kevent64`/`kevent_qos` (`EVFILT_READ`/`EVFILT_WRITE`/`EVFILT_MACHPORT`/`EVFILT_PROC`/`EVFILT_USER`), Mach Vouchers (`#70`/`#72`), Mach Bootstrap (`3409`/`404`/`405`), POSIX signals (`sigaction`/`kill`/`sigreturn`), `pipe`/`dup2`/`pty`, `bsdthread`/`ulock`, BSD Sockets (`AF_INET` TCP/UDP), Intel VT-d IOMMU DMA isolation, and `IOKit.framework` (`MIG 2800` & Mach Trap `#100`) — isolating 100% of hardware `unsafe` code inside `tcb/rxnu-hal` while enforcing `#![forbid(unsafe_code)]` across every upper kernel, driver, and build-tool crate.

## Architecture & Milestone Docs (Stages M1–M10 Complete — `v1.0.0`)

- `docs/ARCHITECTURE_AND_ROADMAP.md` & `docs/RXNU_BLUEPRINT_AND_M1_PLAN.md` — Master end-to-end architecture & M1–M10 blueprint
- `docs/M1_PLAN.md` — Stage M1 dual-entry UEFI/OpenCore boot contract & minimal TCB (`rxnu-hal`)
- `docs/M2_PLAN.md` — Stage M2 Mach IPC, `OSSerialize`, `.rkext` ELF64 dynamic linker & `rio-kit` PCIe bus
- `docs/M3_PLAN.md` — Stage M3 MIG `2800` wire server, Mach VM OOL zero-copy, `IOConnectMapMemory64`, async `wake_port` & Ring 3 `SYSCALL`/`SYSRETQ`
- `docs/M4_PLAN.md` — Stage M4 `rxnu-bsd` VFS, 64-bit `Commpage` v14, `Mach-O` + `/usr/lib/dyld` `execve`, and `#294`/`#536` `dyld_shared_cache`
- `docs/M5_PLAN.md` — Stage M5 `rxnu-apfs`, UEFI GOP `AppleGOPFramebuffer`, `kqueue`/`kevent_qos`, Voucher/Bootstrap & PID 1 `launchd` (`v0.5.0`)
- `docs/M6_PLAN.md` — Stage M6 per-process isolated `CR3` `UserPmap`, ACPI `MADT` SMP multi-core wakeup, PCIe MSI & LAPIC preemptive scheduler (`v0.6.0`)
- `docs/M7_PLAN.md` — Stage M7 `q35_ahci.rkext` SATA H2D FIS / PRDT DMA, CRC32 UEFI GPT & multi-level Copy-on-Write APFS persistence (`v0.7.0`)
- `docs/M8_PLAN.md` — Stage M8 Mach VM `#PF` demand paging & hardware CoW, POSIX signals, `pipe`/`dup2`/PTY & `bsdthread`/`ulock` (`v0.8.0`)
- `docs/M9_PLAN.md` — Stage M9 `LC_DYLD_EXPORTS_TRIE` + `LC_DYLD_CHAINED_FIXUPS` dynamic linker, `rustc`-built `libSystem.B.dylib` & `/bin/rxsh` shell pipeline (`v0.9.0`)
- `docs/M10_PLAN.md` — Stage M10 ACPI `DMAR` Intel VT-d IOMMU, PCIe `drv-virtio-net`, TCP/IP BSD Sockets (`kqueue` R/W) & VirtIO HID `/dev/hid0` (`v1.0.0`)

## Quick Start (Full Stage M1..M10 `v1.0.0` Hardware Verification Suite)

Run all 27 host unit tests across 12 testable crates, build Darwin `Mach-O` userland (`libSystem.B.dylib`, `/bin/uname`, `/bin/rxsh`, `/bin/net_hid_diag`) via `tools/elf2macho`, build `rxnu-boot-uefi.efi`, `q35_ahci.rkext`, and `rxnu-kernel` `v1.0.0`, and boot inside Dual-Core QEMU Q35 + OVMF + Intel VT-d IOMMU + VirtIO-Net + VirtIO-Keyboard + Dual SATA APFS Disks:

```bash
./scripts/run_qemu_m10.sh
```

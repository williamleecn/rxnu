# RXNU (`x86_64` — v0.5.0)

Pure-Rust modern Framekernel reimplementation of macOS XNU (`Mach` + `BSD` + `rio-kit` + `rxnu-apfs`), binary-compatible with macOS `x86_64` user-space `Mach-O` (`0xFEEDFACF`), `/usr/lib/dyld`, `Commpage` v14 (`0x0000_7FFF_FFE0_0000`), `dyld_shared_cache` (`#294`/`#536`), `kqueue`/`kevent64`/`kevent_qos` (`#362`/`#369`/`#374`), Mach Vouchers (`#70`/`#72`), Mach Bootstrap (`3409`/`404`/`405`), `posix_spawn` (`#244`), and `IOKit.framework` (`IOConnectCall*` & `IOConnectMapMemory64` over MIG `2800` & Mach Trap `#100`) while eliminating legacy C/C++ kernel/driver baggage.

## Architecture & Milestone Docs (Stages M1–M5 Complete)

- `docs/ARCHITECTURE_AND_ROADMAP.md` — Master end-to-end architecture & M1–M5 roadmap
- `docs/M1_PLAN.md` — Stage M1 dual-entry EFI boot contract & minimal TCB (`rxnu-hal`) specification
- `docs/M2_PLAN.md` — Stage M2 Mach IPC, `OSSerialize`, `.rkext` ELF64 dynamic linker & `rio-kit` PCIe driver specification
- `docs/M3_PLAN.md` — Stage M3 MIG `2800` binary wire server, Mach VM OOL zero-copy & `IOConnectMapMemory64`, async `wake_port` notifications, and Ring 3 `SYSCALL`/`SYSRETQ` dispatch
- `docs/M4_PLAN.md` — Stage M4 `rxnu-bsd` VFS, 64-bit `Commpage` v14, `Mach-O` + `/usr/lib/dyld` dual-stage `execve`, BSD `#294`/`#536` `dyld_shared_cache` slide & rebase, and CPL=3 user-space process execution
- `docs/M5_PLAN.md` — Stage M5 pure-Rust `rxnu-apfs` Fletcher-64 volume driver, UEFI GOP `AppleGOPFramebuffer` (`IOFramebuffer`) display driver, `kqueue`/`kevent_qos`, Mach Voucher/Bootstrap, and multi-process CPL=3 **PID 1 `/sbin/launchd` → `posix_spawn` PID 2 `/sbin/gfx_compositor`** closed loop

## Quick Start (Stage M1..M5 Full Capstone Suite)

Run all 17 host unit tests across 10 testable crates, build `rxnu-boot-uefi.efi`, build the standalone `q35_ahci.rkext` relocatable ELF64 driver module (`#![forbid(unsafe_code)]`), build `rxnu-kernel` v0.5.0 (`#![forbid(unsafe_code)]`), and boot inside QEMU Q35 + OVMF + UEFI GOP (mounting APFS `"Macintosh HD"` and executing CPL=3 PID 1 `/sbin/launchd` → `posix_spawn` PID 2 `/sbin/gfx_compositor` blitting live GOP VRAM):

```bash
./scripts/run_qemu_m5.sh
```

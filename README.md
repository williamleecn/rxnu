# RXNU (`x86_64` — v3.0.0 GA)

Pure-Rust modern **Framekernel** reimplementation of macOS XNU (`Mach` + `BSD` + `rio-kit` + `rxnu-storage` + `rxnu-apfs` + `rxnu-net` + `rxnu-crypto`), binary-compatible with macOS `x86_64` user-space `Mach-O` (`0xFEEDFACF`), `/usr/lib/dyld`, `LC_LOAD_DYLIB` + `LC_DYLD_EXPORTS_TRIE` + `LC_DYLD_CHAINED_FIXUPS`, `/usr/lib/libSystem.B.dylib` (**63 exported Darwin symbols** including thread-safe `_malloc`/`_calloc`/`_realloc`/`_free` heap, `termios`, job control & `_getentropy`), `Commpage` v14 (`0x0000_7FFF_FFE0_0000`), `dyld_shared_cache` (`#294`/`#536`), `kqueue`/`kevent64`/`kevent_qos`, `poll`/`fcntl` (`O_NONBLOCK`), Mach Vouchers (`#70`/`#72`), Mach Bootstrap (`3409`/`404`/`405`), POSIX signals (`sigaction`/`kill`/`sigreturn`), asynchronous preemptive `fork()` + in-place `execve()` + `wait4()`, POSIX filesystem & `mmap`/`munmap`/`mprotect`/`ftruncate`/`pread`/`pwrite`, `pipe`/`dup2`/PTY (`ICANON`/Raw + `SIGINT`), `bsdthread`/`ulock`, production TCP/IP BSD Sockets (RFC 2131 DHCPv4, RFC 792 ICMP `ping`, RFC 5681 Slow-Start/AIMD congestion control, Sliding Window, Out-of-Order Reassembly, Jacobson/Karels Adaptive RTO, RFC 1035 DNS), PCIe NVMe 1.4 64KiB `PRP2`/`PRP List` Scatter-Gather DMA (`drv-nvme`), USB 3.0 `xHCI` HID (`bus-xhci`), Intel `82574L` Gigabit Ethernet (`drv-intel-e1000e`), 8×16 pixel font VT100 GOP terminal (`drv-gop-fb`), Intel VT-d IOMMU DMA isolation, and `IOKit.framework` (`MIG 2800` & Mach Trap `#100`) — isolating **100% of hardware `unsafe` code inside `tcb/rxnu-hal`** while enforcing `#![forbid(unsafe_code)]` across every upper kernel, driver, crypto, and build-tool crate.

## Architecture & Milestone Docs (Stages M1–M20 Complete — `v3.0.0` GA)

- `docs/ARCHITECTURE_AND_ROADMAP.md` & `docs/RXNU_BLUEPRINT_AND_M1_PLAN.md` — Master end-to-end architecture & M1–M20 blueprint (`v3.0.0` GA)
- `docs/M1_PLAN.md`..`docs/M5_PLAN.md` — Phase I (`v0.5.0`): Dual-entry UEFI/OpenCore TCB (`rxnu-hal`), Mach IPC, `OSSerialize`, `.rkext` loader, MIG `2800`, BSD/VFS, `Commpage`, `dyld`, `rxnu-apfs`, GOP & PID 1 `launchd`
- `docs/M6_PLAN.md`..`docs/M10_PLAN.md` — Phase II (`v1.0.0`): Isolated `CR3` `UserPmap`, ACPI MADT SMP, LAPIC preemption, SATA DMA/GPT/CoW APFS, `#PF` CoW/Demand, Signals/PTY/Threads, `LC_DYLD_EXPORTS_TRIE`/`CHAINED_FIXUPS`, Intel VT-d IOMMU, `drv-virtio-net` & TCP/IP Sockets
- `docs/M11_PLAN.md`..`docs/M14_PLAN.md` — Phase III (`v2.0.0`): Symmetric SMP Work-Stealing, `SleepMutex`/`WaitQueue`, PCIe MSI-X, `drv-nvme`, APFS Space Manager, 4KiB UBC, POSIX FS + `fork()` CoW, Production TCP (Window/OOO/RTO) & `/sbin/rxsshd`
- `docs/M15_PLAN.md` — Stage M15 (`v2.1.0`): Asynchronous preemptive `fork` + in-place `execve` + `BlockedWait4`, timer-wheel `nanosleep`, dynamic 16 MiB+ multi-arena kernel heap & zero-full-copy `ApfsStreamingVolume`
- `docs/M16_PLAN.md` — Stage M16 (`v2.2.0`): `drv-nvme` 64KiB `PRP2`/`PRP List` scatter-gather DMA, `#![forbid(unsafe_code)]` USB 3.0 `bus-xhci` HID keyboard enumeration, CMOS RTC UTC wall-clock & ACPI FADT PM timer/S5
- `docs/M17_PLAN.md` — Stage M17 (`v2.3.0`): `#![forbid(unsafe_code)]` Intel `82574L` `drv-intel-e1000e` (`8086:10d3`), live RFC 2131 DHCPv4 lease, hardware ICMP `ping` & RFC 5681 TCP congestion control (`cwnd` Slow-Start + AIMD)
- `docs/M18_PLAN.md` — Stage M18 (`v2.4.0`): 62-symbol `libSystem.B.dylib` (`_malloc`/`_calloc`/`_realloc`/`_free` `_mmap` arena allocator), full `termios` (`ICANON`/Raw + `Ctrl-C` foreground `pgid` `SIGINT`) & 8×16 bitmap font VT100 GOP terminal
- `docs/M19_PLAN.md` — Stage M19 (`v2.5.0`): General-purpose `/bin/rxsh` (multi-stage `$PATH` pipelines, `<`/`>`/`>>` redirections, scripts, `&` + `wait`), 17-applet `/bin/corebox` (including IEEE USTAR `tar`, `ps`, `top`, `df`, `free`, `grep`, `find`) & modal editor `/bin/rxvi`
- `docs/M20_PLAN.md` — Stage M20 (`v3.0.0` GA): `#![forbid(unsafe_code)]` `rxnu-crypto` (**RFC 7748 X25519**, **RFC 8032 Ed25519**, **RFC 8439 ChaCha20-Poly1305 AEAD**, **FIPS 180-4 SHA-256/SHA-512**, **HKDF-SHA256**), `RXSSH-3.0` `/sbin/rxsshd` & `/bin/netbox` (`ifconfig`, live `e1000e` `ping`, `rxcurl` HTTP/1.1, `dig`)

## Quick Start (Full Stage M1..M20 `v3.0.0` GA Hardware Verification Suite)

Run all **44 host unit tests** across **13 testable crates**, build all **8 Darwin `Mach-O` userland binaries** (`libSystem.B.dylib`, `/bin/uname`, `/bin/rxsh`, `/bin/corebox`, `/bin/rxvi`, `/bin/netbox`, `/bin/net_hid_diag`, `/sbin/rxsshd`) via `tools/elf2macho`, build `rxnu-boot-uefi.efi`, `q35_ahci.rkext`, and `rxnu-kernel` `v3.0.0` GA, and boot inside Dual-Core QEMU Q35 + OVMF + Intel VT-d IOMMU + PCIe NVMe + USB 3.0 xHCI + Intel `e1000e` GbE + VirtIO-Net + VirtIO-Keyboard + Dual SATA APFS Disks:

```bash
./scripts/run_qemu_m20.sh
```

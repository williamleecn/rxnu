# RXNU Stage M21 (`v3.1.0`) Engineering Plan — CPU FPU/SSE/SIMD Context, Full XNU Commpage v14 & 1 GiB Physical RAM

## 1. Objectives
Stage M21 opens **Phase V (Native macOS 15.2 `Build 24C101` Base System Enablement)** by completing the hardware CPU & architectural ABI prerequisites required before a single instruction of Apple's `/usr/lib/dyld` or `libsystem_platform.dylib` can execute in Ring 3:

1. **Hardware x87 FPU + SSE/SSE2/SSSE3/SSE4.1/SSE4.2 Enablement (`tcb/rxnu-hal`)**:
   - Configure `CR0` (`MP=1, NE=1, EM=0, TS=0`) and `CR4` (`OSFXSR=1, OSXMMEXCPT=1`) identically on BSP and all SMP Application Processors (`AP`s), initialize `fninit` + `MXCSR = 0x1F80`, and install IDT exception gates for `#NM` (Vector 7), `#MF` (Vector 16), and `#XM` (Vector 19).
   - Encode the logical CPU index in the low 12 bits of `IDT.limit` (`0x1000 | cpu_id` over a 257-entry IDT) to honor XNU's Ring 3 `SIDT` `_os_cpu_number()` ABI relied upon by `libsystem_malloc.dylib` (`_rack_get_thread_index`).
2. **16-Byte-Aligned 512-Byte `FXSAVE64` / `FXRSTOR64` Context Switching (`rxnu-hal` + `rxnu-bsd`)**:
   - Extend `SavedRing3Context` and `UContextWire` (`SYS_sigreturn #184`) with a 16-byte-aligned 512-byte `FxsaveArea` (`FCW=0x037F`, `MXCSR=0x1F80`, sanitized `MXCSR` mask on `sigreturn`).
   - Save and restore `ST0..ST7`, `XMM0..XMM15`, and `MXCSR` across `LAPIC` timer preemptions, blocking/yielding syscalls (`wait4`, `nanosleep`, `ulock_wait`, `fork`), and POSIX signal delivery/return.
3. **Authoritative 64-Bit XNU `Commpage` v14 (`0x0000_7FFF_FFE0_0000`) & `1 GiB` RAM**:
   - Align all 19+ `Commpage` offsets audited from macOS 15.2 (`dyld`, `libsystem_platform`, `libsystem_kernel`, `libsystem_pthread`, `libsystem_malloc`, `libdispatch`, `liboah`, `CoreFoundation`), fixing `COMM_PAGE_NCPUS` (`+0x024` vs `+0x020..+0x023`), populating live CPUID capability bits (`kHasMMX..kHasSSE4_2`, `kIsTranslated=0`), `COMM_PAGE_CPUFAMILY` (`CPUFAMILY_INTEL_NEHALEM = 0x6B5A_4CD2`), `COMM_PAGE_BOOTTIME_USEC` (`+0x0C8`), and `COMM_PAGE_CPU_TO_CLUSTER` (`+0x108`).
   - Expand `FrameAllocInner` region capacity to `256` and upgrade QEMU Q35 memory to `1024 MiB` (`-m 1024M -cpu qemu64,+ssse3,+sse4.1,+sse4.2,+rdtscp`).

## 2. Verification Gates
- Host `cargo test` green across all workspace crates with zero warnings and 100% `#![forbid(unsafe_code)]` outside `rxnu-hal` / bootloaders.
- Dual-Core QEMU Q35 full verification (`Phases 1..21`), verifying `1 GiB` usable RAM, all 19 `Commpage` v14 offsets, BSP/AP `SIDT` CPU numbering, and concurrent preemptive SSE2/SSE4.2 + `SIGUSR1` `FXSAVE64`/`FXRSTOR64` isolation (`exit code 33`).

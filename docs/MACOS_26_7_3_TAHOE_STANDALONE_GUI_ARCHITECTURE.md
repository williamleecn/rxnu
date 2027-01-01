# RXNU macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Standalone Aqua Desktop Architecture (Phase LXXIV `M366 → M370`, `v73.0.0` GA)

RXNU executes unmodified official Apple **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) on 4-core QEMU Q35 (`4608M` RAM) under a pure-Rust **Framekernel** boundary.

## 1. Phase LXXIV (`M366 → M370`, `v73.0.0` GA) Baseline

| Dimension | Baseline |
| :-- | :-- |
| **Release** | Phase LXXIV (`M366 → M370`, `v73.0.0` GA — 73rd Major Release) |
| **`0-ctl` Kernel** | `9,033,976` B (`SHA-256 94de61c026bbf0c3a4912ba3feb4533c05ee8b1d90478e3c6705d4f3756dad23`) |
| **Aqua Pipeline** | **`56`-Stage** (`--stages 56`): Stage 54 `KIM_Extension`, Stage 55 `VIM_Extension`, Stage 56 `Terminal.app` |
| **Darwin 25 CLIs** | **`138/138`** (`#133..#138`): `fd_dup_cloexec_p74`, `sysctl_kern_p74`, `zgrep_bzfgrep_compressed_p74`, `sha_digest_suite_p74`, `webdav_ax_dlopen_p74`, `phase74_v73_lt400_tahoe_138cli_audit` |
| **Modularity** | `<= 399` lines (`< 400` lines) per `.rs` / `scripts/**/*.py` (`2,177/2,177` host tests) |

## 2. 5-Tier Strict Lock Hierarchy (`L1..L5`) & SMP Scalability

To eliminate lock-order inversions and multi-core cache-line contention on 4–8 core QEMU Q35 hosts, RXNU enforces a strict acyclic **5-tier lock hierarchy (`L1` acquired before `L2`..`L5`, never in reverse)**:

| Tier | Lock Domain | Key Mechanisms & Invariants |
| :-- | :-- | :-- |
| **L1** | **Process & Subsystem Coordination** | `shared_region` -> `TaskVmSpace` flattened lock order; `KqProbeSnapshot` single-lock snapshot with `KnoteTable` incremental ready sets; `launch_constraints_v31` & `trustcache_execpol` read-mostly guards |
| **L2** | **Address Space & File Page Cache** | `TaskVmSpace` per-process lock; **64-shard `IrqRwLock` `GLOBAL_FILE_PAGE_CACHE`** with single-shard `#PF` and `mmap` read lookups (zero global cache bounce) |
| **L3** | **Scheduler & Synchronization** | `GLOBAL_PREEMPT_SCHED` with `O(log N)` `tid_to_idx: BTreeMap<u64, usize>` lookup (fallback-guarded), bounded non-AP-preempt wait slices (`200 us`), `per-PID` CPU accounting (`user_ns`/`sys_ns`/`nvcsw`/`nivcsw`), and `EVFILT_WORKLOOP` / `ulock` / `psynch` turnstile handoffs |
| **L4** | **Kernel PMAP & TLB Shootdown** | `KERNEL_PMAP_LOCK` dropped **before** issuing cross-core TLB shootdowns; **fair FIFO ticket `TLB_SHOOTDOWN_SEND_LOCK`** preventing sender starvation across cores; MMIO poll-loop shootdown servicing inside `VirtIO-GPU`, `AHCI`, `VirtIO-Net`, and `NVMe` drivers |
| **L5** | **Slab, Frame Allocator & Hardware** | **Per-CPU 12-class SLUB (`<= 32 KiB`)** and **32-frame 4 KiB page magazines** with **lock-free page zeroing**; `IA32_PAT` Write-Combining (`WC`) framebuffer mapping and `CR4.SMEP` hardware execution isolation |

Additional memory and scheduling guarantees:
- **Zero-Copy Shared Cache & Signatures**: `Arc`-shared `MachOCodeSignature` avoids duplicating parsed Mach-O code directories across forked or re-exec'd tasks.
- **Dirty-Rect Scanout & Framebuffer**: `AppleGOPFramebuffer@0` (`1280x800x32bpp`) uses `IA32_PAT` Write-Combining paired with dirty-rectangle `VirtIO-GPU` flushes for low-overhead Aqua compositing.

## 3. Storage, Security & Darwin 25 (`xnu-12377.121.6`) ABI Parity

| Area | Implemented Capabilities |
| :-- | :-- |
| **APFS & Block Storage** | Lock-free Data-volume APFS `decmpfs` decompression (`Zlib`, `LZVN`, `LZFSE` Types `1..12`), `AES-128/256-XTS` volume decryption primitives, native Apple UDIF `.dmg` (`koly` + `mish`) virtual block reader, and dynamic **HFS+ `EROFS`** read-only enforcement |
| **Code Signing & Sandbox** | Hardened `AMFI` trustcache verification, `Arc`-shared `MachOCodeSignature`, live `launch_constraints_v31` enforcement, and `trustcache_execpol` execution policy checks |
| **Networking & Telemetry** | `BBRv3` congestion control, `FQ-CoDel` packet scheduling, full Darwin 25 `SocketOptsExt` with strict `ENOPROTOOPT` for unsupported socket options, and live `PROC_PID_RUSAGE` (`getrusage` + `wait4` rusage backed by per-PID accounting) |
| **Mach IPC & Synchronization** | Direct native **`mach_msg2_trap (-47)`** scalar decode (`MACH64_MSG_VECTOR` fallback to `#31`/`#32`) with header `msgh_voucher_port` propagation, atomic `SYS_PSYNCH_RW_DOWNGRADE`, and `MIG` subsystems **`408` / `3405` / `3421`** |
| **CommPage v14** | Live kernel-maintained CommPage fields at **`+0x02C`**, **`+0x048`**, and **`+0x088`** synchronized across active CPUs |

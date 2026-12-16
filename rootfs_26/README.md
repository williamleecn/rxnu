# RXNU macOS 26.7.3 (`25G342` / Darwin 25) APFS + `RXNUOVL1` RootFS & Agent-Linux Handoff

## 1. Image Summary (`target/BaseSystem_26.7.3_rxnu.img`)

- **Base OS**: Official Apple `macOS 26.7.3` (`25G342` / Darwin 25, native `x86_64`) from `BaseSystem_26.7.3_25G342.dmg` + lightweight desktop/debug extensions
- **Image Size**: `2.04 GiB` (`2,191,929,344` bytes, well within RXNU's `4 GiB` SATA window)
- **SHA-256**: `acedf28b33a742aa1838bfd58ecffe4b22ff711436bcd5d562e825bc1267a9c6`
- **GPT Layout** (verified by both macOS `fsck_apfs` and RXNU `rxnu-storage` + `rxnu-apfs`):
  - **Partition 1 (`Apple_APFS`, `7C3457EF-0000-11AA-AA11-00306543ECAC`)**: `LBA 34..3686433` (`1800.0 MiB`, `460,800` 4 KiB blocks, `incompat = 0x2`, `Sealed: No`, `FileVault: No`)
    - `vol[0]` `oid=1026`, `role=0x0001 (APFS_VOL_ROLE_SYSTEM)`, `name="macOS Base System"` (`51,316` files)
    - `vol[1]` `oid=7895`, `role=0x0010 (APFS_VOL_ROLE_PREBOOT)`, `name="Preboot"`
  - **Partition 2 (`RXNU_OVERLAY`, `52584E55-4F56-4C59-8000-000000000001`, magic `RXNUOVL1`)**: `LBA 3686440..3752885` (`32.44 MiB`, `4,115` entries packed from `rootfs_26/`)

### Compression & Shared Cache Ground Truth (Zero LZFSE, Pure Slide v2!)
- **Full-volume `com.apple.decmpfs` audit (`51,316` files)**:
  - **0 LZFSE files** (`type 11/12` = `0`), **0 zlib files** (`type 3/4` = `0`)
  - `20,282` uncompressed files (including **all** newly added tools/apps/frameworks!)
  - `30,901` **`decmpfs` Type 8** (64 KiB random-access chunked LZVN in `com.apple.ResourceFork` — including `/sbin/launchd`, `/usr/lib/dyld`, `/bin/bash`, `WindowServer`, `dyld_shared_cache_x86_64`, and `.01`)
  - `133` **`decmpfs` Type 9** (inline `0xCC` marker followed by raw uncompressed bytes)
- **Split `dyld_shared_cache` (`719` frameworks, `947.3 MiB` logical, `~384 MiB` on disk)**:
  - `/System/Library/dyld/dyld_shared_cache_x86_64` (`725.7 MiB`, 4 mappings: `0x7ff8_0000_0000..0x7ff8_88c3_8000`, `Slide v2` 4 KiB pages, slide metadata `30.5 KiB`)
  - `/System/Library/dyld/dyld_shared_cache_x86_64.01` (`221.6 MiB`, 4 mappings: `0x7ff9_0000_0000..0x7ff9_84ef_4000`, `Slide v2` 4 KiB pages, slide metadata `10.3 KiB`)
  - Total slide metadata across all 8 mappings is only **`40.8 KiB`**; VA span is `6.08 GiB` (fits inside existing `SHARED_REGION_SIZE_X86_64`).
  - Loose system dylibs (`/usr/lib/libSystem.B.dylib`, `libobjc.A.dylib`, `CoreFoundation`) do **not** exist on disk — `#294` + `#536` shared region is mandatory.

---

## 2. Fast Linux Workflow (Zero `hdiutil`, Zero `mount`, Zero `sudo`)

`scripts/build_rxnu_rootfs_img.py` now natively supports **both** `Apple_HFS` (15.2 `rootfs/`) and `Apple_APFS` (26.7.3 `rootfs_26/`) GPT images on Linux and macOS:

```bash
# Fast (< 0.2s) in-place update of Partition 2 (RXNUOVL1) after editing rootfs_26/:
python3 scripts/build_rxnu_rootfs_img.py \
  --update-in-place target/BaseSystem_26.7.3_rxnu.img \
  --rootfs-dir rootfs_26

# Verify Protective MBR, Primary/Backup GPT CRCs, APFS NXSB superblock & RXNUOVL1 hash:
python3 scripts/build_rxnu_rootfs_img.py \
  --verify-only target/BaseSystem_26.7.3_rxnu.img
```

> Keep `rootfs/` untouched for the macOS 15.2 regression baseline; make all macOS 26.7.3 plist/overlay iterations in `rootfs_26/`.

---

## 3. Included Apps, Shells & Debugging/Profiling Suite (55/55 Binaries Verified: 0 Missing Hard Dylibs)

- **Built-in 26.7.3 RecoveryOS Core**:
  - `WindowServer` (retains `CompositorSW` + `useGPUWrangler`), `loginwindowLite.app`, `Recovery Springboard.app`, `Language Chooser.app`, `Disk Utility.app`, `Terminal.app`, `Web Browser.app` (WebKit), `Startup Disk.app`, `Startup Security Utility.app`, `RepairAssistant.app`, `bash`, `sshd`, `vim`, `curl`, `diskutil`, `sample`, `spindump`, `pmset`, `sysctl`, `launchctl`, `log`, `lsof`, `pfctl`, `netstat`, `scutil`.
- **Added Desktop & Shell Extensions (all thinned to `x86_64`)**:
  - `/bin/zsh` (`5.9`) + `/usr/share/zsh`
  - `/System/Applications/TextEdit.app`
  - `/System/Applications/Utilities/Activity Monitor.app` (+ `com.apple.activitymonitor.helper.xpc`)
- **Added Native & Third-Party Debugging/Profiling Tools (all `x86_64`, 0 missing hard deps)**:
  - **CPU & Sampling**: `samply` (`v0.13.1`, `/usr/local/bin/samply`)
  - **Process Memory**: `vmmap`, `heap`, `leaks`, `malloc_history` (backed by real Xcode `MallocStackLoggingDT.framework` via `LC_REEXPORT_DYLIB`), `/usr/lib/libgmalloc.dylib`, `/usr/local/lib/clang/libclang_rt.{asan,tsan,ubsan}_osx_dynamic.dylib`
  - **System Memory & Power**: `vm_stat`, `memory_pressure`, `zprint`, `powermetrics`, `top` (backed by clean `libpanel.5.4.dylib` linked against `/usr/lib/libncurses.5.4.dylib`)
  - **Scheduling & I/O**: `taskpolicy`, `lsmp`, `sc_usage`, `fs_usage` (backed by real Xcode `ktraceDT.framework` + `kperfdataDT.framework`), `iostat`, `purge`, `hyperfine` (`v2.0.0`, `/usr/local/bin/hyperfine`)
  - **Networking**: `nettop`, `tcpdump`, `dnctl`
  - **Binary & Live Debugging**: `atos` (backed by real Xcode `CoreSymbolicationDT` / `SymbolicationDT` / `DebugSymbolsDT`), `symbols`, `otool` (`otool-classic`), `nm` (`nm-classic`), `dyld_info` (`libLTO.dylib`), `lldb` (`lldb-2100.0.17.203` + `LLDB.framework` + `debugserver` + `Python3.framework` + `lib_CompilerSwift*`), `gcore`
- **Verified Helper/Re-export Libraries** (all `dlopen()`-verified on macOS 26.7.3 `dyld`):
  - Real implementations/re-exports: `/usr/lib/libpanel.5.4.dylib`, `MallocStackLogging.framework` → `MallocStackLoggingDT`, `ktrace.framework` → `ktraceDT`, `kperfdata.framework` → `kperfdataDT`
  - Minimal compatibility stubs (0–3 unused/optional symbols): `/usr/lib/libpcre.0.dylib`, `/usr/lib/libform.5.4.dylib`, `/usr/lib/libsysdiagnose.dylib`, `Suggestions.framework`, `SafeEjectGPU.framework`, `RecapPerformanceTesting.framework`, `kperf.framework`
- **Intentionally Omitted (Not Applicable / Host-Cache-Only)**:
  - Apple Silicon-only (`macmon`, `asitop`), full Xcode/Metal IDE (`Xcode Instruments`, `xctrace`, `Metal Debugger`, `Metal Performance HUD`), and tools whose private frameworks exist only in the host's non-relocatable `x86_64h` shared cache (`footprint`/`perfdata`, `networkQuality`/`NetworkQuality`, `sysdiagnose` CLI, `dtrace`/`libdtrace`).

---

## 4. Kernel Implementation Checklist for `Agent-Linux`

1. **[DONE] `rxnu-apfs` + `RamFs` Lazy APFS RootFS & `RXNUOVL1` Boot Integration**:
   - Implemented pure-Rust `com.apple.decmpfs` transparent decompression in `kernel/rxnu-apfs/src/decmpfs.rs` (Types `1`/`3`/`4`/`7`/`8`/`9`, including fixed `0xC7`/`0xCF` `lrg_d` LZVN opcodes, `64 KiB` chunked lazy decompression + true-LRU full-file/chunk/table caches, `4 GiB` uncompressed size cap for `dyld_shared_cache`, cached extents + batched `64 KiB` DMA block reads).
   - Added lazy zero-preload `RamFs::mount_native_apfs_root` (`kernel/rxnu-bsd/src/vfs/apfs_root_mount.rs`) integrated across path/symlink resolution, `stat`, `readdir`, `fsgetpath`, `xattr`, `statfs`, `attrlist`, `RXNUOVL1` directory pruning, and `CS_PLATFORM_BINARY` code signature verification.
   - Unified `kernel/rxnu-kernel/src/production_boot.rs` so `Apple_APFS` (`APFS_VOL_ROLE_SYSTEM`) runs the exact same `RXNUOVL1` Partition 2 overlay, Data firmlink, `/dev/disk*`, and RW Data volume bootstrap as HFS+.
   - **Verified live in QEMU**: `BaseSystem_26.7.3_rxnu.img` lazily mounts APFS root (`44,443` files, `13,621` folders) + `RXNUOVL1` (`20` eager, `3,952` lazy, `227` LaunchDaemons pruned), transparently decompresses & AMFI-verifies `/sbin/launchd` + `/usr/lib/dyld`, enters Ring 3, and stops right at `dyld cache '(null)' not loaded: syscall to map cache into shared region failed`. `BaseSystem_15.2_rxnu.img` (HFS+) regression-verified all the way to `bash-3.2#`.
2. **[DONE] Zero-Copy Lazy `SharedRegionSlidePageSource` (`#294` & `#536`)**:
   - Replaced eager `get_regular_file_bytes()` + `seg_buf` + `map_fixed_range()` in `kernel/rxnu-bsd/src/shared_region.rs` with zero-copy demand-paged `SharedRegionSlidePageSource: FilePageSource` (`Slide v2` / `v3` / legacy per-page in-place rebasing on `#PF` into `GLOBAL_FILE_PAGE_CACHE` for cross-`CR3` sharing + `SharedHw { cow_writable: true }` per-process CoW).
   - Implemented full `dyld-1387.2` `#536` ABI: `dyld_v1 x86_64h\0` header acceptance, `sf_fd == -1` `DynamicRegion` config capture, `__LINKEDIT`-based `sms_slide_start` backing resolution, uniform split-cache `region_slide <= maxSlide`, and APFS global lazy shared region attachment on `#294` (`kernel/rxnu-bsd/src/syscall/spawn.rs`).
   - Added writable Darwin 25 `hw.mempath` sysctl (`kernel/rxnu-bsd/src/syscall/sysctl.rs`) and `apfs_boot_util` exit-0 stub in `rootfs_26/overlay.json`.
3. **Darwin 25 (`dyld-1387.2` / `launchd-3102` / `WindowServer`) Bring-up**:
   - **[DONE] Boot milestone 1 (CLI)**: Verified live in QEMU — `PID 1 /sbin/launchd` → Apple `corecrypto v26.0` FIPS POST (`ML-KEM` / `ML-DSA`, 61 ms PASSED) → `/bin/bash` & `/bin/zsh 5.9` + `sw_vers` (`macOS 26.7.3 / 25G342`) + `hyperfine 2.0.0` + `vm_stat` (`475,424` / `505,977` pages free = `1,857 MiB` free on 2 GiB RAM!).
   - **[NEXT] Boot milestone 2 (GUI)**: `WindowServer` (`CompositorSW`, `useGPUWrangler = false` in `rootfs_26/profiles/gui/Library/Preferences/com.apple.CoreDisplay.plist`; note 26.7.3's native `com.apple.WindowServer.plist` is kept untouched so new MachServices `com.apple.backboard.hid-services.xpc` & `com.apple.iohideventsystem` stay intact).

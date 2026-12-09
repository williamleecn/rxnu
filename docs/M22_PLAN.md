# RXNU Stage M22 (`v3.2.0`) Engineering Plan — VMA Interval Tree, Lazy File `mmap` + Shared Page Cache, `rxnu-apfs` Symlinks & Streaming `macOS 15.2` Overlay VFS

## 1. Objectives
Stage M22 builds the memory-management and storage/VFS foundation required to demand-page Apple's `204.20 MiB` (`185` regular files + `90` symlinks) macOS 15.2 Base System rootfs without upfront RAM exhaustion:

1. **Interval-Splitting VMA Tree + Lazy File-Backed `#PF` Demand Paging + Global `SharedFilePageCache` (`kernel/rxnu-mach/src/vm.rs`)**:
   - Upgrade `TaskVmSpace` to decouple virtual intervals (`VmaArea` supporting `VmProt::NONE` reservations, `MAP_FIXED` sub-range overwrite/carving, `munmap(addr, len)` sub-range splitting, and `mprotect(addr, len, prot)` sub-range splitting) from per-page materialized frames (`resident: BTreeMap<u64, ResidentPage>`).
   - Add `FilePageSource` and global cross-`CR3` `SharedFilePageCache` (`GLOBAL_FILE_PAGE_CACHE`) caching read-only 4 KiB `SharedCowFrame`s keyed by `(cache_id, file_page_offset, valid_bytes)`, plus BSS tail zero-fill beyond `valid_bytes`, `MAP_PRIVATE` CoW write splitting, and kernel `read_user_bytes`/`write_user_bytes` transparent page-faulting across multi-VMA spans.
2. **`rxnu-apfs` Dynamic Multi-Leaf B-Tree + `S_IFLNK` (`0o120000`) Symlinks & `512 MiB` `pack-macos-rootfs` (`kernel/rxnu-apfs`, `tools/elf2macho`)**:
   - Extend `rxnu-apfs` with `S_IFLNK` (`0o120000`), `APFS_TYPE_SYMLINK_TARGET` (`10`), and automatic multi-leaf FS B-Tree splitting (`disk[7..7+N]` indexed by root `disk[6]`) so containers with hundreds of files and symlinks mount cleanly in both `ApfsVolume` and `ApfsStreamingVolume`.
   - Extend `tools/elf2macho` with `--mode pack-macos-rootfs --dir <extracted_rootfs> --out <disk.img>` preserving all regular files, permissions, and raw symbolic links (`fs::symlink_metadata` + `fs::read_link`) into a `512 MiB` GPT+APFS image (`target/macos15_rootfs.img`, excluded from Git).
3. **Zero-Copy Streaming APFS Overlay VFS (`kernel/rxnu-bsd/src/vfs.rs`, `syscall.rs`)**:
   - Add `VfsEntry::StreamingApfsFile`, `VfsEntry::Symlink`, `VfsEntry::CharRandom` (`/dev/urandom`, `/dev/random`), `VfsEntry::CharZero` (`/dev/zero`), and `/dev/tty`.
   - Implement loop-bounded (`<= 16` hops -> `ELOOP`) symlink traversal (`follow_leaf: true/false`), writable `RamFs` copy-up overlay, `#58 readlink`, `#340 lstat64`, and lazy file-backed `#197 mmap` (`MAP_FIXED` + `FilePageSource`).

## 2. Verification Gates
- Host `cargo test` green across all 13 testable crates (`0` warnings, 100% `#![forbid(unsafe_code)]`).
- `elf2macho --mode pack-macos-rootfs` packs all `185` files + `90` symlinks of `macos15_base/extracted` into `target/macos15_rootfs.img` (`512 MiB`).
- Dual-Core `1 GiB` QEMU Q35 mounts `macos15_rootfs.img` via `ApfsStreamingVolume` on SATA Port 3 (`ide.3`), resolves `/etc/passwd` -> `/private/etc/passwd` and `readlink`/`lstat64`, and lazy-`mmap`s Apple's `1.19 MiB` `/usr/lib/dyld` + `7.2 MiB` `CoreFoundation` with `MAP_FIXED` 6-segment splitting and cross-`CR3` `SharedFilePageCache` hits (`exit code 33`).

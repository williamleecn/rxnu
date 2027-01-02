//! Stage M75 (`v14.0.0` GA) & Wave 24 Track 6 (Phase 145) — Darwin `guarded_fd`
//! Fine-Grained Descriptor Protection Constants (`xnu-12377.121.6/bsd/sys/guarded.h`,
//! `#441..#444`, `#484..#487`), VM Guard Exception Flavors (`osfmk/mach/vm_statistics.h`),
//! and 64-bit Mach `EXC_GUARD` (`xnu-12377.121.6/osfmk/kern/exc_guard.h`) Code/Subcode Encoders.

/// 64-bit Darwin descriptor guard token (`typedef uint64_t guardid_t` in `xnu/bsd/sys/guarded.h`).
pub type GuardId = u64;

/// XNU `EXC_GUARD` guard target types (`xnu-12377.121.6/osfmk/kern/exc_guard.h`).
pub const GUARD_TYPE_NONE: u32 = 0x0;
pub const GUARD_TYPE_MACH_PORT: u32 = 0x1;
pub const GUARD_TYPE_FD: u32 = 0x2;
pub const GUARD_TYPE_USER: u32 = 0x3;
pub const GUARD_TYPE_VN: u32 = 0x4;
pub const GUARD_TYPE_VIRT_MEMORY: u32 = 0x5;
pub const GUARD_TYPE_REJECTED_SC: u32 = 0x6;
pub const GUARD_TYPE_FROZEN_SWAPIN: u32 = 0x7;

/// Bit shift and masks for 64-bit XNU `EXC_GUARD` exception `code[0]` (`xnu/osfmk/kern/exc_guard.h`):
/// - Bits `63..61` (`3` bits): `guard_type` (`GUARD_TYPE_*`)
/// - Bits `60..32` (`29` bits): `flavor` (`kGUARD_EXC_*`)
/// - Bits `31..0`  (`32` bits): `target` (`fd`, `pid`, `mach_trap`, etc.)
pub const EXC_GUARD_TYPE_SHIFT: u32 = 61;
pub const EXC_GUARD_TYPE_MASK: u64 = 0x7;
pub const EXC_GUARD_FLAVOR_SHIFT: u32 = 32;
pub const EXC_GUARD_FLAVOR_MASK: u64 = 0x1FFF_FFFF;
pub const EXC_GUARD_TARGET_MASK: u64 = 0xFFFF_FFFF;

/// Forbids unguarded `close(2)`, forbids implicit close via `dup2(old, guarded_new)`, and enforces
/// immutable close-on-fork so `fork(2)` omits `GUARD_CLOSE` descriptors in the child process.
pub const GUARD_CLOSE: u32 = 1 << 0;

/// Forbids `dup(2)`, `dup2(guarded_old, new)`, `fcntl(F_DUPFD)`, and `fcntl(F_DUPFD_CLOEXEC)`.
pub const GUARD_DUP: u32 = 1 << 1;

/// Forbids `sendmsg(2)` `SCM_RIGHTS` ancillary passing of this descriptor over AF_UNIX sockets.
pub const GUARD_SOCKET_IPC: u32 = 1 << 2;

/// Forbids `#430 fileport_makeport` conversion of this descriptor into a Mach fileport.
pub const GUARD_FILEPORT: u32 = 1 << 3;

/// Forbids unguarded `write`, `pwrite`, `writev`, and `pwritev`; requires `#485 guarded_write_np`,
/// `#486 guarded_pwrite_np`, or `#487 guarded_writev_np` with matching `guardid_t`.
pub const GUARD_WRITE: u32 = 1 << 4;

/// Bitmask of all valid Darwin `GUARD_*` descriptor protection flags (`0x1F`).
pub const GUARD_ALL_VALID_MASK: u32 =
    GUARD_CLOSE | GUARD_DUP | GUARD_SOCKET_IPC | GUARD_FILEPORT | GUARD_WRITE;
/// Convenience alias matching `GUARD_ALL_VALID_MASK` (`0x1F`).
pub const GUARD_ALL: u32 = GUARD_ALL_VALID_MASK;

/// `enum guard_fd_exception_codes` (`xnu/bsd/sys/guarded.h`) — `EXC_GUARD` (`GUARD_TYPE_FD`) flavors:
/// Attempted `close(2)` or `dup2` target overwrite of a guarded descriptor.
pub const KGUARD_EXC_CLOSE: u32 = 1 << 0;
/// Attempted `dup`, `dup2` source duplication, `F_DUPFD`, or `F_DUPFD_CLOEXEC` on a `GUARD_DUP` FD.
pub const KGUARD_EXC_DUP: u32 = 1 << 1;
/// Attempted clearing of `FD_CLOEXEC` (`fcntl(F_SETFD)` or `change_fdguard_np`) while guarded.
pub const KGUARD_EXC_NOCLOEXEC: u32 = 1 << 2;
/// Attempted `SCM_RIGHTS` transmission of a `GUARD_SOCKET_IPC` descriptor.
pub const KGUARD_EXC_SOCKET_IPC: u32 = 1 << 3;
/// Attempted `#430 fileport_makeport` on a `GUARD_FILEPORT` descriptor.
pub const KGUARD_EXC_FILEPORT: u32 = 1 << 4;
/// Supplied `guardid_t` did not match the descriptor's active `guard_id`.
pub const KGUARD_EXC_MISMATCH: u32 = 1 << 5;
/// Attempted unguarded `write`, `pwrite`, `writev`, or `pwritev` on a `GUARD_WRITE` descriptor.
pub const KGUARD_EXC_WRITE: u32 = 1 << 6;
/// Bitmask of all `enum guard_fd_exception_codes` flavor bits (`0x7F`).
pub const KGUARD_EXC_FD_ALL_MASK: u32 = KGUARD_EXC_CLOSE
    | KGUARD_EXC_DUP
    | KGUARD_EXC_NOCLOEXEC
    | KGUARD_EXC_SOCKET_IPC
    | KGUARD_EXC_FILEPORT
    | KGUARD_EXC_MISMATCH
    | KGUARD_EXC_WRITE;

/// `virtual_memory_guard_exception_code_t` (`xnu-12377.121.6/osfmk/mach/vm_statistics.h`).
pub const KGUARD_EXC_DEALLOC_GAP: u32 = 1;
pub const KGUARD_EXC_RECLAIM_COPYIO_FAILURE: u32 = 2;
pub const KGUARD_EXC_RECLAIM_INDEX_FAILURE: u32 = 4;
pub const KGUARD_EXC_RECLAIM_DEALLOCATE_FAILURE: u32 = 8;
pub const KGUARD_EXC_RECLAIM_ACCOUNTING_FAILURE: u32 = 9;
pub const KGUARD_EXC_SEC_IOPL_ON_EXEC_PAGE: u32 = 10;
pub const KGUARD_EXC_SEC_EXEC_ON_IOPL_PAGE: u32 = 11;
pub const KGUARD_EXC_SEC_UPL_WRITE_ON_EXEC_REGION: u32 = 12;
pub const KGUARD_EXC_LARGE_ALLOCATION_TELEMETRY: u32 = 13;
pub const KGUARD_EXC_SEC_ACCESS_FAULT: u32 = 98;
pub const KGUARD_EXC_SEC_ASYNC_ACCESS_FAULT: u32 = 99;
pub const KGUARD_EXC_SEC_COPY_DENIED: u32 = 100;
pub const KGUARD_EXC_SEC_SHARING_DENIED: u32 = 101;
pub const KGUARD_EXC_MTE_SYNC_FAULT: u32 = 200;

/// Bounded capacity of the kernel `EXC_GUARD` (`GUARD_TYPE_FD`) violation telemetry ring buffer.
pub const GUARD_EXC_RING_CAP: usize = 32;

/// `CTL_KERN` leaf OID for `sysctl kern.guarded_fd_summary` (`[1, 156]`).
pub const KERN_GUARDED_FD_SUMMARY_OID: i32 = 156;

/// Packs `(guard_type, flavor, target)` into a 64-bit XNU `EXC_GUARD` `code[0]` word
/// (`xnu-12377.121.6/osfmk/kern/exc_guard.h`).
#[inline]
pub const fn encode_exc_guard_code(guard_type: u32, flavor: u32, target: u32) -> u64 {
    (((guard_type as u64) & EXC_GUARD_TYPE_MASK) << EXC_GUARD_TYPE_SHIFT)
        | (((flavor as u64) & EXC_GUARD_FLAVOR_MASK) << EXC_GUARD_FLAVOR_SHIFT)
        | ((target as u64) & EXC_GUARD_TARGET_MASK)
}

/// Packs the 64-bit XNU `EXC_GUARD` primary exception code (`code[0]`) for `GUARD_TYPE_FD`:
/// `((GUARD_TYPE_FD as u64) << 61) | ((flavor as u64) << 32) | ((fd as u32) as u64)`,
/// matching `EXC_GUARD_ENCODE_TYPE` / `EXC_GUARD_ENCODE_FLAVOR` / `EXC_GUARD_ENCODE_TARGET`
/// in `xnu/osfmk/kern/exc_guard.h` (with `subcode = guard_id`).
#[inline]
pub const fn encode_exc_guard_fd_code(fd: i32, flavor: u32) -> u64 {
    encode_exc_guard_code(GUARD_TYPE_FD, flavor, fd as u32)
}

/// Packs the 64-bit XNU `EXC_GUARD` primary exception code (`code[0]`) for `GUARD_TYPE_VN`.
#[inline]
pub const fn encode_exc_guard_vn_code(pid: i32, flavor: u32) -> u64 {
    encode_exc_guard_code(GUARD_TYPE_VN, flavor, pid as u32)
}

/// Packs the 64-bit XNU `EXC_GUARD` primary exception code (`code[0]`) for `GUARD_TYPE_VIRT_MEMORY`.
#[inline]
pub const fn encode_exc_guard_vm_code(flavor: u32) -> u64 {
    encode_exc_guard_code(GUARD_TYPE_VIRT_MEMORY, flavor, 0)
}

/// Returns the 64-bit XNU `EXC_GUARD` secondary exception subcode (`code[1] = guard_id`).
#[inline]
pub const fn encode_exc_guard_fd_subcode(guard_id: u64) -> u64 {
    guard_id
}

/// Unpacks `(guard_type, flavor, target_fd)` from a 64-bit XNU `EXC_GUARD` exception code.
#[inline]
pub const fn decode_exc_guard_code(code: u64) -> (u32, u32, i32) {
    let guard_type = ((code >> EXC_GUARD_TYPE_SHIFT) & EXC_GUARD_TYPE_MASK) as u32;
    let flavor = ((code >> EXC_GUARD_FLAVOR_SHIFT) & EXC_GUARD_FLAVOR_MASK) as u32;
    let target_fd = (code & EXC_GUARD_TARGET_MASK) as u32 as i32;
    (guard_type, flavor, target_fd)
}

/// Returns `true` if `flags` contains only valid `GUARD_*` descriptor bits.
#[inline]
pub const fn is_valid_guard_fd_flags(flags: u32) -> bool {
    (flags & !GUARD_ALL_VALID_MASK) == 0
}

/// Number of 64B cache-aligned `IrqRwLock` shards partitioning the `(pid, fd)` guard map.
pub const GUARDED_FD_SHARD_COUNT: usize = 16;

/// Bitmask for selecting a shard (`GUARDED_FD_SHARD_COUNT - 1`).
pub const GUARDED_FD_SHARD_MASK: usize = GUARDED_FD_SHARD_COUNT - 1;

/// SplitMix64 hash over `(pid, fd)` for balanced shard distribution across the 16 guard shards.
#[inline]
pub const fn splitmix64_guard_key(pid: u32, fd: i32) -> u64 {
    let mut z = (((pid as u64) << 32) | ((fd as u32) as u64))
        .wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Returns the shard index in `0..GUARDED_FD_SHARD_COUNT` for `(pid, fd)`.
#[inline]
pub const fn guarded_fd_shard_index(pid: u32, fd: i32) -> usize {
    (splitmix64_guard_key(pid, fd) as usize) & GUARDED_FD_SHARD_MASK
}

/// Experimental Darwin 25 guarded vnode (`vnguard`) protection flags (`xnu/bsd/sys/guarded.h`).
pub const VNG_RENAME_TO: u32 = 1 << 0;
pub const VNG_RENAME_FROM: u32 = 1 << 1;
pub const VNG_UNLINK: u32 = 1 << 2;
pub const VNG_WRITE_OTHER: u32 = 1 << 3;
pub const VNG_TRUNC_OTHER: u32 = 1 << 4;
pub const VNG_LINK: u32 = 1 << 5;
pub const VNG_EXCHDATA: u32 = 1 << 6;
pub const VNG_PERMISSIONS: u32 = 1 << 7;

/// Bitmask of all valid Darwin 25 `VNG_*` vnode guard flags (`0xFF`).
pub const VNG_ALL: u32 = VNG_RENAME_TO
    | VNG_RENAME_FROM
    | VNG_UNLINK
    | VNG_WRITE_OTHER
    | VNG_TRUNC_OTHER
    | VNG_LINK
    | VNG_EXCHDATA
    | VNG_PERMISSIONS;

/// Returns `true` if `attrs` contains only valid `VNG_*` vnode guard flags.
#[inline]
pub const fn is_valid_vng_attrs(attrs: u32) -> bool {
    (attrs & !VNG_ALL) == 0
}

/// `vng_policy_syscall` subcommands (`xnu/bsd/sys/guarded.h`).
pub const VNG_SYSC_PING: u32 = 0;
pub const VNG_SYSC_SET_GUARD: u32 = 1;
pub const VNG_SYSC_GET_ATTR: u32 = 2;

/// MAC policy name for guarded vnode protection (`xnu/bsd/sys/guarded.h`).
pub const VNG_POLICY_NAME: &str = "vnguard";

/// `enum guard_vn_exception_codes` (`xnu/bsd/sys/guarded.h`).
pub const KGUARD_EXC_RENAME_TO: u32 = VNG_RENAME_TO;
pub const KGUARD_EXC_RENAME_FROM: u32 = VNG_RENAME_FROM;
pub const KGUARD_EXC_UNLINK: u32 = VNG_UNLINK;
pub const KGUARD_EXC_WRITE_OTHER: u32 = VNG_WRITE_OTHER;
pub const KGUARD_EXC_TRUNC_OTHER: u32 = VNG_TRUNC_OTHER;
pub const KGUARD_EXC_LINK: u32 = VNG_LINK;
pub const KGUARD_EXC_EXCHDATA: u32 = VNG_EXCHDATA;
/// Bitmask of all `enum guard_vn_exception_codes` bits (`0x7F`).
pub const KGUARD_EXC_VN_ALL_MASK: u32 = KGUARD_EXC_RENAME_TO
    | KGUARD_EXC_RENAME_FROM
    | KGUARD_EXC_UNLINK
    | KGUARD_EXC_WRITE_OTHER
    | KGUARD_EXC_TRUNC_OTHER
    | KGUARD_EXC_LINK
    | KGUARD_EXC_EXCHDATA;

/// Guard violation behavior flags (`xnu/bsd/sys/guarded.h`).
pub const KVNG_POLICY_LOGMSG: u32 = 1 << 0;
pub const KVNG_POLICY_EPERM: u32 = 1 << 1;
pub const KVNG_POLICY_EXC: u32 = 1 << 2;
pub const KVNG_POLICY_EXC_CORPSE: u32 = 1 << 3;
pub const KVNG_POLICY_SIGKILL: u32 = 1 << 4;
pub const KVNG_POLICY_UPRINTMSG: u32 = 1 << 5;
pub const KVNG_POLICY_EXC_CORE: u32 = 1 << 6;

/// Number of 64B cache-aligned `IrqRwLock` shards partitioning the vnode-guard registry.
pub const VNGUARD_SHARD_COUNT: usize = 16;

/// Bitmask for selecting a vnode-guard shard (`VNGUARD_SHARD_COUNT - 1`).
pub const VNGUARD_SHARD_MASK: usize = VNGUARD_SHARD_COUNT - 1;

/// FNV-1a 64-bit hash over a vnode path/key for balanced distribution across the 16 vnguard shards.
#[inline]
pub const fn vnguard_shard_index(key: &str) -> usize {
    let bytes = key.as_bytes();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
        i += 1;
    }
    (hash as usize) & VNGUARD_SHARD_MASK
}

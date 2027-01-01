//! Stage M75 (`v14.0.0` GA) — Darwin `guarded_fd` Fine-Grained Descriptor Protection Constants
//! (`xnu/bsd/sys/guarded.h`, `#441..#444`, `#484..#487`) & 64-bit Mach `EXC_GUARD`
//! (`GUARD_TYPE_FD = 0x2`, `xnu/osfmk/kern/exc_guard.h`) Code/Subcode Encoders.

/// 64-bit Darwin descriptor guard token (`typedef uint64_t guardid_t` in `xnu/bsd/sys/guarded.h`).
pub type GuardId = u64;

/// XNU `EXC_GUARD` guard target type for BSD file descriptors (`GUARD_TYPE_FD` in `kern/exc_guard.h`).
pub const GUARD_TYPE_FD: u32 = 0x2;

/// Bit shift and masks for 64-bit XNU `EXC_GUARD` exception `code[0]` (`xnu/osfmk/kern/exc_guard.h`):
/// - Bits `63..61` (`3` bits): `guard_type` (`GUARD_TYPE_FD = 0x2`)
/// - Bits `60..32` (`29` bits): `flavor` (`kGUARD_EXC_*`)
/// - Bits `31..0`  (`32` bits): `target` (`fd as u32`)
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

/// Bounded capacity of the kernel `EXC_GUARD` (`GUARD_TYPE_FD`) violation telemetry ring buffer.
pub const GUARD_EXC_RING_CAP: usize = 32;

/// `CTL_KERN` leaf OID for `sysctl kern.guarded_fd_summary` (`[1, 156]`).
pub const KERN_GUARDED_FD_SUMMARY_OID: i32 = 156;

/// Packs the 64-bit XNU `EXC_GUARD` primary exception code (`code[0]`) for `GUARD_TYPE_FD`:
/// `((GUARD_TYPE_FD as u64) << 61) | ((flavor as u64) << 32) | ((fd as u32) as u64)`,
/// matching `EXC_GUARD_ENCODE_TYPE` / `EXC_GUARD_ENCODE_FLAVOR` / `EXC_GUARD_ENCODE_TARGET`
/// in `xnu/osfmk/kern/exc_guard.h` (with `subcode = guard_id`).
#[inline]
pub const fn encode_exc_guard_fd_code(fd: i32, flavor: u32) -> u64 {
    (((GUARD_TYPE_FD as u64) & EXC_GUARD_TYPE_MASK) << EXC_GUARD_TYPE_SHIFT)
        | (((flavor as u64) & EXC_GUARD_FLAVOR_MASK) << EXC_GUARD_FLAVOR_SHIFT)
        | ((fd as u32) as u64)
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

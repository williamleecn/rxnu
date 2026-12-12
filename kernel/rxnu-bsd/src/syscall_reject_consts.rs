//! Stage M82 (`v15.2.0`) — macOS 15 Sequoia Per-Process Syscall Rejection Bitmask Sandbox Filter
//! (`#547 debug_syscall_reject`, `#548 sys_debug_syscall_reject_config`, `xnu/bsd/sys/syscall_rejection.h`),
//! 64-bit Mach `EXC_GUARD` (`GUARD_TYPE_REJECTED_SC = 0x6`, `xnu/osfmk/kern/exc_guard.h`) Encoder,
//! Mach `Trap #47 mach_msg2_trap` Guard Option Flags (`xnu/osfmk/mach/message.h`), &
//! `sysctl kern.syscall_reject_summary` (`[1, 163]`) ABI Constants.

/// Darwin BSD syscall `#547 debug_syscall_reject(uint64_t packed_selectors)`.
pub const SYS_DEBUG_SYSCALL_REJECT_NUM: u32 = 547;

/// Darwin BSD syscall `#548 sys_debug_syscall_reject_config(uint64_t packed1, uint64_t packed2, uint64_t flags)`.
pub const SYS_DEBUG_SYSCALL_REJECT_CONFIG_NUM: u32 = 548;

/// `CTL_KERN` leaf OID for `sysctl kern.syscall_reject_summary` (`[1, 163]`).
pub const KERN_SYSCALL_REJECT_SUMMARY_OID: i32 = 163;

/// Critical lifecycle & recovery BSD syscalls permanently exempted from self-lockout.
pub const SYSCALL_REJECT_EXEMPT_SYS_EXIT: u32 = 1;
pub const SYSCALL_REJECT_EXEMPT_SYS_WRITE: u32 = 4;
pub const SYSCALL_REJECT_EXEMPT_SYS_SYSCTL: u32 = 202;

/// Number of 64-bit words in a per-PID BSD syscall rejection bitmap (`10 * 64 = 640` syscalls).
pub const SYSCALL_REJECT_BITMAP_WORDS: usize = 10;

/// Exclusive upper bound of BSD syscall numbers covered by `PidRejectMask` (`0..640`).
pub const SYSCALL_REJECT_MAX_BSD_SYSCALLS: usize = SYSCALL_REJECT_BITMAP_WORDS * 64;

/// Number of packed 16-bit XNU `syscall_rejection_selector_t` entries per 64-bit register argument.
pub const SYSCALL_REJECT_SELECTORS_PER_U64: usize = 4;

/// 16-bit packed selector value `0x0000` (`SYSCALL_REJECTION_ALL` wildcard / empty padding slot).
pub const SYSCALL_REJECT_SELECTOR_ALL: u16 = 0x0000;

/// Top bit (`bit 15`) of a 16-bit packed selector: `1` = allow override (`SYSCALL_REJECTION_ALLOW`),
/// `0` = deny selector (`SYSCALL_REJECTION_DENY`).
pub const SYSCALL_REJECT_ALLOW_BIT: u16 = 0x8000;

/// Lower 12-bit BSD syscall number mask inside a 16-bit packed selector (`num & 0x0FFF`).
pub const SYSCALL_REJECT_SELECTOR_NUM_MASK: u16 = 0x0FFF;

/// Reserved bits (`bits 14..12`) inside a 16-bit packed selector; must be zero.
pub const SYSCALL_REJECT_SELECTOR_RESERVED_MASK: u16 = 0x7000;

/// `#548 sys_debug_syscall_reject_config` flags:
/// Default non-fatal `EPERM` + `EXC_GUARD` (`GUARD_TYPE_REJECTED_SC`) recording mode.
pub const SYSCALL_REJECT_CFG_DEFAULT: u64 = 0x0;

/// Deterministic non-crashing `EPERM` rejection + `EXC_GUARD` telemetry/upcall mode.
pub const SYSCALL_REJECT_CFG_NONFATAL_EPERM: u64 = 0x1;

/// Marks policy as `ONCE` / fatal-audit mode while returning deterministic `EPERM` in framekernel mode.
pub const SYSCALL_REJECT_CFG_FATAL_ONCE: u64 = 0x2;

/// Clears the calling process's BSD syscall rejection bitmap prior to applying any supplied selectors.
pub const SYSCALL_REJECT_CFG_RESET: u64 = 0x4;

/// Irreversibly locks the calling process's syscall rejection mask against subsequent modification or reset.
pub const SYSCALL_REJECT_CFG_LOCK: u64 = 0x8;

/// Bitmask of all valid `#548 sys_debug_syscall_reject_config` flag bits (`0x0F`).
pub const SYSCALL_REJECT_CFG_VALID_MASK: u64 = 0x0F;

/// XNU `EXC_GUARD` guard target type for rejected syscalls/traps (`GUARD_TYPE_REJECTED_SC` in `kern/exc_guard.h`).
pub const GUARD_TYPE_REJECTED_SC: u64 = 0x6;

/// Bit shift and masks for 64-bit XNU `EXC_GUARD` primary `code[0]` (`xnu/osfmk/kern/exc_guard.h`).
pub const EXC_GUARD_TYPE_SHIFT: u32 = 61;
pub const EXC_GUARD_TYPE_MASK: u64 = 0x7;
pub const EXC_GUARD_FLAVOR_SHIFT: u32 = 32;
pub const EXC_GUARD_TARGET_MASK: u64 = 0xFFFF_FFFF;

/// Mach `Trap #47` (`mach_msg2_trap`) number and 64-bit `options64` guard flags (`xnu/osfmk/mach/message.h`).
pub const MACH_TRAP_MACH_MSG2_NUM: u32 = 47;
pub const MACH64_SEND_MSG: u64 = 0x0000_0001;
pub const MACH64_RCV_MSG: u64 = 0x0000_0002;
pub const MACH64_SEND_KOBJECT_CALL: u64 = 0x0002_0000;
pub const MACH64_MSG_VECTOR: u64 = 0x0004_0000;
pub const MACH64_PEEK_MSG: u64 = 0x0008_0000;

/// Forbidden mixed kobject + vector `mach_msg2_trap` spoof option mask (`MACH64_SEND_KOBJECT_CALL | MACH64_MSG_VECTOR`).
pub const MACH64_MIXED_KOBJECT_VECTOR_MASK: u64 = MACH64_SEND_KOBJECT_CALL | MACH64_MSG_VECTOR;

/// Returns `true` if `syscall_num` is permanently exempted from per-process syscall rejection
/// to prevent process lifecycle, console diagnostic, sysctl telemetry, or filter recovery self-lockout.
#[inline]
pub const fn is_exempt_bsd_syscall(syscall_num: u32) -> bool {
    matches!(
        syscall_num,
        SYSCALL_REJECT_EXEMPT_SYS_EXIT
            | SYSCALL_REJECT_EXEMPT_SYS_WRITE
            | SYSCALL_REJECT_EXEMPT_SYS_SYSCTL
            | SYS_DEBUG_SYSCALL_REJECT_NUM
            | SYS_DEBUG_SYSCALL_REJECT_CONFIG_NUM
    )
}

/// Encodes a 64-bit XNU `EXC_GUARD` (`GUARD_TYPE_REJECTED_SC = 0x6`) primary exception code:
/// `(GUARD_TYPE_REJECTED_SC << 61) | ((is_mach as u64) << 32) | (syscall_or_trap as u64)`.
#[inline]
pub const fn encode_rejected_sc_exc_code(syscall_or_trap: u32, is_mach: bool) -> u64 {
    (GUARD_TYPE_REJECTED_SC << EXC_GUARD_TYPE_SHIFT)
        | ((if is_mach { 1u64 } else { 0u64 }) << EXC_GUARD_FLAVOR_SHIFT)
        | (syscall_or_trap as u64)
}

/// Decodes `(guard_type, is_mach, syscall_or_trap)` from a 64-bit `GUARD_TYPE_REJECTED_SC` exception code.
#[inline]
pub const fn decode_rejected_sc_exc_code(exc_code: u64) -> (u64, bool, u32) {
    let guard_type = (exc_code >> EXC_GUARD_TYPE_SHIFT) & EXC_GUARD_TYPE_MASK;
    let is_mach = ((exc_code >> EXC_GUARD_FLAVOR_SHIFT) & 0x1) != 0;
    let target = (exc_code & EXC_GUARD_TARGET_MASK) as u32;
    (guard_type, is_mach, target)
}

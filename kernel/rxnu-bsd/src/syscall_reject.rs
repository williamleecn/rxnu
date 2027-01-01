#![forbid(unsafe_code)]

//! Stage M82 (`v15_2_0`) — macOS 26.7.3 Tahoe `#547 debug_syscall_reject` &
//! `#548 sys_debug_syscall_reject_config` Per-Process Syscall Rejection Bitmask Sandbox Filter,
//! `EXC_GUARD` (`GUARD_TYPE_REJECTED_SC = 0x6`) Exception Delivery, Mach `Trap #47 mach_msg2_trap`
//! Guard Mode Validator, & `sysctl kern.syscall_reject_summary` (`[1, 163]`) Subsystem.

pub use crate::syscall_reject_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::mach_exc_consts::EXC_GUARD;
use crate::proc::BsdProcess;

/// Per-process BSD syscall rejection bitmap (`0..640`) and immutability/enforcement flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PidRejectMask {
    pub denied_bsd_bitmap: [u64; SYSCALL_REJECT_BITMAP_WORDS],
    pub locked: bool,
    pub nonfatal_eperm: bool,
}

impl Default for PidRejectMask {
    fn default() -> Self {
        Self::new()
    }
}

impl PidRejectMask {
    /// Creates an empty unlocked `PidRejectMask` defaulting to deterministic non-fatal `EPERM` mode.
    #[inline]
    pub const fn new() -> Self {
        Self {
            denied_bsd_bitmap: [0u64; SYSCALL_REJECT_BITMAP_WORDS],
            locked: false,
            nonfatal_eperm: true,
        }
    }

    /// Clears all denied BSD syscall bits in this mask.
    #[inline]
    pub fn clear_denied(&mut self) {
        self.denied_bsd_bitmap = [0u64; SYSCALL_REJECT_BITMAP_WORDS];
    }

    /// Returns `true` if at least one BSD syscall bit is currently denied.
    #[inline]
    pub fn has_any_denied(&self) -> bool {
        let mut i = 0;
        while i < SYSCALL_REJECT_BITMAP_WORDS {
            if self.denied_bsd_bitmap[i] != 0 {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Returns `true` if `syscall_num` (`0..640`) is denied and not a lifecycle-exempt syscall.
    #[inline]
    pub const fn is_denied(&self, syscall_num: u32) -> bool {
        if is_exempt_bsd_syscall(syscall_num) {
            return false;
        }
        let idx = syscall_num as usize;
        if idx >= SYSCALL_REJECT_MAX_BSD_SYSCALLS {
            return false;
        }
        let word = idx / 64;
        let bit = idx % 64;
        (self.denied_bsd_bitmap[word] & (1u64 << bit)) != 0
    }

    /// Denies `syscall_num` unless it is an exempt critical lifecycle/recovery syscall.
    #[inline]
    pub fn deny_syscall(&mut self, syscall_num: u32) {
        if is_exempt_bsd_syscall(syscall_num) {
            return;
        }
        let idx = syscall_num as usize;
        if idx < SYSCALL_REJECT_MAX_BSD_SYSCALLS {
            self.denied_bsd_bitmap[idx / 64] |= 1u64 << (idx % 64);
        }
    }

    /// Allows (clears the rejection bit for) `syscall_num`.
    #[inline]
    pub fn allow_syscall(&mut self, syscall_num: u32) {
        let idx = syscall_num as usize;
        if idx < SYSCALL_REJECT_MAX_BSD_SYSCALLS {
            self.denied_bsd_bitmap[idx / 64] &= !(1u64 << (idx % 64));
        }
    }

    /// Denies all non-exempt BSD syscalls in `0..640`.
    pub fn deny_all_non_exempt(&mut self) {
        self.denied_bsd_bitmap = [u64::MAX; SYSCALL_REJECT_BITMAP_WORDS];
        self.allow_syscall(SYSCALL_REJECT_EXEMPT_SYS_EXIT);
        self.allow_syscall(SYSCALL_REJECT_EXEMPT_SYS_WRITE);
        self.allow_syscall(SYSCALL_REJECT_EXEMPT_SYS_SYSCTL);
        self.allow_syscall(SYS_DEBUG_SYSCALL_REJECT_NUM);
        self.allow_syscall(SYS_DEBUG_SYSCALL_REJECT_CONFIG_NUM);
    }
}

#[inline]
const fn unpack_u64_selectors(packed: u64) -> [u16; SYSCALL_REJECT_SELECTORS_PER_U64] {
    [
        (packed & 0xFFFF) as u16,
        ((packed >> 16) & 0xFFFF) as u16,
        ((packed >> 32) & 0xFFFF) as u16,
        ((packed >> 48) & 0xFFFF) as u16,
    ]
}

#[inline]
fn validate_packed_selectors(selectors: &[u16]) -> BsdResult<()> {
    for &sel in selectors {
        if sel == SYSCALL_REJECT_SELECTOR_ALL {
            continue;
        }
        if (sel & SYSCALL_REJECT_SELECTOR_RESERVED_MASK) != 0 {
            return Err(Errno::Einval);
        }
        let num = sel & SYSCALL_REJECT_SELECTOR_NUM_MASK;
        if (num as usize) >= SYSCALL_REJECT_MAX_BSD_SYSCALLS {
            return Err(Errno::Einval);
        }
    }
    Ok(())
}

#[inline]
fn apply_packed_selectors(mask: &mut PidRejectMask, selectors: &[u16]) {
    for &sel in selectors {
        if sel == SYSCALL_REJECT_SELECTOR_ALL {
            continue;
        }
        let is_allow = (sel & SYSCALL_REJECT_ALLOW_BIT) != 0;
        let num = sel & SYSCALL_REJECT_SELECTOR_NUM_MASK;
        if is_allow {
            if num == SYSCALL_REJECT_SELECTOR_ALL {
                mask.clear_denied();
            } else {
                mask.allow_syscall(num as u32);
            }
        } else {
            mask.deny_syscall(num as u32);
        }
    }
}

pub const SYSCALL_REJECT_SHARDS: usize = 16;

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

#[inline]
pub const fn syscall_reject_shard_index(pid: u32) -> usize {
    (splitmix64(pid as u64) as usize) & (SYSCALL_REJECT_SHARDS - 1)
}

/// 64-byte cache-line-aligned per-shard `IrqRwLock` for `SyscallRejectSubsystem`.
#[repr(align(64))]
pub struct SyscallRejectShard(IrqRwLock<BTreeMap<u32, PidRejectMask>>);

impl SyscallRejectShard {
    #[inline]
    pub const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

/// Kernel-wide macOS 26.7.3 Tahoe per-PID BSD syscall rejection sandbox filter (`#547` / `#548`),
/// `EXC_GUARD` (`GUARD_TYPE_REJECTED_SC = 0x6`) trap recorder, and `mach_msg2_trap` validator.
pub struct SyscallRejectSubsystem {
    pid_masks: [SyscallRejectShard; SYSCALL_REJECT_SHARDS],
    config_calls: AtomicU64,
    active_polarized_pids: AtomicUsize,
    rejected_bsd_hits: AtomicU64,
    mach_msg2_validations: AtomicU64,
    mach_msg2_guard_blocks: AtomicU64,
    last_exc_code: AtomicU64,
}

impl Default for SyscallRejectSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl SyscallRejectSubsystem {
    /// Creates an empty `SyscallRejectSubsystem` with zero active polarized PIDs (`0` fast-path overhead).
    pub const fn new() -> Self {
        Self {
            pid_masks: [
                SyscallRejectShard::new(),
                SyscallRejectShard::new(),
                SyscallRejectShard::new(),
                SyscallRejectShard::new(),
                SyscallRejectShard::new(),
                SyscallRejectShard::new(),
                SyscallRejectShard::new(),
                SyscallRejectShard::new(),
                SyscallRejectShard::new(),
                SyscallRejectShard::new(),
                SyscallRejectShard::new(),
                SyscallRejectShard::new(),
                SyscallRejectShard::new(),
                SyscallRejectShard::new(),
                SyscallRejectShard::new(),
                SyscallRejectShard::new(),
            ],
            config_calls: AtomicU64::new(0),
            active_polarized_pids: AtomicUsize::new(0),
            rejected_bsd_hits: AtomicU64::new(0),
            mach_msg2_validations: AtomicU64::new(0),
            mach_msg2_guard_blocks: AtomicU64::new(0),
            last_exc_code: AtomicU64::new(0),
        }
    }

    #[inline]
    fn commit_pid_mask(
        &self,
        table: &mut BTreeMap<u32, PidRejectMask>,
        pid: u32,
        mask: PidRejectMask,
    ) {
        if mask.has_any_denied() || mask.locked {
            if table.insert(pid, mask).is_none() {
                self.active_polarized_pids.fetch_add(1, Ordering::AcqRel);
            }
        } else if table.remove(&pid).is_some() {
            self.active_polarized_pids.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Handles Darwin BSD syscall `#547 debug_syscall_reject(uint64_t packed_selectors)`:
    /// Unpacks 4 x `u16` selectors from `frame.arg0_rdi` and updates `proc.pid`'s rejection bitmap
    /// in non-fatal `EPERM` + `EXC_GUARD` audit mode, returning `Err(Errno::Eperm)` if locked.
    pub fn handle_sys_debug_syscall_reject(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let packed = frame.arg0_rdi;
        let selectors = unpack_u64_selectors(packed);
        validate_packed_selectors(&selectors)?;

        {
            let shard = &self.pid_masks[syscall_reject_shard_index(proc.pid)];
            let mut table = shard.0.write();
            let mut mask = table.get(&proc.pid).copied().unwrap_or_default();
            if mask.locked {
                return Err(Errno::Eperm);
            }
            mask.nonfatal_eperm = true;
            if packed == 0 {
                mask.clear_denied();
            } else {
                apply_packed_selectors(&mut mask, &selectors);
            }
            self.commit_pid_mask(&mut table, proc.pid, mask);
        }

        self.config_calls.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#548 sys_debug_syscall_reject_config(packed1, packed2, flags)`:
    /// Validates `flags`, enforces per-PID `LOCK` immutability, supports `RESET`, `NONFATAL_EPERM`,
    /// `FATAL_ONCE`, and `LOCK`, and applies up to 8 x `u16` packed selectors across `packed1` & `packed2`.
    pub fn handle_sys_debug_syscall_reject_config(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let packed1 = frame.arg0_rdi;
        let packed2 = frame.arg1_rsi;
        let flags = frame.arg2_rdx;

        if (flags & !SYSCALL_REJECT_CFG_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }

        let sel1 = unpack_u64_selectors(packed1);
        let sel2 = unpack_u64_selectors(packed2);
        let all_selectors = [
            sel1[0], sel1[1], sel1[2], sel1[3], sel2[0], sel2[1], sel2[2], sel2[3],
        ];
        validate_packed_selectors(&all_selectors)?;

        {
            let shard = &self.pid_masks[syscall_reject_shard_index(proc.pid)];
            let mut table = shard.0.write();
            let mut mask = table.get(&proc.pid).copied().unwrap_or_default();
            if mask.locked {
                return Err(Errno::Eperm);
            }
            if (flags & SYSCALL_REJECT_CFG_RESET) != 0 {
                mask.clear_denied();
            }
            if (flags & SYSCALL_REJECT_CFG_NONFATAL_EPERM) != 0 {
                mask.nonfatal_eperm = true;
            } else if (flags & SYSCALL_REJECT_CFG_FATAL_ONCE) != 0 {
                mask.nonfatal_eperm = false;
            }
            apply_packed_selectors(&mut mask, &all_selectors);
            if (flags & SYSCALL_REJECT_CFG_LOCK) != 0 {
                mask.locked = true;
            }
            self.commit_pid_mask(&mut table, proc.pid, mask);
        }

        self.config_calls.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

}

#[path = "syscall_reject_check_p65.rs"]
mod syscall_reject_check_p65;

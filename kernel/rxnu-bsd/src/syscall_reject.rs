//! Stage M82 (`v15.2.0`) — macOS 15 Sequoia `#547 debug_syscall_reject` &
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

/// Kernel-wide macOS 15 Sequoia per-PID BSD syscall rejection sandbox filter (`#547` / `#548`),
/// `EXC_GUARD` (`GUARD_TYPE_REJECTED_SC = 0x6`) trap recorder, and `mach_msg2_trap` validator.
pub struct SyscallRejectSubsystem {
    pid_masks: IrqRwLock<BTreeMap<u32, PidRejectMask>>,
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
            pid_masks: IrqRwLock::new(BTreeMap::new()),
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
            table.insert(pid, mask);
        } else {
            table.remove(&pid);
        }
        self.active_polarized_pids
            .store(table.len(), Ordering::Release);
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
            let mut table = self.pid_masks.write();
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
            let mut table = self.pid_masks.write();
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

    /// Hot-path BSD syscall ingress check:
    /// Performs a lock-free `AtomicUsize` check so unused syscall rejection incurs `0` lock overhead.
    /// When `proc.pid` has `syscall_num` denied, records `GUARD_TYPE_REJECTED_SC` (`0x6`), increments
    /// `rejected_bsd_hits`, delivers `EXC_GUARD` via `proc.vfs.mach_exc` if registered, and returns `Eperm`.
    #[inline]
    pub fn check_bsd_syscall_allowed(
        &self,
        proc: &BsdProcess,
        syscall_num: u32,
    ) -> BsdResult<()> {
        if self.active_polarized_pids.load(Ordering::Acquire) == 0 {
            return Ok(());
        }
        if is_exempt_bsd_syscall(syscall_num)
            || (syscall_num as usize) >= SYSCALL_REJECT_MAX_BSD_SYSCALLS
        {
            return Ok(());
        }

        let denied = {
            let table = self.pid_masks.read();
            match table.get(&proc.pid) {
                Some(mask) => mask.is_denied(syscall_num),
                None => false,
            }
        };
        if !denied {
            return Ok(());
        }

        let exc_code = encode_rejected_sc_exc_code(syscall_num, false);
        self.last_exc_code.store(exc_code, Ordering::Release);
        self.rejected_bsd_hits.fetch_add(1, Ordering::Relaxed);

        let tid = proc
            .threads
            .lock()
            .first()
            .map(|t| t.tid)
            .unwrap_or(proc.pid as u64);
        let uid = proc.euid.load(Ordering::Acquire);
        let _ = proc.vfs.mach_exc.deliver_task_exception(
            &proc.task,
            proc.pid,
            tid,
            uid,
            EXC_GUARD,
            exc_code as i64,
            0,
        );

        Err(Errno::Eperm)
    }

    /// Validates Mach `Trap #47 mach_msg2_trap` 64-bit `options64` guard invariants:
    /// Rejects simultaneous `MACH64_SEND_KOBJECT_CALL | MACH64_MSG_VECTOR` mixed spoof combinations
    /// with `EXC_GUARD` (`encode_rejected_sc_exc_code(47, true)`) and `Err(Errno::Eperm)`.
    #[inline]
    pub fn validate_mach_msg2_options(&self, options64: u64) -> BsdResult<()> {
        self.mach_msg2_validations.fetch_add(1, Ordering::Relaxed);
        if (options64 & MACH64_MIXED_KOBJECT_VECTOR_MASK) == MACH64_MIXED_KOBJECT_VECTOR_MASK {
            let exc_code = encode_rejected_sc_exc_code(MACH_TRAP_MACH_MSG2_NUM, true);
            self.last_exc_code.store(exc_code, Ordering::Release);
            self.mach_msg2_guard_blocks.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        Ok(())
    }

    /// Propagates a parent process's `PidRejectMask` (including `locked` state) to `child_pid` on `fork`.
    pub fn inherit_on_fork(&self, parent_pid: u32, child_pid: u32) {
        if self.active_polarized_pids.load(Ordering::Acquire) == 0 || parent_pid == child_pid {
            return;
        }
        let mut table = self.pid_masks.write();
        if let Some(&parent_mask) = table.get(&parent_pid) {
            table.insert(child_pid, parent_mask);
        } else {
            table.remove(&child_pid);
        }
        self.active_polarized_pids
            .store(table.len(), Ordering::Release);
    }

    /// Removes `pid`'s syscall rejection entry upon process exit/reap.
    pub fn remove_pid(&self, pid: u32) {
        if self.active_polarized_pids.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut table = self.pid_masks.write();
        if table.remove(&pid).is_some() {
            self.active_polarized_pids
                .store(table.len(), Ordering::Release);
        }
    }

    /// Returns a snapshot of `pid`'s active `PidRejectMask`, if any.
    pub fn pid_mask_snapshot(&self, pid: u32) -> Option<PidRejectMask> {
        self.pid_masks.read().get(&pid).copied()
    }

    #[inline]
    pub fn active_polarized_pids(&self) -> usize {
        self.active_polarized_pids.load(Ordering::Acquire)
    }

    #[inline]
    pub fn config_calls(&self) -> u64 {
        self.config_calls.load(Ordering::Acquire)
    }

    #[inline]
    pub fn rejected_bsd_hits(&self) -> u64 {
        self.rejected_bsd_hits.load(Ordering::Acquire)
    }

    #[inline]
    pub fn mach_msg2_validations(&self) -> u64 {
        self.mach_msg2_validations.load(Ordering::Acquire)
    }

    #[inline]
    pub fn mach_msg2_guard_blocks(&self) -> u64 {
        self.mach_msg2_guard_blocks.load(Ordering::Acquire)
    }

    #[inline]
    pub fn last_exc_code(&self) -> u64 {
        self.last_exc_code.load(Ordering::Acquire)
    }

    /// Formats `sysctl kern.syscall_reject_summary` (`[1, 163]`).
    pub fn telemetry_summary(&self) -> String {
        format!(
            "active_pids={} cfg_ops={} rejected_sc={} msg2_checks={} msg2_blocks={} last_exc=0x{:x}",
            self.active_polarized_pids.load(Ordering::Acquire),
            self.config_calls.load(Ordering::Acquire),
            self.rejected_bsd_hits.load(Ordering::Acquire),
            self.mach_msg2_validations.load(Ordering::Acquire),
            self.mach_msg2_guard_blocks.load(Ordering::Acquire),
            self.last_exc_code.load(Ordering::Acquire),
        )
    }
}

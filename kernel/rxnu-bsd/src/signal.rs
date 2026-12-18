//! `rxnu-bsd::signal` — 100% `#![forbid(unsafe_code)]` Darwin / POSIX Signals (`sigaction` `#46`,
//! `kill` `#37`, `sigprocmask` `#48`, `sigreturn` `#184`), authentic `sigmask(s) = 1 << (s - 1)`,
//! per-thread signal masks (`thread_blocked_masks`), `SIG_DFL` termination / ignore semantics,
//! `execve` handler reset, CPU fault -> signal mapping, and 688-byte `UContextWire`.

use crate::errno::{BsdResult, Errno};
use alloc::collections::BTreeMap;
use rxnu_hal::arch::{AvxYmmHiArea, FxsaveArea, SavedRing3Context};

pub const SIGHUP: u32 = 1;
pub const SIGINT: u32 = 2;
pub const SIGQUIT: u32 = 3;
pub const SIGILL: u32 = 4;
pub const SIGTRAP: u32 = 5;
pub const SIGABRT: u32 = 6;
pub const SIGEMT: u32 = 7;
pub const SIGFPE: u32 = 8;
pub const SIGKILL: u32 = 9;
pub const SIGBUS: u32 = 10;
pub const SIGSEGV: u32 = 11;
pub const SIGSYS: u32 = 12;
pub const SIGPIPE: u32 = 13;
pub const SIGALRM: u32 = 14;
pub const SIGTERM: u32 = 15;
pub const SIGURG: u32 = 16;
pub const SIGSTOP: u32 = 17;
pub const SIGTSTP: u32 = 18;
pub const SIGCONT: u32 = 19;
pub const SIGCHLD: u32 = 20;
pub const SIGTTIN: u32 = 21;
pub const SIGTTOU: u32 = 22;
pub const SIGIO: u32 = 23;
pub const SIGXCPU: u32 = 24;
pub const SIGXFSZ: u32 = 25;
pub const SIGVTALRM: u32 = 26;
pub const SIGPROF: u32 = 27;
pub const SIGWINCH: u32 = 28;
pub const SIGINFO: u32 = 29;
pub const SIGUSR1: u32 = 30;
pub const SIGUSR2: u32 = 31;
pub const NSIG_MAX: u32 = 32;

pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

/// Darwin `<sys/signal.h>`: `#define sigmask(m) (1 << ((m)-1))` (`m in 1..=32`).
#[inline]
pub const fn sig_bit(sig: u32) -> u32 {
    if sig == 0 || sig > NSIG_MAX {
        0
    } else {
        1u32 << (sig - 1)
    }
}

pub const UNBLOCKABLE_SIG_MASK: u32 = sig_bit(SIGKILL) | sig_bit(SIGSTOP);

/// Returns `true` if Darwin's default `SIG_DFL` disposition ignores the signal rather than terminating.
#[inline]
pub const fn is_default_ignore_signal(sig: u32) -> bool {
    matches!(
        sig,
        SIGURG | SIGCONT | SIGCHLD | SIGIO | SIGWINCH | SIGINFO
    )
}

/// Returns `true` if Darwin's default `SIG_DFL` disposition stops (rather than kills) the process.
#[inline]
pub const fn is_default_stop_signal(sig: u32) -> bool {
    matches!(sig, SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU)
}

/// Maps `x86_64` user-mode CPU exception vector (`CS & 3 == 3`) to its corresponding Darwin signal.
#[inline]
pub const fn cpu_exception_to_darwin_signal(vector: u8) -> u32 {
    match vector {
        0 | 16 | 19 => SIGFPE, // #DE, #MF, #XM
        3 => SIGTRAP,          // #BP
        6 | 7 => SIGILL,       // #UD, #NM
        13 | 14 => SIGSEGV,    // #GP, #PF
        _ => SIGBUS,
    }
}

/// Encodes a process exit or fatal-signal code (`-(signo as i64)`) into Darwin `sys/wait.h` `wstatus`:
/// - Normal exit (`raw >= 0`): `((code & 0xFF) << 8)` (`WIFEXITED(st) == true`, `WEXITSTATUS(st) == code`)
/// - Signal death (`-32 <= raw < 0`): `(-raw) & 0x7F` (`WIFSIGNALED(st) == true`, `WTERMSIG(st) == sig`)
#[inline]
pub const fn encode_exit_or_signal_wstatus(raw_exit: i64) -> i32 {
    if raw_exit < 0 && raw_exit >= -(NSIG_MAX as i64) {
        ((-raw_exit) as i32) & 0x7F
    } else {
        ((raw_exit as i32) & 0xFF) << 8
    }
}

/// 688-byte (`176B GPR/mask header + 512B FXSAVE64`) saved user context pushed onto
/// the Ring 3 stack before entering a signal handler, and restored by `SYS_sigreturn (#184)`.
#[derive(Debug, Clone, Copy)]
pub struct UContextWire {
    pub ctx: SavedRing3Context,
    pub prev_blocked_mask: u32,
}

impl UContextWire {
    pub const GPR_HEADER_SIZE: usize = 176;
    pub const SIZE: usize = Self::GPR_HEADER_SIZE + FxsaveArea::SIZE;

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        let words: [u64; 22] = [
            self.ctx.rax,
            self.ctx.rbx,
            self.ctx.rcx,
            self.ctx.rdx,
            self.ctx.rsi,
            self.ctx.rdi,
            self.ctx.rbp,
            self.ctx.r8,
            self.ctx.r9,
            self.ctx.r10,
            self.ctx.r11,
            self.ctx.r12,
            self.ctx.r13,
            self.ctx.r14,
            self.ctx.r15,
            self.ctx.rip,
            self.ctx.cs,
            self.ctx.rflags,
            self.ctx.rsp,
            self.ctx.ss,
            (self.prev_blocked_mask as u64) | (0x5349_4755u64 << 32),
            0x4658_5356_3634_4F4Bu64,
        ];
        for (i, &w) in words.iter().enumerate() {
            b[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
        }
        b[Self::GPR_HEADER_SIZE..Self::SIZE].copy_from_slice(&self.ctx.fxsave.0);
        b
    }

    pub fn decode(b: &[u8], cr3_phys: u64, user_gs_base: u64) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Efault);
        }
        let u64_at = |idx: usize| -> u64 {
            let o = idx * 8;
            u64::from_le_bytes([
                b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7],
            ])
        };
        let tail = u64_at(20);
        if (tail >> 32) != 0x5349_4755 {
            return Err(Errno::Einval);
        }
        let fxsave = FxsaveArea::from_untrusted_bytes(&b[Self::GPR_HEADER_SIZE..Self::SIZE]);
        let raw_ctx = SavedRing3Context {
            rax: u64_at(0),
            rbx: u64_at(1),
            rcx: u64_at(2),
            rdx: u64_at(3),
            rsi: u64_at(4),
            rdi: u64_at(5),
            rbp: u64_at(6),
            r8: u64_at(7),
            r9: u64_at(8),
            r10: u64_at(9),
            r11: u64_at(10),
            r12: u64_at(11),
            r13: u64_at(12),
            r14: u64_at(13),
            r15: u64_at(14),
            rip: u64_at(15),
            cs: u64_at(16),
            rflags: u64_at(17),
            rsp: u64_at(18),
            ss: u64_at(19),
            cr3_phys,
            user_gs_base,
            fxsave,
            ymm_hi: AvxYmmHiArea::ZERO,
        }
        .sanitized_for_ring3();
        Ok(Self {
            ctx: raw_ctx,
            prev_blocked_mask: (tail as u32) & !UNBLOCKABLE_SIG_MASK,
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SigActionEntry {
    pub handler_rip: u64,
    pub tramp_rip: u64,
    pub sa_mask: u32,
    pub sa_flags: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalDisposition {
    InvokeHandler { sig: u32, action: SigActionEntry },
    TerminateDefault { sig: u32 },
}

#[derive(Clone)]
pub struct SignalTable {
    actions: [SigActionEntry; (NSIG_MAX as usize) + 1],
    pub pending_mask: u32,
    pub blocked_mask: u32,
    thread_blocked_masks: BTreeMap<u64, u32>,
}

impl Default for SignalTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SignalTable {
    pub const fn new() -> Self {
        Self {
            actions: [SigActionEntry {
                handler_rip: SIG_DFL,
                tramp_rip: 0,
                sa_mask: 0,
                sa_flags: 0,
            }; (NSIG_MAX as usize) + 1],
            pending_mask: 0,
            blocked_mask: 0,
            thread_blocked_masks: BTreeMap::new(),
        }
    }

    pub fn get_action(&self, sig: u32) -> BsdResult<SigActionEntry> {
        if sig == 0 || sig > NSIG_MAX {
            return Err(Errno::Einval);
        }
        Ok(self.actions[sig as usize])
    }

    pub fn set_action(&mut self, sig: u32, entry: SigActionEntry) -> BsdResult<SigActionEntry> {
        if sig == 0 || sig > NSIG_MAX || sig == SIGKILL || sig == SIGSTOP {
            return Err(Errno::Einval);
        }
        let prev = self.actions[sig as usize];
        self.actions[sig as usize] = entry;
        let bit = sig_bit(sig);
        let no_thread_blocks = (self.blocked_mask & bit) == 0
            && self.thread_blocked_masks.values().all(|&m| (m & bit) == 0);
        if entry.handler_rip == SIG_IGN
            || (entry.handler_rip == SIG_DFL && is_default_ignore_signal(sig) && no_thread_blocks)
        {
            self.pending_mask &= !bit;
        }
        Ok(prev)
    }

    /// POSIX `execve` signal reset: caught handlers (`handler_rip > SIG_IGN`) reset to `SIG_DFL`
    /// and non-main worker thread masks are cleared while preserving `SIG_IGN` and `blocked_mask`.
    pub fn reset_for_exec(&mut self) {
        self.thread_blocked_masks.clear();
        for sig in 1..=NSIG_MAX {
            let act = &mut self.actions[sig as usize];
            if act.handler_rip > SIG_IGN {
                *act = SigActionEntry::default();
                if is_default_ignore_signal(sig) {
                    self.pending_mask &= !sig_bit(sig);
                }
            }
        }
    }

    /// Resets `thread_blocked_masks` for a `fork()` child so it inherits only the calling
    /// parent thread's blocked mask without carrying stale sibling worker thread masks.
    pub(crate) fn reset_for_fork(&mut self, parent_tid: u64) {
        let inherited = self.blocked_mask_for_thread(parent_tid);
        self.thread_blocked_masks.clear();
        self.blocked_mask = inherited;
    }

    #[inline]
    pub fn blocked_mask_for_thread(&self, tid: u64) -> u32 {
        let raw = if tid != 0 {
            self.thread_blocked_masks
                .get(&tid)
                .copied()
                .unwrap_or(self.blocked_mask)
        } else {
            self.blocked_mask
        };
        raw & !UNBLOCKABLE_SIG_MASK
    }

    #[inline]
    pub fn set_blocked_mask_for_thread(&mut self, tid: u64, is_main: bool, mask: u32) {
        let clean = mask & !UNBLOCKABLE_SIG_MASK;
        if tid != 0 {
            self.thread_blocked_masks.insert(tid, clean);
        }
        if tid == 0 || is_main || self.thread_blocked_masks.len() <= 1 {
            self.blocked_mask = clean;
        }
    }

    #[inline]
    pub fn ensure_thread_mask_entry(&mut self, main_tid: u64, tid: u64) {
        let base = self.blocked_mask_for_thread(main_tid);
        if main_tid != 0 {
            self.thread_blocked_masks.entry(main_tid).or_insert(base);
        }
        if tid != 0 {
            self.thread_blocked_masks.entry(tid).or_insert(base);
        }
    }

    #[inline]
    pub fn inherit_thread_mask_on_create(&mut self, parent_tid: u64, child_tid: u64) {
        let inherited = self.blocked_mask_for_thread(parent_tid);
        if parent_tid != 0 && parent_tid != child_tid {
            self.thread_blocked_masks
                .entry(parent_tid)
                .or_insert(inherited);
        }
        if child_tid != 0 {
            self.thread_blocked_masks.insert(child_tid, inherited);
        }
    }

    #[inline]
    pub fn remove_thread_mask(&mut self, tid: u64) {
        self.thread_blocked_masks.remove(&tid);
    }

    #[inline]
    pub fn set_blocked_mask(&mut self, mask: u32) {
        let clean = mask & !UNBLOCKABLE_SIG_MASK;
        self.blocked_mask = clean;
        if self.thread_blocked_masks.len() == 1 {
            for m in self.thread_blocked_masks.values_mut() {
                *m = clean;
            }
        }
    }

    pub fn post_signal(&mut self, sig: u32) -> BsdResult<()> {
        if sig == 0 || sig > NSIG_MAX {
            return Err(Errno::Einval);
        }
        if sig != SIGKILL && sig != SIGSTOP {
            let act = self.actions[sig as usize];
            let bit = sig_bit(sig);
            let no_thread_blocks = (self.blocked_mask & bit) == 0
                && self.thread_blocked_masks.values().all(|&m| (m & bit) == 0);
            if act.handler_rip == SIG_IGN
                || (act.handler_rip == SIG_DFL && is_default_ignore_signal(sig) && no_thread_blocks)
            {
                return Ok(());
            }
        }
        self.pending_mask |= sig_bit(sig);
        Ok(())
    }

    pub fn pop_sigwait_pending(&mut self, wait_mask: u32) -> Option<u32> {
        let matched = self.pending_mask & wait_mask;
        if matched == 0 {
            return None;
        }
        let sig = matched.trailing_zeros() + 1;
        self.pending_mask &= !sig_bit(sig);
        Some(sig)
    }

    #[inline]
    pub fn has_any_pending_raw(&self) -> bool {
        self.pending_mask != 0
    }

    #[inline]
    pub fn has_deliverable_signal(&self) -> bool {
        let eff_blocked = self.blocked_mask & !UNBLOCKABLE_SIG_MASK;
        (self.pending_mask & !eff_blocked) != 0
    }

    #[inline]
    pub fn has_thread_targeted_deliverable(&self, pid: u32, tid: u64) -> bool {
        let eff = self.blocked_mask_for_thread(tid);
        crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.has_thread_pending_signal(
            pid,
            tid,
            eff,
        )
    }

    #[inline]
    pub fn has_deliverable_for_thread(&self, pid: u32, tid: u64) -> bool {
        let eff = self.blocked_mask_for_thread(tid);
        (self.pending_mask & !eff) != 0
            || crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.has_thread_pending_signal(
                pid,
                tid,
                eff,
            )
    }

    fn resolve_disposition_for_sig(&mut self, sig: u32) -> Option<SignalDisposition> {
        if sig == SIGKILL {
            return Some(SignalDisposition::TerminateDefault { sig: SIGKILL });
        }
        let act = self.actions[sig as usize];
        if act.handler_rip == SIG_IGN {
            return None;
        }
        if act.handler_rip == SIG_DFL {
            if is_default_ignore_signal(sig) || is_default_stop_signal(sig) {
                return None;
            }
            return Some(SignalDisposition::TerminateDefault { sig });
        }
        if (act.sa_flags & crate::macos_cli_go_py_consts::SA_RESETHAND) != 0 {
            self.actions[sig as usize] = SigActionEntry::default();
        }
        Some(SignalDisposition::InvokeHandler { sig, action: act })
    }

    fn take_next_disposition_with_mask(&mut self, eff_blocked: u32) -> Option<SignalDisposition> {
        let clean_blocked = eff_blocked & !UNBLOCKABLE_SIG_MASK;
        let mut deliverable = self.pending_mask & !clean_blocked;
        if deliverable == 0 {
            return None;
        }
        if (deliverable & sig_bit(SIGKILL)) != 0 {
            self.pending_mask &= !sig_bit(SIGKILL);
            return Some(SignalDisposition::TerminateDefault { sig: SIGKILL });
        }
        for sig in 1..=NSIG_MAX {
            let bit = sig_bit(sig);
            if (deliverable & bit) == 0 {
                continue;
            }
            self.pending_mask &= !bit;
            deliverable &= !bit;
            if let Some(disp) = self.resolve_disposition_for_sig(sig) {
                return Some(disp);
            }
        }
        None
    }

    /// Dequeues the next unmasked signal disposition for `(pid, tid)`, prioritizing
    /// thread-targeted `#328 __pthread_kill` signals (e.g. Go `SIGURG`) before process-wide signals.
    pub fn take_next_disposition_for_thread(
        &mut self,
        pid: u32,
        tid: u64,
    ) -> Option<SignalDisposition> {
        let eff = self.blocked_mask_for_thread(tid);
        while let Some(tsig) = crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
            .take_thread_pending_signal(pid, tid, eff)
        {
            if let Some(disp) = self.resolve_disposition_for_sig(tsig) {
                return Some(disp);
            }
        }
        self.take_next_disposition_with_mask(eff)
    }

    /// Dequeues the next unmasked signal disposition (either invoking a registered user handler
    /// or terminating the process under `SIG_DFL` / `SIGKILL`).
    pub fn take_next_disposition(&mut self) -> Option<SignalDisposition> {
        let eff = self.blocked_mask & !UNBLOCKABLE_SIG_MASK;
        self.take_next_disposition_with_mask(eff)
    }

    /// Dequeues an unblocked pending fatal default-action signal (`SIGKILL`, or any signal at
    /// `SIG_DFL` whose default action terminates the process), leaving caught signals untouched.
    pub fn take_pending_default_terminate(&mut self) -> Option<u32> {
        let eff_blocked = self
            .thread_blocked_masks
            .values()
            .fold(self.blocked_mask, |acc, &m| acc & m)
            & !UNBLOCKABLE_SIG_MASK;
        let deliverable = self.pending_mask & !eff_blocked;
        if deliverable == 0 {
            return None;
        }
        if (deliverable & sig_bit(SIGKILL)) != 0 {
            self.pending_mask &= !sig_bit(SIGKILL);
            return Some(SIGKILL);
        }
        for sig in 1..=NSIG_MAX {
            let bit = sig_bit(sig);
            if (deliverable & bit) == 0 {
                continue;
            }
            let act = self.actions[sig as usize];
            if act.handler_rip == SIG_DFL
                && !is_default_ignore_signal(sig)
                && !is_default_stop_signal(sig)
            {
                self.pending_mask &= !bit;
                return Some(sig);
            }
        }
        None
    }
}

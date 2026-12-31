#![forbid(unsafe_code)]

//! Pending signal posting, thread-scoped delivery queries, and `SignalDisposition`
//! dequeue state machine for `SignalTable`.

use super::*;

impl SignalTable {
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
        self.set_pending_mask_tracked(self.pending_mask | sig_bit(sig));
        Ok(())
    }

    pub fn pop_sigwait_pending(&mut self, wait_mask: u32) -> Option<u32> {
        let matched = self.pending_mask & wait_mask;
        if matched == 0 {
            self.sync_pending_global_counter();
            return None;
        }
        let sig = matched.trailing_zeros() + 1;
        self.set_pending_mask_tracked(self.pending_mask & !sig_bit(sig));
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
            self.sync_pending_global_counter();
            return None;
        }
        if (deliverable & sig_bit(SIGKILL)) != 0 {
            self.set_pending_mask_tracked(self.pending_mask & !sig_bit(SIGKILL));
            return Some(SignalDisposition::TerminateDefault { sig: SIGKILL });
        }
        for sig in 1..=NSIG_MAX {
            let bit = sig_bit(sig);
            if (deliverable & bit) == 0 {
                continue;
            }
            self.set_pending_mask_tracked(self.pending_mask & !bit);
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
            self.sync_pending_global_counter();
            return None;
        }
        if (deliverable & sig_bit(SIGKILL)) != 0 {
            self.set_pending_mask_tracked(self.pending_mask & !sig_bit(SIGKILL));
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
                self.set_pending_mask_tracked(self.pending_mask & !bit);
                return Some(sig);
            }
        }
        None
    }
}

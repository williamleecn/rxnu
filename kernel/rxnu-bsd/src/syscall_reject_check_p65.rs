#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — syscall_reject enforcement & telemetry.

use super::*;

impl SyscallRejectSubsystem {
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
            let shard = &self.pid_masks[syscall_reject_shard_index(proc.pid)];
            let table = shard.0.read();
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
            .read()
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
    /// Never holds two shard locks simultaneously.
    pub fn inherit_on_fork(&self, parent_pid: u32, child_pid: u32) {
        if self.active_polarized_pids.load(Ordering::Acquire) == 0 || parent_pid == child_pid {
            return;
        }
        let parent_shard = &self.pid_masks[syscall_reject_shard_index(parent_pid)];
        let parent_mask = parent_shard.0.read().get(&parent_pid).copied();

        let child_shard = &self.pid_masks[syscall_reject_shard_index(child_pid)];
        if let Some(mask) = parent_mask {
            let mut child_table = child_shard.0.write();
            if child_table.insert(child_pid, mask).is_none() {
                self.active_polarized_pids.fetch_add(1, Ordering::AcqRel);
            }
        } else {
            if !child_shard.0.read().contains_key(&child_pid) {
                return;
            }
            let mut child_table = child_shard.0.write();
            if child_table.remove(&child_pid).is_some() {
                self.active_polarized_pids.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    /// Removes `pid`'s syscall rejection entry upon process exit/reap.
    pub fn remove_pid(&self, pid: u32) {
        if self.active_polarized_pids.load(Ordering::Acquire) == 0 {
            return;
        }
        let shard = &self.pid_masks[syscall_reject_shard_index(pid)];
        if !shard.0.read().contains_key(&pid) {
            return;
        }
        let mut table = shard.0.write();
        if table.remove(&pid).is_some() {
            self.active_polarized_pids.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Returns a snapshot of `pid`'s active `PidRejectMask`, if any.
    pub fn pid_mask_snapshot(&self, pid: u32) -> Option<PidRejectMask> {
        if self.active_polarized_pids.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.pid_masks[syscall_reject_shard_index(pid)]
            .0
            .read()
            .get(&pid)
            .copied()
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

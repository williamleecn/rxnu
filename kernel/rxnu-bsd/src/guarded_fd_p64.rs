#![forbid(unsafe_code)]

//! `GUARD_WRITE` write checks, `change_fdguard_np` transition engine, fork inheritance,
//! violation ring inspection, and `sysctl` telemetry counters for `GuardedFdSubsystem`.

use super::*;
use alloc::format;
use alloc::string::String;

impl GuardedFdSubsystem {
    /// Checks unguarded `write`, `pwrite`, `writev`, and `pwritev` against `GUARD_WRITE`.
    #[inline]
    pub fn check_unguarded_write(&self, pid: u32, fd: i32, entry: &FdEntry) -> BsdResult<()> {
        if (entry.guard_flags & GUARD_WRITE) != 0 {
            self.record_violation(pid, fd, KGUARD_EXC_WRITE, entry.guard_id, 0);
            return Err(Errno::Eperm);
        }
        Ok(())
    }

    /// Checks `#485 guarded_write_np`, `#486 guarded_pwrite_np`, and `#487 guarded_writev_np`:
    /// - Unguarded descriptor (`entry.guard_id == 0`) -> `Err(Errno::Einval)`.
    /// - `entry.guard_id != supplied_guard` -> records `KGUARD_EXC_MISMATCH`, returns `Err(Errno::Eperm)`.
    /// - Matching guard -> increments `guarded_writes` and returns `Ok(())`.
    #[inline]
    pub fn check_guarded_write(
        &self,
        pid: u32,
        fd: i32,
        entry: &FdEntry,
        supplied_guard: u64,
    ) -> BsdResult<()> {
        if entry.guard_id == 0 {
            return Err(Errno::Einval);
        }
        if entry.guard_id != supplied_guard {
            self.record_violation(pid, fd, KGUARD_EXC_MISMATCH, entry.guard_id, supplied_guard);
            return Err(Errno::Eperm);
        }
        self.guarded_writes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Executes `#444 change_fdguard_np` guard creation, rotation, or removal (`new_guard == 0 && new_flags == 0`)
    /// and optional atomic `FD_CLOEXEC` update via `fdflags_inout`.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_change_fdguard(
        &self,
        pid: u32,
        fd: i32,
        entry: &mut FdEntry,
        cur_guard: u64,
        cur_flags: u32,
        new_guard: u64,
        new_flags: u32,
        fdflags_inout: Option<&mut i32>,
    ) -> BsdResult<()> {
        if (cur_flags & !GUARD_ALL_VALID_MASK) != 0 || (new_flags & !GUARD_ALL_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if (cur_guard == 0 && cur_flags != 0) || (new_guard == 0 && new_flags != 0) {
            return Err(Errno::Einval);
        }
        if entry.guard_id != cur_guard {
            self.record_violation(pid, fd, KGUARD_EXC_MISMATCH, entry.guard_id, cur_guard);
            return Err(Errno::Eperm);
        }
        if entry.guard_flags != cur_flags {
            self.record_violation(pid, fd, KGUARD_EXC_MISMATCH, entry.guard_flags as u64, cur_flags as u64);
            return Err(Errno::Eperm);
        }

        let _ = (pid, fd);
        let prev_fd_flags = entry.fd_flags;
        if new_guard != 0 {
            // Per XNU `kern_guarded.c::change_fdguard_np`: guarding an FD forces `FD_CLOEXEC` ON
            // unconditionally and copies out `prev_fd_flags` into `*fdflagsp` regardless of input!
            if let Some(inout) = fdflags_inout {
                *inout = prev_fd_flags as i32;
            }
            entry.fd_flags |= FD_CLOEXEC;
        } else if let Some(inout) = fdflags_inout {
            // Removing the guard restores `FD_CLOEXEC` from caller-supplied `*fdflagsp`
            // and returns `prev_fd_flags` in `*fdflagsp`.
            let requested = (*inout as u32) & FD_CLOEXEC;
            entry.fd_flags = requested;
            *inout = prev_fd_flags as i32;
        } else {
            entry.fd_flags &= !FD_CLOEXEC;
        }

        entry.guard_id = new_guard;
        entry.guard_flags = new_flags;
        if new_guard != 0 {
            self.upsert_guard_entry(pid, fd, new_guard, new_flags);
        } else if self.active_guards.load(Ordering::Acquire) != 0 {
            let _ = self.remove_guard(pid, fd);
        }
        self.guard_changes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    #[inline]
    pub fn active_guard_count(&self) -> usize {
        self.active_guards.load(Ordering::Acquire)
    }

    #[inline]
    pub fn shard_for(&self, pid: u32, fd: i32) -> &GuardedFdShard {
        &self.shards[guarded_fd_shard_index(pid, fd)]
    }

    fn upsert_guard_entry(&self, pid: u32, fd: i32, guard_id: u64, guard_flags: u32) {
        let mut m = self.shard_for(pid, fd).map.write();
        let prev = m.insert(
            (pid, fd),
            FdGuardEntry {
                guard_id,
                guard_flags,
            },
        );
        if prev.is_none() {
            self.active_guards.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Registers a `(pid, fd)` guard in its SplitMix64-selected 64B-aligned `IrqRwLock` shard.
    pub fn register_guard(
        &self,
        pid: u32,
        fd: i32,
        guard_id: u64,
        guard_flags: u32,
    ) -> BsdResult<()> {
        if (guard_flags & !GUARD_ALL_VALID_MASK) != 0 || (guard_id == 0 && guard_flags != 0) {
            return Err(Errno::Einval);
        }
        if guard_id == 0 {
            return Ok(());
        }
        self.upsert_guard_entry(pid, fd, guard_id, guard_flags);
        self.guarded_opens.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Lock-free zero-guard fast-path lookup for `(pid, fd)` using shared `IrqRwLock::read()`.
    #[inline]
    pub fn lookup_guard(&self, pid: u32, fd: i32) -> Option<FdGuardEntry> {
        if self.active_guards.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.shard_for(pid, fd).map.read().get(&(pid, fd)).copied()
    }

    /// Removes a `(pid, fd)` guard from its shard, decrementing `active_guards` when present.
    #[inline]
    pub fn remove_guard(&self, pid: u32, fd: i32) -> Option<FdGuardEntry> {
        if self.active_guards.load(Ordering::Acquire) == 0 {
            return None;
        }
        let removed = self.shard_for(pid, fd).map.write().remove(&(pid, fd));
        if removed.is_some() {
            self.active_guards.fetch_sub(1, Ordering::AcqRel);
        }
        removed
    }

    /// Checks and optionally closes a sharded `(pid, fd)` guard.
    /// Returns immediately with zero locks on unguarded `close(fd)` when `active_guards == 0`.
    #[inline]
    pub fn check_close_by_key(
        &self,
        pid: u32,
        fd: i32,
        supplied_guard: Option<u64>,
    ) -> BsdResult<()> {
        if self.active_guards.load(Ordering::Acquire) == 0 {
            return if supplied_guard.is_some() {
                Err(Errno::Einval)
            } else {
                Ok(())
            };
        }
        let entry = self.shard_for(pid, fd).map.read().get(&(pid, fd)).copied();
        match (entry, supplied_guard) {
            (None, None) => Ok(()),
            (None, Some(_)) => Err(Errno::Einval),
            (Some(e), None) => {
                if (e.guard_flags & GUARD_CLOSE) != 0 {
                    self.record_violation(pid, fd, KGUARD_EXC_CLOSE, e.guard_id, 0);
                    Err(Errno::Eperm)
                } else {
                    Ok(())
                }
            }
            (Some(e), Some(g)) => {
                if g != e.guard_id {
                    self.record_violation(pid, fd, KGUARD_EXC_MISMATCH, e.guard_id, g);
                    return Err(Errno::Eperm);
                }
                let _ = self.remove_guard(pid, fd);
                self.guarded_closes.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }
    }

    /// Atomically rotates or removes a sharded `(pid, fd)` guard under its single-shard write lock.
    pub fn change_guard_by_key(
        &self,
        pid: u32,
        fd: i32,
        cur_guard: u64,
        cur_flags: u32,
        new_guard: u64,
        new_flags: u32,
    ) -> BsdResult<()> {
        if (cur_flags & !GUARD_ALL_VALID_MASK) != 0 || (new_flags & !GUARD_ALL_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if (cur_guard == 0 && cur_flags != 0) || (new_guard == 0 && new_flags != 0) {
            return Err(Errno::Einval);
        }
        let mut m = self.shard_for(pid, fd).map.write();
        let (existing_id, existing_flags) = m
            .get(&(pid, fd))
            .map(|e| (e.guard_id, e.guard_flags))
            .unwrap_or((0, 0));
        if existing_id != cur_guard {
            drop(m);
            self.record_violation(pid, fd, KGUARD_EXC_MISMATCH, existing_id, cur_guard);
            return Err(Errno::Eperm);
        }
        if existing_flags != cur_flags {
            drop(m);
            self.record_violation(
                pid,
                fd,
                KGUARD_EXC_MISMATCH,
                existing_flags as u64,
                cur_flags as u64,
            );
            return Err(Errno::Eperm);
        }
        match (existing_id == 0, new_guard == 0) {
            (true, false) => {
                m.insert(
                    (pid, fd),
                    FdGuardEntry {
                        guard_id: new_guard,
                        guard_flags: new_flags,
                    },
                );
                self.active_guards.fetch_add(1, Ordering::AcqRel);
            }
            (false, true) => {
                let _ = m.remove(&(pid, fd));
                self.active_guards.fetch_sub(1, Ordering::AcqRel);
            }
            (false, false) => {
                m.insert(
                    (pid, fd),
                    FdGuardEntry {
                        guard_id: new_guard,
                        guard_flags: new_flags,
                    },
                );
            }
            (true, true) => {}
        }
        self.guard_changes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Immutable close-on-fork predicate: `GUARD_CLOSE` descriptors are omitted from `fork()` children.
    #[inline]
    pub const fn should_inherit_on_fork(entry: &FdEntry) -> bool {
        (entry.guard_flags & GUARD_CLOSE) == 0
    }

    /// Returns chronologically ordered (`oldest..=newest`) recorded `EXC_GUARD` events from the ring.
    pub fn recent_violations(&self) -> Vec<GuardViolationEvent> {
        if self.recorded_violations.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        self.ring.read().snapshot()
    }

    /// Returns the most recently recorded `GuardViolationEvent`, if any.
    pub fn last_violation(&self) -> Option<GuardViolationEvent> {
        if self.recorded_violations.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.ring.read().last()
    }

    /// Returns the number of events currently retained in the 32-entry ring buffer (`0..=32`).
    #[inline]
    pub fn violation_ring_len(&self) -> usize {
        self.recorded_violations.load(Ordering::Acquire)
    }

    #[inline]
    pub fn guarded_opens(&self) -> u64 {
        self.guarded_opens.load(Ordering::Acquire)
    }

    #[inline]
    pub fn guarded_closes(&self) -> u64 {
        self.guarded_closes.load(Ordering::Acquire)
    }

    #[inline]
    pub fn guarded_writes(&self) -> u64 {
        self.guarded_writes.load(Ordering::Acquire)
    }

    #[inline]
    pub fn guard_changes(&self) -> u64 {
        self.guard_changes.load(Ordering::Acquire)
    }

    #[inline]
    pub fn total_violations(&self) -> u64 {
        self.total_violations.load(Ordering::Acquire)
    }

    #[inline]
    pub fn exc_nocloexec_count(&self) -> u64 {
        self.exc_nocloexec.load(Ordering::Acquire)
    }

    #[inline]
    pub fn last_exc_code(&self) -> u64 {
        self.last_exc_code.load(Ordering::Acquire)
    }

    /// Formats `sysctl kern.guarded_fd_summary` (`[1, 156]`).
    pub fn telemetry_summary(&self) -> String {
        format!(
            "opens={} closes={} writes={} changes={} violations={} exc_close={} exc_dup={} exc_write={} exc_fileport={} exc_ipc={} exc_mismatch={} last_exc_code=0x{:x}",
            self.guarded_opens.load(Ordering::Acquire),
            self.guarded_closes.load(Ordering::Acquire),
            self.guarded_writes.load(Ordering::Acquire),
            self.guard_changes.load(Ordering::Acquire),
            self.total_violations.load(Ordering::Acquire),
            self.exc_close.load(Ordering::Acquire),
            self.exc_dup.load(Ordering::Acquire),
            self.exc_write.load(Ordering::Acquire),
            self.exc_fileport.load(Ordering::Acquire),
            self.exc_socket_ipc.load(Ordering::Acquire),
            self.exc_mismatch.load(Ordering::Acquire),
            self.last_exc_code.load(Ordering::Acquire),
        )
    }

    /// Returns the number of active `vnguard` vnode guards across all 16 shards.
    #[inline]
    pub fn active_vnguard_count(&self) -> usize {
        self.active_vnguards.load(Ordering::Acquire)
    }

    /// Returns the total number of recorded `vnguard` policy violations.
    #[inline]
    pub fn vnguard_violation_count(&self) -> u64 {
        self.vnguard_violations.load(Ordering::Acquire)
    }

    #[inline]
    pub fn vnguard_shard_for(&self, key: &str) -> &VnodeGuardShard {
        &self.vnguard_shards[vnguard_shard_index(key)]
    }

    /// Darwin 25 `vng_policy_syscall` (`xnu/bsd/kern/kern_guarded.c`):
    /// - `VNG_SYSC_PING` -> `Ok(0)`
    /// - `VNG_SYSC_SET_GUARD` -> validates `(vng_flags & !VNG_ALL) == 0`; when `vng_flags != 0`,
    ///   requires `guard_value != 0` (`EINVAL` otherwise) and inserts/updates the guard (requiring
    ///   matching `guard_value` if already guarded, else `EPERM`). When `vng_flags == 0`, clears
    ///   the guard if `guard_value` matches (else `EPERM`).
    /// - `VNG_SYSC_GET_ATTR` -> returns current `vng_flags` under shared `.read()` (0 locks if empty).
    pub fn vnguard_syscall(
        &self,
        pid: u32,
        call: u32,
        path_or_fd: &str,
        vng_flags: u32,
        guard_value: u64,
    ) -> BsdResult<u32> {
        match call {
            VNG_SYSC_PING => Ok(0),
            VNG_SYSC_SET_GUARD => {
                if (vng_flags & !VNG_ALL) != 0 {
                    return Err(Errno::Einval);
                }
                if vng_flags != 0 && guard_value == 0 {
                    return Err(Errno::Einval);
                }
                let mut m = self.vnguard_shard_for(path_or_fd).map.write();
                if vng_flags == 0 {
                    match m.get(path_or_fd) {
                        Some(existing) if existing.guard_value == guard_value => {
                            let _ = m.remove(path_or_fd);
                            self.active_vnguards.fetch_sub(1, Ordering::AcqRel);
                            Ok(0)
                        }
                        Some(existing) => {
                            let expected = existing.guard_value;
                            drop(m);
                            self.vnguard_violations.fetch_add(1, Ordering::Relaxed);
                            self.record_violation(pid, -1, KGUARD_EXC_MISMATCH, expected, guard_value);
                            Err(Errno::Eperm)
                        }
                        None => Ok(0),
                    }
                } else {
                    if let Some(existing) = m.get(path_or_fd) {
                        if existing.guard_value != guard_value {
                            let expected = existing.guard_value;
                            drop(m);
                            self.vnguard_violations.fetch_add(1, Ordering::Relaxed);
                            self.record_violation(pid, -1, KGUARD_EXC_MISMATCH, expected, guard_value);
                            return Err(Errno::Eperm);
                        }
                    }
                    let prev = m.insert(
                        String::from(path_or_fd),
                        VnodeGuardEntry {
                            owner_pid: pid,
                            guard_value,
                            vng_flags,
                        },
                    );
                    if prev.is_none() {
                        self.active_vnguards.fetch_add(1, Ordering::AcqRel);
                    }
                    Ok(vng_flags)
                }
            }
            VNG_SYSC_GET_ATTR => {
                if self.active_vnguards.load(Ordering::Acquire) == 0 {
                    return Ok(0);
                }
                let flags = self
                    .vnguard_shard_for(path_or_fd)
                    .map
                    .read()
                    .get(path_or_fd)
                    .map(|e| e.vng_flags)
                    .unwrap_or(0);
                Ok(flags)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Enforces Darwin 25 `vnguard` protection on `path` for operation `op_flag`.
    /// Takes 0 locks on the fast path when `active_vnguards == 0`.
    #[inline]
    pub fn check_vnode_guard(&self, caller_pid: u32, path: &str, op_flag: u32) -> BsdResult<()> {
        if self.active_vnguards.load(Ordering::Acquire) == 0 {
            return Ok(());
        }
        let entry = self.vnguard_shard_for(path).map.read().get(path).copied();
        let Some(e) = entry else {
            return Ok(());
        };
        let masked = e.vng_flags & op_flag;
        if masked == 0 {
            return Ok(());
        }
        let is_other_only = (masked & (VNG_WRITE_OTHER | VNG_TRUNC_OTHER)) != 0
            && (masked & !(VNG_WRITE_OTHER | VNG_TRUNC_OTHER)) == 0;
        if is_other_only && caller_pid == e.owner_pid {
            return Ok(());
        }
        self.vnguard_violations.fetch_add(1, Ordering::Relaxed);
        self.record_violation(caller_pid, -1, masked, e.guard_value, 0);
        Err(Errno::Eperm)
    }

    /// Removes all `vnguard` entries owned by `pid`.
    /// Takes 0 locks when `active_vnguards == 0`.
    pub fn on_process_exit(&self, pid: u32) {
        if self.active_vnguards.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut removed = 0usize;
        for shard in &self.vnguard_shards {
            let mut m = shard.map.write();
            let before = m.len();
            m.retain(|_, e| e.owner_pid != pid);
            removed += before - m.len();
        }
        if removed > 0 {
            self.active_vnguards.fetch_sub(removed, Ordering::AcqRel);
        }
    }
}

#![forbid(unsafe_code)]

//! `os_workgroup` / `thread_group` lifecycle, `sysctl` control wire application,
//! process-exit cleanup, and `sysctl [1, 209]` telemetry counters.

use super::*;
use alloc::format;
use alloc::string::String;

use crate::errno::{BsdResult, Errno};

impl ThreadRtWorkgroupSubsystem {
    /// Registers a new `os_workgroup` / `thread_group` `wg_id` owned by `owner_pid` with periodic
    /// deadline `interval_ns` (`wg_id != 0 && interval_ns >= 100_000`, `Eexist` on duplicate `wg_id`).
    pub fn create_workgroup_raw(
        &self,
        owner_pid: u32,
        wg_id: u32,
        interval_ns: u64,
    ) -> BsdResult<()> {
        if wg_id == WORKGROUP_ID_NULL || interval_ns < WORKGROUP_MIN_INTERVAL_NS {
            return Err(Errno::Einval);
        }
        let mut guard = self.inner.write();
        if guard.workgroups.contains_key(&wg_id) {
            return Err(Errno::Eexist);
        }
        guard.workgroups.insert(
            wg_id,
            WorkgroupRecord {
                owner_pid,
                interval_ns,
                members: BTreeMap::new(),
            },
        );
        Ok(())
    }

    /// Joins `(pid, tid)` to `os_workgroup` `wg_id`, auto-creating `wg_id` with default `10ms`
    /// (`10_000_000` ns) audio/display interval if not yet registered, and returning a monotonic
    /// `join_token >= 1` (`Ebusy` if `(pid, tid)` is already joined to `wg_id`).
    pub fn join_workgroup_raw(&self, pid: u32, tid: u64, wg_id: u32) -> BsdResult<u64> {
        if wg_id == WORKGROUP_ID_NULL {
            return Err(Errno::Einval);
        }
        let mut guard = self.inner.write();
        let token = guard.next_join_token;
        let wg = guard.workgroups.entry(wg_id).or_insert_with(|| WorkgroupRecord {
            owner_pid: pid,
            interval_ns: WORKGROUP_DEFAULT_INTERVAL_NS,
            members: BTreeMap::new(),
        });
        if wg.members.contains_key(&(pid, tid)) {
            return Err(Errno::Ebusy);
        }
        wg.members.insert((pid, tid), token);
        guard.next_join_token = token.saturating_add(1);
        drop(guard);

        self.wg_joins.fetch_add(1, Ordering::Relaxed);
        Ok(token)
    }

    /// Removes `(pid, tid)` from `os_workgroup` `wg_id` after verifying `join_token`
    /// (`Enoent` if workgroup or membership does not exist, `Einval` on `join_token` mismatch).
    pub fn leave_workgroup_raw(
        &self,
        pid: u32,
        tid: u64,
        wg_id: u32,
        join_token: u64,
    ) -> BsdResult<()> {
        if wg_id == WORKGROUP_ID_NULL {
            return Err(Errno::Einval);
        }
        let mut guard = self.inner.write();
        let wg = guard.workgroups.get_mut(&wg_id).ok_or(Errno::Enoent)?;
        let &expected = wg.members.get(&(pid, tid)).ok_or(Errno::Enoent)?;
        if expected != join_token {
            return Err(Errno::Einval);
        }
        wg.members.remove(&(pid, tid));
        drop(guard);

        self.wg_leaves.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Decodes a 24-byte `ThreadRtCtlWire` written via `sysctl [1, 209]` `newp`/`newlen` and
    /// dispatches `THPOL_OP_*` on behalf of `pid`.
    pub fn apply_sysctl_ctl_wire(&self, pid: u32, raw: &[u8]) -> BsdResult<()> {
        let wire = ThreadRtCtlWire::decode(raw).ok_or(Errno::Einval)?;
        let tid = wire.tid as u64;
        match wire.op {
            THPOL_OP_SET_RT_CONSTRAINT => self
                .set_thread_policy_raw(
                    pid,
                    tid,
                    THREAD_TIME_CONSTRAINT_POLICY,
                    &[wire.arg0, wire.arg1, wire.arg2, wire.arg3],
                )
                .map_err(Errno::from_kern_return),
            THPOL_OP_SET_AFFINITY => self
                .set_thread_policy_raw(pid, tid, THREAD_AFFINITY_POLICY, &[wire.arg0])
                .map_err(Errno::from_kern_return),
            THPOL_OP_WORKGROUP_JOIN => self.join_workgroup_raw(pid, tid, wire.arg0).map(|_| ()),
            THPOL_OP_WORKGROUP_LEAVE => {
                let join_token = (wire.arg1 as u64) | ((wire.arg2 as u64) << 32);
                self.leave_workgroup_raw(pid, tid, wire.arg0, join_token)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Reclaims all thread policies, Band `97` EDF registrations, and owned/joined `os_workgroup`
    /// memberships belonging to `pid` on process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if self.inner.active() == 0 {
            return;
        }
        let has_any = {
            let guard = self.inner.read();
            guard
                .threads
                .range((pid, 0)..=(pid, u64::MAX))
                .next()
                .is_some()
                || guard.workgroups.values().any(|wg| {
                    wg.owner_pid == pid
                        || wg.members.range((pid, 0)..=(pid, u64::MAX)).next().is_some()
                })
        };
        if !has_any {
            return;
        }
        let mut guard = self.inner.write();
        guard.threads.retain(|&(t_pid, _), _| t_pid != pid);
        guard.workgroups.retain(|_, wg| {
            wg.members.retain(|&(m_pid, _), _| m_pid != pid);
            if wg.owner_pid == pid {
                if let Some((&(surviving_pid, _), _)) = wg.members.iter().next() {
                    wg.owner_pid = surviving_pid;
                    true
                } else {
                    false
                }
            } else {
                true
            }
        });
    }

    /// Returns the number of threads currently promoted to Band `97` EDF realtime mode.
    #[inline]
    pub fn rt_threads_count(&self) -> usize {
        if self.inner.active() == 0 {
            return 0;
        }
        self.inner
            .read()
            .threads
            .values()
            .filter(|st| st.rt_constraint.is_some())
            .count()
    }

    /// Returns the number of currently active `os_workgroup` / `thread_group` instances.
    #[inline]
    pub fn active_workgroups_count(&self) -> usize {
        if self.inner.active() == 0 {
            return 0;
        }
        self.inner.read().workgroups.len()
    }

    /// Returns the periodic frame interval (ns) configured for `wg_id`, if active.
    #[inline]
    pub fn workgroup_interval_ns(&self, wg_id: u32) -> Option<u64> {
        if self.inner.active() == 0 {
            return None;
        }
        self.inner
            .read()
            .workgroups
            .get(&wg_id)
            .map(|wg| wg.interval_ns)
    }

    /// Returns cumulative successful `thread_policy_set` calls.
    #[inline]
    pub fn policy_sets_count(&self) -> u64 {
        self.policy_sets.load(Ordering::Relaxed)
    }

    /// Returns cumulative successful `thread_policy_get` calls.
    #[inline]
    pub fn policy_gets_count(&self) -> u64 {
        self.policy_gets.load(Ordering::Relaxed)
    }

    /// Returns cumulative `THREAD_AFFINITY_POLICY` cache-tag bind calls.
    #[inline]
    pub fn affinity_binds_count(&self) -> u64 {
        self.affinity_binds.load(Ordering::Relaxed)
    }

    /// Returns cumulative successful `os_workgroup` join operations.
    #[inline]
    pub fn wg_joins_count(&self) -> u64 {
        self.wg_joins.load(Ordering::Relaxed)
    }

    /// Returns cumulative successful `os_workgroup` leave operations.
    #[inline]
    pub fn wg_leaves_count(&self) -> u64 {
        self.wg_leaves.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.thread_rt_workgroup_summary` (`[1, 209]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "rt_threads={} active_workgroups={} policy_sets={} policy_gets={} affinity_binds={} wg_joins={} wg_leaves={}",
            self.rt_threads_count(),
            self.active_workgroups_count(),
            self.policy_sets_count(),
            self.policy_gets_count(),
            self.affinity_binds_count(),
            self.wg_joins_count(),
            self.wg_leaves_count(),
        )
    }

    /// Alias for `format_summary` returning `sysctl kern.thread_rt_workgroup_summary` (`[1, 209]`).
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}

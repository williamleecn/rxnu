//! Process `wait4` / `waitid` Child Reaping & Liveness Helpers for `RamFs`.

use super::*;

impl RamFs {
    pub fn reap_child_for_parent(
        &self,
        caller_pid: u32,
        caller_pgid: u32,
        req_pid: i32,
        peek_only: bool,
    ) -> Option<ExitedChildInfo> {
        if self.exited_children.is_empty_lockfree() {
            return None;
        }
        if peek_only {
            let g = self.exited_children.read();
            return g
                .values()
                .find(|rec| {
                    Self::child_matches_wait_selector(
                        rec.pid,
                        rec.ppid,
                        rec.pgid,
                        caller_pid,
                        caller_pgid,
                        req_pid,
                    )
                })
                .copied();
        }
        let mut g = self.exited_children.write();
        let matched_pid = g
            .values()
            .find(|rec| {
                Self::child_matches_wait_selector(
                    rec.pid,
                    rec.ppid,
                    rec.pgid,
                    caller_pid,
                    caller_pgid,
                    req_pid,
                )
            })
            .map(|rec| rec.pid)?;
        let res = g.remove(&matched_pid);
        drop(g);
        self.exited_dirty.write().remove(&matched_pid);
        self.rlimit_ledger.cleanup_on_exit(matched_pid);
        res
    }

    pub fn reap_child_exit(&self, pid: i32) -> Option<(u32, i32)> {
        self.reap_child_for_parent(0, 0, pid, false)
            .map(|info| (info.pid, info.wstatus))
    }

    pub fn has_live_children_for_parent(
        &self,
        caller_pid: u32,
        caller_pgid: u32,
        req_pid: i32,
    ) -> bool {
        let g = self.proc_signals.read();
        g.iter().any(|(&cpid, m)| {
            cpid != caller_pid
                && m.sigs.strong_count() > 0
                && Self::child_matches_wait_selector(
                    cpid,
                    m.ppid.load(Ordering::Acquire),
                    m.pgid.load(Ordering::Acquire),
                    caller_pid,
                    caller_pgid,
                    req_pid,
                )
        })
    }

    pub fn peek_exited_or_missing_proc_wstatus(&self, pid: u32) -> Option<i32> {
        if let Some(info) = self.exited_children.get_copied(pid) {
            return Some(info.wstatus);
        }
        (!self.proc_signals.read().contains_key(&pid)).then_some(0)
    }
}

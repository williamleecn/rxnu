#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — child exit recording & wait selector helpers.

use super::*;

impl RamFs {
    pub fn record_child_exit_for_proc(
        &self,
        pid: u32,
        fallback_ppid: u32,
        fallback_pgid: u32,
        fallback_uid: u32,
        wstatus: i32,
    ) {
        let (ppid, pgid, uid, dirty_st, gid, comm_s) = {
            let mut g = self.proc_signals.write();
            let resolved = if let Some(m) = g.get(&pid) {
                (
                    m.ppid.load(Ordering::Acquire),
                    m.pgid.load(Ordering::Acquire),
                    m.uid.load(Ordering::Acquire),
                    m.dirty_state.load(Ordering::Acquire),
                    m.gid.load(Ordering::Acquire),
                    m.comm.read().clone(),
                )
            } else {
                (fallback_ppid, fallback_pgid, fallback_uid, 0, 0, String::new())
            };
            if pid != 1 {
                for (&other_pid, meta) in g.iter_mut() {
                    if other_pid != pid && meta.ppid.load(Ordering::Acquire) == pid {
                        meta.ppid.store(1, Ordering::Release);
                    }
                }
            }
            g.remove(&pid);
            resolved
        };

        {
            let mut ex = self.exited_children.write();
            if pid != 1 {
                for rec in ex.values_mut() {
                    if rec.ppid == pid {
                        rec.ppid = 1;
                    }
                }
            }
            ex.insert(
                pid,
                ExitedChildInfo {
                    pid,
                    ppid,
                    pgid,
                    uid,
                    wstatus,
                },
            );
        }

        self.exited_dirty.write().insert(pid, (dirty_st, gid, comm_s));
        if ppid != 0 && ppid != pid {
            let _ = self.signal_pid(ppid, SIGCHLD);
        }
        self.mach_exc.cleanup_on_exit(pid);
        self.sysv_shm.cleanup_on_exec_or_exit(pid);
        self.phase21.on_process_exit(pid);
        self.phase22.on_process_exit(self, pid, uid, wstatus);
        self.phase23.on_process_exit(pid);
        self.phase24.on_process_exit(pid);
        self.phase25.on_process_exit(pid);
        self.phase26.on_process_exit(pid);
        self.phase27.on_process_exit(pid);
        self.phase28.on_process_exit(pid);
        self.phase29.on_process_exit(pid);
        self.phase30.on_process_exit(pid);
        self.phase31.on_process_exit(pid);
        self.phase32.on_process_exit(pid);
        self.phase33.on_process_exit(pid);
        self.phase34.on_process_exit(pid);
        self.phase35.on_process_exit(pid);
        self.phase36.on_process_exit(pid);
        self.phase37.on_process_exit(pid);
        self.phase38.on_process_exit(pid);
        self.phase39.on_process_exit(pid);
        self.phase40.on_process_exit(pid);
        self.phase41.on_process_exit(pid);
        crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.on_process_exit(pid);
        crate::macos_cli_clang_git::drop_shared_file_mmaps_for_pid(pid);
        crate::syscall::rlimit_rusage_p66::cleanup_darwin_nonui(pid);
        crate::syscall::timer_cred_pgrp_p67::clear_proc_itimers(pid);
        crate::posix_spawn_abi::clear_spawn_policy_for_pid(pid);
        self.broadcast_proc_kevent(pid, NOTE_EXIT, wstatus as i64);
    }

    pub fn record_child_exit(&self, pid: u32, exit_code: i32) {
        self.record_child_exit_for_proc(pid, 1, pid, 0, exit_code);
    }

    #[inline]
    pub(crate) fn child_matches_wait_selector(
        rec_pid: u32,
        rec_ppid: u32,
        rec_pgid: u32,
        caller_pid: u32,
        caller_pgid: u32,
        req_pid: i32,
    ) -> bool {
        if caller_pid != 0 && rec_ppid != caller_pid {
            return false;
        }
        if req_pid > 0 {
            rec_pid == (req_pid as u32)
        } else if req_pid == -1 {
            true
        } else if req_pid == 0 {
            rec_pgid == caller_pgid
        } else {
            rec_pgid == ((-req_pid) as u32)
        }
    }

    pub fn reap_child_or_traced_stop(
        &self,
        caller_pid: u32,
        caller_pgid: u32,
        req_pid: i32,
        options: i32,
        peek_only: bool,
    ) -> Option<ExitedChildInfo> {
        if let Some(stopped) =
            self.mach_exc
                .take_traced_stop_for_wait(self, caller_pid, req_pid, options, peek_only)
        {
            return Some(stopped);
        }
        self.reap_child_for_parent(caller_pid, caller_pgid, req_pid, peek_only)
    }
}

#![forbid(unsafe_code)]

//! Darwin Signal Management (`sigaction`/`sigprocmask`/`kill`) & `kqueue`/`kevent`/`kevent64`/`kevent_qos` Syscalls.

mod kevent_eval;
mod p64_ext;

pub(crate) struct KeventEvalOutcome {
    pub out_count: usize,
    pub wait_ns: Option<u64>,
    pub earliest_timer_dl_ns: Option<u64>,
}

pub(super) struct KqProbeSnapshot {
    pub fd_poll: Vec<(i32, (usize, bool))>,
    pub fd_sock: Vec<(i32, Option<rxnu_net::SockEventState>)>,
    pub fd_vnode: Vec<(i32, Option<String>)>,
    pub mp_snap: Option<crate::kqueue::MachPortPollSnapshot>,
}

impl KqProbeSnapshot {
    pub(super) fn capture(
        proc: &Arc<BsdProcess>,
        kq: &KqueueInstance,
        changes: &[KeventQosWire],
    ) -> Self {
        let targets = kq.snapshot_poll_targets(changes);
        let (fd_poll, fd_sock, fd_vnode) = if targets.needs_fds() {
            let fds_guard = proc.fds.lock();
            (
                targets.rw_fds.iter().map(|&fd| (fd, fds_guard.poll_fd_readiness(fd))).collect(),
                targets.sock_fds.iter().map(|&fd| (fd, fds_guard.poll_fd_sock_state(fd))).collect(),
                targets.vnode_fds.iter().map(|&fd| (fd, fds_guard.canonical_vnode_path_for_fd(fd))).collect(),
            )
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };
        let mp_snap = if targets.needs_ipc() {
            let ipc = proc.task.ipc.lock();
            let mut snap = crate::kqueue::MachPortPollSnapshot::default();
            for &(port, want_count) in &targets.mach_ports {
                if want_count {
                    snap.pending_counts.push((port, ipc.pending_messages_on_port_or_pset(PortName(port)).unwrap_or(0)));
                } else {
                    snap.first_ready.push((port, ipc.first_ready_member_on_port_or_pset(PortName(port)).map(|m| m.raw())));
                }
            }
            Some(snap)
        } else {
            None
        };
        Self { fd_poll, fd_sock, fd_vnode, mp_snap }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn eval(
        &self,
        kq: &KqueueInstance,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        changes: &[KeventQosWire],
        max_events: usize,
        error_events_only: bool,
        in_flight_owner_tid: Option<u64>,
    ) -> Vec<KeventQosWire> {
        let poll_cb = |fd: i32| self.fd_poll.iter().find(|&&(f, _)| f == fd).map(|&(_, r)| r).unwrap_or((0, false));
        let sock_cb = |fd: i32| self.fd_sock.iter().find(|&&(f, _)| f == fd).and_then(|&(_, s)| s);
        let vnode_cb = |fd: i32| self.fd_vnode.iter().find(|&&(f, _)| f == fd).and_then(|(_, p)| p.clone());
        kq.process_qos_snapshot_for_tid(
            self.mp_snap.as_ref(),
            Some(&poll_cb),
            Some(&sock_cb),
            Some(&vnode_cb),
            vm_read_u64,
            changes,
            max_events,
            error_events_only,
            in_flight_owner_tid,
        )
    }
}

use super::*;

impl XnuSyscallRouter {
    pub(super) fn try_handle_kq_sig_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        _stats: &mut SyscallStats,
        is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let mut handled = true;
        let res: BsdResult<i64> = (|| {
            match num {
                SYS_SIGACTION => {
                    let sig = frame.arg0_rdi as u32;
                    let act_uptr = frame.arg1_rsi;
                    let oact_uptr = frame.arg2_rdx;
                    let prev = if act_uptr != 0 {
                        let b = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(act_uptr, 24)
                            .map_err(Errno::from_kern_return)?;
                        let new_entry = SigActionEntry {
                            handler_rip: u64::from_le_bytes(b[0..8].try_into().unwrap()),
                            tramp_rip: u64::from_le_bytes(b[8..16].try_into().unwrap()),
                            sa_mask: u32::from_le_bytes(b[16..20].try_into().unwrap()),
                            sa_flags: i32::from_le_bytes(b[20..24].try_into().unwrap()),
                        };
                        proc.signals.lock().set_action(sig, new_entry)?
                    } else {
                        proc.signals.lock().get_action(sig)?
                    };
                    if oact_uptr != 0 {
                        if is_native {
                            let mut ob = [0u8; 16];
                            ob[0..8].copy_from_slice(&prev.handler_rip.to_le_bytes());
                            ob[8..12].copy_from_slice(&prev.sa_mask.to_le_bytes());
                            ob[12..16].copy_from_slice(&prev.sa_flags.to_le_bytes());
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(oact_uptr, &ob)
                                .map_err(Errno::from_kern_return)?;
                        } else {
                            let mut ob = [0u8; 24];
                            ob[0..8].copy_from_slice(&prev.handler_rip.to_le_bytes());
                            ob[8..16].copy_from_slice(&prev.tramp_rip.to_le_bytes());
                            ob[16..20].copy_from_slice(&prev.sa_mask.to_le_bytes());
                            ob[20..24].copy_from_slice(&prev.sa_flags.to_le_bytes());
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(oact_uptr, &ob)
                                .map_err(Errno::from_kern_return)?;
                        }
                    }
                    Ok(0)
                }

                SYS_SIGPROCMASK => {
                    let how = frame.arg0_rdi as i32;
                    let set_uptr = frame.arg1_rsi;
                    let oset_uptr = frame.arg2_rdx;
                    sig_poll_iov_p70::precheck_sigprocmask(how, set_uptr, oset_uptr)?;
                    let main_tid = proc.main_tid();
                    let tid = self.current_active_tid().unwrap_or(main_tid);
                    let prev = proc.signals.lock().blocked_mask_for_thread(tid);
                    if set_uptr != 0 {
                        let b = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(set_uptr, 4)
                            .map_err(Errno::from_kern_return)?;
                        let mask = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                        let mut sigs = proc.signals.lock();
                        let cur = sigs.blocked_mask_for_thread(tid);
                        let next = match how {
                            1 => cur | mask,
                            2 => cur & !mask,
                            3 => mask,
                            _ => return Err(Errno::Einval),
                        };
                        if tid != main_tid {
                            let m = sigs.blocked_mask_for_thread(main_tid);
                            sigs.set_blocked_mask_for_thread(main_tid, true, m);
                            proc.nonmain_sigmask_epoch
                                .fetch_add(1, core::sync::atomic::Ordering::Release);
                        }
                        sigs.set_blocked_mask_for_thread(tid, tid == main_tid, next);
                    }
                    if oset_uptr != 0 {
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(oset_uptr, &prev.to_le_bytes())
                            .map_err(Errno::from_kern_return)?;
                    }
                    Ok(0)
                }

                SYS_SIGWAIT | SYS_SIGWAIT_NOCANCEL => super::sync_sig_p72::handle_sys_sigwait_p72(proc, frame),

                SYS_KILL => super::sync_sig_p72::handle_sys_kill_p72(proc, frame),

                SYS_KQUEUE => {
                    let fd = proc.fds.lock().alloc_kqueue()?;
                    Ok(fd as i64)
                }
                SYS_GUARDED_KQUEUE_NP => {
                    let guard_id = if frame.arg0_rdi != 0 {
                        proc.task
                            .vm
                            .lock()
                            .read_user_u64(frame.arg0_rdi)
                            .map_err(Errno::from_kern_return)?
                    } else {
                        0
                    };
                    let guard_flags = frame.arg1_rsi as u32;
                    let fd = proc
                        .fds
                        .lock()
                        .alloc_guarded_kqueue(guard_id, guard_flags, true)?;
                    Ok(fd as i64)
                }

                SYS_KEVENT | SYS_KEVENT64 => {
                    let is_64 = num == SYS_KEVENT64;
                    let mut out = if is_64 {
                        self.evaluate_kevent64_once(proc, frame, true)?
                    } else {
                        self.evaluate_kevent_once(proc, frame, true)?
                    };
                    if out.out_count == 0
                        && out.wait_ns != Some(0)
                        && !crate::sched::is_multi_task_preempt_active()
                    {
                        let active_tid =
                            self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                        let start_ns = monotonic_ns();
                        let deadline_opt = match out.wait_ns {
                            Some(w) => Some(start_ns.saturating_add(w)),
                            None if !is_64 => Some(
                                out.earliest_timer_dl_ns
                                    .unwrap_or_else(|| start_ns.saturating_add(250_000_000)),
                            ),
                            None => None,
                        };
                        if let Some(deadline) = deadline_opt {
                            let mut stagnant_spins = 0u32;
                            while {
                                let cur_ns = monotonic_ns();
                                if cur_ns == start_ns {
                                    stagnant_spins += 1;
                                    stagnant_spins < 8
                                } else {
                                    cur_ns < deadline
                                }
                            } {
                                pump_hw_network_io();
                                let _ = proc.vfs.poll_console_serial_rx();
                                if proc
                                    .signals
                                    .lock()
                                    .has_deliverable_for_thread(proc.pid, active_tid)
                                {
                                    return Err(Errno::Eintr);
                                }
                                out = if is_64 {
                                    self.evaluate_kevent64_once(proc, frame, false)?
                                } else {
                                    self.evaluate_kevent_once(proc, frame, false)?
                                };
                                if out.out_count > 0 {
                                    break;
                                }
                                rxnu_hal::arch::wait_for_interrupt_once();
                            }
                        }
                    }
                    Ok(out.out_count as i64)
                }

                SYS_KEVENT_QOS | SYS_KEVENT_ID => self.handle_kevent_qos_or_id(proc, num, frame),

                _ => {
                    handled = false;
                    Ok(0)
                }
            }
        })();
        if handled { Some(res) } else { None }
    }
}

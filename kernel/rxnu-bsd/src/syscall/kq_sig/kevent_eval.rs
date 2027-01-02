#![forbid(unsafe_code)]

//! Single-Pass `kevent` & `kevent64` Evaluation Helpers for `XnuSyscallRouter`.

use super::super::*;
use super::KeventEvalOutcome;
use crate::vfs::RamFs;

impl XnuSyscallRouter {
    pub(crate) fn evaluate_kevent_once(
        &self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
        apply_changes: bool,
    ) -> BsdResult<KeventEvalOutcome> {
        pump_hw_network_io();
        let kq_fd = frame.arg0_rdi as i32;
        let ch_ptr = frame.arg1_rsi;
        let raw_nchanges = frame.arg2_rdx as i32;
        let ev_ptr = frame.arg3_r10;
        let raw_nevents = frame.arg4_r8 as i32;
        let timeout_va = frame.arg5_r9;
        if raw_nchanges < 0 || raw_nevents < 0 {
            return Err(Errno::Einval);
        }
        let nchanges = if apply_changes {
            (raw_nchanges as usize).min(64)
        } else {
            0
        };
        let nevents = if ev_ptr == 0 || raw_nevents <= 0 {
            0
        } else {
            (raw_nevents as usize).min(64)
        };

        let kq = proc.fds.lock().get_kqueue(kq_fd)?;
        let raw_wait_ns = if timeout_va == 0 {
            None
        } else {
            let tb = proc
                .task
                .vm
                .lock()
                .read_user_bytes(timeout_va, 16)
                .map_err(Errno::from_kern_return)?;
            let tv_sec = i64::from_le_bytes(tb[0..8].try_into().unwrap());
            let tv_nsec = i64::from_le_bytes(tb[8..16].try_into().unwrap());
            if tv_sec < 0 || !(0..1_000_000_000).contains(&tv_nsec) {
                return Err(Errno::Einval);
            }
            Some(
                (tv_sec as u64)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(tv_nsec as u64),
            )
        };

        let mut changes = Vec::with_capacity(nchanges);
        if ch_ptr != 0 && nchanges > 0 {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(ch_ptr, nchanges * KeventWire::SIZE)
                .map_err(Errno::from_kern_return)?;
            for chunk in raw.chunks_exact(KeventWire::SIZE) {
                changes.push(KeventWire::decode(chunk)?);
            }
        }
        let mut ready = {
            let fds_guard = proc.fds.lock();
            let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
            let sock_cb = |fd: i32| fds_guard.poll_fd_sock_state(fd);
            let vnode_cb = |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
            kq.process_kevent_with_lowat_and_vm(
                &proc.task.ipc.lock(),
                Some(&poll_cb),
                Some(&sock_cb),
                Some(&vnode_cb),
                &changes,
                nevents,
            )
        };
        let mut late_proc = false;
        for c in &changes {
            if (c.flags & (crate::kqueue::EV_ADD | crate::kqueue::EV_ENABLE)) != 0
                && (c.flags & crate::kqueue::EV_DELETE) == 0
                && c.filter == crate::kqueue::EVFILT_PROC
            {
                if let Some(ws) = proc.vfs.peek_exited_or_missing_proc_wstatus(c.ident as u32) {
                    kq.notify_proc_exit(c.ident as u32, ws);
                    late_proc = true;
                }
            }
        }
        if late_proc && ready.len() < nevents {
            let fds_guard = proc.fds.lock();
            let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
            let sock_cb = |fd: i32| fds_guard.poll_fd_sock_state(fd);
            let vnode_cb = |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
            ready.extend(kq.process_kevent_with_lowat_and_vm(
                &proc.task.ipc.lock(),
                Some(&poll_cb),
                Some(&sock_cb),
                Some(&vnode_cb),
                &[],
                nevents - ready.len(),
            ));
        }
        if ev_ptr != 0 && !ready.is_empty() {
            let mut out_bytes = Vec::with_capacity(ready.len() * KeventWire::SIZE);
            for ev in &ready {
                ev.encode(&mut out_bytes);
            }
            proc.task
                .vm
                .lock()
                .write_user_bytes(ev_ptr, &out_bytes)
                .map_err(Errno::from_kern_return)?;
        }
        if !changes.is_empty() || !ready.is_empty() {
            let ch_t: Vec<(i16, u64, u16, u64)> = if changes.is_empty() {
                Vec::new()
            } else {
                changes.iter().map(|w| (w.filter, w.ident, w.flags, w.udata)).collect()
            };
            let del_t: Vec<(i16, u64, u16, u64, i64)> = if ready.is_empty() {
                Vec::new()
            } else {
                ready.iter().map(|w| (w.filter, w.ident, w.flags, w.udata, w.data)).collect()
            };
            RamFs::record_kqueue_uptr_tuples(&kq, &ch_t, &del_t, false);
        } else if kq.is_empty() {
            RamFs::record_kqueue_uptr_tuples(&kq, &[], &[], false);
        }
        let wait_ns = if !ready.is_empty() || nevents == 0 {
            Some(0)
        } else {
            raw_wait_ns
        };
        Ok(KeventEvalOutcome {
            out_count: ready.len(),
            wait_ns,
            earliest_timer_dl_ns: kq.earliest_timer_deadline_ns(),
        })
    }

    pub(crate) fn evaluate_kevent64_once(
        &self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
        apply_changes: bool,
    ) -> BsdResult<KeventEvalOutcome> {
        pump_hw_network_io();
        let kq_fd = frame.arg0_rdi as i32;
        let ch_ptr = frame.arg1_rsi;
        let raw_nchanges = frame.arg2_rdx as i32;
        let ev_ptr = frame.arg3_r10;
        let raw_nevents = frame.arg4_r8 as i32;
        let kevent64_flags = frame.arg5_r9 as u32;
        if raw_nchanges < 0 || raw_nevents < 0 {
            return Err(Errno::Einval);
        }
        let nchanges = if apply_changes {
            (raw_nchanges as usize).min(64)
        } else {
            0
        };
        let err_only = (kevent64_flags & 0x0002) != 0;
        let nevents = if ev_ptr == 0 || raw_nevents <= 0 {
            0
        } else {
            (raw_nevents as usize).min(64)
        };

        let raw_wait_ns: Option<u64> = if (kevent64_flags & 0x0001) != 0 {
            Some(0)
        } else {
            let ts_ptr = proc
                .task
                .vm
                .lock()
                .read_user_u64(frame.user_rsp.wrapping_add(8))
                .unwrap_or(0);
            if ts_ptr == 0 {
                None
            } else {
                let ts_raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(ts_ptr, 16)
                    .map_err(Errno::from_kern_return)?;
                let tv_sec = i64::from_le_bytes(ts_raw[0..8].try_into().unwrap());
                let tv_nsec = i64::from_le_bytes(ts_raw[8..16].try_into().unwrap());
                if tv_sec < 0 || !(0..1_000_000_000).contains(&tv_nsec) {
                    return Err(Errno::Einval);
                }
                Some(
                    (tv_sec as u64)
                        .saturating_mul(1_000_000_000)
                        .saturating_add(tv_nsec as u64),
                )
            }
        };
        let kq = if kq_fd == -1 || (kevent64_flags & crate::kqueue::KEVENT_FLAG_WORKQ) != 0 {
            let wk = Arc::clone(&proc.workq_kqueue.read());
            proc.vfs.bind_proc_egid_and_workq(proc.pid, &proc.egid, &wk);
            wk
        } else {
            proc.fds.lock().get_kqueue(kq_fd)?
        };
        let mut changes = Vec::with_capacity(nchanges);
        if ch_ptr != 0 && nchanges > 0 {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(ch_ptr, nchanges * Kevent64Wire::SIZE)
                .map_err(Errno::from_kern_return)?;
            for chunk in raw.chunks_exact(Kevent64Wire::SIZE) {
                changes.push(Kevent64Wire::decode(chunk)?);
            }
        }
        let mut ready = {
            let fds_guard = proc.fds.lock();
            let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
            let sock_cb = |fd: i32| fds_guard.poll_fd_sock_state(fd);
            let vnode_cb = |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
            kq.process_kevent64_with_lowat_and_vm(
                &proc.task.ipc.lock(),
                Some(&poll_cb),
                Some(&sock_cb),
                Some(&vnode_cb),
                &changes,
                nevents,
            )
        };
        let mut late_proc = false;
        for c in &changes {
            if (c.flags & (crate::kqueue::EV_ADD | crate::kqueue::EV_ENABLE)) != 0
                && (c.flags & crate::kqueue::EV_DELETE) == 0
                && c.filter == crate::kqueue::EVFILT_PROC
            {
                if let Some(ws) = proc.vfs.peek_exited_or_missing_proc_wstatus(c.ident as u32) {
                    kq.notify_proc_exit(c.ident as u32, ws);
                    late_proc = true;
                }
            }
        }
        if late_proc && ready.len() < nevents {
            let fds_guard = proc.fds.lock();
            let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
            let sock_cb = |fd: i32| fds_guard.poll_fd_sock_state(fd);
            let vnode_cb = |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
            ready.extend(kq.process_kevent64_with_lowat_and_vm(
                &proc.task.ipc.lock(),
                Some(&poll_cb),
                Some(&sock_cb),
                Some(&vnode_cb),
                &[],
                nevents - ready.len(),
            ));
        }
        if err_only {
            ready.retain(|ev| (ev.flags & crate::kqueue::EV_ERROR) != 0 && ev.data != 0);
        } else {
            for ev in &mut ready {
                if ev.filter == crate::kqueue::EVFILT_MACHPORT
                    && (ev.flags & crate::kqueue::EV_ERROR) == 0
                    && (ev.fflags & crate::kqueue::MACH_RCV_MSG_FFLAG) != 0
                {
                    let (rcv_va, rcv_cap) = if ev.ext[0] >= 0x1000
                        && ev.ext[1] >= (MachMsgHeaderWire::SIZE as u64)
                    {
                        (ev.ext[0], ev.ext[1] as usize)
                    } else {
                        (0, 0)
                    };
                    if rcv_va != 0 {
                        let popped_res = {
                            let mut ipc_guard = proc.task.ipc.lock();
                            kq.try_recv_machport_kmsg_if_knote_live(
                                &mut ipc_guard,
                                ev.ident,
                                ev.udata,
                                ev.flags,
                            )
                        };
                        match popped_res {
                            Ok(Some((qmsg, member_port, member_ctx))) => {
                                let rcv_opts = ev.fflags as u64;
                                let req_tr = rxnu_mach::kmsg::rcv_trailer_len_for_options(rcv_opts);
                                match rxnu_mach::kmsg::copyout_mach_message_with_trailer(
                                    &proc.task,
                                    qmsg,
                                    member_port,
                                    member_ctx,
                                    rcv_cap,
                                    req_tr,
                                    req_tr,
                                ) {
                                    Ok(wire) => {
                                        if proc.task.vm.lock().write_user_bytes(rcv_va, &wire).is_ok() {
                                            ev.ext[0] = rcv_va;
                                            ev.ext[1] = wire.len() as u64;
                                            ev.data = member_port.raw() as i64;
                                            ev.fflags = 0;
                                        }
                                    }
                                    Err((unconsumed_qmsg, needed_len)) => {
                                        if (rcv_opts & rxnu_mach::kmsg::MACH_RCV_LARGE) != 0 {
                                            if let Ok(port) = proc
                                                .task
                                                .ipc
                                                .lock()
                                                .lookup_receive_or_send(member_port)
                                            {
                                                port.requeue_kmsg_front(unconsumed_qmsg);
                                            }
                                        }
                                        ev.ext[0] = 0;
                                        ev.ext[1] = needed_len as u64;
                                        ev.data = member_port.raw() as i64;
                                        ev.fflags = rxnu_mach::kmsg::MACH_RCV_TOO_LARGE;
                                    }
                                }
                            }
                            Ok(None) => {
                                if (ev.flags & crate::kqueue::EV_DISPATCH) != 0 {
                                    kq.set_knote_enabled_for_udata(
                                        crate::kqueue::EVFILT_MACHPORT,
                                        ev.ident,
                                        ev.udata,
                                        (ev.flags & crate::kqueue::EV_UDATA_SPECIFIC) != 0,
                                        true,
                                    );
                                }
                                ev.filter = 0;
                            }
                            Err(()) => {
                                ev.filter = 0;
                            }
                        }
                    } else {
                        if (ev.flags & crate::kqueue::EV_DISPATCH) != 0 {
                            kq.set_knote_enabled_for_udata(
                                crate::kqueue::EVFILT_MACHPORT,
                                ev.ident,
                                ev.udata,
                                (ev.flags & crate::kqueue::EV_UDATA_SPECIFIC) != 0,
                                true,
                            );
                        }
                        ev.filter = 0;
                    }
                }
            }
            ready.retain(|ev| ev.filter != 0);
        }
        if ev_ptr != 0 && !ready.is_empty() {
            let mut out_bytes = Vec::with_capacity(ready.len() * Kevent64Wire::SIZE);
            for ev in &ready {
                ev.encode(&mut out_bytes);
            }
            proc.task
                .vm
                .lock()
                .write_user_bytes(ev_ptr, &out_bytes)
                .map_err(Errno::from_kern_return)?;
        }
        if !changes.is_empty() || !ready.is_empty() {
            let ch_t: Vec<(i16, u64, u16, u64)> = if changes.is_empty() {
                Vec::new()
            } else {
                changes.iter().map(|w| (w.filter, w.ident, w.flags, w.udata)).collect()
            };
            let del_t: Vec<(i16, u64, u16, u64, i64)> = if ready.is_empty() {
                Vec::new()
            } else {
                ready.iter().map(|w| (w.filter, w.ident, w.flags, w.udata, w.data)).collect()
            };
            RamFs::record_kqueue_uptr_tuples(&kq, &ch_t, &del_t, false);
        } else if kq.is_empty() {
            RamFs::record_kqueue_uptr_tuples(&kq, &[], &[], false);
        }
        let wait_ns = if !ready.is_empty() || nevents == 0 || (kevent64_flags & 0x0003) != 0 {
            Some(0)
        } else {
            raw_wait_ns
        };
        Ok(KeventEvalOutcome {
            out_count: ready.len(),
            wait_ns,
            earliest_timer_dl_ns: kq.earliest_timer_deadline_ns(),
        })
    }
}

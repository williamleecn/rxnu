#![forbid(unsafe_code)]

//! `SYS_KEVENT_QOS` (`#374`) & `SYS_KEVENT_ID` (`#375`) Workloop / Mach-Port Inline Copyout Evaluator.

use super::super::*;
use crate::vfs::RamFs;

impl XnuSyscallRouter {
    pub(super) fn handle_kevent_qos_or_id(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        pump_hw_network_io();
        let ch_ptr = frame.arg1_rsi;
        let raw_nchanges = frame.arg2_rdx as i32;
        let ev_ptr = frame.arg3_r10;
        let raw_nevents = frame.arg4_r8 as i32;
        if raw_nchanges < 0 || raw_nevents < 0 {
            return Err(Errno::Einval);
        }
        let nchanges = (raw_nchanges as usize).min(64);
        let data_out_va = frame.arg5_r9;
        let (data_avail_ptr, mut data_avail_rem, kevent_flags) = {
            let mut vm = proc.task.vm.lock();
            let da_ptr = vm.read_user_u64(frame.user_rsp.wrapping_add(8)).unwrap_or(0);
            let da_val = if da_ptr != 0 {
                vm.read_user_u64(da_ptr).unwrap_or(0) as usize
            } else {
                0
            };
            let fl = vm
                .read_user_bytes(frame.user_rsp.wrapping_add(16), 4)
                .ok()
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                .unwrap_or(0);
            (da_ptr, da_val, fl)
        };
        let error_events_only = (kevent_flags & crate::kqueue::KEVENT_FLAG_ERROR_EVENTS) != 0;
        let requesting_events = !error_events_only && raw_nevents > 0;
        let workq_live = proc.psynch.is_workq_opened() && proc.wqthread_rip_fast() != 0;
        let cur_tid = self.current_active_tid();
        let nevents = if ev_ptr == 0 || raw_nevents == 0 {
            0
        } else {
            (raw_nevents as usize).min(64)
        };

        let kq = if num == SYS_KEVENT_ID {
            let must_ex = (kevent_flags & crate::kqueue::KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST) != 0;
            let must_not = (kevent_flags & crate::kqueue::KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST) != 0;
            let wl_id = frame.arg0_rdi;
            if workq_live && requesting_events {
                let bound_kq = proc
                    .workloop_kqueues
                    .lock()
                    .get(&wl_id)
                    .filter(|kq| cur_tid.is_some_and(|t| t != 0 && kq.bound_servicer_tid() == t))
                    .cloned();
                let Some(bound_kq) = bound_kq else {
                    return Err(Errno::Exdev);
                };
                if must_not {
                    return Err(Errno::Eexist);
                }
                bound_kq
            } else {
                let resolved = proc.workloop_kqueues.resolve_or_create_kevent_id(
                    wl_id,
                    must_ex,
                    must_not,
                    |created| {
                        proc.vfs.register_kqueue_watcher_for_pid(proc.pid, created);
                    },
                )?;
                proc.vfs.bind_proc_workloop_kqueue(proc.pid, wl_id, &resolved);
                resolved
            }
        } else {
            let kq_fd = frame.arg0_rdi as i32;
            if kq_fd == -1 || (kevent_flags & crate::kqueue::KEVENT_FLAG_WORKQ) != 0 {
                if workq_live && requesting_events {
                    return Err(Errno::Einval);
                }
                let wk = Arc::clone(&proc.workq_kqueue.read());
                proc.vfs.bind_proc_egid_and_workq(proc.pid, &proc.egid, &wk);
                wk
            } else {
                proc.fds.read().get_kqueue(kq_fd)?
            }
        };
        let mut changes = Vec::with_capacity(nchanges);
        if ch_ptr != 0 && nchanges > 0 {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(ch_ptr, nchanges * KeventQosWire::SIZE)
                .map_err(Errno::from_kern_return)?;
            for chunk in raw.chunks_exact(KeventQosWire::SIZE) {
                changes.push(KeventQosWire::decode(chunk)?);
            }
        }
        if num == SYS_KEVENT_ID
            && proc.pthread_reg.wqthread_lockfree() == 0
            && (proc.vfs.phase26.kqueue_gcd_v25.has_workloop(proc.pid, frame.arg0_rdi)
                || changes.iter().any(|c| matches!(c.filter, -10 | -13)))
        {
            let rc = proc.vfs.phase26.kqueue_gcd_v25.handle_sys_kevent_id(proc, frame)?;
            if !changes.is_empty() {
                let ch_t: Vec<(i16, u64, u16, u64)> = changes
                    .iter()
                    .map(|w| (w.filter, w.ident, w.flags, w.udata))
                    .collect();
                RamFs::record_kqueue_uptr_tuples(&kq, &ch_t, &[], true);
            }
            return Ok(rc);
        }

        let wl_addrs = kq.collect_workloop_addrs(&changes);
        let wl_vals: Vec<(u64, u64)> = if wl_addrs.is_empty() {
            Vec::new()
        } else {
            let mut vm = proc.task.vm.lock();
            wl_addrs
                .into_iter()
                .filter_map(|va| vm.read_user_u64(va).ok().map(|v| (va, v)))
                .collect()
        };
        let vm_snap_cb = |uaddr: u64| -> Option<u64> {
            wl_vals.iter().find(|&&(a, _)| a == uaddr).map(|&(_, v)| v)
        };
        let mut ready = {
            let fds_guard = proc.fds.read();
            let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
            let sock_cb = |fd: i32| fds_guard.poll_fd_sock_state(fd);
            let vnode_cb = |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
            kq.process_qos_with_lowat_and_vm(
                &proc.task.ipc.read(),
                Some(&poll_cb),
                Some(&sock_cb),
                Some(&vnode_cb),
                Some(&vm_snap_cb),
                &changes,
                nevents,
                error_events_only,
                cur_tid,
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
        if late_proc && ready.len() < nevents && !error_events_only {
            let fds_guard = proc.fds.read();
            let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
            let sock_cb = |fd: i32| fds_guard.poll_fd_sock_state(fd);
            let vnode_cb = |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
            ready.extend(kq.process_qos_with_lowat_and_vm(
                &proc.task.ipc.read(),
                Some(&poll_cb),
                Some(&sock_cb),
                Some(&vnode_cb),
                Some(&vm_snap_cb),
                &[],
                nevents - ready.len(),
                false,
                cur_tid,
            ));
        }
        let mut data_cursor = data_out_va;
        for ev in &mut ready {
            if ev.filter == crate::kqueue::EVFILT_MACHPORT
                && (ev.fflags & crate::kqueue::MACH_RCV_MSG_FFLAG) != 0
            {
                let (rcv_va, rcv_cap, from_data_out) = if ev.ext[0] >= 0x1000
                    && ev.ext[1] >= (MachMsgHeaderWire::SIZE as u64)
                {
                    (ev.ext[0], ev.ext[1] as usize, false)
                } else if data_cursor >= 0x1000 && data_avail_rem >= MachMsgHeaderWire::SIZE {
                    (data_cursor, data_avail_rem, true)
                } else {
                    (0, 0, false)
                };
                if rcv_va != 0 {
                    let popped_res = {
                        let mut ipc_guard = proc.task.ipc.lock();
                        if cur_tid.is_some() {
                            kq.try_recv_machport_kmsg_if_knote_or_in_flight_live(
                                &mut ipc_guard,
                                ev.ident,
                                ev.udata,
                                ev.flags,
                            )
                        } else {
                            kq.try_recv_machport_kmsg_if_knote_live(
                                &mut ipc_guard,
                                ev.ident,
                                ev.udata,
                                ev.flags,
                            )
                        }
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
                                    ev.ext[2] = 0;
                                    ev.ext[3] = 0;
                                    ev.data = member_port.raw() as i64;
                                    ev.fflags = 0;
                                    if from_data_out {
                                        let adv = (wire.len() + 15) & !15;
                                        data_cursor = data_cursor.saturating_add(adv as u64);
                                        data_avail_rem = data_avail_rem.saturating_sub(adv);
                                    }
                                }
                            }
                            Err((unconsumed_qmsg, needed_len)) => {
                                if (rcv_opts & rxnu_mach::kmsg::MACH_RCV_LARGE) != 0 {
                                    if let Ok(port) = proc
                                        .task
                                        .ipc.read()
                                        .lookup_receive_or_send(member_port)
                                    {
                                        port.requeue_kmsg_front(unconsumed_qmsg);
                                    }
                                }
                                ev.ext[0] = 0;
                                ev.ext[1] = needed_len as u64;
                                ev.ext[2] = 0;
                                ev.ext[3] = 0;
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
                            if let Some(tid) = cur_tid {
                                kq.discard_in_flight_oneshot(
                                    tid,
                                    crate::kqueue::EVFILT_MACHPORT,
                                    ev.ident,
                                    ev.udata,
                                );
                            }
                            ev.filter = 0;
                        }
                        Err(()) => {
                            if let Some(tid) = cur_tid {
                                kq.discard_in_flight_oneshot(
                                    tid,
                                    crate::kqueue::EVFILT_MACHPORT,
                                    ev.ident,
                                    ev.udata,
                                );
                            }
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
                    if let Some(tid) = cur_tid {
                        kq.discard_in_flight_oneshot(
                            tid,
                            crate::kqueue::EVFILT_MACHPORT,
                            ev.ident,
                            ev.udata,
                        );
                    }
                    ev.filter = 0;
                }
            }
        }
        ready.retain(|ev| ev.filter != 0);
        if data_avail_ptr != 0 {
            let _ = proc
                .task
                .vm
                .lock()
                .write_user_bytes(data_avail_ptr, &(data_avail_rem as u64).to_le_bytes());
        }
        if ev_ptr != 0 && !ready.is_empty() {
            let mut out_bytes = Vec::with_capacity(ready.len() * KeventQosWire::SIZE);
            for ev in &ready {
                ev.encode(&mut out_bytes);
            }
            proc.task
                .vm
                .lock()
                .write_user_bytes(ev_ptr, &out_bytes)
                .map_err(Errno::from_kern_return)?;
        }
        let is_wl = num == SYS_KEVENT_ID;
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
            RamFs::record_kqueue_uptr_tuples(&kq, &ch_t, &del_t, is_wl);
        } else if !is_wl && kq.is_empty() {
            RamFs::record_kqueue_uptr_tuples(&kq, &[], &[], false);
        }
        Ok(ready.len() as i64)
    }
}

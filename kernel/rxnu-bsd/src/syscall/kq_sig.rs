//! Darwin Signal Management (`sigaction`/`sigprocmask`/`kill`) & `kqueue`/`kevent`/`kevent64`/`kevent_qos` Syscalls.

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
                    let prev = proc.signals.lock().blocked_mask;
                    if set_uptr != 0 {
                        let b = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(set_uptr, 4)
                            .map_err(Errno::from_kern_return)?;
                        let mask = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                        let mut sigs = proc.signals.lock();
                        let next = match how {
                            1 => sigs.blocked_mask | mask,
                            2 => sigs.blocked_mask & !mask,
                            3 => mask,
                            _ => return Err(Errno::Einval),
                        };
                        sigs.set_blocked_mask(next);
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

                SYS_SIGWAIT | SYS_SIGWAIT_NOCANCEL => {
                    let set_uptr = frame.arg0_rdi;
                    let sig_uptr = frame.arg1_rsi;
                    if set_uptr == 0 {
                        return Err(Errno::Efault);
                    }
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(set_uptr, 4)
                        .map_err(Errno::from_kern_return)?;
                    let wait_mask = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                    if let Some(sig) = proc.signals.lock().pop_sigwait_pending(wait_mask) {
                        if sig_uptr != 0 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(sig_uptr, &(sig as i32).to_le_bytes())
                                .map_err(Errno::from_kern_return)?;
                        }
                        Ok(0)
                    } else {
                        Err(Errno::Eagain)
                    }
                }

                SYS_KILL => {
                    let raw_pid = frame.arg0_rdi as i32;
                    let sig = frame.arg1_rsi as u32;
                    if raw_pid == (proc.pid as i32) {
                        if sig != 0 {
                            proc.vfs.signal_pid(proc.pid, sig)?;
                        }
                        Ok(0)
                    } else if raw_pid == 0 {
                        let pg = proc.pgid.load(Ordering::Acquire);
                        proc.vfs.signal_process_group(pg, sig)?;
                        Ok(0)
                    } else if raw_pid < -1 {
                        proc.vfs.signal_process_group((-raw_pid) as u32, sig)?;
                        Ok(0)
                    } else if raw_pid > 0 {
                        proc.vfs.signal_pid(raw_pid as u32, sig)?;
                        Ok(0)
                    } else {
                        Err(Errno::Einval)
                    }
                }

                SYS_KQUEUE => {
                    let fd = proc.fds.lock().alloc_kqueue()?;
                    Ok(fd as i64)
                }
                SYS_GUARDED_KQUEUE_NP => {
                    let guard_id = if frame.arg0_rdi != 0 {
                        let gb = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(frame.arg0_rdi, 8)
                            .map_err(Errno::from_kern_return)?;
                        u64::from_le_bytes(gb.try_into().unwrap())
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

                SYS_KEVENT => {
                    pump_hw_network_io();
                    let kq_fd = frame.arg0_rdi as i32;
                    let ch_ptr = frame.arg1_rsi;
                    let nchanges = (frame.arg2_rdx as usize).min(64);
                    let ev_ptr = frame.arg3_r10;
                    let nevents = if ev_ptr == 0 {
                        0
                    } else {
                        (frame.arg4_r8 as usize).min(64)
                    };
                    let timeout_va = frame.arg5_r9;

                    let kq = proc.fds.lock().get_kqueue(kq_fd)?;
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
                        let vnode_cb = |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
                        kq.process_kevent_with_vnode(
                            &proc.task.ipc.lock(),
                            Some(&poll_cb),
                            Some(&vnode_cb),
                            &changes,
                            nevents,
                        )
                    };
                    let mut late_proc = false;
                    for c in &changes {
                        if (c.flags & (crate::kqueue::EV_ADD | crate::kqueue::EV_ENABLE)) != 0 && (c.flags & crate::kqueue::EV_DELETE) == 0 && c.filter == crate::kqueue::EVFILT_PROC {
                            if let Some(ws) = proc.vfs.peek_exited_or_missing_proc_wstatus(c.ident as u32) {
                                kq.notify_proc_exit(c.ident as u32, ws);
                                late_proc = true;
                            }
                        }
                    }
                    if late_proc && ready.len() < nevents {
                        let fds_guard = proc.fds.lock();
                        let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                        let vnode_cb = |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
                        ready.extend(kq.process_kevent_with_vnode(&proc.task.ipc.lock(), Some(&poll_cb), Some(&vnode_cb), &[], nevents - ready.len()));
                    }
                    if ready.is_empty() && nevents > 0 {
                        let deadline_opt = if timeout_va == 0 {
                            Some(
                                kq.earliest_timer_deadline_ns()
                                    .unwrap_or_else(|| monotonic_ns().saturating_add(250_000_000)),
                            )
                        } else {
                            let tb = proc
                                .task
                                .vm
                                .lock()
                                .read_user_bytes(timeout_va, 16)
                                .map_err(Errno::from_kern_return)?;
                            let s = i64::from_le_bytes(tb[0..8].try_into().unwrap()).max(0) as u64;
                            let ns = i64::from_le_bytes(tb[8..16].try_into().unwrap()).max(0) as u64;
                            let wait_ns = s.saturating_mul(1_000_000_000).saturating_add(ns);
                            if wait_ns == 0 {
                                None
                            } else {
                                Some(monotonic_ns().saturating_add(wait_ns))
                            }
                        };
                        if let Some(deadline) = deadline_opt {
                            if !crate::sched::is_multi_task_preempt_active() {
                                while monotonic_ns() < deadline {
                                    pump_hw_network_io();
                                    if proc.signals.lock().has_deliverable_signal() {
                                        return Err(Errno::Eintr);
                                    }
                                    {
                                        let fds_guard = proc.fds.lock();
                                        let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                                        let vnode_cb =
                                            |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
                                        ready = kq.process_kevent_with_vnode(
                                            &proc.task.ipc.lock(),
                                            Some(&poll_cb),
                                            Some(&vnode_cb),
                                            &[],
                                            nevents,
                                        );
                                    }
                                    if !ready.is_empty() {
                                        break;
                                    }
                                    rxnu_hal::arch::wait_for_interrupt_once();
                                }
                            }
                        }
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
                    Ok(ready.len() as i64)
                }

                SYS_KEVENT64 => {
                    pump_hw_network_io();
                    let kq_fd = frame.arg0_rdi as i32;
                    let ch_ptr = frame.arg1_rsi;
                    let nchanges = (frame.arg2_rdx as usize).min(64);
                    let ev_ptr = frame.arg3_r10;
                    let kevent64_flags = frame.arg5_r9 as u32;
                    let nevents = if ev_ptr == 0 || (kevent64_flags & 0x0002) != 0 {
                        0
                    } else {
                        (frame.arg4_r8 as usize).min(64)
                    };

                    let timeout_wait_ns: Option<u64> = if (kevent64_flags & 0x0001) != 0 {
                        Some(0)
                    } else {
                        let ts_ptr = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(frame.user_rsp.wrapping_add(8), 8)
                            .ok()
                            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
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
                    let kq = if kq_fd == -1 || (kevent64_flags & 0x0020) != 0 {
                        Arc::clone(&proc.workq_kqueue.lock())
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
                        let vnode_cb = |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
                        kq.process_kevent64_with_vnode(
                            &proc.task.ipc.lock(),
                            Some(&poll_cb),
                            Some(&vnode_cb),
                            &changes,
                            nevents,
                        )
                    };
                    let mut late_proc = false;
                    for c in &changes {
                        if (c.flags & (crate::kqueue::EV_ADD | crate::kqueue::EV_ENABLE)) != 0 && (c.flags & crate::kqueue::EV_DELETE) == 0 && c.filter == crate::kqueue::EVFILT_PROC {
                            if let Some(ws) = proc.vfs.peek_exited_or_missing_proc_wstatus(c.ident as u32) {
                                kq.notify_proc_exit(c.ident as u32, ws);
                                late_proc = true;
                            }
                        }
                    }
                    if late_proc && ready.len() < nevents {
                        let fds_guard = proc.fds.lock();
                        let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                        let vnode_cb = |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
                        ready.extend(kq.process_kevent64_with_vnode(&proc.task.ipc.lock(), Some(&poll_cb), Some(&vnode_cb), &[], nevents - ready.len()));
                    }
                    if ready.is_empty() && nevents > 0 && (kevent64_flags & 0x0003) == 0 {
                        if let Some(wait_ns) = timeout_wait_ns {
                            if wait_ns > 0 && !crate::sched::is_multi_task_preempt_active() {
                                let start_ns = monotonic_ns();
                                let deadline = start_ns.saturating_add(wait_ns);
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
                                    if proc.signals.lock().has_deliverable_signal() {
                                        return Err(Errno::Eintr);
                                    }
                                    {
                                        let fds_guard = proc.fds.lock();
                                        let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                                        ready = kq.process_kevent64_with_vnode(
                                            &proc.task.ipc.lock(),
                                            Some(&poll_cb),
                                            None,
                                            &[],
                                            nevents,
                                        );
                                    }
                                    if !ready.is_empty() {
                                        break;
                                    }
                                    rxnu_hal::arch::wait_for_interrupt_once();
                                }
                            }
                        }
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
                    Ok(ready.len() as i64)
                }

                SYS_KEVENT_QOS | SYS_KEVENT_ID => {
                    pump_hw_network_io();
                    let ch_ptr = frame.arg1_rsi;
                    let nchanges = (frame.arg2_rdx as usize).min(64);
                    let ev_ptr = frame.arg3_r10;
                    let data_out_va = frame.arg5_r9;
                    let (data_avail_ptr, mut data_avail_rem, kevent_flags) = {
                        let mut vm = proc.task.vm.lock();
                        let da_ptr = vm
                            .read_user_bytes(frame.user_rsp.wrapping_add(8), 8)
                            .ok()
                            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                            .unwrap_or(0);
                        let da_val = if da_ptr != 0 {
                            vm.read_user_bytes(da_ptr, 8)
                                .ok()
                                .map(|b| u64::from_le_bytes(b.try_into().unwrap()) as usize)
                                .unwrap_or(0)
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
                    let error_events_only =
                        (kevent_flags & crate::kqueue::KEVENT_FLAG_ERROR_EVENTS) != 0;
                    let nevents = if ev_ptr == 0 {
                        0
                    } else {
                        (frame.arg4_r8 as usize).min(64)
                    };

                    let kq = if num == SYS_KEVENT_ID {
                        let wl_id = frame.arg0_rdi;
                        let mut wl_map = proc.workloop_kqueues.lock();
                        if let Some(existing) = wl_map.get(&wl_id) {
                            Arc::clone(existing)
                        } else {
                            let created = KqueueInstance::new();
                            proc.vfs.register_kqueue_watcher_for_pid(proc.pid, &created);
                            wl_map.insert(wl_id, Arc::clone(&created));
                            created
                        }
                    } else {
                        let kq_fd = frame.arg0_rdi as i32;
                        if kq_fd == -1 || (kevent_flags & 0x0020) != 0 {
                            Arc::clone(&proc.workq_kqueue.lock())
                        } else {
                            proc.fds.lock().get_kqueue(kq_fd)?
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
                        && proc.pthread_reg.lock().wqthread == 0
                        && (proc.vfs.phase26.kqueue_gcd_v25.has_workloop(proc.pid, frame.arg0_rdi)
                            || changes.iter().any(|c| matches!(c.filter, -10 | -13)))
                    {
                        return proc.vfs.phase26.kqueue_gcd_v25.handle_sys_kevent_id(proc, frame);
                    }

                    let vm_read_cb = |uaddr: u64| -> Option<u64> {
                        proc.task
                            .vm
                            .lock()
                            .read_user_bytes(uaddr, 8)
                            .ok()
                            .and_then(|b| b.try_into().ok().map(u64::from_le_bytes))
                    };
                    let mut ready = {
                        let fds_guard = proc.fds.lock();
                        let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                        let vnode_cb = |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
                        kq.process_qos_with_vnode(
                            &proc.task.ipc.lock(),
                            Some(&poll_cb),
                            Some(&vnode_cb),
                            Some(&vm_read_cb),
                            &changes,
                            nevents,
                            error_events_only,
                        )
                    };
                    let mut late_proc = false;
                    for c in &changes {
                        if (c.flags & (crate::kqueue::EV_ADD | crate::kqueue::EV_ENABLE)) != 0 && (c.flags & crate::kqueue::EV_DELETE) == 0 && c.filter == crate::kqueue::EVFILT_PROC {
                            if let Some(ws) = proc.vfs.peek_exited_or_missing_proc_wstatus(c.ident as u32) {
                                kq.notify_proc_exit(c.ident as u32, ws);
                                late_proc = true;
                            }
                        }
                    }
                    if late_proc && ready.len() < nevents && !error_events_only {
                        let fds_guard = proc.fds.lock();
                        let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                        let vnode_cb = |fd: i32| fds_guard.canonical_vnode_path_for_fd(fd);
                        ready.extend(kq.process_qos_with_vnode(&proc.task.ipc.lock(), Some(&poll_cb), Some(&vnode_cb), Some(&vm_read_cb), &[], nevents - ready.len(), false));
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
                            } else if data_cursor >= 0x1000
                                && data_avail_rem >= MachMsgHeaderWire::SIZE
                            {
                                (data_cursor, data_avail_rem, true)
                            } else {
                                (0, 0, false)
                            };
                            if rcv_va != 0 {
                                let popped = proc
                                    .task
                                    .ipc
                                    .lock()
                                    .try_recv_kmsg_from_port_or_pset(PortName(ev.ident as u32))
                                    .ok()
                                    .flatten();
                                if let Some((qmsg, member_port, member_ctx)) = popped {
                                    let rcv_opts = ev.fflags as u64;
                                    let req_tr =
                                        rxnu_mach::kmsg::rcv_trailer_len_for_options(rcv_opts);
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
                                            if proc
                                                .task
                                                .vm
                                                .lock()
                                                .write_user_bytes(rcv_va, &wire)
                                                .is_ok()
                                            {
                                                ev.ext[0] = rcv_va;
                                                ev.ext[1] = wire.len() as u64;
                                                ev.ext[2] = 0;
                                                ev.ext[3] = 0;
                                                ev.data = member_port.raw() as i64;
                                                ev.fflags = 0;
                                                if from_data_out {
                                                    let adv = (wire.len() + 15) & !15;
                                                    data_cursor =
                                                        data_cursor.saturating_add(adv as u64);
                                                    data_avail_rem =
                                                        data_avail_rem.saturating_sub(adv);
                                                }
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
                                            ev.ext[2] = 0;
                                            ev.ext[3] = 0;
                                            ev.data = member_port.raw() as i64;
                                            ev.fflags = rxnu_mach::kmsg::MACH_RCV_TOO_LARGE;
                                        }
                                    }
                                } else {
                                    if (ev.flags & crate::kqueue::EV_DISPATCH) != 0 {
                                        kq.set_knote_enabled(crate::kqueue::EVFILT_MACHPORT, ev.ident, true);
                                    }
                                    ev.filter = 0;
                                }
                            } else {
                                if (ev.flags & crate::kqueue::EV_DISPATCH) != 0 {
                                    kq.set_knote_enabled(crate::kqueue::EVFILT_MACHPORT, ev.ident, true);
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
                    Ok(ready.len() as i64)
                }

                _ => {
                    handled = false;
                    Ok(0)
                }
            }
        })();
        if handled { Some(res) } else { None }
    }
}

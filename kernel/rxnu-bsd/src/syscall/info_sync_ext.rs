#![forbid(unsafe_code)]

//! Extended `info_sync` BSD Syscalls (`bsdthread`, `workq`, `psynch`, `ulock`, `pthread_kill`,
//! `sigaltstack`, `csops`, `kdebug`, POSIX `shm_*`/`sem_*`, `ledger`, `memorystatus`, `SFI`, `oslog`,
//! & Phase LV Darwin 25 `CTL_SYSCTL` / `vfs.generic.*` `lsvfs` Introspection).

use super::super::sysctl_tree::{
    SysctlOidMeta, CTLFLAG_RD, CTLTYPE_INT, CTLTYPE_NODE, CTLTYPE_OPAQUE, CTLTYPE_QUAD,
    CTLTYPE_STRING, CTLTYPE_STRUCT, SORTED_SYSCTL_LEAF_OIDS,
};
use super::*;

/// Supplemental lexicographically sorted leaf OIDs complementing `SORTED_SYSCTL_LEAF_OIDS`
/// so Darwin 25 `/usr/sbin/sysctl` (`-a`, `OID_NAME` `[0, 1]`, `OID_NEXT` `[0, 2]`, `OID_OIDFMT` `[0, 4]`)
/// and `/usr/bin/lsvfs` (`vfs.generic.maxtypenum` `[3, 0, 1]`) resolve every exported MIB cleanly.
static PHASE55_EXTRA_SORTED_LEAF_OIDS: &[SysctlOidMeta] = &[
    SysctlOidMeta { mib: &[1, 100], name: "kern.wakereason", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 104], name: "kern.secure_kernel", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 107], name: "hw.osenvironment", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 109], name: "kern.minimalboot", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 110], name: "kern.initproc_spawned", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 111], name: "kern.bootobjectspath", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 113], name: "kern.iossupportversion", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 121], name: "kern.sleeptime", kind: CTLFLAG_RD | CTLTYPE_STRUCT, fmt: "S,timeval" },
    SysctlOidMeta { mib: &[1, 122], name: "kern.userspacereboottime", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[1, 295], name: "sysctl.proc_cputype", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 296], name: "kern.memorystatus_vm_pressure_level", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 297], name: "kern.tty_nin", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[1, 298], name: "kern.tty_nout", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[3, 0, 1], name: "vfs.generic.maxtypenum", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[6, 109], name: "hw.optional.bmi2", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[6, 110], name: "hw.cpubrand", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[6, 113], name: "hw.use_kernelmanagerd", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[6, 114], name: "hw.mempath", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
];

const fn mib_less(a: &[i32], b: &[i32]) -> bool {
    let min_len = if a.len() < b.len() { a.len() } else { b.len() };
    let mut i = 0;
    while i < min_len {
        if a[i] < b[i] {
            return true;
        }
        if a[i] > b[i] {
            return false;
        }
        i += 1;
    }
    a.len() < b.len()
}

const _: () = {
    let mut idx = 1;
    while idx < PHASE55_EXTRA_SORTED_LEAF_OIDS.len() {
        assert!(
            mib_less(
                PHASE55_EXTRA_SORTED_LEAF_OIDS[idx - 1].mib,
                PHASE55_EXTRA_SORTED_LEAF_OIDS[idx].mib
            ),
            "PHASE55_EXTRA_SORTED_LEAF_OIDS must remain strictly sorted"
        );
        idx += 1;
    }
};

pub(super) fn resolve_phase55_sysctl_name_to_mib(name: &str) -> Option<&'static [i32]> {
    match name {
        "vfs.generic.maxtypenum" => Some(&[3, 0, 1]),
        "vfs.generic.conf" => Some(&[3, 0, 2]),
        "vfs.generic" => Some(&[3, 0]),
        "hw.cpubrand" => Some(&[6, 110]),
        "sysctl" => Some(&[0]),
        "kern" => Some(&[1]),
        "vm" => Some(&[2]),
        "vfs" => Some(&[3]),
        "net" => Some(&[4]),
        "debug" => Some(&[5]),
        "hw" => Some(&[6]),
        "machdep" => Some(&[7]),
        "machdep.cpu" => Some(&[7, 1]),
        "security" => Some(&[9]),
        "security.mac" => Some(&[9, 1]),
        _ => map_sysctl_name_to_mib(name),
    }
}

fn find_next_in_slice<'a>(slice: &'a [SysctlOidMeta], target: &[i32]) -> Option<&'a SysctlOidMeta> {
    if target.is_empty() {
        slice.first()
    } else if target.len() == 1 {
        slice.iter().find(|e| e.mib[0] >= target[0])
    } else {
        slice.iter().find(|e| e.mib > target)
    }
}

fn encode_oidfmt_payload(kind: u32, fmt: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + fmt.len() + 1);
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(fmt.as_bytes());
    out.push(0);
    out
}

/// Handles Darwin 25 `CTL_SYSCTL` (`mib[0] == 0`) meta-queries (`[0, 1]` `OID_NAME`,
/// `[0, 2]` `OID_NEXT`, `[0, 4]` `OID_OIDFMT`, `[0, 5]` `OID_OIDDESCR`).
pub(super) fn try_handle_phase55_ctl_sysctl_meta(
    proc: &BsdProcess,
    mib: &[i32],
    oldp: u64,
    oldlenp: u64,
) -> Option<BsdResult<i64>> {
    if mib.len() < 2 || mib[0] != 0 {
        return None;
    }
    let sub = mib[1];
    let target = &mib[2..];
    match sub {
        1 => {
            if let Some(Ok(rc)) =
                super::super::sysctl_tree::try_handle_ctl_sysctl_meta(proc, mib, oldp, oldlenp)
            {
                return Some(Ok(rc));
            }
            if let Some(ent) = PHASE55_EXTRA_SORTED_LEAF_OIDS.iter().find(|e| e.mib == target) {
                let mut b = ent.name.as_bytes().to_vec();
                b.push(0);
                return Some(write_sysctl_output(proc, oldp, oldlenp, &b, false));
            }
            let interior_name = match target {
                [3, 0] => Some("vfs.generic\0"),
                [3, 0, 2] => Some("vfs.generic.conf\0"),
                [7, 1] => Some("machdep.cpu\0"),
                [9, 1] => Some("security.mac\0"),
                _ => None,
            };
            if let Some(s) = interior_name {
                return Some(write_sysctl_output(proc, oldp, oldlenp, s.as_bytes(), false));
            }
            Some(Err(Errno::Enoent))
        }
        2 => {
            let next_a = find_next_in_slice(SORTED_SYSCTL_LEAF_OIDS, target);
            let next_b = find_next_in_slice(PHASE55_EXTRA_SORTED_LEAF_OIDS, target);
            let chosen = match (next_a, next_b) {
                (Some(a), Some(b)) => {
                    if a.mib <= b.mib {
                        Some(a)
                    } else {
                        Some(b)
                    }
                }
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            let Some(next_ent) = chosen else {
                return Some(Err(Errno::Enoent));
            };
            let mut oid_bytes = Vec::with_capacity(next_ent.mib.len() * 4);
            for &v in next_ent.mib {
                oid_bytes.extend_from_slice(&v.to_le_bytes());
            }
            Some(write_sysctl_output(proc, oldp, oldlenp, &oid_bytes, false))
        }
        4 => {
            if let Some(Ok(rc)) =
                super::super::sysctl_tree::try_handle_ctl_sysctl_meta(proc, mib, oldp, oldlenp)
            {
                return Some(Ok(rc));
            }
            if let Some(ent) = PHASE55_EXTRA_SORTED_LEAF_OIDS.iter().find(|e| e.mib == target) {
                let out = encode_oidfmt_payload(ent.kind, ent.fmt);
                return Some(write_sysctl_output(proc, oldp, oldlenp, &out, false));
            }
            if target.len() == 4 && target[0..3] == [3, 0, 2] {
                let out = encode_oidfmt_payload(CTLFLAG_RD | CTLTYPE_STRUCT, "S,vfsconf");
                return Some(write_sysctl_output(proc, oldp, oldlenp, &out, false));
            }
            if target.len() >= 2 && target[0] == 1 && matches!(target[1], 14 | 38 | 49) {
                let out = encode_oidfmt_payload(CTLFLAG_RD | CTLTYPE_OPAQUE, "S,proc");
                return Some(write_sysctl_output(proc, oldp, oldlenp, &out, false));
            }
            let is_extra_node = !target.is_empty()
                && (target == [3, 0, 2]
                    || PHASE55_EXTRA_SORTED_LEAF_OIDS
                        .iter()
                        .any(|e| e.mib.len() > target.len() && e.mib.starts_with(target)));
            if is_extra_node {
                let out = encode_oidfmt_payload(CTLFLAG_RD | CTLTYPE_NODE, "N");
                return Some(write_sysctl_output(proc, oldp, oldlenp, &out, false));
            }
            Some(Err(Errno::Enoent))
        }
        5 => super::super::sysctl_tree::try_handle_ctl_sysctl_meta(proc, mib, oldp, oldlenp),
        _ => None,
    }
}

fn encode_darwin_vfsconf_40b(name: &[u8], typenum: i32, refcount: i32, flags: i32) -> Vec<u8> {
    let mut b = vec![0u8; 40];
    let n = name.len().min(15);
    b[4..4 + n].copy_from_slice(&name[..n]);
    b[20..24].copy_from_slice(&typenum.to_le_bytes());
    b[24..28].copy_from_slice(&refcount.to_le_bytes());
    b[28..32].copy_from_slice(&flags.to_le_bytes());
    b
}

/// Evaluates `CTL_VFS` `VFS_GENERIC` (`[3, 0, ...]`) OIDs for Darwin 25 `/usr/bin/lsvfs`:
/// - `[3, 0, 1]` (`vfs.generic.maxtypenum`): `5i32`
/// - `[3, 0, 2, idx]` (`vfs.generic.conf.<idx>`): `40`-byte `struct vfsconf` for `1..=4`
///   (`apfs`, `hfs`, `devfs`, `autofs`), `Errno::Enotsup` (`45`) for empty slot `0`
///   (required by `lsvfs` `@ 0x100000711`), and `Errno::Einval` for `< 0` or `>= 5`.
pub(super) fn try_evaluate_phase55_vfs_sysctl(mib: &[i32]) -> Option<BsdResult<(Vec<u8>, bool)>> {
    if mib.len() < 3 || mib[0] != 3 || mib[1] != 0 {
        return None;
    }
    match mib[2] {
        1 if mib.len() == 3 => Some(Ok((5i32.to_le_bytes().to_vec(), true))),
        2 if mib.len() == 4 => {
            let idx = mib[3];
            let res = match idx {
                0 => Err(Errno::Enotsup),
                1 => Ok((encode_darwin_vfsconf_40b(b"apfs", 1, 1, 0x0000_9000), false)),
                2 => Ok((encode_darwin_vfsconf_40b(b"hfs", 2, 0, 0x0000_9000), false)),
                3 => Ok((encode_darwin_vfsconf_40b(b"devfs", 3, 1, 0x0000_8000), false)),
                4 => Ok((encode_darwin_vfsconf_40b(b"autofs", 4, 0, 0), false)),
                _ => Err(Errno::Einval),
            };
            Some(res)
        }
        _ => Some(Err(Errno::Enoent)),
    }
}

impl XnuSyscallRouter {
    pub(super) fn try_handle_info_sync_ext(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let mut handled = true;
        let res: BsdResult<i64> = (|| {
            match num {
            SYS_BSDTHREAD_REGISTER => {
                if !is_native && frame.arg0_rdi == 0 {
                    return Ok(0);
                }
                let init_sz = frame.arg4_r8 as usize;
                let min_w = crate::macos_cli_go_py_consts::PTHREAD_INIT_DATA_MIN_WIRE_LEN;
                let (arg7_off, init_bytes_opt) = {
                    let mut vm = proc.task.vm.lock();
                    let a7 = vm.read_user_bytes(frame.user_rsp.wrapping_add(8), 8).ok()
                        .map(|b| u64::from_le_bytes(b.try_into().unwrap())).unwrap_or(0);
                    let ib = if frame.arg3_r10 != 0 && init_sz >= min_w {
                        Some(vm.read_user_bytes(frame.arg3_r10, min_w).map_err(Errno::from_kern_return)?)
                    } else { None };
                    (a7, ib)
                };
                let cfg = crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.negotiate_bsdthread_register(
                    proc.pid, frame.arg0_rdi, frame.arg1_rsi, frame.arg2_rdx as u32,
                    frame.arg3_r10, init_sz, frame.arg5_r9 as u32, arg7_off, init_bytes_opt.as_deref(),
                )?;
                *proc.pthread_reg.lock() = PthreadRegistration {
                    threadstart: cfg.threadstart, wqthread: cfg.wqthread, pthsize: cfg.pthsize,
                    stack_addr_hint: cfg.stack_addr_hint, targetconc_ptr: frame.arg3_r10,
                    dispatchqueue_offset: cfg.dispatchqueue_offset,
                };
                if cfg.init_data_writeback.is_some() && frame.arg3_r10 != 0 && init_sz >= min_w {
                    let mut vm = proc.task.vm.lock();
                    vm.write_user_bytes(frame.arg3_r10 + 0x24, &cfg.stack_addr_hint.to_le_bytes()).map_err(Errno::from_kern_return)?;
                }
                Ok(if is_native || frame.arg3_r10 != 0 { cfg.feature_bits as i64 } else { 0 })
            }
            SYS_WORKQ_OPEN => Ok(proc.psynch.workq_open()),
            SYS_WORKQ_KERNRETURN => {
                proc.psynch.workq_kernreturn(
                    frame.arg0_rdi as i32,
                    frame.arg1_rsi,
                    frame.arg2_rdx as i32,
                    frame.arg3_r10 as i32,
                )
            }
            SYS_BSDTHREAD_CTL => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                crate::sched::ulock_turnstile::handle_sys_bsdthread_ctl(proc, tid, frame)
            }
            SYS_KQUEUE_WORKLOOP_CTL => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                proc.vfs.work_interval.handle_kqueue_workloop_ctl(proc, tid, frame)
            }
            SYS_WORK_INTERVAL_CTL => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                proc.vfs.work_interval.handle_work_interval_ctl(proc, tid, frame)
            }

            SYS_PSYNCH_MUTEXWAIT => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                let bits = proc.psynch.mutex_wait(
                    frame.arg0_rdi,
                    frame.arg1_rsi as u32,
                    frame.arg2_rdx as u32,
                    tid,
                );
                Ok(bits as i64)
            }
            SYS_PSYNCH_MUTEXDROP => {
                let (bits, _woken) = proc.psynch.mutex_drop(
                    frame.arg0_rdi,
                    frame.arg1_rsi as u32,
                    frame.arg2_rdx as u32,
                );
                Ok(bits as i64)
            }
            SYS_PSYNCH_CVBROAD => {
                let (ret, _) = proc.psynch.cv_wake(frame.arg0_rdi, true);
                Ok(ret as i64)
            }
            SYS_PSYNCH_CVSIGNAL => {
                let (ret, _) = proc.psynch.cv_wake(frame.arg0_rdi, false);
                Ok(ret as i64)
            }
            SYS_PSYNCH_CVWAIT => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                let _ = proc.psynch.cv_wait(frame.arg0_rdi, tid);
                Ok(0)
            }
            SYS_PSYNCH_CVCLRPREPOST => Ok(proc.psynch.cv_clear_prepost(frame.arg0_rdi) as i64),
            SYS_PSYNCH_RW_RDLOCK => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                Ok(proc.psynch.rw_lock(frame.arg0_rdi, frame.arg1_rsi as u32, false, tid) as i64)
            }
            SYS_PSYNCH_RW_WRLOCK => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                Ok(proc.psynch.rw_lock(frame.arg0_rdi, frame.arg1_rsi as u32, true, tid) as i64)
            }
            SYS_PSYNCH_RW_UNLOCK | SYS_PSYNCH_RW_UNLOCK2 => {
                Ok(proc.psynch.rw_unlock(frame.arg0_rdi, frame.arg1_rsi as u32) as i64)
            }
            SYS_PSYNCH_RW_LONGRDLOCK => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                Ok(proc.psynch.rw_lock(frame.arg0_rdi, frame.arg1_rsi as u32, false, tid) as i64)
            }
            SYS_PSYNCH_RW_UPGRADE => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                Ok(proc.psynch.rw_lock(frame.arg0_rdi, frame.arg1_rsi as u32, true, tid) as i64)
            }
            SYS_PSYNCH_RW_YIELDWRLOCK | SYS_PSYNCH_RW_DOWNGRADE => Ok(0),
            SYS_ULOCK_WAIT_BSD | SYS_ULOCK_WAKE_BSD | SYS_ULOCK_WAIT2_BSD => Ok(0),

            SYS_PTHREAD_KILL => {
                let sig = frame.arg1_rsi as u32;
                if sig > crate::macos_cli_go_py_consts::DARWIN_NSIG_MAX { return Err(Errno::Einval); }
                let port_raw = frame.arg0_rdi as u32;
                if port_raw == 0 {
                    if sig != 0 { proc.vfs.signal_pid(proc.pid, sig)?; }
                    return Ok(0);
                }
                let target_tid = {
                    let ipc = proc.task.ipc.lock();
                    let p = ipc.lookup_receive_or_send(PortName(port_raw)).map_err(|_| Errno::Esrch)?;
                    match *p.kobject() {
                        KernelObject::Thread { tid, pid } if pid == proc.pid => tid,
                        _ => return Err(Errno::Esrch),
                    }
                };
                crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.queue_pthread_kill(proc.pid, target_tid, sig)?;
                Ok(0)
            }
            SYS_DISABLE_THREADSIGNAL => {
                if let Some(tid) = self.current_active_tid() {
                    proc.vfs.phase24.pthread_cwd_cancel.handle_sys_disable_threadsignal_for_tid(proc, tid, frame)
                } else {
                    proc.vfs.phase24.pthread_cwd_cancel.handle_sys_disable_threadsignal(proc, frame)
                }
            }
            SYS_PTHREAD_MARKCANCEL => {
                proc.vfs.phase24.pthread_cwd_cancel.handle_sys_pthread_markcancel(proc, frame)
            }
            SYS_PTHREAD_CANCELED => {
                proc.vfs.phase24.pthread_cwd_cancel.handle_sys_pthread_canceled(proc, frame)
            }
            SYS_PTHREAD_SIGMASK => {
                let how = frame.arg0_rdi as i32;
                let set_uptr = frame.arg1_rsi;
                let oset_uptr = frame.arg2_rdx;
                let main_tid = proc.main_tid();
                let tid = self.current_active_tid().unwrap_or(main_tid);
                let prev = proc.signals.lock().blocked_mask_for_thread(tid);
                if set_uptr != 0 {
                    let b = proc.task.vm.lock().read_user_bytes(set_uptr, 4).map_err(Errno::from_kern_return)?;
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
                    }
                    sigs.set_blocked_mask_for_thread(tid, tid == main_tid, next);
                }
                if oset_uptr != 0 {
                    proc.task.vm.lock().write_user_bytes(oset_uptr, &prev.to_le_bytes()).map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_SIGALTSTACK => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                let new_ss = if frame.arg0_rdi != 0 {
                    let sz = crate::macos_cli_go_py_consts::DarwinStackT::SIZE;
                    let raw = proc.task.vm.lock().read_user_bytes(frame.arg0_rdi, sz).map_err(Errno::from_kern_return)?;
                    Some(crate::macos_cli_go_py_consts::DarwinStackT::decode(&raw).ok_or(Errno::Efault)?)
                } else { None };
                let prev = crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                    .sys_sigaltstack(proc.pid, tid, frame.user_rsp, new_ss)?;
                if frame.arg1_rsi != 0 {
                    proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &prev.encode()).map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_SIGPENDING => {
                if frame.arg0_rdi != 0 {
                    let p = proc.signals.lock().pending_mask;
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg0_rdi, &p.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_CSOPS | SYS_CSOPS_AUDITTOKEN => {
                let mut target_pid = frame.arg0_rdi as i32;
                if num == SYS_CSOPS_AUDITTOKEN && target_pid == 0 && frame.arg4_r8 != 0 {
                    let b = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(frame.arg4_r8 + 20, 4)
                        .map_err(Errno::from_kern_return)?;
                    target_pid = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                }
                crate::codesign::evaluate_csops_syscall(
                    proc,
                    target_pid,
                    frame.arg1_rsi as u32,
                    frame.arg2_rdx,
                    frame.arg3_r10 as usize,
                )
            }
            SYS_MAC_SYSCALL => crate::amfi::evaluate_mac_syscall(
                proc,
                frame.arg0_rdi,
                frame.arg1_rsi as i32,
                frame.arg2_rdx,
            ),
            SYS_TASK_INSPECT_FOR_PID => {
                proc.vfs.endpoint_sec.handle_sys_task_inspect_for_pid(proc, frame)
            }
            SYS_TASK_READ_FOR_PID => {
                proc.vfs.endpoint_sec.handle_sys_task_read_for_pid(proc, frame)
            }
            SYS_GETHOSTUUID => {
                let uuid: [u8; 16] = [
                    0x52, 0x58, 0x4E, 0x55, 0x15, 0x02, 0x40, 0x00, 0x80, 0x00, 0x00, 0x11, 0x22,
                    0x33, 0x44, 0x55,
                ];
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(frame.arg0_rdi, &uuid)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_KDEBUG_TYPEFILTER => {
                crate::kdebug::handle_sys_kdebug_typefilter(proc, frame.arg0_rdi, frame.arg1_rsi)
            }
            SYS_KDEBUG_TRACE_STRING => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                crate::kdebug::handle_sys_kdebug_trace_string(
                    proc,
                    tid,
                    frame.arg0_rdi as u32,
                    frame.arg1_rsi,
                    frame.arg2_rdx,
                )
            }
            SYS_KDEBUG_TRACE64 | SYS_KDEBUG_TRACE => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                crate::kdebug::handle_sys_kdebug_trace64(
                    proc,
                    tid,
                    frame.arg0_rdi as u32,
                    frame.arg1_rsi,
                    frame.arg2_rdx,
                    frame.arg3_r10,
                    frame.arg4_r8,
                )
            }
            SYS_SHM_OPEN => {
                let raw_name = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 256)
                    .map_err(Errno::from_kern_return)?;
                let oflags = frame.arg1_rsi as i32;
                let mode = (frame.arg2_rdx as u16) & 0o777;
                let use_hw = proc.task.vm.lock().uses_hardware_pmap();
                let shm = proc.vfs.shm_open(&raw_name, oflags, mode, use_hw)?;
                let fd = proc.fds.lock().alloc_posix_shm_fd(shm, oflags)?;
                Ok(fd as i64)
            }
            SYS_SHM_UNLINK => {
                let raw_name = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 256)
                    .map_err(Errno::from_kern_return)?;
                proc.vfs.shm_unlink(&raw_name)?;
                Ok(0)
            }
            SYS_SEM_OPEN => {
                let raw_name = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 256)
                    .map_err(Errno::from_kern_return)?;
                let h = proc.vfs.posix_sem.sem_open(
                    proc.pid,
                    &raw_name,
                    frame.arg1_rsi as i32,
                    frame.arg2_rdx as u16,
                    frame.arg3_r10 as i32,
                )?;
                Ok(h as i64)
            }
            SYS_SEM_CLOSE => {
                proc.vfs.posix_sem.sem_close(proc.pid, frame.arg0_rdi as i32)?;
                Ok(0)
            }
            SYS_SEM_UNLINK => {
                let raw_name = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 256)
                    .map_err(Errno::from_kern_return)?;
                proc.vfs.posix_sem.sem_unlink(&raw_name)?;
                Ok(0)
            }
            SYS_SEM_TRYWAIT => {
                proc.vfs.posix_sem.sem_trywait(proc.pid, frame.arg0_rdi as i32)?;
                Ok(0)
            }
            SYS_SEM_WAIT | SYS_SEM_WAIT_NOCANCEL => {
                let sem = proc.vfs.posix_sem.lookup_handle(proc.pid, frame.arg0_rdi as i32)?;
                proc.vfs.posix_sem.note_sem_wait();
                if sem.try_acquire() { Ok(0) } else { Err(Errno::Eagain) }
            }
            SYS_SEM_POST => {
                let sem = proc.vfs.posix_sem.lookup_handle(proc.pid, frame.arg0_rdi as i32)?;
                sem.try_increment()?;
                proc.vfs.posix_sem.note_sem_post(false);
                Ok(0)
            }
            SYS_LEDGER => crate::rlimit_ledger::evaluate_sys_ledger(
                proc,
                frame.arg0_rdi as i32,
                frame.arg1_rsi,
                frame.arg2_rdx,
                frame.arg3_r10,
            ),
            SYS_MEMORYSTATUS_CONTROL => crate::rlimit_ledger::evaluate_sys_memorystatus_control(
                proc,
                frame.arg0_rdi as u32,
                frame.arg1_rsi as i32,
                frame.arg2_rdx as u32,
                frame.arg3_r10,
                frame.arg4_r8 as usize,
            ),
            SYS_MEMORYSTATUS_GET_LEVEL => {
                crate::rlimit_ledger::evaluate_sys_memorystatus_get_level(proc, frame.arg0_rdi)
            }
            SYS_MEMORYSTATUS_AVAILABLE_MEMORY => {
                let base = crate::rlimit_ledger::available_physical_memory_bytes();
                let balloon = proc.vfs.vballoon.current_inflated_bytes();
                Ok(base.saturating_sub(balloon) as i64)
            }
            SYS_PROC_UUID_POLICY => {
                match proc.vfs.uuid_policy.handle_sys_proc_uuid_policy(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval) if is_native => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_SFI_CTL => match proc.vfs.sfi_policy.handle_sys_sfi_ctl(proc, frame) {
                Ok(v) => Ok(v),
                Err(Errno::Einval) if is_native => Ok(0),
                Err(e) => Err(e),
            },
            SYS_SFI_PIDCTL => match proc.vfs.sfi_policy.handle_sys_sfi_pidctl(proc, frame) {
                Ok(v) => Ok(v),
                Err(Errno::Einval) if is_native => Ok(0),
                Err(e) => Err(e),
            },
            SYS_KAS_INFO => proc.vfs.os_reason.handle_sys_kas_info(proc, frame),
            SYS_OS_FAULT_WITH_PAYLOAD => {
                match proc.vfs.os_reason.handle_sys_os_fault_with_payload(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval) if is_native => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_NET_QOS_GUIDELINE => {
                match proc.vfs.net_tracker_qos.handle_sys_net_qos_guideline(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval) if is_native && proc.pid == 1 => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_TRACKER_ACTION => proc.vfs.net_tracker_qos.handle_sys_tracker_action(proc, frame),
            SYS_DEBUG_SYSCALL_REJECT => {
                proc.vfs.syscall_reject.handle_sys_debug_syscall_reject(proc, frame)
            }
            SYS_DEBUG_SYSCALL_REJECT_CONFIG => {
                proc.vfs
                    .syscall_reject
                    .handle_sys_debug_syscall_reject_config(proc, frame)
            }
            SYS_RECORD_SYSTEM_EVENT => {
                match proc.vfs.endpoint_sec.handle_sys_record_system_event(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval) if is_native && proc.pid == 1 => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_IOPOLICYSYS => {
                match proc.vfs.phase23.iopolicysys.handle_sys_iopolicysys(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval) if is_native && proc.pid == 1 => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_PROCESS_POLICY => {
                match proc.vfs.phase23.iopolicysys.handle_sys_process_policy(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval) if is_native && proc.pid == 1 => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_TELEMETRY => {
                match proc.vfs.phase23.iopolicysys.handle_sys_telemetry(proc, frame) {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval) if is_native && proc.pid == 1 => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_PROC_TRACE_LOG => {
                proc.vfs.phase23.iopolicysys.handle_sys_proc_trace_log(proc, frame)
            }
            SYS_OBJC_BP_ASSIST_CFG_NP => {
                match proc
                    .vfs
                    .phase23
                    .mount_privexec
                    .handle_sys_objc_bp_assist_cfg_np(proc, frame)
                {
                    Ok(v) => Ok(v),
                    Err(Errno::Einval | Errno::Efault) if is_native => Ok(0),
                    Err(e) => Err(e),
                }
            }
            SYS_THREAD_SELFCOUNTS => {
                proc.vfs.phase23.iopolicysys.handle_sys_thread_selfcounts(proc, frame)
            }

                SYS_LOG_DATA => {
                    let tag = frame.arg0_rdi as u32;
                    let flags = frame.arg1_rsi as u32;
                    let buf_uptr = frame.arg2_rdx;
                    let size = frame.arg3_r10 as usize;
                    if buf_uptr == 0 || size == 0 || size > crate::vfs::oslog_consts::MAX_SYS_LOG_DATA_BYTES {
                        return Err(Errno::Einval);
                    }
                    let payload = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(buf_uptr, size)
                        .map_err(Errno::from_kern_return)?;
                    let comm = proc.comm.lock().clone();
                    proc.vfs
                        .oslog
                        .append_log_data(proc.pid, &comm, tag, flags, &payload)?;
                    Ok(0)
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

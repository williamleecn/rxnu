#![forbid(unsafe_code)]

//! Darwin Process Credentials, `rlimit`/`rusage`, `mmap`, `sysctl`, `proc_info`, `bsdthread`/`psynch` & `csops` Syscalls.

use super::*;

#[path = "info_sync_ext/mod.rs"]
mod info_sync_ext;

impl XnuSyscallRouter {
    pub(super) fn try_handle_info_sync_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        _stats: &mut SyscallStats,
        is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let _ = is_native;
        let mut handled = true;
        let res: BsdResult<i64> = (|| {
            match num {
            SYS_GETPID => Ok(proc.pid as i64),
            SYS_GETPPID => Ok(proc.ppid as i64),
            SYS_THREAD_SELFID_BSD => Ok(self.current_active_tid().unwrap_or_else(|| proc.main_tid()) as i64),
            SYS_GETUID => Ok(proc.ruid.load(Ordering::Acquire) as i64),
            SYS_GETEUID => Ok(proc.euid.load(Ordering::Acquire) as i64),
            SYS_GETGID => Ok(proc.gid.load(Ordering::Acquire) as i64),
            SYS_GETEGID => Ok(proc.egid.load(Ordering::Acquire) as i64),
            SYS_SETUID | SYS_SETEUID | SYS_SETREUID | SYS_SETGID | SYS_SETEGID | SYS_SETREGID
            | SYS_GETGROUPS | SYS_SETGROUPS | SYS_INITGROUPS => {
                let prev_euid = proc.euid.load(Ordering::Acquire);
                let prev_egid = proc.egid.load(Ordering::Acquire);
                let prev_ruid = proc.ruid.load(Ordering::Acquire);
                let prev_gid = proc.gid.load(Ordering::Acquire);
                let rc = proc.vfs.bsm_audit.handle_kauth_cred_syscall(proc, num, frame)?;
                if proc.euid.load(Ordering::Acquire) != prev_euid
                    || proc.egid.load(Ordering::Acquire) != prev_egid
                    || proc.ruid.load(Ordering::Acquire) != prev_ruid
                    || proc.gid.load(Ordering::Acquire) != prev_gid
                    || matches!(num, SYS_SETGROUPS | SYS_INITGROUPS)
                {
                    proc.vfs.phase24.thread_cred_ugid.mark_issetugid_tainted(proc.pid);
                }
                Ok(rc)
            }
            SYS_SETTID => proc.vfs.phase24.thread_cred_ugid.handle_sys_settid(proc, frame),
            SYS_GETTID => {
                proc.vfs.phase24.thread_cred_ugid.handle_sys_gettid(proc, frame, is_native)
            }
            SYS_SETTID_WITH_PID => {
                proc.vfs.phase24.thread_cred_ugid.handle_sys_settid_with_pid(proc, frame)
            }
            SYS_SETSGROUPS => {
                proc.vfs.phase24.thread_cred_ugid.handle_sys_setsgroups(proc, frame)
            }
            SYS_GETSGROUPS => {
                proc.vfs.phase24.thread_cred_ugid.handle_sys_getsgroups(proc, frame)
            }
            SYS_SETWGROUPS => {
                proc.vfs.phase24.thread_cred_ugid.handle_sys_setwgroups(proc, frame)
            }
            SYS_GETWGROUPS => {
                proc.vfs.phase24.thread_cred_ugid.handle_sys_getwgroups(proc, frame)
            }
            SYS_GETLOGIN | SYS_SETLOGIN => {
                proc.vfs.bsm_audit.handle_kauth_cred_syscall(proc, num, frame)
            }
            SYS_UMASK => Ok(proc.swap_umask(frame.arg0_rdi as u16) as i64),
            SYS_UMASK_EXTENDED => {
                proc.vfs.phase21.kauth_acl_ext.handle_sys_umask_extended(proc, frame)
            }
            SYS_GETDTABLESIZE => Ok(1024),
            SYS_SETPRIORITY => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                crate::sched::ulock_turnstile::handle_sys_setpriority(proc, tid, frame)
            }
            SYS_GETPRIORITY => {
                let tid = self.current_active_tid().unwrap_or_else(|| proc.main_tid());
                crate::sched::ulock_turnstile::handle_sys_getpriority(proc, tid, frame)
            }
            SYS_GETPGRP => Ok(proc.pgid.load(Ordering::Acquire) as i64),
            SYS_GETPGID => {
                let raw_pid = frame.arg0_rdi as i32;
                if raw_pid < 0 {
                    return Err(Errno::Einval);
                }
                if raw_pid == 0 || (raw_pid as u32) == proc.pid {
                    Ok(proc.pgid.load(Ordering::Acquire) as i64)
                } else {
                    Ok(proc.vfs.get_pid_pgid(raw_pid as u32)? as i64)
                }
            }
            SYS_GETSID => {
                let raw_pid = frame.arg0_rdi as i32;
                if raw_pid < 0 {
                    return Err(Errno::Einval);
                }
                if raw_pid == 0 || (raw_pid as u32) == proc.pid {
                    Ok(proc.sid.load(Ordering::Acquire) as i64)
                } else {
                    Ok(proc.vfs.get_pid_sid(raw_pid as u32)? as i64)
                }
            }
            SYS_SETPGID => {
                let raw_pid = frame.arg0_rdi as i32;
                let raw_pgid = frame.arg1_rsi as i32;
                if raw_pid < 0 || raw_pgid < 0 {
                    return Err(Errno::Einval);
                }
                let target_pid = if raw_pid == 0 {
                    proc.pid
                } else {
                    raw_pid as u32
                };
                let new_pgid = if raw_pgid == 0 {
                    target_pid
                } else {
                    raw_pgid as u32
                };
                if target_pid == proc.pid {
                    proc.pgid.store(new_pgid, Ordering::Release);
                    Ok(0)
                } else {
                    proc.vfs.set_pid_pgid(target_pid, new_pgid)?;
                    Ok(0)
                }
            }
            SYS_SETSID => {
                if proc.is_session_leader.load(Ordering::Acquire) {
                    return Err(Errno::Eperm);
                }
                proc.is_session_leader.store(true, Ordering::Release);
                proc.sid.store(proc.pid, Ordering::Release);
                proc.pgid.store(proc.pid, Ordering::Release);
                *proc.ctty_dev.lock() = None;
                Ok(proc.pid as i64)
            }
            SYS_ISSETUGID => {
                proc.vfs.phase24.thread_cred_ugid.handle_sys_issetugid(proc, frame)
            }

            SYS_GETRLIMIT => {
                crate::rlimit_ledger::evaluate_sys_getrlimit(proc, frame.arg0_rdi as u32, frame.arg1_rsi)
            }
            SYS_SETRLIMIT => {
                crate::rlimit_ledger::evaluate_sys_setrlimit(proc, frame.arg0_rdi as u32, frame.arg1_rsi)
            }
            SYS_PROC_RLIMIT_CONTROL => {
                proc.vfs.sys_override.handle_sys_proc_rlimit_control(proc, frame)
            }
            SYS_REGISTER_UEXC_HANDLER => {
                proc.vfs
                    .phase21
                    .pid_freeze_uexc
                    .handle_sys_register_uexc_handler(proc, frame)
            }
            SYS_GETRUSAGE => {
                crate::rlimit_ledger::evaluate_sys_getrusage(proc, frame.arg0_rdi as i32, frame.arg1_rsi)
            }

            SYS_SETITIMER | SYS_GETITIMER => {
                let out_va = if num == SYS_SETITIMER {
                    frame.arg2_rdx
                } else {
                    frame.arg1_rsi
                };
                if out_va != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(out_va, &[0u8; 32])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_GETTIMEOFDAY => {
                let tv_va = frame.arg0_rdi;
                let mach_time_va = frame.arg2_rdx;
                let (sec, usec) = rxnu_hal::time::wall_clock_unix_us();
                let mach_abs = monotonic_ns().max(1);
                if tv_va != 0 {
                    let mut out = [0u8; 16];
                    out[0..8].copy_from_slice(&sec.to_le_bytes());
                    out[8..12].copy_from_slice(&usec.to_le_bytes());
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(tv_va, &out)
                        .map_err(Errno::from_kern_return)?;
                }
                if frame.arg1_rsi != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg1_rsi, &[0u8; 8]);
                }
                if mach_time_va != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(mach_time_va, &mach_abs.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_NTP_GETTIME => {
                if frame.arg0_rdi != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg0_rdi, &[0u8; 72]);
                }
                Ok(0)
            }

            SYS_NANOSLEEP => {
                if is_native {
                    // On real Darwin XNU (`bsd/kern/syscalls.master`), BSD `#240` is `listxattr`!
                    let rp = proc.task.vm.lock().read_user_cstring(frame.arg0_rdi, 1024).map_err(Errno::from_kern_return)?;
                    let cwd = proc.cwd.lock().clone();
                    let path = resolve_cwd_path(&cwd, &rp)?;
                    let buf_va = frame.arg1_rsi;
                    let cap = frame.arg2_rdx as usize;
                    let opts = frame.arg3_r10 as i32;
                    let blob = proc.vfs.list_xattrs_nul_blob(&path, opts)?;
                    if buf_va == 0 {
                        return Ok(blob.len() as i64);
                    }
                    if cap < blob.len() {
                        return Err(Errno::Erange);
                    }
                    if !blob.is_empty() {
                        proc.task.vm.lock().write_user_bytes(buf_va, &blob).map_err(Errno::from_kern_return)?;
                    }
                    return Ok(blob.len() as i64);
                }
                let req_va = frame.arg0_rdi;
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(req_va, 16)
                    .map_err(Errno::from_kern_return)?;
                let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap()).max(0) as u64;
                let nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap()).max(0) as u64;
                let wait_ns = sec.saturating_mul(1_000_000_000).saturating_add(nsec);
                let deadline = monotonic_ns().saturating_add(wait_ns);
                if crate::sched::sleep_until_deadline_or_signal(deadline, proc) {
                    return Err(Errno::Eintr);
                }
                Ok(0)
            }

            SYS_SEMWAIT_SIGNAL | SYS_SEMWAIT_SIGNAL_NOCANCEL => {
                let timed = (frame.arg2_rdx as i32) != 0;
                let sec = (frame.arg4_r8 as i64).max(0) as u64;
                let nsec = (frame.arg5_r9 as i32).max(0) as u64;
                let wait_ns = if timed {
                    sec.saturating_mul(1_000_000_000).saturating_add(nsec)
                } else {
                    10_000_000
                };
                let deadline = monotonic_ns().saturating_add(wait_ns);
                if crate::sched::sleep_until_deadline_or_signal(deadline, proc) {
                    return Err(Errno::Eintr);
                }
                if timed {
                    Err(Errno::Etimedout)
                } else {
                    Ok(0)
                }
            }

            SYS_MMAP => {
                let addr = frame.arg0_rdi;
                let len = frame.arg1_rsi as usize;
                let prot_raw = (frame.arg2_rdx as i32) & 0x07;
                let flags = frame.arg3_r10 as i32;
                let fd = frame.arg4_r8 as i32;
                let file_off = frame.arg5_r9;

                if len == 0 {
                    return Err(Errno::Einval);
                }
                proc.vfs
                    .rlimit_ledger
                    .check_as_limit(proc.pid, &proc.task, len)?;
                let is_jit = (flags & crate::macos_cli_clang_git_consts::DARWIN_MAP_JIT) != 0;
                if is_jit && ((flags & MAP_ANON) == 0 || (flags & MAP_FIXED) != 0) {
                    return Err(Errno::Einval);
                }
                let prot = VmProt::from_mach_prot_for_jit(prot_raw & 0x07, is_jit)
                    .map_err(Errno::from_kern_return)?;
                let is_fixed = (flags & MAP_FIXED) != 0;

                let posix_shm_opt = if (flags & MAP_ANON) == 0 {
                    proc.fds.lock().get_posix_shm(fd)
                } else {
                    None
                };
                let mapped_va = if (flags & MAP_ANON) != 0 {
                    let mut vm = proc.task.vm.lock();
                    let res = if is_jit {
                        vm.map_mmap_anonymous_jit_lazy(addr, is_fixed, len, prot)
                    } else {
                        vm.map_mmap_anonymous_lazy(addr, is_fixed, len, prot)
                    };
                    res.map_err(Errno::from_kern_return)?
                } else if let Some((shm, open_flags)) = posix_shm_opt {
                    if prot.writable && (flags & MAP_SHARED) != 0 && (open_flags & 0x3) == crate::vfs::O_RDONLY {
                        return Err(Errno::Eacces);
                    }
                    let use_hw = proc.task.vm.lock().uses_hardware_pmap();
                    let min_total = (file_off as usize).saturating_add(len);
                    let (phys, keep_hw, sim_rw) = shm.prepare_shared_mapping(min_total, use_hw)?;
                    proc.task
                        .vm
                        .lock()
                        .map_mmap_shared_shm(addr, is_fixed, len, prot, file_off, phys, keep_hw, sim_rw)
                        .map_err(Errno::from_kern_return)?
                } else {
                    let (source, reg_backing_opt, fd_open_flags) = {
                        let fds_g = proc.fds.lock();
                        let fl = fds_g.get_fd_flags(fd)?;
                        let rb = fds_g.get_regular_file_backing(fd);
                        let src = fds_g.get_file_page_source(fd)?;
                        (src, rb, fl)
                    };
                    if prot.writable && (flags & MAP_SHARED) != 0 && (fd_open_flags & 0x3) == crate::vfs::O_RDONLY {
                        return Err(Errno::Eacces);
                    }
                    let valid_bytes = source
                        .file_len()
                        .saturating_sub(file_off)
                        .min(len as u64);
                    let va = proc
                        .task
                        .vm
                        .lock()
                        .map_mmap_file_lazy(
                            addr,
                            is_fixed,
                            len,
                            prot,
                            source,
                            file_off,
                            valid_bytes,
                        )
                        .map_err(Errno::from_kern_return)?;
                    if prot.writable && (flags & MAP_SHARED) != 0 {
                        if let Some((_, r_path, r_buf, r_cid, r_mode)) = reg_backing_opt {
                            crate::macos_cli_clang_git::register_shared_file_mmap(
                                proc.pid, va, len, file_off, r_path, r_buf, r_cid, r_mode,
                            );
                        }
                    }
                    va
                };
                Ok(mapped_va as i64)
            }

            SYS_SYSCTL => {
                let name_ptr = frame.arg0_rdi;
                let namelen = frame.arg1_rsi as usize;
                let oldp = frame.arg2_rdx;
                let oldlenp = frame.arg3_r10;
                let newp = frame.arg4_r8;
                let newlen = frame.arg5_r9 as usize;
                if !(2..=12).contains(&namelen) {
                    return Err(Errno::Einval);
                }
                let raw_mib = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(name_ptr, namelen * 4)
                    .map_err(Errno::from_kern_return)?;
                let mut mib = Vec::with_capacity(namelen);
                for ch in raw_mib.chunks_exact(4) {
                    mib.push(i32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]));
                }

                if let Some(meta_res) =
                    info_sync_ext::try_handle_phase55_ctl_sysctl_meta(proc, &mib, oldp, oldlenp)
                {
                    return meta_res;
                }
                if mib[0] == 1 && mib[1] == crate::kdebug_consts::KERN_KDEBUG {
                    return crate::kdebug::handle_kern_kdebug_sysctl(
                        proc, &mib, oldp, oldlenp, newp, newlen,
                    );
                }
                // `CTL_SYSCTL` `[0, 3]` (`sysctl.name2oid`) used by `libsystem_c` `sysctlbyname()` & `/usr/sbin/sysctl`!
                if mib[0] == 0 && mib[1] == 3 {
                    if newp == 0 || newlen == 0 || newlen > 256 {
                        return Err(Errno::Einval);
                    }
                    let raw_str = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(newp, newlen)
                        .map_err(Errno::from_kern_return)?;
                    let clean_end = raw_str.iter().position(|&b| b == 0).unwrap_or(raw_str.len());
                    let s = core::str::from_utf8(&raw_str[..clean_end])
                        .map_err(|_| Errno::Einval)?;
                    let oid = info_sync_ext::resolve_phase55_sysctl_name_to_mib(s)
                        .ok_or(Errno::Enoent)?;
                    let mut oid_bytes = Vec::with_capacity(oid.len() * 4);
                    for &v in oid {
                        oid_bytes.extend_from_slice(&v.to_le_bytes());
                    }
                    return write_sysctl_output(proc, oldp, oldlenp, &oid_bytes, false);
                }

                apply_sysctl_write_if_any(proc, &mib, newp, newlen);
                let (val_bytes, is_num) =
                    match info_sync_ext::try_evaluate_phase55_vfs_sysctl(&mib) {
                        Some(r) => r?,
                        None => evaluate_sysctl_mib(proc, &mib, is_native)?,
                    };
                write_sysctl_output(proc, oldp, oldlenp, &val_bytes, is_num)
            }

            SYS_SYSCTLBYNAME => {
                let name_ptr = frame.arg0_rdi;
                let namelen = (frame.arg1_rsi as usize).min(256);
                let oldp = frame.arg2_rdx;
                let oldlenp = frame.arg3_r10;
                if name_ptr == 0 || namelen == 0 {
                    return Err(Errno::Einval);
                }
                let raw_str = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(name_ptr, namelen)
                    .map_err(Errno::from_kern_return)?;
                let clean_end = raw_str.iter().position(|&b| b == 0).unwrap_or(raw_str.len());
                let s = core::str::from_utf8(&raw_str[..clean_end]).map_err(|_| Errno::Einval)?;
                let oid =
                    info_sync_ext::resolve_phase55_sysctl_name_to_mib(s).ok_or(Errno::Enoent)?;
                apply_sysctl_write_if_any(proc, oid, frame.arg4_r8, frame.arg5_r9 as usize);
                let (val_bytes, is_num) =
                    match info_sync_ext::try_evaluate_phase55_vfs_sysctl(oid) {
                        Some(r) => r?,
                        None => evaluate_sysctl_mib(proc, oid, is_native)?,
                    };
                write_sysctl_output(proc, oldp, oldlenp, &val_bytes, is_num)
            }

            SYS_PROC_INFO_EXTENDED_ID => {
                proc.vfs.fdinfo_ext.handle_sys_proc_info_extended_id(proc, frame)
            }
            SYS_PROC_INFO => proc.vfs.handle_sys_proc_info(proc, frame),
            _ => match self.try_handle_info_sync_ext(proc, num, frame, is_native) {
                Some(r) => r,
                None => {
                    handled = false;
                    Ok(0)
                }
            },
            }
        })();
        if handled { Some(res) } else { None }
    }
}

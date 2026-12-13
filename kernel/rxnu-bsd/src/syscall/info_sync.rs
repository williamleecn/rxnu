//! Darwin Process Credentials, `rlimit`/`rusage`, `mmap`, `sysctl`, `proc_info`, `bsdthread`/`psynch` & `csops` Syscalls.

use super::*;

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
            SYS_REBOOT => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                let howto = frame.arg0_rdi as i32;
                rxnu_hal::time::acpi_system_reset_or_poweroff(0, (howto & RB_HALT) != 0);
            }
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
                let eff_prot_raw = if is_jit && (prot_raw & 0x06) == 0x06 {
                    prot_raw & !0x04
                } else {
                    prot_raw
                };
                let prot = VmProt::from_mach_prot(eff_prot_raw).map_err(Errno::from_kern_return)?;
                let is_fixed = (flags & MAP_FIXED) != 0;

                let posix_shm_opt = if (flags & MAP_ANON) == 0 {
                    proc.fds.lock().get_posix_shm(fd)
                } else {
                    None
                };
                let mapped_va = if (flags & MAP_ANON) != 0 {
                    proc.task
                        .vm
                        .lock()
                        .map_mmap_anonymous_lazy(addr, is_fixed, len, prot)
                        .map_err(Errno::from_kern_return)?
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

                if let Some(meta_res) = super::sysctl_tree::try_handle_ctl_sysctl_meta(proc, &mib, oldp, oldlenp) {
                    return meta_res;
                }
                if mib[0] == 1 && mib[1] == crate::kdebug_consts::KERN_KDEBUG {
                    return crate::kdebug::handle_kern_kdebug_sysctl(
                        proc, &mib, oldp, oldlenp, newp, newlen,
                    );
                }
                // `CTL_SYSCTL` `[0, 3]` (`sysctl.name2oid`) used by `libsystem_c` `sysctlbyname()`!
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
                    let oid = map_sysctl_name_to_mib(s).ok_or(Errno::Enoent)?;
                    let mut oid_bytes = Vec::with_capacity(oid.len() * 4);
                    for &v in oid {
                        oid_bytes.extend_from_slice(&v.to_le_bytes());
                    }
                    return write_sysctl_output(proc, oldp, oldlenp, &oid_bytes, false);
                }

                apply_sysctl_write_if_any(proc, &mib, newp, newlen);
                let (val_bytes, is_num) = evaluate_sysctl_mib(proc, &mib, is_native)?;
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
                let oid = map_sysctl_name_to_mib(s).ok_or(Errno::Enoent)?;
                apply_sysctl_write_if_any(proc, oid, frame.arg4_r8, frame.arg5_r9 as usize);
                let (val_bytes, is_num) = evaluate_sysctl_mib(proc, oid, is_native)?;
                write_sysctl_output(proc, oldp, oldlenp, &val_bytes, is_num)
            }

            SYS_PROC_INFO_EXTENDED_ID => {
                proc.vfs.fdinfo_ext.handle_sys_proc_info_extended_id(proc, frame)
            }
            SYS_PROC_INFO => {
                let callnum = frame.arg0_rdi as i32;
                let pid = frame.arg1_rsi as i32;
                let flavor = frame.arg2_rdx as i32;
                let arg = frame.arg3_r10;
                let buf_va = frame.arg4_r8;
                if buf_va == 0 && frame.arg5_r9 != 0 {
                    return Err(Errno::Efault);
                }
                let bufsize = if buf_va == 0 {
                    0
                } else if callnum == 9 {
                    512
                } else {
                    (frame.arg5_r9 as usize).min(131072)
                };
                let (bytes, ret) = proc.vfs.query_proc_info_with_arg(callnum, pid, flavor, arg, bufsize)?;
                if buf_va != 0 && !bytes.is_empty() {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &bytes)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(ret)
            }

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
                    let _ = vm.write_user_bytes(frame.arg3_r10 + 0x1c, &0u32.to_le_bytes());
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
                proc.vfs.phase24.pthread_cwd_cancel.handle_sys_disable_threadsignal(proc, frame)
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
            SYS_CSRCTL => {
                if frame.arg0_rdi == 1 && frame.arg1_rsi != 0 && (frame.arg2_rdx as usize) >= 4 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg1_rsi, &0u32.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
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

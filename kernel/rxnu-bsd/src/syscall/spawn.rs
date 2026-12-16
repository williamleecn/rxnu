//! Darwin `posix_spawn` (`#244`), `ppid`-scoped `wait4` (`#7`/`#400`), `waitid` (`#173`/`#416`),
//! Hardware ChaCha20 + VirtIO-RNG `getentropy` (`#500`), SysV SHM (`#262..#265`) & `dyld` Shared Region Syscalls.

use super::*;
use crate::signal::{encode_exit_or_signal_wstatus, SIGCHLD};
use crate::vfs::ExitedChildInfo;

pub(crate) const DARWIN_SIGINFO_SIZE: usize = 104;

pub(crate) fn encode_waitid_siginfo(info: &ExitedChildInfo) -> [u8; DARWIN_SIGINFO_SIZE] {
    let mut b = [0u8; DARWIN_SIGINFO_SIZE];
    let term_sig = info.wstatus & 0x7F;
    let (si_code, si_status) = if term_sig == 0 {
        (1i32, (info.wstatus >> 8) & 0xFF) // CLD_EXITED = 1
    } else {
        (2i32, term_sig) // CLD_KILLED = 2
    };
    b[0..4].copy_from_slice(&(SIGCHLD as i32).to_le_bytes());
    b[8..12].copy_from_slice(&si_code.to_le_bytes());
    b[12..16].copy_from_slice(&(info.pid as i32).to_le_bytes());
    b[16..20].copy_from_slice(&info.uid.to_le_bytes());
    b[20..24].copy_from_slice(&si_status.to_le_bytes());
    b
}

pub(crate) fn translate_waitid_target(idtype: u32, id: u64) -> BsdResult<i32> {
    match idtype {
        0 => Ok(-1), // P_ALL
        1 => {
            // P_PID
            let p = id as i32;
            if p <= 0 {
                Err(Errno::Einval)
            } else {
                Ok(p)
            }
        }
        2 => {
            // P_PGID
            let pg = id as i32;
            if pg < 0 {
                Err(Errno::Einval)
            } else if pg == 0 {
                Ok(0)
            } else {
                Ok(-pg)
            }
        }
        _ => Err(Errno::Einval),
    }
}

impl XnuSyscallRouter {
    pub(super) fn try_handle_spawn_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        stats: &mut SyscallStats,
        is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let mut handled = true;
        let res: BsdResult<i64> = (|| match num {
            SYS_POSIX_SPAWN => {
                let pid_out_uptr = frame.arg0_rdi;
                let path_uptr = frame.arg1_rsi;
                let raw_rdx = frame.arg2_rdx;
                let argv_uptr = frame.arg3_r10;
                let envp_uptr = frame.arg4_r8;

                let (exec_path, owned_argv, owned_envp, spawn_desc, is_iso_cr3, use_hw_pmap) = {
                    let mut vm = proc.task.vm.lock();
                    let raw_ep = vm
                        .read_user_cstring(path_uptr, 1024)
                        .map_err(Errno::from_kern_return)?;
                    let cwd = proc.cwd.lock().clone();
                    let ep = resolve_cwd_path(&cwd, &raw_ep)?;
                    let mut budget = crate::macos_cli_clang_git_consts::DARWIN_ARG_MAX_BYTES;
                    let mut args_vec = crate::macos_cli_clang_git::read_darwin_exec_string_array(
                        &mut vm,
                        argv_uptr,
                        crate::macos_cli_clang_git_consts::CLANG_MAX_EXEC_ARGV,
                        &mut budget,
                    )?;
                    if args_vec.is_empty() {
                        args_vec.push(ep.clone());
                    }
                    let envs_vec = crate::macos_cli_clang_git::read_darwin_exec_string_array(
                        &mut vm,
                        envp_uptr,
                        crate::macos_cli_clang_git_consts::CLANG_MAX_EXEC_ENVP,
                        &mut budget,
                    )?;
                    let desc = if raw_rdx >= 0x1000 || (is_native && raw_rdx != 0) {
                        Some(crate::macos_cli_clang_git::decode_darwin24_posix_spawn_args_desc(
                            &mut vm, raw_rdx,
                        )?)
                    } else if is_native {
                        Some(crate::macos_cli_clang_git::ParsedPosixSpawnArgsDesc::default())
                    } else {
                        None
                    };
                    (
                        ep,
                        args_vec,
                        envs_vec,
                        desc,
                        vm.is_isolated_cr3(),
                        vm.uses_hardware_pmap(),
                    )
                };

                crate::sandbox::check_posix_spawn_allowed(proc, &exec_path)?;
                let child_pid = proc.vfs.alloc_child_pid();
                let cur_euid = proc.euid.load(Ordering::Acquire);
                let child = if is_iso_cr3 {
                    BsdProcess::spawn_isolated_cr3_with_ppid(
                        child_pid,
                        proc.pid,
                        cur_euid,
                        Arc::clone(&proc.vfs),
                    )?
                } else {
                    BsdProcess::spawn_new_with_ppid(
                        child_pid,
                        proc.pid,
                        cur_euid,
                        Arc::clone(&proc.vfs),
                        use_hw_pmap,
                    )
                };
                crate::sandbox::inherit_sandbox_to_child(proc, &child);

                child.umask.store(proc.current_umask(), Ordering::Release);
                if let Some(ref d24_desc) = spawn_desc {
                    *child.fds.lock() = proc.fds.lock().clone_all_for_posix_spawn();
                    child.fds.lock().set_owner_pid(child.pid);
                    *child.cwd.lock() = proc.cwd.lock().clone();
                    crate::macos_cli_clang_git::apply_darwin24_posix_spawn_to_child(
                        proc,
                        &child,
                        d24_desc,
                        proc.current_umask(),
                    )?;
                } else if raw_rdx > 0 && raw_rdx < 256 {
                    let inherited = proc.fds.lock().clone_fd_entry(raw_rdx as i32)?;
                    child.fds.lock().install_inherited_fd(1, inherited)?;
                } else {
                    child.fds.lock().close_cloexec_on_exec();
                }

                let argv_refs: Vec<&str> = owned_argv.iter().map(|s| s.as_str()).collect();
                let envp_refs: Vec<&str> = if owned_envp.is_empty() {
                    vec!["LAUNCHED_BY=launchd", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"]
                } else {
                    owned_envp.iter().map(|s| s.as_str()).collect()
                };
                let launch = child.execve_from_vfs(&exec_path, &argv_refs, &envp_refs)?;
                self.mig_server_ref().register_task(&child.task);

                stats.spawned_children += 1;
                self.push_active_process(Arc::clone(&child));
                let child_cr3 = child.cr3_phys();
                let child_exit = if child_cr3 != 0 {
                    run_mapped_ring3_process_with_cr3(
                        launch.entry_rip,
                        launch.initial_user_rsp,
                        launch.mh_execute_header_vaddr,
                        child_cr3,
                        false,
                    )
                    .map_err(|_| Errno::Eio)?
                } else {
                    run_mapped_ring3_process(
                        launch.entry_rip,
                        launch.initial_user_rsp,
                        launch.mh_execute_header_vaddr,
                    )
                    .map_err(|_| Errno::Eio)?
                };
                let _ = self.pop_active_process();
                child.fds.lock().close_all();
                child.task.ipc.lock().teardown_all_rights();

                let encoded_wait_status = encode_exit_or_signal_wstatus(child_exit);
                proc.vfs.record_child_exit_for_proc(
                    child_pid,
                    proc.pid,
                    child.pgid.load(Ordering::Acquire),
                    child.euid.load(Ordering::Acquire),
                    encoded_wait_status,
                );
                crate::sched::notify_proc_all_kqueues_exit(proc, child_pid, encoded_wait_status);
                *self.last_spawned_child.lock() = Some(child);

                if pid_out_uptr != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(pid_out_uptr, &(child_pid as i32).to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_WAIT4 | SYS_WAIT4_NOCANCEL => {
                let req_pid = frame.arg0_rdi as i32;
                let status_uptr = frame.arg1_rsi;
                let options = frame.arg2_rdx as i32;
                let rusage_uptr = frame.arg3_r10;
                let caller_pgid = proc.pgid.load(Ordering::Acquire);
                if let Some(info) = proc
                    .vfs
                    .reap_child_or_traced_stop(proc.pid, caller_pgid, req_pid, options, false)
                {
                    let mut vm = proc.task.vm.lock();
                    if status_uptr != 0 {
                        vm.write_user_bytes(status_uptr, &info.wstatus.to_le_bytes())
                            .map_err(Errno::from_kern_return)?;
                    }
                    crate::macos_cli_clang_git::write_darwin_wait4_rusage_if_present(
                        &mut vm,
                        rusage_uptr,
                        1_000,
                        500,
                    )?;
                    return Ok(info.pid as i64);
                }
                if (options & 1) != 0
                    && proc
                        .vfs
                        .has_live_children_for_parent(proc.pid, caller_pgid, req_pid)
                {
                    return Ok(0);
                }
                Err(Errno::Echild)
            }

            SYS_WAITID | SYS_WAITID_NOCANCEL => {
                let idtype = frame.arg0_rdi as u32;
                let id = frame.arg1_rsi;
                let infop_va = frame.arg2_rdx;
                let options = frame.arg3_r10 as i32;
                let req_pid = translate_waitid_target(idtype, id)?;
                let peek_only = (options & 0x20) != 0; // WNOWAIT
                let caller_pgid = proc.pgid.load(Ordering::Acquire);

                if let Some(info) =
                    proc.vfs
                        .reap_child_for_parent(proc.pid, caller_pgid, req_pid, peek_only)
                {
                    if infop_va != 0 {
                        let siginfo = encode_waitid_siginfo(&info);
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(infop_va, &siginfo)
                            .map_err(Errno::from_kern_return)?;
                    }
                    return Ok(0);
                }
                if (options & 1) != 0
                    && proc
                        .vfs
                        .has_live_children_for_parent(proc.pid, caller_pgid, req_pid)
                {
                    if infop_va != 0 {
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(infop_va, &[0u8; DARWIN_SIGINFO_SIZE])
                            .map_err(Errno::from_kern_return)?;
                    }
                    return Ok(0);
                }
                Err(Errno::Echild)
            }

            SYS_GETENTROPY => {
                let ubuf = frame.arg0_rdi;
                let len = frame.arg1_rsi as usize;
                if len > 256 {
                    return Err(Errno::Einval);
                }
                crate::vfs::maybe_reseed_from_hw_rng();
                let mut out = alloc::vec![0u8; len];
                rxnu_hal::csprng::fill_csprng_bytes(&mut out);
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(ubuf, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_SHMAT => {
                let va = proc.vfs.sysv_shm.shmat(
                    proc,
                    frame.arg0_rdi as i32,
                    frame.arg1_rsi,
                    frame.arg2_rdx as i32,
                )?;
                Ok(va as i64)
            }
            SYS_SHMCTL => {
                proc.vfs.sysv_shm.shmctl(
                    proc,
                    frame.arg0_rdi as i32,
                    frame.arg1_rsi as i32,
                    frame.arg2_rdx,
                )?;
                Ok(0)
            }
            SYS_SHMDT => {
                proc.vfs.sysv_shm.shmdt(proc, frame.arg0_rdi)?;
                Ok(0)
            }
            SYS_SHMGET => {
                let id = proc.vfs.sysv_shm.shmget(
                    proc,
                    frame.arg0_rdi as i32,
                    frame.arg1_rsi as usize,
                    frame.arg2_rdx as i32,
                )?;
                Ok(id as i64)
            }

            SYS_SHARED_REGION_CHECK_NP => {
                proc.vfs.shared_region_telemetry.record_check();
                if proc.shared_region.lock().mapped_start_address.is_some() {
                    let mut vm = proc.task.vm.lock();
                    proc.shared_region.lock().check_np(&mut vm, frame.arg0_rdi)?;
                    return Ok(0);
                }
                let use_global_apfs_sr = proc.vfs.mounted_apfs_root().is_some();
                if !use_global_apfs_sr
                    && (is_native || proc.vfs.mounted_hfsplus_root().is_some())
                {
                    return Err(Errno::Einval);
                }
                let global_sr = proc.vfs.shared_region_state.lock().clone();
                if global_sr.mapped_start_address.is_none() {
                    return Err(Errno::Einval);
                }
                let mut vm = proc.task.vm.lock();
                if let Some(ref bundle) = global_sr.bundle {
                    crate::shared_region::attach_lazy_shared_region_bundle(&mut vm, bundle)?;
                } else if vm.is_isolated_cr3() {
                    let sr_pages = proc.vfs.shared_region_vm.lock().export_physical_mappings();
                    vm.mirror_shared_phys_mappings(&sr_pages)
                        .map_err(Errno::from_kern_return)?;
                }
                global_sr.check_np(&mut vm, frame.arg0_rdi)?;
                *proc.shared_region.lock() = global_sr;
                Ok(0)
            }

            SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP => {
                let fds = proc.fds.lock();
                let mut caller_vm = proc.task.vm.lock();
                let use_global_apfs_sr = proc.vfs.mounted_apfs_root().is_some();
                if use_global_apfs_sr {
                    let existing = proc.vfs.shared_region_state.lock().clone();
                    if let Some(ref bundle) = existing.bundle {
                        crate::shared_region::attach_lazy_shared_region_bundle(
                            &mut caller_vm,
                            bundle,
                        )?;
                        *proc.shared_region.lock() = existing;
                        return Ok(0);
                    }
                    let bundle = crate::shared_region::SharedRegionState::build_lazy_bundle(
                        &mut caller_vm,
                        &fds,
                        frame.arg0_rdi as u32,
                        frame.arg1_rsi,
                        frame.arg2_rdx as u32,
                        frame.arg3_r10,
                        Some(&proc.vfs.shared_region_telemetry),
                    )?;
                    let installed_sr = {
                        let mut sr_state = proc.vfs.shared_region_state.lock();
                        if let Some(ref winner) = sr_state.bundle {
                            crate::shared_region::attach_lazy_shared_region_bundle(
                                &mut caller_vm,
                                winner,
                            )?;
                        } else {
                            sr_state.install_bundle_into(&mut caller_vm, bundle)?;
                        }
                        sr_state.clone()
                    };
                    *proc.shared_region.lock() = installed_sr;
                } else if is_native || proc.vfs.mounted_hfsplus_root().is_some() {
                    proc.shared_region.lock().map_and_slide_2_np_direct(
                        &mut caller_vm,
                        &fds,
                        frame.arg0_rdi as u32,
                        frame.arg1_rsi,
                        frame.arg2_rdx as u32,
                        frame.arg3_r10,
                        Some(&proc.vfs.shared_region_telemetry),
                    )?;
                } else {
                    let bundle = crate::shared_region::SharedRegionState::build_lazy_bundle(
                        &mut caller_vm,
                        &fds,
                        frame.arg0_rdi as u32,
                        frame.arg1_rsi,
                        frame.arg2_rdx as u32,
                        frame.arg3_r10,
                        Some(&proc.vfs.shared_region_telemetry),
                    )?;
                    let mut sr_vm = proc.vfs.shared_region_vm.lock();
                    let mut sr_state = proc.vfs.shared_region_state.lock();
                    if sr_state.mapped_start_address.is_none() {
                        sr_state.install_bundle_into(&mut sr_vm, Arc::clone(&bundle))?;
                    }
                    if let Some(ref active_bundle) = sr_state.bundle {
                        crate::shared_region::attach_lazy_shared_region_bundle(
                            &mut caller_vm,
                            active_bundle,
                        )?;
                    }
                    *proc.shared_region.lock() = sr_state.clone();
                }
                Ok(0)
            }

            _ => {
                handled = false;
                Ok(0)
            }
        })();
        if handled {
            Some(res)
        } else {
            None
        }
    }
}

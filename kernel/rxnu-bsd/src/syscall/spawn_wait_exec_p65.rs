#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — wait4/waitid/execve spawn syscall arms.

use super::*;

impl XnuSyscallRouter {
    pub(super) fn try_handle_spawn_wait_exec_p65(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
    ) -> Option<BsdResult<i64>> {
        let is_native = proc.task.is_single_user_null_bootstrap();
        let mut handled = true;
        let res: BsdResult<i64> = (|| match num {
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
                if (options & (0x04 | 0x08 | 0x10)) == 0 {
                    return Err(Errno::Einval);
                }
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
                if frame.arg0_rdi == u64::MAX {
                    proc.shared_region.lock().disallow_map_with_linking = true;
                    return Ok(0);
                }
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
                let mut global_sr = proc.vfs.shared_region_state.lock().clone();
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
                global_sr.disallow_map_with_linking =
                    proc.shared_region.lock().disallow_map_with_linking;
                *proc.shared_region.lock() = global_sr;
                Ok(0)
            }

            SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP => {
                // Snapshot FdTable and drop proc.fds.lock() immediately to break
                // fds -> vm -> shared_region_state -> shared_region lock nesting.
                let fds = proc.fds.lock().clone_for_fork();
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

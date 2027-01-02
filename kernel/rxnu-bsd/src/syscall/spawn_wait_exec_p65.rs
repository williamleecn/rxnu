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
                let local_sr = proc.shared_region.read().clone();
                if local_sr.mapped_start_address.is_some() {
                    let mut vm = proc.task.vm.lock();
                    local_sr.check_np(&mut vm, frame.arg0_rdi)?;
                    return Ok(0);
                }
                let use_global_apfs_sr = proc.vfs.mounted_apfs_root().is_some();
                if !use_global_apfs_sr
                    && (is_native || proc.vfs.mounted_hfsplus_root().is_some())
                {
                    return Err(Errno::Einval);
                }
                let mut global_sr = proc.vfs.shared_region_state.read().clone();
                if global_sr.mapped_start_address.is_none() {
                    return Err(Errno::Einval);
                }
                let sr_pages_opt = if global_sr.bundle.is_none() {
                    Some(proc.vfs.shared_region_vm.read().export_physical_mappings())
                } else {
                    None
                };
                {
                    let mut vm = proc.task.vm.lock();
                    if let Some(ref bundle) = global_sr.bundle {
                        crate::shared_region::attach_lazy_shared_region_bundle(&mut vm, bundle)?;
                    } else if vm.is_isolated_cr3() {
                        if let Some(ref sr_pages) = sr_pages_opt {
                            vm.mirror_shared_phys_mappings(sr_pages)
                                .map_err(Errno::from_kern_return)?;
                        }
                    }
                    global_sr.check_np(&mut vm, frame.arg0_rdi)?;
                }
                let mut dst = proc.shared_region.lock();
                global_sr.disallow_map_with_linking = dst.disallow_map_with_linking;
                *dst = global_sr;
                Ok(0)
            }

            SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP => {
                // Flattened lock hierarchy: never hold shared_region* locks while locking
                // proc.task.vm.lock() (or vice versa).
                let fds = proc.fds.read().clone_for_fork();
                let use_global_apfs_sr = proc.vfs.mounted_apfs_root().is_some();
                if use_global_apfs_sr {
                    let existing = proc.vfs.shared_region_state.read().clone();
                    if let Some(ref bundle) = existing.bundle {
                        {
                            let mut caller_vm = proc.task.vm.lock();
                            crate::shared_region::attach_lazy_shared_region_bundle(
                                &mut caller_vm,
                                bundle,
                            )?;
                        }
                        *proc.shared_region.lock() = existing;
                        return Ok(0);
                    }
                    let bundle = {
                        let mut caller_vm = proc.task.vm.lock();
                        crate::shared_region::SharedRegionState::build_lazy_bundle(
                            &mut caller_vm,
                            &fds,
                            frame.arg0_rdi as u32,
                            frame.arg1_rsi,
                            frame.arg2_rdx as u32,
                            frame.arg3_r10,
                            Some(&proc.vfs.shared_region_telemetry),
                        )?
                    };
                    let (winner_bundle, installed_sr) = {
                        let mut sr_state = proc.vfs.shared_region_state.write();
                        if let Some(ref winner) = sr_state.bundle {
                            (Some(Arc::clone(winner)), sr_state.clone())
                        } else {
                            sr_state.mapped_start_address = Some(bundle.lowest_mapped);
                            sr_state.slide_bytes = bundle.primary_slide;
                            sr_state.cache_uuid = bundle.cache_uuid;
                            sr_state.has_validated_header = bundle.has_header;
                            sr_state.segment_count = bundle.segments.len() as u32;
                            sr_state.bundle = Some(Arc::clone(&bundle));
                            (None, sr_state.clone())
                        }
                    };
                    let attach_target = winner_bundle.unwrap_or(bundle);
                    {
                        let mut caller_vm = proc.task.vm.lock();
                        crate::shared_region::attach_lazy_shared_region_bundle(
                            &mut caller_vm,
                            &attach_target,
                        )?;
                    }
                    *proc.shared_region.lock() = installed_sr;
                } else if is_native || proc.vfs.mounted_hfsplus_root().is_some() {
                    let mut local_sr = proc.shared_region.read().clone();
                    {
                        let mut caller_vm = proc.task.vm.lock();
                        local_sr.map_and_slide_2_np_direct(
                            &mut caller_vm,
                            &fds,
                            frame.arg0_rdi as u32,
                            frame.arg1_rsi,
                            frame.arg2_rdx as u32,
                            frame.arg3_r10,
                            Some(&proc.vfs.shared_region_telemetry),
                        )?;
                    }
                    *proc.shared_region.lock() = local_sr;
                } else {
                    let bundle = {
                        let mut caller_vm = proc.task.vm.lock();
                        crate::shared_region::SharedRegionState::build_lazy_bundle(
                            &mut caller_vm,
                            &fds,
                            frame.arg0_rdi as u32,
                            frame.arg1_rsi,
                            frame.arg2_rdx as u32,
                            frame.arg3_r10,
                            Some(&proc.vfs.shared_region_telemetry),
                        )?
                    };
                    let need_install = proc.vfs.shared_region_state.read().mapped_start_address.is_none();
                    if need_install {
                        let mut sr_vm = proc.vfs.shared_region_vm.write();
                        let mut tmp_sr = crate::shared_region::SharedRegionState::default();
                        tmp_sr.install_bundle_into(&mut sr_vm, Arc::clone(&bundle))?;
                        drop(sr_vm);
                        let mut sr_state = proc.vfs.shared_region_state.write();
                        if sr_state.mapped_start_address.is_none() {
                            *sr_state = tmp_sr;
                        }
                    }
                    let active_sr = proc.vfs.shared_region_state.read().clone();
                    if let Some(ref active_bundle) = active_sr.bundle {
                        let mut caller_vm = proc.task.vm.lock();
                        crate::shared_region::attach_lazy_shared_region_bundle(
                            &mut caller_vm,
                            active_bundle,
                        )?;
                    }
                    *proc.shared_region.lock() = active_sr;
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

/// Evaluates live `launch_constraints_v31` and `trustcache_execpol` security islands on
/// `execve` / `posix_spawn`. Records live lookup telemetry on every exec and returns
/// `Err(Errno::Eperm)` only when an explicit installed LaunchConstraint denies the process
/// or a signed binary has had `CS_VALID` explicitly cleared.
pub(crate) fn evaluate_exec_security_islands(
    proc: &BsdProcess,
    exec_path: &str,
) -> BsdResult<()> {
    let (cdhash, cs_flags) = {
        let sig = proc.code_sig.read();
        (sig.cdhash, sig.status_flags)
    };
    let lc = &proc.vfs.phase32.launch_constraints_v31;
    let req_mask = lc.installed_rule(proc.pid);
    if req_mask != 0 {
        let mut actual = 0u32;
        if proc.ppid == 1 {
            actual |= crate::launch_constraints_v31_consts::LC_REQ_PARENT_LAUNCHD;
        }
        if (cs_flags & crate::codesign_consts::CS_PLATFORM_BINARY) != 0
            || exec_path.starts_with("/System/")
            || exec_path.starts_with("/usr/")
            || exec_path.starts_with("/bin/")
            || exec_path.starts_with("/sbin/")
        {
            actual |= crate::launch_constraints_v31_consts::LC_REQ_SELF_PLATFORM;
        }
        if (cs_flags & (crate::codesign_consts::CS_VALID | crate::codesign_consts::CS_SIGNED)) != 0 {
            actual |= crate::launch_constraints_v31_consts::LC_REQ_RESP_SIGNED;
        }
        lc.evaluate_launch_lineage_raw(
            proc.pid,
            proc.ppid,
            proc.ppid.max(1),
            req_mask,
            actual,
        )?;
    }
    if cdhash != [0u8; crate::trustcache_execpol_consts::CDHASH_LEN] {
        let tc = &proc.vfs.phase30.trustcache_execpol;
        let _ = tc.lookup_cdhash_binary_search_raw(&cdhash);
        if (cs_flags & crate::trustcache_execpol_consts::CS_VALID_DARWIN) == 0 {
            return Err(Errno::Eperm);
        }
    }
    Ok(())
}


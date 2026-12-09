//! Darwin `posix_spawn`, `wait4`, `getentropy` & `dyld` Shared Region Syscalls.

use super::*;

impl XnuSyscallRouter {
    pub(super) fn try_handle_spawn_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        stats: &mut SyscallStats,
        is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let _ = is_native;
        let mut handled = true;
        let res: BsdResult<i64> = (|| {
            match num {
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
                    let mut args_vec: Vec<String> = Vec::new();
                    if argv_uptr != 0 {
                        for idx in 0..128u64 {
                            let Ok(ptr_bytes) = vm.read_user_bytes(argv_uptr + idx * 8, 8) else {
                                break;
                            };
                            let s_ptr = u64::from_le_bytes(ptr_bytes.try_into().unwrap());
                            if s_ptr == 0 {
                                break;
                            }
                            if let Ok(arg_s) = vm.read_user_cstring(s_ptr, 4096) {
                                args_vec.push(arg_s);
                            }
                        }
                    }
                    if args_vec.is_empty() {
                        args_vec.push(ep.clone());
                    }
                    let mut envs_vec: Vec<String> = Vec::new();
                    if envp_uptr != 0 && is_native {
                        for idx in 0..128u64 {
                            let Ok(ptr_bytes) = vm.read_user_bytes(envp_uptr + idx * 8, 8) else {
                                break;
                            };
                            let s_ptr = u64::from_le_bytes(ptr_bytes.try_into().unwrap());
                            if s_ptr == 0 {
                                break;
                            }
                            if let Ok(env_s) = vm.read_user_cstring(s_ptr, 4096) {
                                envs_vec.push(env_s);
                            }
                        }
                    }
                    let desc = if is_native && raw_rdx >= 0x1000 {
                        crate::posix_spawn_abi::decode_posix_spawn_args_desc(&mut vm, raw_rdx)?
                    } else {
                        crate::posix_spawn_abi::DecodedPosixSpawnDesc::default()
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

                let child_pid = proc.vfs.alloc_child_pid();
                let child = if is_iso_cr3 {
                    BsdProcess::spawn_isolated_cr3(child_pid, proc.uid, Arc::clone(&proc.vfs))?
                } else {
                    BsdProcess::spawn_new(
                        child_pid,
                        proc.uid,
                        Arc::clone(&proc.vfs),
                        use_hw_pmap,
                    )
                };

                if !is_native && raw_rdx > 0 && raw_rdx < 256 {
                    let inherited = proc.fds.lock().clone_fd_entry(raw_rdx as i32)?;
                    child.fds.lock().install_inherited_fd(1, inherited)?;
                } else if is_native {
                    *child.fds.lock() = proc.fds.lock().clone_for_fork();
                    *child.cwd.lock() = proc.cwd.lock().clone();
                    crate::posix_spawn_abi::apply_posix_spawn_desc_to_child(proc, &child, &spawn_desc)?;
                }

                let argv_refs: Vec<&str> = owned_argv.iter().map(|s| s.as_str()).collect();
                let envp_refs: Vec<&str> = if owned_envp.is_empty() {
                    vec!["LAUNCHED_BY=launchd", "PATH=/bin:/sbin:/usr/bin"]
                } else {
                    owned_envp.iter().map(|s| s.as_str()).collect()
                };
                let launch = child.execve_from_vfs(&exec_path, &argv_refs, &envp_refs)?;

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

                let encoded_wait_status = ((child_exit as i32) & 0xFF) << 8;
                proc.vfs.record_child_exit(child_pid, encoded_wait_status);
                proc.fds
                    .lock()
                    .notify_kqueues_proc_exit(child_pid, encoded_wait_status);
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
                if let Some((reaped_pid, wait_status)) = proc.vfs.reap_child_exit(req_pid) {
                    if status_uptr != 0 {
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(status_uptr, &wait_status.to_le_bytes())
                            .map_err(Errno::from_kern_return)?;
                    }
                    return Ok(reaped_pid as i64);
                }
                if (options & 1) != 0 {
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
                let mut out = Vec::with_capacity(len);
                while out.len() < len {
                    let prev = self
                        .entropy_state
                        .fetch_add(monotonic_ns() ^ 0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
                    let mut z = prev.wrapping_add(0x9E37_79B9_7F4A_7C15);
                    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                    z ^= z >> 31;
                    for &b in &z.to_le_bytes() {
                        if out.len() < len {
                            out.push(b);
                        }
                    }
                }
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(ubuf, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_SHARED_REGION_CHECK_NP => {
                if is_native {
                    // Signal `dyld-1241.17` that no `dyld_shared_cache_x86_64` is mapped -> load `.dylib`s directly from `/` APFS disk!
                    return Err(Errno::Einval);
                }
                let mut vm = proc.task.vm.lock();
                proc.vfs
                    .shared_region_state
                    .lock()
                    .check_np(&mut vm, frame.arg0_rdi)?;
                if vm.is_isolated_cr3() {
                    let sr_pages = proc.vfs.shared_region_vm.lock().export_physical_mappings();
                    vm.mirror_shared_phys_mappings(&sr_pages)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP => {
                let fds = proc.fds.lock();
                let mut caller_vm = proc.task.vm.lock();
                let mut sr_vm = proc.vfs.shared_region_vm.lock();
                proc.vfs.shared_region_state.lock().map_and_slide_2_np_into(
                    &mut caller_vm,
                    &mut sr_vm,
                    &fds,
                    frame.arg0_rdi as u32,
                    frame.arg1_rsi,
                    frame.arg2_rdx as u32,
                    frame.arg3_r10,
                )?;
                if caller_vm.is_isolated_cr3() {
                    let sr_pages = sr_vm.export_physical_mappings();
                    caller_vm
                        .mirror_shared_phys_mappings(&sr_pages)
                        .map_err(Errno::from_kern_return)?;
                }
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

#![forbid(unsafe_code)]

//! `BsdProcess` XNU `execve` Image Activator (`dyld4` Demand-Paged, `#!` Shebang, and Chained-Fixup Loaders).

use super::proc_exec_stack::parse_shebang_line;
use super::*;
use crate::mach_fat::{unwrap_fat_macho_bytes, unwrap_fat_macho_source};
use crate::macho::{
    apply_chained_fixups_in_vm, map_macho64_into_vm, map_macho64_lazy_from_source, parse_macho64,
    parse_macho64_from_source, LoadedDylibExports, ParsedMachO64, MH_DYLINKER,
};
use rxnu_mach::vm::FilePageSource;

impl BsdProcess {
    /// Replaces the calling process's user VM address space in place (`execve` `#59`)
    /// while preserving PID, open file descriptors, and current working directory!
    pub fn execve_replace_image(
        &self,
        exec_path: &str,
        argv: &[&str],
        envp: &[&str],
    ) -> BsdResult<ExecLaunchState> {
        let probe_src = self.vfs.open_file_page_source(exec_path)?;
        let mut head = [0u8; 256];
        let got = probe_src
            .read_at(0, &mut head)
            .map_err(Errno::from_kern_return)?;
        let sig_target_src = if got >= 2 && &head[0..2] == b"#!" {
            let (interp, _) = parse_shebang_line(&head[..got])?;
            let interp_src = self.vfs.open_file_page_source(&interp)?;
            let unwrapped_interp = unwrap_fat_macho_source(Arc::clone(&interp_src))?;
            let _ = parse_macho64_from_source(&unwrapped_interp)?;
            interp_src
        } else {
            let unwrapped_probe = unwrap_fat_macho_source(Arc::clone(&probe_src))?;
            let _ = parse_macho64_from_source(&unwrapped_probe)?;
            probe_src
        };
        let verified_cs = crate::codesign::MachOCodeSignature::verify_page0_and_extract(
            &sig_target_src,
            self.vfs.has_mounted_disk_root(),
        )?;
        crate::sandbox::check_and_transition_on_exec(self, exec_path)?;
        crate::sandbox::register_sandbox_pid_signing_id(self.pid, &verified_cs.identity);
        *self.code_sig.lock() = verified_cs;

        crate::macos_cli_clang_git::flush_shared_file_mmaps_range(self, None);
        crate::macos_cli_clang_git::drop_shared_file_mmaps_for_pid(self.pid);
        crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.on_process_exec(self.pid);
        self.fds.lock().close_cloexec_on_exec();
        self.signals.lock().reset_for_exec();
        self.vfs.sysv_shm.cleanup_on_exec_or_exit(self.pid);
        self.vfs.posix_sem.close_all_for_pid(self.pid);
        *self.shared_region.lock() = SharedRegionState::default();
        self.task.vm.lock().reset_for_execve();
        self.task.set_dyld_all_image_info(0, 0);
        let base_comm = exec_path.rsplit('/').next().unwrap_or(exec_path);
        self.task.set_suppress_remote_dyld_walk(matches!(
            base_comm, "logd" | "logd_helper" | "diagnosticd" | "spindump" | "ReportCrash"
        ));
        *self.cthread_tls_base.lock() = 0;
        *self.pthread_reg.lock() = PthreadRegistration::default();
        self.psynch.reset_for_exec();
        let new_wkq = KqueueInstance::new();
        self.vfs.register_kqueue_watcher_for_pid(self.pid, &new_wkq);
        *self.workq_kqueue.lock() = new_wkq;
        self.workloop_kqueues.lock().clear();
        let launch = self.execve_from_vfs(exec_path, argv, envp)?;
        self.vfs
            .broadcast_proc_kevent(self.pid, crate::kqueue::NOTE_EXEC, 0);
        Ok(launch)
    }

    pub fn execve_from_vfs(
        &self,
        exec_path: &str,
        argv: &[&str],
        envp: &[&str],
    ) -> BsdResult<ExecLaunchState> {
        let exe_source = self.vfs.open_file_page_source(exec_path)?;

        let mut sb_probe = [0u8; 256];
        let sb_n = exe_source
            .read_at(0, &mut sb_probe)
            .map_err(Errno::from_kern_return)?;
        if sb_n >= 2 && &sb_probe[0..2] == b"#!" {
            let (interp, opt_arg) = parse_shebang_line(&sb_probe[..sb_n])?;
            let mut new_argv_owned: Vec<String> = Vec::with_capacity(argv.len() + 2);
            new_argv_owned.push(interp.clone());
            if let Some(a) = opt_arg {
                new_argv_owned.push(a);
            }
            new_argv_owned.push(String::from(exec_path));
            if argv.len() > 1 {
                for &rest in &argv[1..] {
                    new_argv_owned.push(String::from(rest));
                }
            }
            let refs: Vec<&str> = new_argv_owned.iter().map(|s| s.as_str()).collect();
            return self.execve_macho_inner(&interp, &refs, envp);
        }

        self.execve_macho_inner(exec_path, argv, envp)
    }

    fn execve_macho_inner(
        &self,
        exec_path: &str,
        argv: &[&str],
        envp: &[&str],
    ) -> BsdResult<ExecLaunchState> {
        let resolved_exec = self
            .vfs
            .resolve_path_with_symlinks(exec_path, true)
            .unwrap_or_else(|_| String::from(exec_path));
        let raw_exe_source = self.vfs.open_file_page_source(&resolved_exec)?;
        let exe_source = unwrap_fat_macho_source(Arc::clone(&raw_exe_source))?;
        let parsed_exe = parse_macho64_from_source(&exe_source)?;
        *self.code_sig.lock() = crate::codesign::MachOCodeSignature::verify_page0_and_extract(
            &raw_exe_source,
            self.vfs.has_mounted_disk_root(),
        )?;
        let exec_signing_id = self.code_sig.lock().identity.clone();
        crate::sandbox::register_sandbox_pid_signing_id(self.pid, &exec_signing_id);
        self.task.clear_suspended_threads();
        self.vfs.phase24.thread_cred_ugid.clear_issetugid_on_exec(self.pid);
        if self.vfs.stat_path_ex(&resolved_exec, true).map_or(false, |st| (st.mode & 0o6000) != 0) {
            self.vfs.phase24.thread_cred_ugid.mark_issetugid_tainted(self.pid);
        }

        *self.comm.lock() = String::from(argv.first().copied().unwrap_or(exec_path));
        *self.exec_path.lock() = resolved_exec.clone();
        *self.cmdline_args.lock() = if argv.is_empty() {
            vec![String::from(exec_path)]
        } else {
            argv.iter().map(|&s| String::from(s)).collect()
        };

        let mut pbs_env_owned: Vec<&str> = Vec::new();
        let eff_envp: &[&str] = if (exec_path == "/System/Library/CoreServices/pbs"
            || resolved_exec == "/System/Library/CoreServices/pbs")
            && argv.len() <= 1
            && !envp.iter().any(|e| e.starts_with("NSRunningFromLaunchd="))
        {
            pbs_env_owned.reserve_exact(envp.len() + 1);
            pbs_env_owned.extend_from_slice(envp);
            pbs_env_owned.push("NSRunningFromLaunchd=1");
            &pbs_env_owned
        } else {
            envp
        };

        if let Some(ref dyld_path) = parsed_exe.dylinker_path {
            if let Ok(dyld_source) = self.vfs.open_file_page_source(dyld_path) {
                if let Ok(parsed_dyld) = parse_macho64_from_source(&dyld_source) {
                    if parsed_dyld.filetype == MH_DYLINKER && parsed_dyld.chained_fixups.is_some() {
                        return self.execve_native_dyld4(
                            &resolved_exec,
                            &exe_source,
                            &parsed_exe,
                            dyld_path,
                            &dyld_source,
                            &parsed_dyld,
                            argv,
                            eff_envp,
                        );
                    }
                }
            }
        }

        let _ = self.code_sig.lock().verify_all_source_pages(&raw_exe_source)?;
        self.task.set_single_user_null_bootstrap(false);
        let raw_exe_arc = self.vfs.read_file_bytes(&resolved_exec)?;
        let exe_bytes = unwrap_fat_macho_bytes(&raw_exe_arc)?;
        let exe_slide = DEFAULT_PIE_SLIDE + self.slot * 0x0010_0000;
        let dyld_slide = self.slot * 0x0010_0000;
        let stack_top = USER_STACK_TOP_X86_64 - self.slot * 0x0002_0000;
        self.user_stack_top.store(stack_top, Ordering::Release);

        let mut vm = self.task.vm.lock();
        let loaded_exe = map_macho64_into_vm(&exe_bytes, &parsed_exe, &mut vm, exe_slide)?;

        let mut dylib_blobs: Vec<(u64, Arc<Vec<u8>>, usize, usize)> =
            Vec::with_capacity(parsed_exe.loaded_dylibs.len());
        for (idx, dylib_path) in parsed_exe.loaded_dylibs.iter().enumerate() {
            let raw_dylib_arc = self.vfs.read_file_bytes(dylib_path)?;
            let dylib_bytes = Arc::new(unwrap_fat_macho_bytes(&raw_dylib_arc)?.to_vec());
            let parsed_dylib = parse_macho64(&dylib_bytes)?;
            let dylib_slide = DEFAULT_DYLIB_BASE_X86_64
                + self.slot * 0x0100_0000
                + (idx as u64) * 0x0020_0000;
            let mapped_dylib =
                map_macho64_into_vm(&dylib_bytes, &parsed_dylib, &mut vm, dylib_slide)?;
            let (trie_off, trie_end) = if let Some(r) = parsed_dylib.exports_trie {
                let s = r.dataoff as usize;
                let e = s
                    .checked_add(r.datasize as usize)
                    .ok_or(Errno::Enoexec)?;
                if e > dylib_bytes.len() {
                    return Err(Errno::Enoexec);
                }
                (s, e)
            } else {
                (0, 0)
            };
            dylib_blobs.push((mapped_dylib.mh_header_vaddr, dylib_bytes, trie_off, trie_end));
        }

        let dylib_refs: Vec<LoadedDylibExports<'_>> = dylib_blobs
            .iter()
            .map(|(hdr_va, bytes, s, e)| LoadedDylibExports {
                mh_header_vaddr: *hdr_va,
                exports_trie: &bytes[*s..*e],
            })
            .collect();

        let (chained_binds, chained_rebases) = apply_chained_fixups_in_vm(
            &exe_bytes,
            &parsed_exe,
            loaded_exe.mh_header_vaddr,
            loaded_exe.slide,
            &dylib_refs,
            &mut vm,
        )?;

        let (entry_rip, dyld_header_vaddr, dyld_info_seed) =
            if let Some(ref dyld_path) = loaded_exe.dylinker_path {
                let raw_dyld = self.vfs.read_file_bytes(dyld_path)?;
                let dyld_slice = unwrap_fat_macho_bytes(&raw_dyld)?;
                let parsed_dyld = parse_macho64(dyld_slice)?;
                let loaded_dyld =
                    map_macho64_into_vm(dyld_slice, &parsed_dyld, &mut vm, dyld_slide)?;
                let rip = loaded_dyld.direct_entry_rip.ok_or(Errno::Enoexec)?;
                let seed = parsed_dyld
                    .all_image_info_section()
                    .map(|(va, sz)| (va.wrapping_add(loaded_dyld.slide), sz))
                    .or_else(|| {
                        parsed_exe
                            .all_image_info_section()
                            .map(|(va, sz)| (va.wrapping_add(loaded_exe.slide), sz))
                    })
                    .unwrap_or((0, 0));
                (rip, Some(loaded_dyld.mh_header_vaddr), seed)
            } else {
                let rip = loaded_exe.direct_entry_rip.ok_or(Errno::Enoexec)?;
                let seed = parsed_exe
                    .all_image_info_section()
                    .map(|(va, sz)| (va.wrapping_add(loaded_exe.slide), sz))
                    .unwrap_or((0, 0));
                (rip, None, seed)
            };
        self.task
            .set_dyld_all_image_info(dyld_info_seed.0, dyld_info_seed.1);

        let apple_entry = format!("executable_path={}", resolved_exec);
        let apple_slice = [apple_entry.as_str()];
        let initial_user_rsp = build_xnu_execve_stack_at(
            &mut vm,
            stack_top,
            loaded_exe.mh_header_vaddr,
            argv,
            eff_envp,
            &apple_slice,
        )?;

        Ok(ExecLaunchState {
            mh_execute_header_vaddr: loaded_exe.mh_header_vaddr,
            entry_rip,
            initial_user_rsp,
            dyld_header_vaddr,
            loaded_dylib_count: dylib_blobs.len(),
            chained_binds,
            chained_rebases,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn execve_native_dyld4(
        &self,
        resolved_exec: &str,
        exe_source: &Arc<dyn FilePageSource>,
        parsed_exe: &ParsedMachO64,
        dyld_path: &str,
        dyld_source: &Arc<dyn FilePageSource>,
        parsed_dyld: &ParsedMachO64,
        argv: &[&str],
        envp: &[&str],
    ) -> BsdResult<ExecLaunchState> {
        self.task.set_single_user_null_bootstrap(true);

        let exe_ino = self
            .vfs
            .stat_path_ex(resolved_exec, true)
            .map(|s| s.ino)
            .unwrap_or(1);
        let dyld_ino = self
            .vfs
            .stat_path_ex(dyld_path, true)
            .map(|s| s.ino)
            .unwrap_or(2);

        let exe_slide = DEFAULT_PIE_SLIDE + self.slot * 0x0010_0000;
        let first_dyld_va = parsed_dyld
            .segments
            .iter()
            .find(|s| s.segname != "__PAGEZERO" && s.vmsize > 0)
            .map(|s| s.vmaddr)
            .unwrap_or(0);
        let dyld_slide = if first_dyld_va == 0 {
            NATIVE_DYLD_BASE_X86_64 + self.slot * 0x0040_0000
        } else {
            self.slot * 0x0040_0000
        };
        let stack_top = USER_STACK_TOP_X86_64 - self.slot * 0x0090_0000;
        let stack_size = NATIVE_USER_STACK_SIZE_BYTES as u64;
        let stack_base = stack_top - stack_size;
        self.user_stack_top.store(stack_top, Ordering::Release);

        let mut rnd = [0u8; 32];
        self.vfs.fill_random_bytes(&mut rnd);
        let raw_guard = u64::from_le_bytes(rnd[0..8].try_into().unwrap())
            & 0x00FF_FFFF_FFFF_FF00
            | 0x0052_584E_5500_0100;
        let ent0 = u64::from_le_bytes(rnd[8..16].try_into().unwrap()) | 1;
        let ent1 = u64::from_le_bytes(rnd[16..24].try_into().unwrap()) | 3;
        let munge = u64::from_le_bytes(rnd[24..32].try_into().unwrap()) | 0x5258_4E55_0000_0001;

        let apple_owned = [
            format!("executable_path={}", resolved_exec),
            format!("executable_file=0x0000000000000001,0x{:016x}", exe_ino),
            format!("dyld_file=0x0000000000000001,0x{:016x}", dyld_ino),
            format!(
                "main_stack=0x{:x},0x{:x},0x{:x},0x{:x}",
                stack_top, stack_size, stack_base, stack_size
            ),
            format!("stack_guard=0x{:016x}", raw_guard),
            format!("malloc_entropy=0x{:016x},0x{:016x}", ent0, ent1),
            format!("ptr_munge=0x{:016x}", munge),
            format!("th_port=0x{:x}", self.thread_self_port.raw()),
        ];
        let apple_refs: Vec<&str> = apple_owned.iter().map(|s| s.as_str()).collect();

        let eff_argv_owned;
        let argv_slice: &[&str] = if argv.is_empty() {
            eff_argv_owned = [resolved_exec];
            &eff_argv_owned
        } else {
            argv
        };

        let verified_exe_src = crate::codesign::MachOCodeSignature::wrap_verified_source(
            Arc::clone(exe_source),
            &self.code_sig.lock(),
        );
        let verified_dyld_src = if let Some(ref dyld_cs) =
            crate::codesign::MachOCodeSignature::extract_from_source(dyld_source, true)
        {
            crate::codesign::MachOCodeSignature::wrap_verified_source(
                Arc::clone(dyld_source),
                dyld_cs,
            )
        } else {
            Arc::clone(dyld_source)
        };
        let mut vm = self.task.vm.lock();
        let loaded_exe =
            map_macho64_lazy_from_source(&verified_exe_src, parsed_exe, &mut vm, exe_slide)?;
        let loaded_dyld =
            map_macho64_lazy_from_source(&verified_dyld_src, parsed_dyld, &mut vm, dyld_slide)?;
        let entry_rip = loaded_dyld.direct_entry_rip.ok_or(Errno::Enoexec)?;
        let dyld_info_seed = parsed_dyld
            .all_image_info_section()
            .map(|(va, sz)| (va.wrapping_add(loaded_dyld.slide), sz))
            .or_else(|| {
                parsed_exe
                    .all_image_info_section()
                    .map(|(va, sz)| (va.wrapping_add(loaded_exe.slide), sz))
            })
            .unwrap_or((0, 0));
        self.task
            .set_dyld_all_image_info(dyld_info_seed.0, dyld_info_seed.1);

        let initial_user_rsp = build_xnu_lazy_execve_stack_at(
            &mut vm,
            stack_top,
            NATIVE_USER_STACK_SIZE_BYTES,
            loaded_exe.mh_header_vaddr,
            argv_slice,
            envp,
            &apple_refs,
        )?;

        Ok(ExecLaunchState {
            mh_execute_header_vaddr: loaded_exe.mh_header_vaddr,
            entry_rip,
            initial_user_rsp,
            dyld_header_vaddr: Some(loaded_dyld.mh_header_vaddr),
            loaded_dylib_count: 0,
            chained_binds: 0,
            chained_rebases: 0,
        })
    }
}

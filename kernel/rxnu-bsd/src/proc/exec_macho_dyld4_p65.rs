#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — native dyld4 execve path.

use super::*;

impl BsdProcess {
    pub(crate) fn execve_native_dyld4(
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
            String::from("pfz=0x7fffffe01000"),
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

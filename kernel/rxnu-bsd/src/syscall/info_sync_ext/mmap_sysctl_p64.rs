#![forbid(unsafe_code)]

//! Phase LXIV (`M317`, `v63.0.0` GA) Modularity Split — `SYS_MMAP`, `SYS_SYSCTL`, & `SYS_SYSCTLBYNAME`.

use super::*;

impl XnuSyscallRouter {
    pub(in crate::syscall) fn handle_mmap_or_sysctl_p64(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        is_native: bool,
    ) -> BsdResult<i64> {
        match num {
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
                const DARWIN_MAP_32BIT: i32 = 0x8000;
                const DARWIN_MAP_UNIX03: i32 = 0x4_0000;
                const DARWIN_MAP_TPRO: i32 = 0x8_0000;
                let is_32bit = (flags & DARWIN_MAP_32BIT) != 0;
                let _ = flags & (DARWIN_MAP_UNIX03 | DARWIN_MAP_TPRO);
                if is_fixed && addr != 0 {
                    let end = addr.saturating_add((len.saturating_add(0xFFF) & !0xFFF) as u64);
                    for s in crate::vm_map_seal_v38::GLOBAL_VM_MAP_SEAL_V38.snapshot_sealed_regions() {
                        if s.owner_pid == proc.pid
                            && (s.seal_flags & crate::vm_map_seal_v38_consts::VMSEAL_FLAG_PERMANENT_MAPPING) != 0
                            && addr < s.vma_base.saturating_add(s.vma_len)
                            && end > s.vma_base
                        {
                            return Err(Errno::Eperm);
                        }
                    }
                }

                let posix_shm_opt = if (flags & MAP_ANON) == 0 {
                    proc.fds.lock().get_posix_shm(fd)
                } else {
                    None
                };
                let mapped_va = if (flags & MAP_ANON) != 0 {
                    let mut vm = proc.task.vm.lock();
                    let res = if is_jit {
                        vm.map_mmap_anonymous_jit_lazy(addr, is_fixed, len, prot)
                    } else if is_32bit {
                        vm.map_mmap_anonymous_lazy_32bit(addr, is_fixed, len, prot)
                    } else {
                        vm.map_mmap_anonymous_lazy(addr, is_fixed, len, prot)
                    };
                    res.map_err(Errno::from_kern_return)?
                } else if let Some((shm, open_flags)) = posix_shm_opt {
                    if prot.writable
                        && (flags & MAP_SHARED) != 0
                        && (open_flags & 0x3) == crate::vfs::O_RDONLY
                    {
                        return Err(Errno::Eacces);
                    }
                    let use_hw = proc.task.vm.lock().uses_hardware_pmap();
                    let min_total = (file_off as usize).saturating_add(len);
                    let (phys, keep_hw, sim_rw) = shm.prepare_shared_mapping(min_total, use_hw)?;
                    proc.task
                        .vm
                        .lock()
                        .map_mmap_shared_shm(
                            addr, is_fixed, len, prot, file_off, phys, keep_hw, sim_rw,
                        )
                        .map_err(Errno::from_kern_return)?
                } else {
                    let (source, reg_backing_opt, fd_open_flags) = {
                        let fds_g = proc.fds.lock();
                        let fl = fds_g.get_fd_flags(fd)?;
                        let rb = fds_g.get_regular_file_backing(fd);
                        let src = fds_g.get_file_page_source(fd)?;
                        (src, rb, fl)
                    };
                    if prot.writable
                        && (flags & MAP_SHARED) != 0
                        && (fd_open_flags & 0x3) == crate::vfs::O_RDONLY
                    {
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
                        .map_mmap_file_lazy(addr, is_fixed, len, prot, source, file_off, valid_bytes)
                        .map_err(Errno::from_kern_return)?;
                    if (flags & MAP_SHARED) != 0 {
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
                    try_handle_phase55_ctl_sysctl_meta(proc, &mib, oldp, oldlenp)
                {
                    return meta_res;
                }
                if mib[0] == 1 && mib[1] == crate::kdebug_consts::KERN_KDEBUG {
                    return crate::kdebug::handle_kern_kdebug_sysctl(
                        proc, &mib, oldp, oldlenp, newp, newlen,
                    );
                }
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
                    let s =
                        core::str::from_utf8(&raw_str[..clean_end]).map_err(|_| Errno::Einval)?;
                    let oid = resolve_phase55_sysctl_name_to_mib(s).ok_or(Errno::Enoent)?;
                    let mut oid_bytes = Vec::with_capacity(oid.len() * 4);
                    for &v in oid {
                        oid_bytes.extend_from_slice(&v.to_le_bytes());
                    }
                    return write_sysctl_output(proc, oldp, oldlenp, &oid_bytes, false);
                }
                apply_sysctl_write_if_any(proc, &mib, newp, newlen);
                let (val_bytes, is_num) = match try_evaluate_phase65_vfs_sysctl(&proc.vfs, &mib) {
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
                let oid = resolve_phase55_sysctl_name_to_mib(s).ok_or(Errno::Enoent)?;
                apply_sysctl_write_if_any(proc, oid, frame.arg4_r8, frame.arg5_r9 as usize);
                let (val_bytes, is_num) = match try_evaluate_phase65_vfs_sysctl(&proc.vfs, oid) {
                    Some(r) => r?,
                    None => evaluate_sysctl_mib(proc, oid, is_native)?,
                };
                write_sysctl_output(proc, oldp, oldlenp, &val_bytes, is_num)
            }
            _ => Err(Errno::Enosys),
        }
    }
}

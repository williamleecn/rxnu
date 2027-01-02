#![forbid(unsafe_code)]

//! Phase LXIV (`M317`, `v63.0.0` GA) Modularity Split — `SYS_MMAP`, `SYS_SYSCTL`, & `SYS_SYSCTLBYNAME`.

use super::*;

// Darwin 25 `bsd/sys/mman.h` extended `mmap(2)` flags (`xnu-12377.121.6`).
#[allow(dead_code)]
pub const MAP_RENAME: i32 = 0x0020;
#[allow(dead_code)]
pub const MAP_NORESERVE: i32 = 0x0040;
#[allow(dead_code)]
pub const MAP_NOEXTEND: i32 = 0x0100;
#[allow(dead_code)]
pub const MAP_HASSEMAPHORE: i32 = 0x0200;
#[allow(dead_code)]
pub const MAP_NOCACHE: i32 = 0x0400;
pub const MAP_JIT: i32 = 0x0800;
pub const MAP_RESILIENT_CODESIGN: i32 = 0x2000;
pub const MAP_RESILIENT_MEDIA: i32 = 0x4000;
pub const MAP_32BIT: i32 = 0x8000;
pub const MAP_TRANSLATED_ALLOW_EXECUTE: i32 = 0x2_0000;
pub const MAP_UNIX03: i32 = 0x4_0000;
pub const MAP_TPRO: i32 = 0x8_0000;

// Darwin 25 `bsd/sys/mman.h` `posix_madvise(2)` / `madvise(2)` advice values (`xnu-12377.121.6`).
#[allow(dead_code)]
pub const POSIX_MADV_NORMAL: i32 = 0;
#[allow(dead_code)]
pub const POSIX_MADV_RANDOM: i32 = 1;
#[allow(dead_code)]
pub const POSIX_MADV_SEQUENTIAL: i32 = 2;
#[allow(dead_code)]
pub const POSIX_MADV_WILLNEED: i32 = 3;
#[allow(dead_code)]
pub const POSIX_MADV_DONTNEED: i32 = 4;
#[allow(dead_code)]
pub const MADV_PAGEOUT: i32 = 10;
#[allow(dead_code)]
pub const MADV_ZERO: i32 = 11;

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
                const VM_FLAGS_MMAP_ANON_ALLOWED: u32 = 0xFF07_0006;

                let is_anon = (flags & MAP_ANON) != 0;
                let is_fixed = (flags & MAP_FIXED) != 0;
                let is_jit = (flags & MAP_JIT) != 0;
                let is_resilient = (flags & (MAP_RESILIENT_CODESIGN | MAP_RESILIENT_MEDIA)) != 0;

                // Per `xnu-12377.121.6/bsd/kern/kern_mman.c`: `MAP_TRANSLATED_ALLOW_EXECUTE`
                // is only permitted for translated (`P_TRANSLATED`) processes; reject native callers.
                if (flags & MAP_TRANSLATED_ALLOW_EXECUTE) != 0 {
                    return Err(Errno::Einval);
                }

                let share_bits = flags & (MAP_PRIVATE | MAP_SHARED);
                if share_bits == (MAP_PRIVATE | MAP_SHARED)
                    || ((flags & MAP_UNIX03) != 0 && share_bits == 0)
                    || (is_fixed && (addr & 0xFFF) != 0)
                {
                    return Err(Errno::Einval);
                }
                if (file_off as i64) < 0 || (!is_anon && (file_off & 0xFFF) != 0) {
                    return Err(Errno::Einval);
                }
                if is_jit && (!is_anon || is_fixed || (flags & MAP_SHARED) != 0 || is_resilient || (flags & MAP_TPRO) != 0) {
                    return Err(Errno::Einval);
                }
                if is_resilient && (is_anon || is_jit || (flags & MAP_TPRO) != 0) {
                    return Err(Errno::Einval);
                }
                if (flags & MAP_RESILIENT_CODESIGN) != 0 {
                    let bad_prot = if (flags & MAP_PRIVATE) != 0 { 0x04 } else { 0x06 };
                    if (frame.arg2_rdx as i32 & bad_prot) != 0 {
                        return Err(Errno::Eperm);
                    }
                }
                if (flags & MAP_TPRO) != 0 && ((prot_raw & 0x04) != 0 || (prot_raw & 0x02) == 0) {
                    return Err(Errno::Eperm);
                }
                if is_anon && fd != -1 && ((fd as u32) & !VM_FLAGS_MMAP_ANON_ALLOWED) != 0 {
                    return Err(Errno::Einval);
                }
                proc.vfs
                    .rlimit_ledger
                    .check_as_limit(proc.pid, &proc.task, len)?;
                let allow_rwx =
                    is_jit || (proc.task.is_single_user_null_bootstrap() && is_anon);
                let prot = VmProt::from_mach_prot_for_jit(prot_raw & 0x07, allow_rwx)
                    .map_err(Errno::from_kern_return)?;
                let is_32bit = (flags & MAP_32BIT) != 0;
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
                    proc.fds.read().get_posix_shm(fd)
                } else {
                    None
                };
                let mapped_va = if (flags & MAP_ANON) != 0 {
                    if is_fixed && (addr & !0xFFFu64) != 0 {
                        crate::macos_cli_clang_git::unmap_and_flush_shared_file_mmaps(
                            proc, addr, len,
                        );
                    }
                    let mut vm = proc.task.vm.lock();
                    let res = if is_jit || (allow_rwx && prot.writable && prot.executable) {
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
                    if is_fixed && (addr & !0xFFFu64) != 0 {
                        crate::macos_cli_clang_git::unmap_and_flush_shared_file_mmaps(
                            proc, addr, len,
                        );
                    }
                    proc.task
                        .vm
                        .lock()
                        .map_mmap_shared_shm(
                            addr, is_fixed, len, prot, file_off, phys, keep_hw, sim_rw,
                        )
                        .map_err(Errno::from_kern_return)?
                } else {
                    let (source, reg_backing_opt, fd_open_flags, fd_path_opt) = {
                        let fds_g = proc.fds.read();
                        let fl = fds_g.get_fd_flags(fd)?;
                        let rb = fds_g.get_regular_file_backing(fd);
                        let src = fds_g.get_file_page_source(fd)?;
                        let fp = if crate::sched::boot_audit::is_enabled() {
                            fds_g.get_fd_path(fd).ok()
                        } else {
                            None
                        };
                        (src, rb, fl, fp)
                    };
                    let source = if let Some(ref p) = fd_path_opt {
                        crate::sched::boot_audit::record_file_access(
                            p,
                            0,
                            crate::sched::boot_audit::ACC_MMAP,
                            source.file_len(),
                        );
                        if crate::sched::boot_audit::is_dyld_cache_path(p) {
                            if let Some(tr) = crate::sched::boot_audit::register_dsc_subcache(
                                p,
                                source.file_len(),
                            ) {
                                crate::sched::boot_audit::DscTrackedPageSource::new(source, tr)
                                    as alloc::sync::Arc<dyn rxnu_mach::vm::FilePageSource>
                            } else {
                                source
                            }
                        } else {
                            source
                        }
                    } else {
                        source
                    };
                    if prot.writable
                        && (flags & MAP_SHARED) != 0
                        && (fd_open_flags & 0x3) == crate::vfs::O_RDONLY
                    {
                        return Err(Errno::Eacces);
                    }
                    let is_shared = (flags & MAP_SHARED) != 0;
                    let use_hw = proc.task.vm.lock().uses_hardware_pmap();
                    let min_total_opt = (file_off as usize).checked_add(len);

                    // True zero-copy shared frames for writable MAP_SHARED regular files (and
                    // read-only MAP_SHARED readers of already-active shared files), preserving
                    // instant coherency across same-process MAP_FIXED remaps (IconServices
                    // `_ISMutableStoreIndex_makeBackedByFileAtURL:`) and cross-process readers.
                    let shared_reg_shm = if is_shared {
                        if let (Some((_, ref r_path, ref r_buf, _, r_mode)), Some(min_total)) =
                            (&reg_backing_opt, min_total_opt)
                        {
                            if min_total <= crate::vfs::posix_shm::MAX_POSIX_SHM_BYTES {
                                if prot.writable {
                                    Some((
                                        crate::macos_cli_clang_git::get_or_create_shared_regular_file_shm(
                                            r_path, r_buf, *r_mode, min_total, use_hw,
                                        )?,
                                        min_total,
                                    ))
                                } else {
                                    crate::macos_cli_clang_git::lookup_shared_regular_file_shm(r_buf)
                                        .map(|s| (s, min_total))
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        if let Some((_, _, ref r_buf, ref r_cid, _)) = reg_backing_opt {
                            crate::macos_cli_clang_git::sync_shared_regular_file_shm_to_buf(
                                r_buf, r_cid, use_hw,
                            );
                        }
                        None
                    };

                    if let Some((shm, min_total)) = shared_reg_shm {
                        let (phys, keep_hw, sim_rw) =
                            shm.prepare_shared_mapping(min_total, use_hw)?;
                        if is_fixed && (addr & !0xFFFu64) != 0 {
                            crate::macos_cli_clang_git::unmap_and_flush_shared_file_mmaps(
                                proc, addr, len,
                            );
                        }
                        let va = proc
                            .task
                            .vm
                            .lock()
                            .map_mmap_shared_shm(
                                addr, is_fixed, len, prot, file_off, phys, keep_hw, sim_rw,
                            )
                            .map_err(Errno::from_kern_return)?;
                        if is_shared {
                            if let Some((_, r_path, r_buf, r_cid, r_mode)) = reg_backing_opt {
                                crate::macos_cli_clang_git::register_shared_file_mmap(
                                    proc.pid, va, len, file_off, r_path, r_buf, r_cid, r_mode,
                                );
                            }
                        }
                        va
                    } else {
                        let valid_bytes = source
                            .file_len()
                            .saturating_sub(file_off)
                            .min(len as u64);
                        if is_fixed && (addr & !0xFFFu64) != 0 {
                            crate::macos_cli_clang_git::unmap_and_flush_shared_file_mmaps(
                                proc, addr, len,
                            );
                        }
                        let va = proc
                            .task
                            .vm
                            .lock()
                            .map_mmap_file_lazy(
                                addr, is_fixed, len, prot, source, file_off, valid_bytes,
                            )
                            .map_err(Errno::from_kern_return)?;
                        if is_shared {
                            if let Some((_, r_path, r_buf, r_cid, r_mode)) = reg_backing_opt {
                                crate::macos_cli_clang_git::register_shared_file_mmap(
                                    proc.pid, va, len, file_off, r_path, r_buf, r_cid, r_mode,
                                );
                            }
                        }
                        va
                    }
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
                apply_sysctl_write_if_any(proc, &mib, newp, newlen)?;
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
                apply_sysctl_write_if_any(proc, oid, frame.arg4_r8, frame.arg5_r9 as usize)?;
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

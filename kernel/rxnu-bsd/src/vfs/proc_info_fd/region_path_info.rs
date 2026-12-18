#![forbid(unsafe_code)]

//! Phase LVI (`M279`, `v55.0.0` GA) — `TaskVmSpace`-Backed `#336 proc_info` Region & Region-Path
//! Introspection (`PROC_PIDREGIONINFO = 7`, `PROC_PIDREGIONPATHINFO = 8`,
//! `PROC_PIDREGIONPATHINFO2 = 22`, `PROC_PIDREGIONPATHINFO3 = 23`) and Control Dispatch.

use super::*;
use rxnu_mach::vm::{TaskVmSpace, VmProt};

const MAX_CANONICAL_USER_REGION_VA: u64 = 0x0000_7FFF_FFFF_F000;
const MAIN_EXEC_MIN_VA: u64 = 0x0000_0001_0000_0000;
const MAIN_EXEC_WINDOW_END_VA: u64 = 0x0000_0001_0800_0000;
const DYLD_WINDOW_START_VA: u64 = 0x0000_0001_0800_0000;
const DYLD_WINDOW_END_VA: u64 = 0x0000_0001_2000_0000;
const DSC_PRIMARY_START_VA: u64 = 0x0000_7FF8_0000_0000;
const DSC_PRIMARY_DEFAULT_SIZE: u64 = 0x0000_0000_88C3_8000;
const DSC_PRIMARY_WINDOW_END_VA: u64 = 0x0000_7FF9_0000_0000;
const DSC_SUBCACHE01_START_VA: u64 = 0x0000_7FF9_0000_0000;
const DSC_SUBCACHE01_DEFAULT_SIZE: u64 = 0x0000_0000_84EF_4000;
const DSC_SUBCACHE01_WINDOW_END_VA: u64 = 0x0000_7FFA_0000_0000;

const PATH_DYLD: &str = "/usr/lib/dyld";
const PATH_DSC_PRIMARY: &str = "/System/Library/dyld/dyld_shared_cache_x86_64";
const PATH_DSC_SUBCACHE01: &str = "/System/Library/dyld/dyld_shared_cache_x86_64.01";

const PROC_REGION_SHARED: u32 = 0x2;
const SM_COW: u32 = 1;
const SM_PRIVATE: u32 = 2;
const SM_EMPTY: u32 = 3;
const SM_SHARED: u32 = 4;

fn find_contiguous_macho_span(vm: &TaskVmSpace, win_start: u64, win_end: u64) -> Option<(u64, u64)> {
    let mut probe = win_start;
    let (base_va, first_sz, first_prot) = loop {
        let (s, sz, p) = vm.query_vm_region(probe)?;
        if s >= win_end { return None; }
        if !p.is_none() { break (s, sz, p); }
        probe = s.checked_add(sz)?;
        if probe >= win_end { return None; }
    };
    let mut cur_end = base_va.saturating_add(first_sz).min(win_end);
    let mut saw_writable = first_prot.writable;
    for _ in 0..16 {
        if cur_end >= win_end { break; }
        let Some((ns, nsz, nprot)) = vm.query_vm_region(cur_end) else { break };
        if ns != cur_end || ns >= win_end || nprot.is_none() { break; }
        cur_end = ns.saturating_add(nsz).min(win_end);
        let is_ro_linkedit = saw_writable && !nprot.writable && !nprot.executable;
        saw_writable |= nprot.writable;
        if is_ro_linkedit { break; }
    }
    Some((base_va, cur_end))
}

fn dsc_file_offset(rel_va: u64, is_sub01: bool) -> u64 {
    if !is_sub01 {
        if rel_va >= 0x8000_0000 { 0x243D_0000 + (rel_va - 0x8000_0000) }
        else if rel_va >= 0x42E0_8000 { 0x2351_8000 + (rel_va - 0x42E0_8000) }
        else if rel_va >= 0x4000_0000 { 0x2071_0000 + (rel_va - 0x4000_0000) }
        else { rel_va }
    } else if rel_va >= 0x8000_0000 { 0x08CF_4000 + (rel_va - 0x8000_0000) }
    else if rel_va >= 0x4102_0000 { 0x088A_4000 + (rel_va - 0x4102_0000) }
    else if rel_va >= 0x4000_0000 { 0x0788_4000 + (rel_va - 0x4000_0000) }
    else { rel_va }
}

fn encode_proc_regioninfo_96(
    vma_start: u64, vma_size: u64, vma_prot: VmProt, file_off: u64, is_vnode_backed: bool, is_shared_cache: bool,
) -> [u8; SIZEOF_PROC_REGIONINFO] {
    let mut ri = [0u8; SIZEOF_PROC_REGIONINFO];
    let prot_bits = vma_prot.to_mach_prot() as u32;
    let max_prot = if vma_prot.is_none() { 0u32 } else { 7u32 };
    let flags = if is_shared_cache { PROC_REGION_SHARED } else { 0u32 };
    let pages = if vma_prot.is_none() { 0u32 } else { ((vma_size / 4096).max(1)).min(u32::MAX as u64) as u32 };
    let (ref_cnt, share_mode, priv_pages, shared_pages) = if vma_prot.is_none() {
        (0u32, SM_EMPTY, 0u32, 0u32)
    } else if is_shared_cache {
        (2u32, SM_SHARED, 0u32, pages)
    } else if is_vnode_backed {
        (2u32, SM_COW, pages, 0u32)
    } else {
        (1u32, SM_PRIVATE, pages, 0u32)
    };
    let obj_id = ((vma_start >> 12) as u32).max(1);
    ri[0..4].copy_from_slice(&prot_bits.to_le_bytes());
    ri[4..8].copy_from_slice(&max_prot.to_le_bytes());
    ri[8..12].copy_from_slice(&1u32.to_le_bytes());
    ri[12..16].copy_from_slice(&flags.to_le_bytes());
    ri[16..24].copy_from_slice(&file_off.to_le_bytes());
    ri[36..40].copy_from_slice(&pages.to_le_bytes());
    ri[52..56].copy_from_slice(&ref_cnt.to_le_bytes());
    ri[60..64].copy_from_slice(&share_mode.to_le_bytes());
    ri[64..68].copy_from_slice(&priv_pages.to_le_bytes());
    ri[68..72].copy_from_slice(&shared_pages.to_le_bytes());
    ri[72..76].copy_from_slice(&obj_id.to_le_bytes());
    ri[80..88].copy_from_slice(&vma_start.to_le_bytes());
    ri[88..96].copy_from_slice(&vma_size.to_le_bytes());
    ri
}

impl RamFs {
    pub(super) fn query_proc_region_or_path_info(
        &self, meta: &RegisteredProcMeta, flavor: i32, arg: u64, buffersize: usize,
    ) -> Option<BsdResult<(Vec<u8>, i64)>> {
        if arg > MAX_CANONICAL_USER_REGION_VA { return Some(Err(Errno::Einval)); }
        let want_sz = if flavor == PROC_PIDREGIONINFO { SIZEOF_PROC_REGIONINFO } else { SIZEOF_PROC_REGIONWITHPATHINFO };
        let ep = {
            let s = meta.exec_path.lock().clone();
            if s.is_empty() { meta.comm.lock().clone() } else { s }
        };
        let has_valid_ep = !ep.is_empty() && ep.starts_with('/');
        let exe_st = if has_valid_ep {
            self.stat_path_ex(&ep, true).unwrap_or(VfsStatInfo {
                mode: 0o100755, ino: fnv1a_ino(&ep), size: 65536, mtime_sec: 1_733_529_600, mtime_nsec: 0,
            })
        } else {
            VfsStatInfo { mode: 0o100755, ino: 0, size: 65536, mtime_sec: 1_733_529_600, mtime_nsec: 0 }
        };

        let (sr_slide, sr_active_global) = {
            let sr = self.shared_region_state.lock();
            (sr.slide_bytes, sr.mapped_start_address.is_some())
        };
        let (dsc0_start, dsc0_win_end) = (DSC_PRIMARY_START_VA + sr_slide, DSC_PRIMARY_WINDOW_END_VA + sr_slide);
        let (dsc1_start, dsc1_win_end) = (DSC_SUBCACHE01_START_VA + sr_slide, DSC_SUBCACHE01_WINDOW_END_VA + sr_slide);
        let subcache01_path = if self.has_mounted_disk_root() && self.stat_path_ex(PATH_DSC_SUBCACHE01, true).is_err() {
            PATH_DSC_PRIMARY
        } else {
            PATH_DSC_SUBCACHE01
        };

        let task_opt = meta.task.upgrade();
        let (exe_span, dyld_span, has_image_vmas, dsc_synth_enabled) = if let Some(ref task) = task_opt {
            let (es, ds, has_dsc) = {
                let vm = task.vm.lock();
                let es = find_contiguous_macho_span(&vm, MAIN_EXEC_MIN_VA, MAIN_EXEC_WINDOW_END_VA);
                let ds = find_contiguous_macho_span(&vm, DYLD_WINDOW_START_VA, DYLD_WINDOW_END_VA);
                let hd = vm.query_vm_region(dsc0_start).is_some_and(|(s, _, _)| s < dsc1_win_end);
                (es, ds, hd)
            };
            let has_img = es.is_some() || ds.is_some();
            let dyld_in_dsc = task.dyld_all_image_info().0 >= DSC_PRIMARY_START_VA;
            (es, ds, has_img, !has_dsc && (dyld_in_dsc || sr_active_global || !has_img))
        } else {
            (None, None, false, true)
        };

        if buffersize == 0 && arg == 0 {
            if flavor != PROC_PIDREGIONINFO && !has_valid_ep && !has_image_vmas && !sr_active_global {
                return Some(Err(Errno::Einval));
            }
            return Some(Ok((Vec::new(), want_sz as i64)));
        }

        let synth_exe_size = exe_st.size.max(0x4000);
        let next_region = |query_va: u64| -> Option<(u64, u64, VmProt)> {
            let mut best: Option<(u64, u64, VmProt)> = None;
            let mut consider = |cand: (u64, u64, VmProt)| {
                if best.is_none_or(|b| cand.0 < b.0) { best = Some(cand); }
            };
            if let Some(ref task) = task_opt {
                if let Some(live) = task.vm.lock().query_vm_region(query_va) { consider(live); }
            }
            if !has_image_vmas && (has_valid_ep || flavor == PROC_PIDREGIONINFO) && query_va < MAIN_EXEC_MIN_VA + synth_exe_size {
                consider((MAIN_EXEC_MIN_VA, synth_exe_size, VmProt::RX));
            }
            if dsc_synth_enabled {
                if query_va < dsc0_start + DSC_PRIMARY_DEFAULT_SIZE {
                    consider((dsc0_start, DSC_PRIMARY_DEFAULT_SIZE, VmProt::RX));
                } else if query_va < dsc1_start + DSC_SUBCACHE01_DEFAULT_SIZE {
                    consider((dsc1_start, DSC_SUBCACHE01_DEFAULT_SIZE, VmProt::RX));
                }
            }
            best
        };

        let classify_vnode = |vma_start: u64, vma_prot: VmProt| -> Option<(&str, u64, bool)> {
            if vma_prot.is_none() { return None; }
            if (dsc0_start..dsc0_win_end).contains(&vma_start) {
                return Some((PATH_DSC_PRIMARY, dsc_file_offset(vma_start - dsc0_start, false), true));
            }
            if (dsc1_start..dsc1_win_end).contains(&vma_start) {
                return Some((subcache01_path, dsc_file_offset(vma_start - dsc1_start, subcache01_path == PATH_DSC_SUBCACHE01), true));
            }
            if let Some((db, de)) = dyld_span {
                if (db..de).contains(&vma_start) { return Some((PATH_DYLD, vma_start - db, false)); }
            }
            if let Some((eb, ee)) = exe_span {
                if (eb..ee).contains(&vma_start) && has_valid_ep { return Some((ep.as_str(), vma_start - eb, false)); }
            }
            if !has_image_vmas && has_valid_ep && vma_start == MAIN_EXEC_MIN_VA {
                return Some((ep.as_str(), 0, false));
            }
            None
        };

        let require_vnode_only = matches!(flavor, PROC_PIDREGIONPATHINFO2 | PROC_PIDREGIONPATHINFO3);
        let mut cur_va = if flavor == PROC_PIDREGIONPATHINFO3 && arg < 0x1000 { 0 } else { arg };
        let mut resolved = None;
        for _ in 0..256 {
            let Some((vs, vsz, vp)) = next_region(cur_va) else { break };
            let vnode_match = classify_vnode(vs, vp);
            if !require_vnode_only || vnode_match.is_some() {
                resolved = Some((vs, vsz, vp, vnode_match));
                break;
            }
            let Some(next_va) = vs.checked_add(vsz.max(4096)) else { break };
            if next_va <= cur_va || next_va > MAX_CANONICAL_USER_REGION_VA { break; }
            cur_va = next_va;
        }

        let Some((vma_start, vma_size, vma_prot, vnode_opt)) = resolved else {
            return Some(Err(Errno::Einval));
        };
        if flavor == PROC_PIDREGIONPATHINFO && !has_image_vmas && !has_valid_ep && vnode_opt.is_none() {
            return Some(Err(Errno::Einval));
        }
        if buffersize == 0 {
            return Some(Ok((Vec::new(), want_sz as i64)));
        }

        let (file_off, is_vnode, is_dsc) = vnode_opt.map_or((0, false, false), |(_, o, d)| (o, true, d));
        let ri = encode_proc_regioninfo_96(vma_start, vma_size, vma_prot, file_off, is_vnode, is_dsc);
        if flavor == PROC_PIDREGIONINFO {
            let take = ri.len().min(buffersize);
            return Some(Ok((ri[..take].to_vec(), take as i64)));
        }

        let mut out = vec![0u8; SIZEOF_PROC_REGIONWITHPATHINFO];
        out[0..SIZEOF_PROC_REGIONINFO].copy_from_slice(&ri);
        if let Some((vpath, _, is_cache)) = vnode_opt {
            let st = if vpath == ep {
                exe_st
            } else {
                let fallback_sz = if is_cache { 0x2D5D_A000 } else { 0x11_7A40 };
                self.stat_path_ex(vpath, true).unwrap_or(VfsStatInfo {
                    mode: 0o100755, ino: fnv1a_ino(vpath), size: fallback_sz, mtime_sec: 1_733_529_600, mtime_nsec: 0,
                })
            };
            let vip = super::encode_vnode_info_path(self, vpath, st.mode, st.ino, 0, 0, st.size, 0);
            out[SIZEOF_PROC_REGIONINFO..SIZEOF_PROC_REGIONWITHPATHINFO].copy_from_slice(&vip);
        }
        let take = out.len().min(buffersize);
        out.truncate(take);
        Some(Ok((out, take as i64)))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_handle_proc_info_ctl(
        &self,
        proc: &crate::proc::BsdProcess,
        callnum: i32,
        pid: i32,
        flavor: i32,
        arg: u64,
        buf_va: u64,
        raw_bufsize: usize,
        raw_r9: u64,
    ) -> Option<BsdResult<i64>> {
        match callnum {
            PROC_INFO_CALL_SET_DYLD_ALL_IMAGE_INFO => {
                if (pid != 0 && (pid < 0 || pid as u32 != proc.pid))
                    || (raw_r9 as i32) < 0
                    || !(PROC_DYLD_ALL_IMAGE_INFO_MIN_SIZE..=PROC_DYLD_ALL_IMAGE_INFO_MAX_SIZE).contains(&raw_bufsize)
                    || !(PROC_DYLD_ALL_IMAGE_INFO_MIN_VA..PROC_DYLD_ALL_IMAGE_INFO_MAX_VA_EXCL).contains(&buf_va)
                    || buf_va.checked_add(raw_bufsize as u64).map_or(true, |end| end > PROC_DYLD_ALL_IMAGE_INFO_MAX_VA_EXCL)
                {
                    return Some(Err(Errno::Einval));
                }
                proc.task.set_dyld_all_image_info(buf_va, raw_bufsize as u64);
                Some(Ok(0))
            }
            PROC_INFO_CALL_TERMINATE => Some(if pid <= 0 { Err(Errno::Einval) } else { self.proc_terminate_target(proc, pid as u32) }),
            PROC_INFO_CALL_DIRTYCONTROL => Some(self.handle_proc_dirtycontrol(proc, pid, flavor, arg as u32)),
            PROC_INFO_CALL_TERMINATE_RSR => {
                let sig = arg as u32;
                Some(if sig != crate::signal::SIGKILL && sig != crate::signal::SIGTERM { Err(Errno::Einval) } else { Ok(sig as i64) })
            }
            PROC_INFO_CALL_SIGNAL_AUDITTOKEN | PROC_INFO_CALL_TERMINATE_AUDITTOKEN => Some((|| {
                if buf_va == 0 || raw_bufsize != SIZEOF_AUDIT_TOKEN_T { return Err(Errno::Einval); }
                let tok = proc.task.vm.lock().read_user_bytes(buf_va, SIZEOF_AUDIT_TOKEN_T).map_err(Errno::from_kern_return)?;
                let target_pid = self.resolve_audittoken_pid(&tok)?;
                if callnum == PROC_INFO_CALL_TERMINATE_AUDITTOKEN { return self.proc_terminate_target(proc, target_pid); }
                if !(1..=(crate::signal::NSIG_MAX as i32)).contains(&flavor) { return Err(Errno::Einval); }
                if target_pid == 1 && flavor == crate::signal::SIGKILL as i32 { return Err(Errno::Eperm); }
                let _ = self.check_cansignal_target(proc, target_pid)?;
                self.signal_pid(target_pid, flavor as u32)?;
                Ok(0)
            })()),
            PROC_INFO_CALL_DELEGATE_SIGNAL | PROC_INFO_CALL_DELEGATE_TERMINATE => Some((|| {
                if buf_va == 0 || raw_bufsize != SIZEOF_PROC_DELEGATED_SIGNAL_INFO { return Err(Errno::Einval); }
                let raw = proc.task.vm.lock().read_user_bytes(buf_va, SIZEOF_PROC_DELEGATED_SIGNAL_INFO).map_err(Errno::from_kern_return)?;
                let _instigator = self.resolve_audittoken_pid(&raw[0..SIZEOF_AUDIT_TOKEN_T])?;
                let target_pid = self.resolve_audittoken_pid(&raw[SIZEOF_AUDIT_TOKEN_T..SIZEOF_PROC_DELEGATED_SIGNAL_INFO])?;
                if callnum == PROC_INFO_CALL_DELEGATE_TERMINATE { return self.proc_terminate_target(proc, target_pid); }
                if !(1..=(crate::signal::NSIG_MAX as i32)).contains(&flavor) { return Err(Errno::Einval); }
                if target_pid == 1 && flavor == crate::signal::SIGKILL as i32 { return Err(Errno::Eperm); }
                let _ = self.check_cansignal_target(proc, target_pid)?;
                self.signal_pid(target_pid, flavor as u32)?;
                Ok(0)
            })()),
            _ => None,
        }
    }
}

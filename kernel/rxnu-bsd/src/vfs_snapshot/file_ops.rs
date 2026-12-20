//! `#223 exchangedata`, `#225 searchfs`, & `#227 copyfile` VFS Operations.

use alloc::collections::{BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;

use super::{
    contains_subslice, join_vfs_child, parent_vfs_dir, read_resolved_user_path,
    rotate_file_cache_id, VfsSnapshotSubsystem,
};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::xattr_firmlink::XATTR_NOFOLLOW;
use crate::vfs::{normalize_vfs_path, RamFs, VfsEntry};
use crate::vfs_snapshot_consts::*;

impl VfsSnapshotSubsystem {
    /// Atomically swaps the data buffers of two `VfsEntry::RegularFile` nodes in deterministic
    /// lexical path lock order so concurrent `exchangedata(a, b)` and `exchangedata(b, a)` never deadlock.
    pub fn exchangedata_raw(
        &self,
        vfs: &RamFs,
        path1: &str,
        path2: &str,
        options: u32,
    ) -> BsdResult<()> {
        if (options & !0x03) != 0 {
            return Err(Errno::Einval);
        }
        let (norm1, norm2) = (normalize_vfs_path(path1)?, normalize_vfs_path(path2)?);
        let follow = (options & FSOPT_NOFOLLOW) == 0;

        let (canon1, buf1, cache_id1) = match vfs.lookup_ex(&norm1, follow)? {
            VfsEntry::RegularFile { path, buf, cache_id, .. } => (path, buf, cache_id),
            _ => return Err(Errno::Einval),
        };
        let (canon2, buf2, cache_id2) = match vfs.lookup_ex(&norm2, follow)? {
            VfsEntry::RegularFile { path, buf, cache_id, .. } => (path, buf, cache_id),
            _ => return Err(Errno::Einval),
        };

        if canon1 == canon2 || Arc::ptr_eq(&buf1, &buf2) {
            return Ok(());
        }
        if canon1 < canon2 {
            let mut g1 = buf1.lock();
            let mut g2 = buf2.lock();
            core::mem::swap(&mut *g1, &mut *g2);
        } else {
            let mut g2 = buf2.lock();
            let mut g1 = buf1.lock();
            core::mem::swap(&mut *g1, &mut *g2);
        }

        rotate_file_cache_id(&cache_id1);
        rotate_file_cache_id(&cache_id2);
        vfs.ubc.invalidate_file(&canon1);
        vfs.ubc.invalidate_file(&canon2);
        self.exchange_ops.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Copies regular file data, POSIX mode, extended attributes (`xattrs`), and `kauth_acl_ext`
    /// security state from `src_path` to `dst_path` according to `COPYFILE_*` flags.
    pub fn copyfile_raw(
        &self,
        vfs: &RamFs,
        src_path: &str,
        dst_path: &str,
        flags: u32,
    ) -> BsdResult<usize> {
        if src_path == dst_path {
            return Err(Errno::Einval);
        }
        let (src_norm, dst_norm) = (normalize_vfs_path(src_path)?, normalize_vfs_path(dst_path)?);
        if src_norm == dst_norm {
            return Err(Errno::Einval);
        }
        let src_resolved = vfs.resolve_path_with_symlinks(&src_norm, true)?;
        let dst_resolved = vfs.resolve_path_with_symlinks(&dst_norm, false)?;
        if src_resolved == dst_resolved {
            return Err(Errno::Einval);
        }

        let (src_bytes, src_mode) = match vfs.lookup_ex(&src_resolved, false)? {
            VfsEntry::RegularFile { buf, mode, .. } => (buf.lock().clone(), mode),
            _ => return Err(Errno::Einval),
        };

        let dst_existing = vfs.lookup_ex(&dst_resolved, false).ok();
        if (flags & COPYFILE_EXCL) != 0 && dst_existing.is_some() {
            return Err(Errno::Eexist);
        }
        if matches!(dst_existing, Some(VfsEntry::Directory(_))) {
            return Err(Errno::Einval);
        }
        if !matches!(vfs.lookup_ex(parent_vfs_dir(&dst_resolved), true)?, VfsEntry::Directory(_)) {
            return Err(Errno::Enotdir);
        }

        let copy_data = flags == 0 || (flags & COPYFILE_DATA) != 0;
        let copy_stat = flags == 0 || (flags & COPYFILE_STAT) != 0;
        let existing_dst_mode = match &dst_existing {
            Some(VfsEntry::RegularFile { mode, .. }) => Some(*mode),
            _ => None,
        };
        let target_mode = if copy_stat {
            src_mode
        } else {
            existing_dst_mode.unwrap_or(COPYFILE_DEFAULT_REG_MODE)
        };

        let bytes_copied = if copy_data {
            let n = src_bytes.len();
            if let Some(VfsEntry::RegularFile { buf, cache_id, .. }) = dst_existing {
                *buf.lock() = src_bytes.clone();
                rotate_file_cache_id(&cache_id);
            }
            vfs.insert_file_with_mode(&dst_resolved, target_mode, src_bytes)?;
            if copy_stat {
                vfs.chmod_path(&dst_resolved, src_mode, false)?;
            }
            vfs.ubc.invalidate_file(&dst_resolved);
            n
        } else {
            if dst_existing.is_none() {
                vfs.insert_file_with_mode(&dst_resolved, target_mode, Vec::new())?;
            } else if copy_stat {
                vfs.chmod_path(&dst_resolved, src_mode, false)?;
            }
            0
        };

        if (flags & COPYFILE_XATTR) != 0 {
            if let Ok(blob) = vfs.list_xattrs_nul_blob(&src_resolved, 0) {
                for raw_name in blob.split(|&b| b == 0).filter(|s| !s.is_empty()) {
                    if let Ok(attr_name) = core::str::from_utf8(raw_name) {
                        if let Ok(val) = vfs.get_xattr(&src_resolved, attr_name, 0) {
                            let _ = vfs.set_xattr(&dst_resolved, attr_name, val, XATTR_NOFOLLOW);
                        }
                    }
                }
            }
        }

        if (flags & COPYFILE_ACL) != 0 {
            if let Some(sec) = vfs.phase21.kauth_acl_ext.get_path_security(&src_resolved) {
                let applied_mode = if copy_stat { sec.mode } else { target_mode };
                vfs.phase21.kauth_acl_ext.set_path_security(
                    &dst_resolved,
                    sec.uid,
                    sec.gid,
                    applied_mode,
                    sec.filesec,
                );
            }
        }

        self.copyfile_ops.fetch_add(1, Ordering::Relaxed);
        Ok(bytes_copied)
    }

    /// Searches directory tree `root_path` for entries whose basename contains byte substring `needle`,
    /// returning up to `max_matches.min(64)` `SearchfsMatchWire` records.
    pub fn searchfs_raw(
        &self,
        vfs: &RamFs,
        root_path: &str,
        needle: &[u8],
        max_matches: usize,
    ) -> BsdResult<Vec<SearchfsMatchWire>> {
        if needle.is_empty() {
            return Err(Errno::Einval);
        }
        self.searchfs_raw_with_wildcard(vfs, root_path, needle, max_matches)
    }

    fn searchfs_raw_with_wildcard(
        &self,
        vfs: &RamFs,
        root_path: &str,
        needle: &[u8],
        max_matches: usize,
    ) -> BsdResult<Vec<SearchfsMatchWire>> {
        if max_matches == 0 {
            return Err(Errno::Einval);
        }
        let norm_root = normalize_vfs_path(root_path)?;
        let resolved_root = vfs.resolve_path_with_symlinks(&norm_root, true)?;
        if !matches!(vfs.lookup_ex(&resolved_root, false)?, VfsEntry::Directory(_)) {
            return Err(Errno::Enotdir);
        }

        let cap = max_matches.min(SEARCHFS_MAX_MATCHES);
        let mut matches = Vec::new();
        let mut queue: VecDeque<(String, String, usize)> = VecDeque::new();
        let mut visited_dirs = BTreeSet::new();
        queue.push_back((resolved_root.clone(), norm_root, 0));
        visited_dirs.insert(resolved_root);

        while let Some((cur_abs_dir, cur_disp_dir, depth)) = queue.pop_front() {
            if matches.len() >= cap {
                break;
            }
            let Ok(entries) = vfs.list_dir_entries_typed(&cur_abs_dir) else { continue; };
            for (child_name, _dtype, fallback_sz) in entries {
                if matches.len() >= cap {
                    break;
                }
                if child_name.is_empty() || child_name == "." || child_name == ".." {
                    continue;
                }
                let child_abs = join_vfs_child(&cur_abs_dir, &child_name);
                let child_disp = join_vfs_child(&cur_disp_dir, &child_name);
                let is_dir = matches!(vfs.lookup_ex(&child_abs, false), Ok(VfsEntry::Directory(_)));

                if needle.is_empty() || contains_subslice(child_name.as_bytes(), needle) {
                    let (ino, size, mode) = match vfs.stat_path_ex(&child_abs, false) {
                        Ok(st) => (st.ino, st.size, st.mode as u32),
                        Err(_) => (1, fallback_sz, if is_dir { 0o040755 } else { 0o100644 }),
                    };
                    matches.push(SearchfsMatchWire::from_match(ino, size, mode, &child_disp));
                }
                if is_dir && depth < SEARCHFS_MAX_TREE_DEPTH && visited_dirs.insert(child_abs.clone()) {
                    queue.push_back((child_abs, child_disp, depth + 1));
                }
            }
        }

        self.searchfs_ops.fetch_add(1, Ordering::Relaxed);
        Ok(matches)
    }

    /// Handles Darwin BSD syscall `#223 exchangedata(user_addr_t path1, user_addr_t path2, uint32_t options)`.
    pub fn handle_sys_exchangedata(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let path1 = read_resolved_user_path(proc, frame.arg0_rdi)?;
        let path2 = read_resolved_user_path(proc, frame.arg1_rsi)?;
        self.exchangedata_raw(&proc.vfs, &path1, &path2, frame.arg2_rdx as u32)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#227 copyfile(user_addr_t from, user_addr_t to, int state, uint32_t flags)`.
    pub fn handle_sys_copyfile(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let src_path = read_resolved_user_path(proc, frame.arg0_rdi)?;
        let dst_path = read_resolved_user_path(proc, frame.arg1_rsi)?;
        let _state = frame.arg2_rdx;
        let _ = self.copyfile_raw(&proc.vfs, &src_path, &dst_path, frame.arg3_r10 as u32)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#225 searchfs(user_addr_t path, user_addr_t needle, size_t needle_len, user_addr_t out_matches, size_t max_matches, user_addr_t out_count)`.
    pub fn handle_sys_searchfs(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        if proc.task.is_single_user_null_bootstrap() || frame.arg2_rdx >= 0x1000 {
            let (path_va, sb_va, numm_va, state_va) = (frame.arg0_rdi, frame.arg1_rsi, frame.arg2_rdx, frame.arg5_r9);
            if sb_va == 0 || numm_va == 0 {
                return Err(Errno::Efault);
            }
            let root_path = read_resolved_user_path(proc, path_va)?;
            let sb = proc.task.vm.lock().read_user_bytes(sb_va, 104).map_err(Errno::from_kern_return)?;
            let ret_attrs_va = u64::from_le_bytes(sb[0..8].try_into().unwrap());
            let ret_buf = u64::from_le_bytes(sb[8..16].try_into().unwrap());
            let ret_sz = u64::from_le_bytes(sb[16..24].try_into().unwrap()) as usize;
            let max_m = (u64::from_le_bytes(sb[24..32].try_into().unwrap()) as usize).max(1).min(256);
            let sp1_va = u64::from_le_bytes(sb[48..56].try_into().unwrap());
            let sp1_sz = (u64::from_le_bytes(sb[56..64].try_into().unwrap()) as usize).min(VFS_SNAP_PATH_MAX);
            let ret_alp = if ret_attrs_va != 0 {
                let ab = proc.task.vm.lock().read_user_bytes(ret_attrs_va, 24).map_err(Errno::from_kern_return)?;
                Some(crate::vfs::attrlist::AttrListReq::decode(&ab)?)
            } else {
                None
            };
            let needle = if sp1_va != 0 && sp1_sz > 0 {
                let raw_sp = proc.task.vm.lock().read_user_bytes(sp1_va, sp1_sz).map_err(Errno::from_kern_return)?;
                let end = raw_sp.iter().position(|&b| b == 0).unwrap_or(raw_sp.len());
                raw_sp[..end].to_vec()
            } else {
                Vec::new()
            };
            let matches = self.searchfs_raw_with_wildcard(&proc.vfs, &root_path, &needle, max_m)?;
            let mut emitted_cnt = 0u32;
            if ret_buf != 0 && ret_sz > 0 && !matches.is_empty() {
                let mut wire_buf = Vec::new();
                let (euid, egid) = (proc.euid.load(Ordering::Acquire), proc.egid.load(Ordering::Acquire));
                for item in &matches {
                    let rec = if let Some(ref alp) = ret_alp {
                        let p_end = (item.path_len as usize).min(item.path_preview.len());
                        let p_str = core::str::from_utf8(&item.path_preview[..p_end]).unwrap_or("/");
                        proc.vfs.pack_getattrlist_for_path_with_cred(p_str, alp, 4096, 0, euid, egid).unwrap_or_default()
                    } else {
                        item.encode().to_vec()
                    };
                    if rec.is_empty() || wire_buf.len() + rec.len() > ret_sz {
                        break;
                    }
                    wire_buf.extend_from_slice(&rec);
                    emitted_cnt += 1;
                }
                if !wire_buf.is_empty() {
                    proc.task.vm.lock().write_user_bytes(ret_buf, &wire_buf).map_err(Errno::from_kern_return)?;
                }
            } else {
                emitted_cnt = matches.len() as u32;
            }
            proc.task.vm.lock().write_user_bytes(numm_va, &emitted_cnt.to_le_bytes()).map_err(Errno::from_kern_return)?;
            if state_va != 0 {
                proc.task.vm.lock().write_user_bytes(state_va, &[0u8; 556]).map_err(Errno::from_kern_return)?;
            }
            return Ok(0);
        }
        let (path_va, needle_va, needle_len, out_matches_va, max_matches, out_count_va) = (
            frame.arg0_rdi,
            frame.arg1_rsi,
            frame.arg2_rdx as usize,
            frame.arg3_r10,
            frame.arg4_r8 as usize,
            frame.arg5_r9,
        );
        if needle_len == 0 || needle_len > VFS_SNAP_PATH_MAX || max_matches == 0 {
            return Err(Errno::Einval);
        }
        if needle_va == 0 {
            return Err(Errno::Efault);
        }

        let root_path = read_resolved_user_path(proc, path_va)?;
        let needle = proc
            .task
            .vm
            .lock()
            .read_user_bytes(needle_va, needle_len)
            .map_err(Errno::from_kern_return)?;
        let matches = self.searchfs_raw(&proc.vfs, &root_path, &needle, max_matches)?;

        if out_matches_va != 0 && !matches.is_empty() {
            let mut wire_buf = Vec::with_capacity(matches.len() * SEARCHFS_MATCH_WIRE_LEN);
            for item in &matches {
                wire_buf.extend_from_slice(&item.encode());
            }
            proc.task
                .vm
                .lock()
                .write_user_bytes(out_matches_va, &wire_buf)
                .map_err(Errno::from_kern_return)?;
        }
        if out_count_va != 0 {
            let count_bytes = (matches.len() as u32).to_le_bytes();
            proc.task
                .vm
                .lock()
                .write_user_bytes(out_count_va, &count_bytes)
                .map_err(Errno::from_kern_return)?;
        }
        Ok(0)
    }
}

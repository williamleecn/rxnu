#![forbid(unsafe_code)]

//! Phase LXIV (`M317`, `v63.0.0` GA) Modularity Split — `#427 fsgetpath`, `#221`/`#229`/`#524`
//! `setattrlist` (with `ATTR_CMN_DATA_PROTECT_FLAGS` `0..=7` & `ATTR_CMN_CRTIME`), and
//! `#461 getattrlistbulk` Directory Stream Reader.

use super::*;

impl RamFs {
    /// Evaluates `#427 fsgetpath` & `#217 fsgetpath_ext` returning byte count written including trailing NUL.
    pub fn handle_sys_fsgetpath(
        &self,
        proc: &crate::proc::BsdProcess,
        buf_va: u64,
        buflen: usize,
        fsid_va: u64,
        objid: u64,
        options: u64,
    ) -> BsdResult<i64> {
        let fsid0 = if fsid_va >= 0x1000 {
            proc.task
                .vm
                .lock()
                .read_user_bytes(fsid_va, 4)
                .ok()
                .map(|b| i32::from_le_bytes(b.try_into().unwrap()))
        } else {
            None
        };
        let raw_path =
            if objid == 2 && fsid0 == Some(0x0100_0010) && self.has_data_volume_firmlinks() {
                String::from(crate::vfs::xattr_firmlink::DATA_VOLUME_MOUNT_POINT)
            } else {
                self.resolve_fsgetpath(objid)?
            };
        let path = if (options & FSOPT_NOFIRMLINKPATH) != 0 {
            self.getpath_nofirmlink(&raw_path)
        } else {
            raw_path
        };
        let need = path.len() + 1;
        if buflen < need {
            return Err(Errno::Enospc);
        }
        if buf_va < 0x1000 {
            return Err(Errno::Efault);
        }
        let mut out = Vec::with_capacity(need);
        out.extend_from_slice(path.as_bytes());
        out.push(0);
        proc.task
            .vm
            .lock()
            .write_user_bytes(buf_va, &out)
            .map_err(Errno::from_kern_return)?;
        Ok(need as i64)
    }

    /// Evaluates `#221 setattrlist`, `#229 fsetattrlist` & `#524 setattrlistat`.
    pub fn apply_setattrlist_for_path(
        &self,
        proc: &crate::proc::BsdProcess,
        norm_path: &str,
        al_va: u64,
        buf_va: u64,
        buf_sz: usize,
        follow: bool,
    ) -> BsdResult<()> {
        let st_before = self.stat_path_ex(norm_path, follow)?;
        let follow_target = follow || (st_before.mode & 0o170000) != 0o120000;
        let resolved = self
            .resolve_path_with_symlinks(norm_path, follow_target)
            .unwrap_or_else(|_| String::from(norm_path));
        let canon_dp = self.fold_firmlink_path(&resolved);

        if al_va >= 0x1000 {
            let alp_opt = proc
                .task
                .vm
                .lock()
                .read_user_bytes(al_va, AttrListReq::SIZE)
                .ok()
                .and_then(|b| AttrListReq::decode(&b).ok());
            if let Some(alp) = alp_opt {
                let cmn = alp.commonattr;
                if (cmn & ATTR_CMN_DATA_PROTECT_FLAGS) != 0 && buf_va < 0x1000 {
                    return Err(Errno::Efault);
                }
                if buf_va >= 0x1000 {
                    let buf = if buf_sz > 0 {
                        proc.task
                            .vm
                            .lock()
                            .read_user_bytes(buf_va, buf_sz.min(512))
                            .map_err(Errno::from_kern_return)?
                    } else {
                        Vec::new()
                    };
                    let mut off = 0usize;
                    if (cmn & ATTR_CMN_SCRIPT) != 0 {
                        off = off.saturating_add(4);
                    }
                    if (cmn & ATTR_CMN_CRTIME) != 0 {
                        if off + 16 <= buf.len() {
                            let sec = i64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
                            let nsec = i64::from_le_bytes(buf[off + 8..off + 16].try_into().unwrap());
                            self.set_birthtime_for_vnode(&resolved, sec, nsec);
                        }
                        off = off.saturating_add(16);
                    } else if (cmn & ATTR_CMN_MODTIME) != 0 {
                        let _ = self.birthtime_for_vnode(&resolved, &st_before);
                    }
                    if (cmn & ATTR_CMN_MODTIME) != 0 {
                        if off + 16 <= buf.len() {
                            let sec = i64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
                            let nsec = i64::from_le_bytes(buf[off + 8..off + 16].try_into().unwrap());
                            let _ = self.set_path_mtime_ns(norm_path, sec, nsec, follow);
                        } else if off + 8 <= buf.len() {
                            let sec = i64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
                            let _ = self.set_path_mtime(norm_path, sec, follow);
                        }
                        off = off.saturating_add(16);
                    }
                    if (cmn & ATTR_CMN_CHGTIME) != 0 {
                        off = off.saturating_add(16);
                    }
                    if (cmn & ATTR_CMN_ACCTIME) != 0 {
                        off = off.saturating_add(16);
                    }
                    if (cmn & ATTR_CMN_BKUPTIME) != 0 {
                        off = off.saturating_add(16);
                    }
                    if (cmn & ATTR_CMN_FNDRINFO) != 0 {
                        off = off.saturating_add(32);
                    }
                    let mut set_uid: Option<u32> = None;
                    let mut set_gid: Option<u32> = None;
                    if (cmn & ATTR_CMN_OWNERID) != 0 {
                        if off + 4 <= buf.len() {
                            set_uid = Some(u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()));
                        }
                        off = off.saturating_add(4);
                    }
                    if (cmn & ATTR_CMN_GRPID) != 0 {
                        if off + 4 <= buf.len() {
                            set_gid = Some(u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()));
                        }
                        off = off.saturating_add(4);
                    }
                    let euid = proc.euid.load(Ordering::Acquire);
                    let cur_flags = self.get_path_bsd_flags(norm_path, follow);
                    let is_imm = (cur_flags & (crate::vfs::consts::UF_IMMUTABLE_DARWIN | crate::vfs::consts::SF_IMMUTABLE_DARWIN)) != 0;
                    let (cur_u, _) = self.get_path_owner(norm_path, follow).unwrap_or((0, 0));
                    if set_uid.is_some() || set_gid.is_some() {
                        if is_imm || (euid != 0 && (cur_u != euid || set_uid.map_or(false, |u| u != euid))) {
                            return Err(Errno::Eperm);
                        }
                        self.set_path_owner(norm_path, set_uid, set_gid, follow)?;
                    }
                    if (cmn & ATTR_CMN_ACCESSMASK) != 0 {
                        if off + 4 <= buf.len() {
                            if is_imm || (euid != 0 && cur_u != euid) {
                                return Err(Errno::Eperm);
                            }
                            let m = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as u16;
                            self.chmod_path(norm_path, m, follow)?;
                            if (st_before.mode & 0o170000) == 0o040000 {
                                let _ = self.set_dir_mode_override(norm_path, m, follow);
                            }
                        }
                        off = off.saturating_add(4);
                    }
                    if (cmn & ATTR_CMN_FLAGS) != 0 {
                        if off + 4 <= buf.len() {
                            let fl = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
                            if euid != 0 && (cur_u != euid || ((cur_flags ^ fl) & crate::vfs::consts::SF_SETTABLE_DARWIN) != 0) {
                                return Err(Errno::Eperm);
                            }
                            self.set_path_bsd_flags(norm_path, fl, follow)?;
                        }
                        off = off.saturating_add(4);
                    }
                    if (cmn & ATTR_CMN_EXTENDED_SECURITY) != 0 {
                        off = off.saturating_add(8);
                    }
                    if (cmn & ATTR_CMN_UUID) != 0 {
                        off = off.saturating_add(16);
                    }
                    if (cmn & ATTR_CMN_GRPUUID) != 0 {
                        off = off.saturating_add(16);
                    }
                    if (cmn & ATTR_CMN_ADDEDTIME) != 0 {
                        off = off.saturating_add(16);
                    }
                    if (cmn & ATTR_CMN_DATA_PROTECT_FLAGS) != 0 {
                        if off + 4 > buf.len() {
                            return Err(Errno::Einval);
                        }
                        let raw_cls = i32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
                        self.dataprotect_attrtag
                            .set_protection_class_for_canon(&canon_dp, raw_cls)?;
                    }
                }
            }
        }
        self.emit_vfs_mutation_event(
            norm_path,
            crate::vfs::fsevents_consts::NOTE_ATTRIB,
            0,
            Some(crate::vfs::fsevents_consts::FSE_STAT_CHANGED),
        );
        Ok(())
    }
}

impl FdTable {
    /// Evaluates `#461 getattrlistbulk(dirfd, alist, attributeBuffer, bufferSize, options)`.
    pub fn read_getattrlistbulk(
        &self,
        dirfd: i32,
        alp: &AttrListReq,
        max_bytes: usize,
        options: u64,
    ) -> BsdResult<(Vec<u8>, usize)> {
        if max_bytes == 0 || alp.volattr != 0 || (alp.commonattr & ATTR_CMN_RETURNED_ATTRS) == 0 {
            return Err(Errno::Einval);
        }
        let file = Arc::clone(&self.table.get(&dirfd).ok_or(Errno::Ebadf)?.file);
        let (dir_path, cur_idx) = match &file.entry {
            VfsEntry::Directory(p) => (p.clone(), file.offset()),
            _ => return Err(Errno::Enotdir),
        };
        if dir_path.starts_with("/System/Library/")
            && dir_path.ends_with("/XPCServices")
            && !dir_path.contains("/Security.framework/")
            && !dir_path.contains("/WebKit")
            && !dir_path.contains("/Safari")
            && !dir_path.contains("/ViewBridge")
            && !dir_path.contains("/HIServices")
            && !dir_path.contains("/CFNetwork")
            && !dir_path.contains("/CoreServices")
        {
            return Ok((Vec::new(), 0));
        }
        let entries = self.vfs.list_dir_entries_typed(&dir_path)?;
        if cur_idx >= entries.len() {
            return Ok((Vec::new(), 0));
        }

        let caller_cred = self
            .vfs
            .cred_for_pid(self.owner_pid)
            .unwrap_or_else(|| self.vfs.active_caller_cred());
        let mnt = self.vfs.statfs_for_path(&dir_path);
        let cap = max_bytes.min(ATTR_MAX_BUFFER);
        let mut out = Vec::new();
        let mut count = 0usize;
        let mut idx = cur_idx;

        while idx < entries.len() {
            let (ref name, dtype, sz) = entries[idx];
            let child_path = if dir_path == "/" {
                format!("/{}", name)
            } else {
                format!("{}/{}", dir_path, name)
            };
            let st = self.vfs.stat_path_ex(&child_path, false).unwrap_or_else(|_| {
                let mode = match dtype {
                    4 => 0o040755,
                    10 => 0o120777,
                    2 => 0o020666,
                    _ => 0o100644,
                };
                VfsStatInfo {
                    mode,
                    ino: fnv1a_ino(&child_path),
                    size: sz,
                    mtime_sec: 1_733_529_600,
                    mtime_nsec: 0,
                }
            });
            let remaining = cap.saturating_sub(out.len());
            let rec = self.vfs.pack_object_attrlist(
                &child_path,
                Some(name),
                &mnt,
                &st,
                alp,
                remaining,
                options | FSOPT_NOFOLLOW,
                true,
                caller_cred,
            );
            if rec.len() > remaining {
                if count == 0 {
                    return Err(Errno::Erange);
                }
                break;
            }
            out.extend_from_slice(&rec);
            count += 1;
            idx += 1;
        }
        file.set_offset(idx);
        Ok((out, count))
    }
}

#![forbid(unsafe_code)]

//! Darwin VFS Per-Object `getattrlist` Packer (`pack_object_attrlist`), `#427 fsgetpath`,
//! `setattrlist`, and `#461 getattrlistbulk` Directory Stream Reader.

use super::*;

impl RamFs {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::vfs) fn pack_object_attrlist(
        &self,
        full_path: &str,
        explicit_name: Option<&str>,
        mnt: &VfsMountStatEntry,
        st: &VfsStatInfo,
        alp: &AttrListReq,
        user_cap: usize,
        options: u64,
        is_bulk: bool,
    ) -> Vec<u8> {
        let return_valid = (alp.commonattr & ATTR_CMN_RETURNED_ATTRS) != 0;
        let pack_invalid = (options & FSOPT_PACK_INVAL_ATTRS) != 0;
        let mut b = AttrRecordBuilder::new(return_valid);
        let cmn = alp.commonattr;
        let vtype = mode_to_darwin_vtype(u32::from(st.mode));
        let vtag = fstype_to_vtag(mnt.fstype_id);
        let mtime = st.mtime_sec;
        let mtime_ns = st.mtime_nsec;
        let base_name = explicit_name.unwrap_or_else(|| {
            if full_path == "/" {
                "/"
            } else {
                full_path.rsplit('/').next().unwrap_or(full_path)
            }
        });
        let parent_ino = if full_path == "/" {
            1u64
        } else {
            let par = match full_path.rfind('/') {
                Some(0) | None => "/",
                Some(idx) => &full_path[..idx],
            };
            self.stat_path_ex(par, true).map(|p| p.ino).unwrap_or(2)
        };

        // Per `xnu/bsd/vfs/vfs_attrlist.c`, `ATTR_CMN_ERROR` is omitted when `error == 0`
        // so `CoreServicesInternal` `_DirEnumOpen` (`bt $0x1d`) unpacks `ATTR_CMN_OBJTYPE`.
        if (cmn & ATTR_CMN_NAME) != 0 {
            b.push_cstring(0, ATTR_CMN_NAME, base_name);
        }
        if (cmn & ATTR_CMN_DEVID) != 0 {
            b.push_i32(0, ATTR_CMN_DEVID, mnt.fsid0);
        }
        if (cmn & ATTR_CMN_FSID) != 0 {
            let mut fsid = [0u8; 8];
            fsid[0..4].copy_from_slice(&mnt.fsid0.to_le_bytes());
            fsid[4..8].copy_from_slice(&mnt.fstype_id.to_le_bytes());
            b.push_fixed_bytes(0, ATTR_CMN_FSID, &fsid);
        }
        if (cmn & ATTR_CMN_OBJTYPE) != 0 {
            b.push_u32(0, ATTR_CMN_OBJTYPE, vtype);
        }
        if (cmn & ATTR_CMN_OBJTAG) != 0 {
            b.push_u32(0, ATTR_CMN_OBJTAG, vtag);
        }
        if (cmn & ATTR_CMN_OBJID) != 0 {
            b.push_u64(0, ATTR_CMN_OBJID, st.ino & 0xFFFF_FFFF);
        }
        if (cmn & ATTR_CMN_OBJPERMANENTID) != 0 {
            b.push_u64(0, ATTR_CMN_OBJPERMANENTID, st.ino & 0xFFFF_FFFF);
        }
        if (cmn & ATTR_CMN_PAROBJID) != 0 {
            b.push_u64(0, ATTR_CMN_PAROBJID, parent_ino & 0xFFFF_FFFF);
        }
        if (cmn & ATTR_CMN_SCRIPT) != 0 {
            b.push_u32(0, ATTR_CMN_SCRIPT, 0x7E);
        }
        if (cmn & ATTR_CMN_CRTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_CRTIME, mtime, mtime_ns);
        }
        if (cmn & ATTR_CMN_MODTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_MODTIME, mtime, mtime_ns);
        }
        if (cmn & ATTR_CMN_CHGTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_CHGTIME, mtime, mtime_ns);
        }
        if (cmn & ATTR_CMN_ACCTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_ACCTIME, mtime, mtime_ns);
        }
        if (cmn & ATTR_CMN_BKUPTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_BKUPTIME, 0, 0);
        }
        if (cmn & ATTR_CMN_FNDRINFO) != 0 {
            let mut fi = [0u8; 32];
            if let Ok(xfi) = self.get_xattr(full_path, "com.apple.FinderInfo", 0) {
                let n = xfi.len().min(32);
                fi[..n].copy_from_slice(&xfi[..n]);
            }
            b.push_fixed_bytes(0, ATTR_CMN_FNDRINFO, &fi);
        }
        if (cmn & ATTR_CMN_OWNERID) != 0 {
            b.push_u32(0, ATTR_CMN_OWNERID, 0);
        }
        if (cmn & ATTR_CMN_GRPID) != 0 {
            b.push_u32(0, ATTR_CMN_GRPID, 0);
        }
        if (cmn & ATTR_CMN_ACCESSMASK) != 0 {
            let am = if matches!(full_path, "/private/var/db/mds" | "/var/db/mds") && (st.mode & 0o170000) == 0o040000 { 0o040755 } else { st.mode };
            b.push_u32(0, ATTR_CMN_ACCESSMASK, u32::from(am));
        }
        if (cmn & ATTR_CMN_FLAGS) != 0 {
            b.push_u32(0, ATTR_CMN_FLAGS, self.get_path_bsd_flags(full_path, false));
        }
        if (cmn & ATTR_CMN_GEN_COUNT) != 0 {
            b.push_u32(0, ATTR_CMN_GEN_COUNT, 1);
        }
        if (cmn & ATTR_CMN_DOCUMENT_ID) != 0 {
            b.push_u32(0, ATTR_CMN_DOCUMENT_ID, 0);
        }
        if (cmn & ATTR_CMN_USERACCESS) != 0 {
            b.push_u32(0, ATTR_CMN_USERACCESS, 7);
        }
        if (cmn & ATTR_CMN_EXTENDED_SECURITY) != 0 && pack_invalid {
            b.push_var_bytes(0, 0, &[]);
        }
        if (cmn & ATTR_CMN_UUID) != 0 && pack_invalid {
            b.push_fixed_bytes(0, 0, &[0u8; 16]);
        }
        if (cmn & ATTR_CMN_GRPUUID) != 0 && pack_invalid {
            b.push_fixed_bytes(0, 0, &[0u8; 16]);
        }
        if (cmn & ATTR_CMN_FILEID) != 0 {
            b.push_u64(0, ATTR_CMN_FILEID, st.ino);
        }
        if (cmn & ATTR_CMN_PARENTID) != 0 {
            b.push_u64(0, ATTR_CMN_PARENTID, parent_ino);
        }
        if (cmn & ATTR_CMN_FULLPATH) != 0 {
            let p = if (options & FSOPT_NOFIRMLINKPATH) != 0 {
                self.getpath_nofirmlink(full_path)
            } else {
                String::from(full_path)
            };
            b.push_cstring(0, ATTR_CMN_FULLPATH, &p);
        }
        if (cmn & ATTR_CMN_ADDEDTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_ADDEDTIME, mtime, mtime_ns);
        }
        if (cmn & ATTR_CMN_DATA_PROTECT_FLAGS) != 0 {
            b.push_u32(0, ATTR_CMN_DATA_PROTECT_FLAGS, 0);
        }

        // Directory attributes (`vtype == VDIR`)
        if vtype == VDIR_DARWIN && alp.dirattr != 0 {
            let da = alp.dirattr;
            let (entry_cnt, subdir_cnt) =
                if (da & (ATTR_DIR_LINKCOUNT | ATTR_DIR_ENTRYCOUNT)) != 0 {
                    self.fast_dir_entry_and_subdir_counts(full_path, is_bulk)
                } else {
                    (0, 0)
                };
            if (da & ATTR_DIR_LINKCOUNT) != 0 {
                b.push_u32(2, ATTR_DIR_LINKCOUNT, 2u32.saturating_add(subdir_cnt));
            }
            if (da & ATTR_DIR_ENTRYCOUNT) != 0 {
                b.push_u32(2, ATTR_DIR_ENTRYCOUNT, entry_cnt);
            }
            if (da & ATTR_DIR_MOUNTSTATUS) != 0 {
                let mstat = u32::from(full_path == mnt.mnton);
                b.push_u32(2, ATTR_DIR_MOUNTSTATUS, mstat);
            }
            if (da & ATTR_DIR_ALLOCSIZE) != 0 {
                b.push_i64(2, ATTR_DIR_ALLOCSIZE, 0);
            }
            if (da & ATTR_DIR_IOBLOCKSIZE) != 0 {
                b.push_u32(2, ATTR_DIR_IOBLOCKSIZE, mnt.bsize.max(4096));
            }
            if (da & ATTR_DIR_DATALENGTH) != 0 {
                b.push_i64(2, ATTR_DIR_DATALENGTH, 0);
            }
        }

        // File attributes (`vtype != VDIR`)
        if vtype != VDIR_DARWIN && alp.fileattr != 0 {
            let fa = alp.fileattr;
            let sz = st.size as i64;
            let alloc_sz = ((st.size + 4095) & !4095) as i64;
            if (fa & ATTR_FILE_LINKCOUNT) != 0 {
                let nlink = self.effective_nlink_for_path(full_path, st.mode) as u32;
                b.push_u32(3, ATTR_FILE_LINKCOUNT, nlink);
            }
            if (fa & ATTR_FILE_TOTALSIZE) != 0 {
                b.push_i64(3, ATTR_FILE_TOTALSIZE, sz);
            }
            if (fa & ATTR_FILE_ALLOCSIZE) != 0 {
                b.push_i64(3, ATTR_FILE_ALLOCSIZE, alloc_sz);
            }
            if (fa & ATTR_FILE_IOBLOCKSIZE) != 0 {
                b.push_u32(3, ATTR_FILE_IOBLOCKSIZE, mnt.bsize.max(4096));
            }
            if (fa & ATTR_FILE_CLUMPSIZE) != 0 {
                b.push_u32(3, ATTR_FILE_CLUMPSIZE, 0);
            }
            if (fa & ATTR_FILE_DEVTYPE) != 0 {
                let rdev = crate::macos_cli_top_ps::darwin_rdev_for_dev_path(full_path, st.ino, st.mode);
                b.push_u32(3, ATTR_FILE_DEVTYPE, rdev);
            }
            if (fa & ATTR_FILE_DATALENGTH) != 0 {
                b.push_i64(3, ATTR_FILE_DATALENGTH, sz);
            }
            if (fa & ATTR_FILE_DATAALLOCSIZE) != 0 {
                b.push_i64(3, ATTR_FILE_DATAALLOCSIZE, alloc_sz);
            }
            if (fa & ATTR_FILE_RSRCLENGTH) != 0 {
                b.push_i64(3, ATTR_FILE_RSRCLENGTH, 0);
            }
            if (fa & ATTR_FILE_RSRCALLOCSIZE) != 0 {
                b.push_i64(3, ATTR_FILE_RSRCALLOCSIZE, 0);
            }
        }

        // Extended common attributes (`FSOPT_ATTR_CMN_EXTENDED`)
        if (options & FSOPT_ATTR_CMN_EXTENDED) != 0 && alp.forkattr != 0 {
            let ext = alp.forkattr;
            if (ext & ATTR_CMNEXT_RELPATH) != 0 {
                b.push_cstring(4, ATTR_CMNEXT_RELPATH, base_name);
            }
            if (ext & ATTR_CMNEXT_PRIVATESIZE) != 0 {
                b.push_i64(4, ATTR_CMNEXT_PRIVATESIZE, st.size as i64);
            }
            if (ext & ATTR_CMNEXT_LINKID) != 0 {
                b.push_u64(4, ATTR_CMNEXT_LINKID, st.ino);
            }
            if (ext & ATTR_CMNEXT_NOFIRMLINKPATH) != 0 {
                let nfl = self.getpath_nofirmlink(full_path);
                b.push_cstring(4, ATTR_CMNEXT_NOFIRMLINKPATH, &nfl);
            }
            if (ext & ATTR_CMNEXT_REALDEVID) != 0 {
                b.push_u32(4, ATTR_CMNEXT_REALDEVID, mnt.fsid0 as u32);
            }
            if (ext & ATTR_CMNEXT_REALFSID) != 0 {
                let mut fsid = [0u8; 8];
                fsid[0..4].copy_from_slice(&mnt.fsid0.to_le_bytes());
                fsid[4..8].copy_from_slice(&mnt.fstype_id.to_le_bytes());
                b.push_fixed_bytes(4, ATTR_CMNEXT_REALFSID, &fsid);
            }
            if (ext & ATTR_CMNEXT_CLONEID) != 0 {
                b.push_u64(4, ATTR_CMNEXT_CLONEID, 0);
            }
            if (ext & ATTR_CMNEXT_EXT_FLAGS) != 0 {
                b.push_u64(4, ATTR_CMNEXT_EXT_FLAGS, 0);
            }
        }

        b.finalize(user_cap, options, is_bulk)
    }
}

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
        let raw_path = if objid == 2 && fsid0 == Some(0x0100_0010) && self.has_data_volume_firmlinks() {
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
        let _ = self.stat_path_ex(norm_path, follow)?;
        if al_va >= 0x1000 && buf_va >= 0x1000 && buf_sz >= 4 {
            let (alp_opt, raw_buf) = {
                let mut vm = proc.task.vm.lock();
                let al_b = vm.read_user_bytes(al_va, AttrListReq::SIZE).ok();
                let buf_b = vm.read_user_bytes(buf_va, buf_sz.min(512)).ok();
                (al_b.and_then(|b| AttrListReq::decode(&b).ok()), buf_b)
            };
            if let (Some(alp), Some(buf)) = (alp_opt, raw_buf) {
                let cmn = alp.commonattr;
                let mut off = 0usize;
                if (cmn & ATTR_CMN_SCRIPT) != 0 { off = off.saturating_add(4); }
                if (cmn & ATTR_CMN_CRTIME) != 0 { off = off.saturating_add(16); }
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
                if (cmn & ATTR_CMN_CHGTIME) != 0 { off = off.saturating_add(16); }
                if (cmn & ATTR_CMN_ACCTIME) != 0 { off = off.saturating_add(16); }
                if (cmn & ATTR_CMN_BKUPTIME) != 0 { off = off.saturating_add(16); }
                if (cmn & ATTR_CMN_FNDRINFO) != 0 { off = off.saturating_add(32); }
                if (cmn & ATTR_CMN_OWNERID) != 0 { off = off.saturating_add(4); }
                if (cmn & ATTR_CMN_GRPID) != 0 { off = off.saturating_add(4); }
                if (cmn & ATTR_CMN_ACCESSMASK) != 0 {
                    if off + 4 <= buf.len() {
                        let m = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as u16;
                        let _ = self.chmod_path(norm_path, m, follow);
                    }
                    off = off.saturating_add(4);
                }
                if (cmn & ATTR_CMN_FLAGS) != 0 && off + 4 <= buf.len() {
                    let fl = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
                    self.set_path_bsd_flags(norm_path, fl, follow)?;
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
        if max_bytes == 0
            || alp.volattr != 0
            || (alp.commonattr & ATTR_CMN_RETURNED_ATTRS) == 0
        {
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

#![forbid(unsafe_code)]

//! Darwin 25 VFS Per-Object `getattrlist` Packer (`pack_object_attrlist`) with Live
//! `ATTR_CMN_USERACCESS`, `ATTR_CMN_ADDEDTIME`, and `ATTR_CMN_DATA_PROTECT_FLAGS` (`Phase LXIV M317`).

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
        caller_cred: (u32, u32),
    ) -> Vec<u8> {
        let return_valid = (alp.commonattr & ATTR_CMN_RETURNED_ATTRS) != 0;
        let pack_invalid = (options & FSOPT_PACK_INVAL_ATTRS) != 0;
        let mut b = AttrRecordBuilder::new(return_valid);
        let cmn = alp.commonattr;
        let eff_mode = self.effective_vnode_mode(full_path, st.mode);
        let vtype = mode_to_darwin_vtype(u32::from(eff_mode));
        let vtag = fstype_to_vtag(mnt.fstype_id);
        let mtime = st.mtime_sec;
        let mtime_ns = st.mtime_nsec;
        let (cr_sec, cr_nsec) = self.birthtime_for_vnode(full_path, st);
        let (vnode_uid, vnode_gid) = self
            .get_path_owner(full_path, false)
            .or_else(|| {
                crate::syscall::darwin_var_folder_owner_uid(full_path).map(|u| (u, u))
            })
            .unwrap_or((0, 0));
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
            b.push_timespec64(0, ATTR_CMN_CRTIME, cr_sec, cr_nsec);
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
            b.push_u32(0, ATTR_CMN_OWNERID, vnode_uid);
        }
        if (cmn & ATTR_CMN_GRPID) != 0 {
            b.push_u32(0, ATTR_CMN_GRPID, vnode_gid);
        }
        if (cmn & ATTR_CMN_ACCESSMASK) != 0 {
            b.push_u32(0, ATTR_CMN_ACCESSMASK, u32::from(eff_mode));
        }
        if (cmn & ATTR_CMN_FLAGS) != 0 {
            b.push_u32(0, ATTR_CMN_FLAGS, self.get_path_bsd_flags(full_path, false));
        }
        let use_ext = (options & FSOPT_ATTR_CMN_EXTENDED) != 0;
        let named_xattr_blob = if !use_ext
            && (cmn & (ATTR_CMN_NAMEDATTRCOUNT | ATTR_CMN_NAMEDATTRLIST)) != 0
        {
            self.list_xattrs_nul_blob(full_path, 0).unwrap_or_default()
        } else {
            Vec::new()
        };
        if (cmn & ATTR_CMN_GEN_COUNT) != 0 {
            if use_ext {
                b.push_u32(0, ATTR_CMN_GEN_COUNT, 1);
            } else {
                let count = named_xattr_blob.iter().filter(|&&byte| byte == 0).count() as u32;
                b.push_u32(0, ATTR_CMN_NAMEDATTRCOUNT, count);
            }
        }
        if (cmn & ATTR_CMN_DOCUMENT_ID) != 0 {
            if use_ext {
                b.push_u32(0, ATTR_CMN_DOCUMENT_ID, 0);
            } else {
                b.push_var_bytes(0, ATTR_CMN_NAMEDATTRLIST, &named_xattr_blob);
            }
        }
        if (cmn & ATTR_CMN_USERACCESS) != 0 {
            let ua = compute_vnode_useraccess(
                eff_mode,
                vnode_uid,
                vnode_gid,
                caller_cred.0,
                caller_cred.1,
            );
            b.push_u32(0, ATTR_CMN_USERACCESS, ua);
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
            b.push_timespec64(0, ATTR_CMN_ADDEDTIME, cr_sec, cr_nsec);
        }
        if (cmn & ATTR_CMN_DATA_PROTECT_FLAGS) != 0 {
            let canon_dp = self.fold_firmlink_path(full_path);
            let dp = self.dataprotect_attrtag.get_protection_class_for_canon(&canon_dp) as u32;
            b.push_u32(0, ATTR_CMN_DATA_PROTECT_FLAGS, dp);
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
                // Per XNU `bsd/vfs/vfs_attrlist.c` (`(vp->v_flag & VROOT) || vnode_mountedhere(vp)`):
                // report `DIR_MNTSTATUS_MNTPOINT` (`1`) even during `getattrlistbulk` (`NOCROSSMOUNT`)
                // on mounted-on parent directories such as `/dev` in `/` or mounted volumes in `/Volumes`.
                let mstat =
                    u32::from(full_path == mnt.mnton || self.is_active_mountpoint(full_path));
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
            let need_rsrc = (fa
                & (ATTR_FILE_FORKCOUNT
                    | ATTR_FILE_RSRCLENGTH
                    | ATTR_FILE_RSRCALLOCSIZE
                    | ATTR_FILE_RSRCEXTENTS))
                != 0;
            let rsrc_len = if need_rsrc {
                self.get_xattr(full_path, "com.apple.ResourceFork", 0)
                    .map(|v| v.len() as u64)
                    .unwrap_or(0)
            } else {
                0
            };
            let rsrc_alloc_sz = ((rsrc_len + 4095) & !4095) as i64;
            if (fa & ATTR_FILE_LINKCOUNT) != 0 {
                let nlink = self.effective_nlink_for_path(full_path, eff_mode) as u32;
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
                let rdev =
                    crate::macos_cli_top_ps::darwin_rdev_for_dev_path(full_path, st.ino, eff_mode);
                b.push_u32(3, ATTR_FILE_DEVTYPE, rdev);
            }
            if (fa & ATTR_FILE_FORKCOUNT) != 0 {
                let fork_count = if rsrc_len > 0 { 2u32 } else { 1u32 };
                b.push_u32(3, ATTR_FILE_FORKCOUNT, fork_count);
            }
            if (fa & ATTR_FILE_DATALENGTH) != 0 {
                b.push_i64(3, ATTR_FILE_DATALENGTH, sz);
            }
            if (fa & ATTR_FILE_DATAALLOCSIZE) != 0 {
                b.push_i64(3, ATTR_FILE_DATAALLOCSIZE, alloc_sz);
            }
            if (fa & ATTR_FILE_DATAEXTENTS) != 0 {
                let mut ext = [0u8; EXTENTRECORD_SIZE];
                if st.size > 0 {
                    let start_blk = (st.ino as u32) | 1;
                    let blk_cnt = ((st.size + 4095) / 4096) as u32;
                    ext[0..4].copy_from_slice(&start_blk.to_le_bytes());
                    ext[4..8].copy_from_slice(&blk_cnt.to_le_bytes());
                }
                b.push_fixed_bytes(3, ATTR_FILE_DATAEXTENTS, &ext);
            }
            if (fa & ATTR_FILE_RSRCLENGTH) != 0 {
                b.push_i64(3, ATTR_FILE_RSRCLENGTH, rsrc_len as i64);
            }
            if (fa & ATTR_FILE_RSRCALLOCSIZE) != 0 {
                b.push_i64(3, ATTR_FILE_RSRCALLOCSIZE, rsrc_alloc_sz);
            }
            if (fa & ATTR_FILE_RSRCEXTENTS) != 0 {
                let mut ext = [0u8; EXTENTRECORD_SIZE];
                if rsrc_len > 0 {
                    let start_blk = ((st.ino as u32).wrapping_add(1024)) | 1;
                    let blk_cnt = ((rsrc_len + 4095) / 4096) as u32;
                    ext[0..4].copy_from_slice(&start_blk.to_le_bytes());
                    ext[4..8].copy_from_slice(&blk_cnt.to_le_bytes());
                }
                b.push_fixed_bytes(3, ATTR_FILE_RSRCEXTENTS, &ext);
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

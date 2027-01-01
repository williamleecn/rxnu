#![forbid(unsafe_code)]

//! Extracted Darwin `getvolattrlist` (`pack_volume_attrlist`) Wire Packer (`Phase LXIII` & `Phase LXIV M317`).

use super::*;

impl RamFs {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn pack_volume_attrlist(
        &self,
        resolved_path: &str,
        mnt: &VfsMountStatEntry,
        root_st: &VfsStatInfo,
        alp: &AttrListReq,
        user_cap: usize,
        options: u64,
        caller_cred: (u32, u32),
    ) -> Vec<u8> {
        let return_valid = (alp.commonattr & ATTR_CMN_RETURNED_ATTRS) != 0;
        let pack_invalid = (options & FSOPT_PACK_INVAL_ATTRS) != 0;
        let mut b = AttrRecordBuilder::new(return_valid);
        let cmn = alp.commonattr;
        let vol = alp.volattr;
        let vol_name = volume_display_name(mnt);
        let vtag = fstype_to_vtag(mnt.fstype_id);
        let mtime = root_st.mtime_sec;
        let mtime_ns = root_st.mtime_nsec;
        let (cr_sec, cr_nsec) = self.birthtime_for_vnode(&mnt.mnton, root_st);
        let eff_mode = self.effective_vnode_mode(resolved_path, root_st.mode);
        let (vnode_uid, vnode_gid) = self
            .get_path_owner(resolved_path, false)
            .unwrap_or((mnt.owner, 0));

        if (cmn & ATTR_CMN_NAME) != 0 {
            b.push_cstring(0, ATTR_CMN_NAME, vol_name);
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
        if (cmn & ATTR_CMN_OBJTYPE) != 0 && (!return_valid || pack_invalid) {
            b.push_u32(0, 0, 0);
        }
        if (cmn & ATTR_CMN_OBJTAG) != 0 {
            b.push_u32(0, ATTR_CMN_OBJTAG, vtag);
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
        if (cmn & ATTR_CMN_CHGTIME) != 0 && (!return_valid || pack_invalid) {
            b.push_timespec64(0, 0, mtime, mtime_ns);
        }
        if (cmn & ATTR_CMN_ACCTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_ACCTIME, mtime, mtime_ns);
        }
        if (cmn & ATTR_CMN_BKUPTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_BKUPTIME, 0, 0);
        }
        if (cmn & ATTR_CMN_FNDRINFO) != 0 {
            b.push_fixed_bytes(0, ATTR_CMN_FNDRINFO, &[0u8; 32]);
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
            b.push_u32(0, ATTR_CMN_FLAGS, 0);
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
        if (cmn & ATTR_CMN_ADDEDTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_ADDEDTIME, cr_sec, cr_nsec);
        }
        if (cmn & ATTR_CMN_DATA_PROTECT_FLAGS) != 0 {
            let canon_dp = self.fold_firmlink_path(resolved_path);
            let dp = self.dataprotect_attrtag.get_protection_class_for_canon(&canon_dp) as u32;
            b.push_u32(0, ATTR_CMN_DATA_PROTECT_FLAGS, dp);
        }

        let bsz = (mnt.bsize as u64).max(512);
        let bfree_clamped = mnt.bfree.min(mnt.blocks);
        let bavail_clamped = mnt.bavail.min(bfree_clamped);
        let total_bytes = mnt.blocks.saturating_mul(bsz);
        let free_bytes = bfree_clamped.saturating_mul(bsz);
        let avail_bytes = bavail_clamped.saturating_mul(bsz);
        let used_bytes = mnt.blocks.saturating_sub(bfree_clamped).saturating_mul(bsz);

        if (vol & ATTR_VOL_FSTYPE) != 0 {
            b.push_u32(1, ATTR_VOL_FSTYPE, mnt.fstype_id);
        }
        if (vol & ATTR_VOL_SIGNATURE) != 0 {
            let sig: u32 = if mnt.fstype_id == 0x11 { 0x482B } else { 0x4150 };
            b.push_u32(1, ATTR_VOL_SIGNATURE, sig);
        }
        if (vol & ATTR_VOL_SIZE) != 0 {
            b.push_u64(1, ATTR_VOL_SIZE, total_bytes);
        }
        if (vol & ATTR_VOL_SPACEFREE) != 0 {
            b.push_u64(1, ATTR_VOL_SPACEFREE, free_bytes);
        }
        if (vol & ATTR_VOL_SPACEAVAIL) != 0 {
            b.push_u64(1, ATTR_VOL_SPACEAVAIL, avail_bytes);
        }
        if (vol & ATTR_VOL_SPACEUSED) != 0 {
            b.push_u64(1, ATTR_VOL_SPACEUSED, used_bytes);
        }
        if (vol & ATTR_VOL_MINALLOCATION) != 0 {
            b.push_u64(1, ATTR_VOL_MINALLOCATION, bsz);
        }
        if (vol & ATTR_VOL_ALLOCATIONCLUMP) != 0 {
            b.push_u64(1, ATTR_VOL_ALLOCATIONCLUMP, bsz);
        }
        if (vol & ATTR_VOL_IOBLOCKSIZE) != 0 {
            let iob = if mnt.iosize > 0 { mnt.iosize } else { 65_536 };
            b.push_u32(1, ATTR_VOL_IOBLOCKSIZE, iob);
        }
        if (vol & ATTR_VOL_OBJCOUNT) != 0 {
            b.push_u32(1, ATTR_VOL_OBJCOUNT, mnt.files as u32);
        }
        if (vol & ATTR_VOL_FILECOUNT) != 0 {
            b.push_u32(1, ATTR_VOL_FILECOUNT, mnt.files.saturating_sub(mnt.ffree) as u32);
        }
        if (vol & ATTR_VOL_DIRCOUNT) != 0 {
            let dirs = self
                .mounted_hfsplus_root()
                .map(|h| h.folder_count())
                .or_else(|| self.mounted_apfs_root().map(|a| a.num_directories as u32))
                .unwrap_or(256);
            b.push_u32(1, ATTR_VOL_DIRCOUNT, dirs);
        }
        if (vol & ATTR_VOL_MAXOBJCOUNT) != 0 {
            b.push_u32(1, ATTR_VOL_MAXOBJCOUNT, u32::MAX);
        }
        if (vol & ATTR_VOL_MOUNTPOINT) != 0 {
            b.push_cstring(1, ATTR_VOL_MOUNTPOINT, &mnt.mnton);
        }
        if (vol & ATTR_VOL_NAME) != 0 {
            b.push_cstring(1, ATTR_VOL_NAME, vol_name);
        }
        if (vol & ATTR_VOL_MOUNTFLAGS) != 0 {
            b.push_u32(1, ATTR_VOL_MOUNTFLAGS, mnt.flags);
        }
        if (vol & ATTR_VOL_MOUNTEDDEVICE) != 0 {
            b.push_cstring(1, ATTR_VOL_MOUNTEDDEVICE, &mnt.mntfrom);
        }
        if (vol & ATTR_VOL_ENCODINGSUSED) != 0 {
            b.push_u64(1, ATTR_VOL_ENCODINGSUSED, u64::MAX);
        }
        if (vol & ATTR_VOL_CAPABILITIES) != 0 {
            let fmt_caps = VOL_CAP_FMT_PERSISTENTOBJECTIDS
                | VOL_CAP_FMT_SYMBOLICLINKS
                | VOL_CAP_FMT_HARDLINKS
                | VOL_CAP_FMT_JOURNAL
                | VOL_CAP_FMT_JOURNAL_ACTIVE
                | VOL_CAP_FMT_NO_ROOT_TIMES
                | VOL_CAP_FMT_SPARSE_FILES
                | VOL_CAP_FMT_ZERO_RUNS
                | VOL_CAP_FMT_CASE_PRESERVING
                | VOL_CAP_FMT_FAST_STATFS
                | VOL_CAP_FMT_2TB_FILESIZE
                | VOL_CAP_FMT_HIDDEN_FILES
                | VOL_CAP_FMT_PATH_FROM_ID
                | VOL_CAP_FMT_DECMPFS_COMPRESSION
                | VOL_CAP_FMT_64BIT_OBJECT_IDS;
            let int_caps = VOL_CAP_INT_ATTRLIST
                | VOL_CAP_INT_READDIRATTR
                | VOL_CAP_INT_FLOCK
                | VOL_CAP_INT_USERACCESS
                | VOL_CAP_INT_EXTENDED_ATTR
                | VOL_CAP_INT_RENAME_SWAP
                | VOL_CAP_INT_RENAME_EXCL;
            let mut caps = [0u8; 32];
            caps[0..4].copy_from_slice(&fmt_caps.to_le_bytes());
            caps[4..8].copy_from_slice(&int_caps.to_le_bytes());
            caps[16..20].copy_from_slice(&0x07FF_FFFFu32.to_le_bytes());
            caps[20..24].copy_from_slice(&0x01FF_FFFFu32.to_le_bytes());
            b.push_fixed_bytes(1, ATTR_VOL_CAPABILITIES, &caps);
        }
        if (vol & ATTR_VOL_UUID) != 0 {
            let vol_uuid = mnt
                .vol_uuid
                .unwrap_or_else(|| deterministic_vol_uuid(mnt.fsid0));
            b.push_fixed_bytes(1, ATTR_VOL_UUID, &vol_uuid);
        }
        if (vol & ATTR_VOL_MOUNTEXTFLAGS) != 0 {
            b.push_u32(1, ATTR_VOL_MOUNTEXTFLAGS, 0);
        }
        if (vol & ATTR_VOL_QUOTA_SIZE) != 0 {
            b.push_i64(1, ATTR_VOL_QUOTA_SIZE, 0);
        }
        if (vol & ATTR_VOL_RESERVED_SIZE) != 0 {
            b.push_i64(1, ATTR_VOL_RESERVED_SIZE, 0);
        }
        if (vol & ATTR_VOL_ATTRIBUTES) != 0 {
            let mut va = [0u8; 40];
            let valid_cmn =
                0xFDFF_FFFFu32 & !(ATTR_CMN_EXTENDED_SECURITY | ATTR_CMN_UUID | ATTR_CMN_GRPUUID);
            let valid_vol = 0xF0FF_FFFFu32;
            let valid_dir = 0x0000_003Fu32;
            let valid_file = 0x0000_363Fu32
                | ATTR_FILE_FORKCOUNT
                | ATTR_FILE_DATAEXTENTS
                | ATTR_FILE_RSRCEXTENTS;
            for base in [0usize, 20usize] {
                va[base..base + 4].copy_from_slice(&valid_cmn.to_le_bytes());
                va[base + 4..base + 8].copy_from_slice(&valid_vol.to_le_bytes());
                va[base + 8..base + 12].copy_from_slice(&valid_dir.to_le_bytes());
                va[base + 12..base + 16].copy_from_slice(&valid_file.to_le_bytes());
            }
            b.push_fixed_bytes(1, ATTR_VOL_ATTRIBUTES, &va);
        }
        if (vol & ATTR_VOL_FSTYPENAME) != 0 {
            let fsname = core::str::from_utf8(mnt.fstype_name).unwrap_or("apfs");
            b.push_cstring(1, ATTR_VOL_FSTYPENAME, fsname);
        }
        if (vol & ATTR_VOL_FSSUBTYPE) != 0 {
            b.push_u32(1, ATTR_VOL_FSSUBTYPE, mnt.fssubtype);
        }
        if (vol & ATTR_VOL_OWNER) != 0 {
            b.push_u32(1, ATTR_VOL_OWNER, mnt.owner);
        }
        if (vol & ATTR_VOL_INFO) != 0 {
            b.actual[1] |= ATTR_VOL_INFO;
        }
        b.finalize(user_cap, options, false)
    }
}

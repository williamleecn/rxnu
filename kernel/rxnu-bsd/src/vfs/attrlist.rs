//! Stage M41 (`v7.1.0`) — 100% `#![forbid(unsafe_code)]` Darwin VFS `getattrlist` (`#220`),
//! `fgetattrlist` (`#228`), `getattrlistat` (`#476`), and `getattrlistbulk` (`#461`) Wire Packer
//! (`xnu/bsd/vfs/vfs_attrlist.c`).

use super::attrlist_consts::*;
use super::xattr_firmlink::VfsMountStatEntry;
use super::*;

/// 24-byte Darwin `struct attrlist` request (`xnu/bsd/sys/attr.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttrListReq {
    pub bitmapcount: u16,
    pub reserved: u16,
    pub commonattr: u32,
    pub volattr: u32,
    pub dirattr: u32,
    pub fileattr: u32,
    pub forkattr: u32,
}

impl AttrListReq {
    pub const SIZE: usize = 24;

    pub fn decode(b: &[u8]) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Efault);
        }
        let bitmapcount = u16::from_le_bytes([b[0], b[1]]);
        if bitmapcount != ATTR_BIT_MAP_COUNT {
            return Err(Errno::Einval);
        }
        Ok(Self {
            bitmapcount,
            reserved: u16::from_le_bytes([b[2], b[3]]),
            commonattr: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            volattr: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            dirattr: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            fileattr: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
            forkattr: u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
        })
    }
}

struct AttrRecordBuilder {
    return_valid: bool,
    actual: [u32; 5],
    fixed: Vec<u8>,
    /// `(slot_offset_in_fixed, payload_bytes, logical_attr_len)`
    vars: Vec<(usize, Vec<u8>, u32)>,
}

impl AttrRecordBuilder {
    fn new(return_valid: bool) -> Self {
        let mut fixed = Vec::with_capacity(128);
        fixed.extend_from_slice(&0u32.to_le_bytes()); // placeholder `u32 length`
        if return_valid {
            fixed.resize(24, 0); // placeholder `attribute_set_t` (`20` bytes)
        }
        Self {
            return_valid,
            actual: [0u32; 5],
            fixed,
            vars: Vec::new(),
        }
    }

    #[inline]
    fn push_u32(&mut self, group: usize, bit: u32, val: u32) {
        self.fixed.extend_from_slice(&val.to_le_bytes());
        self.actual[group] |= bit;
    }

    #[inline]
    fn push_i32(&mut self, group: usize, bit: u32, val: i32) {
        self.fixed.extend_from_slice(&val.to_le_bytes());
        self.actual[group] |= bit;
    }

    #[inline]
    fn push_u64(&mut self, group: usize, bit: u32, val: u64) {
        self.fixed.extend_from_slice(&val.to_le_bytes());
        self.actual[group] |= bit;
    }

    #[inline]
    fn push_i64(&mut self, group: usize, bit: u32, val: i64) {
        self.fixed.extend_from_slice(&val.to_le_bytes());
        self.actual[group] |= bit;
    }

    #[inline]
    fn push_timespec64(&mut self, group: usize, bit: u32, sec: i64) {
        self.fixed.extend_from_slice(&sec.to_le_bytes());
        self.fixed.extend_from_slice(&0i64.to_le_bytes());
        self.actual[group] |= bit;
    }

    #[inline]
    fn push_fixed_bytes(&mut self, group: usize, bit: u32, raw: &[u8]) {
        self.fixed.extend_from_slice(raw);
        while (self.fixed.len() & 3) != 0 {
            self.fixed.push(0);
        }
        self.actual[group] |= bit;
    }

    fn push_cstring(&mut self, group: usize, bit: u32, s: &str) {
        let slot_off = self.fixed.len();
        self.fixed.extend_from_slice(&[0u8; 8]); // `attrreference_t` placeholder
        let mut payload = Vec::with_capacity(s.len() + 4);
        payload.extend_from_slice(s.as_bytes());
        payload.push(0);
        let logical_len = payload.len() as u32;
        while (payload.len() & 3) != 0 {
            payload.push(0);
        }
        self.vars.push((slot_off, payload, logical_len));
        self.actual[group] |= bit;
    }

    fn push_var_bytes(&mut self, group: usize, bit: u32, data: &[u8]) {
        let slot_off = self.fixed.len();
        self.fixed.extend_from_slice(&[0u8; 8]);
        let mut payload = data.to_vec();
        let logical_len = payload.len() as u32;
        while (payload.len() & 3) != 0 {
            payload.push(0);
        }
        self.vars.push((slot_off, payload, logical_len));
        self.actual[group] |= bit;
    }

    fn finalize(mut self, user_cap: usize, options: u64, is_bulk: bool) -> Vec<u8> {
        let fixed_len = self.fixed.len();
        let var_total: usize = self.vars.iter().map(|(_, p, _)| p.len()).sum();
        let mut out = Vec::with_capacity(fixed_len + var_total + 8);
        out.extend_from_slice(&self.fixed);

        for (slot_off, payload, logical_len) in self.vars {
            let var_off = out.len();
            let rel_off = (var_off as i64 - slot_off as i64) as i32;
            out[slot_off..slot_off + 4].copy_from_slice(&rel_off.to_le_bytes());
            out[slot_off + 4..slot_off + 8].copy_from_slice(&logical_len.to_le_bytes());
            out.extend_from_slice(&payload);
        }

        if is_bulk {
            let aligned = (out.len() + 7) & !7usize;
            if aligned <= user_cap {
                out.resize(aligned, 0);
            }
        }

        let needed = out.len();
        let hdr_len = if is_bulk || (options & FSOPT_REPORT_FULLSIZE) != 0 {
            needed as u32
        } else {
            needed.min(user_cap) as u32
        };
        out[0..4].copy_from_slice(&hdr_len.to_le_bytes());

        if self.return_valid && out.len() >= 24 {
            self.actual[0] |= ATTR_CMN_RETURNED_ATTRS;
            for (i, &w) in self.actual.iter().enumerate() {
                let s = 4 + i * 4;
                out[s..s + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
        out
    }
}

fn mode_to_darwin_vtype(mode: u32) -> u32 {
    match mode & 0o170000 {
        0o040000 => VDIR_DARWIN,
        0o120000 => VLNK_DARWIN,
        0o020000 => VCHR_DARWIN,
        0o060000 => VBLK_DARWIN,
        0o010000 => VFIFO_DARWIN,
        0o140000 => VSOCK_DARWIN,
        _ => VREG_DARWIN,
    }
}

fn fstype_to_vtag(fstype_id: u32) -> u32 {
    match fstype_id {
        0x11 => VT_HFS_DARWIN,
        0x13 => VT_DEVFS_DARWIN,
        0x10 => VT_MSDOSFS_DARWIN,
        _ => VT_APFS_DARWIN,
    }
}

fn volume_display_name(mnt: &VfsMountStatEntry) -> &'static str {
    if mnt.mnton == "/" {
        if mnt.fstype_id == 0x11 {
            "macOS Base System"
        } else {
            "Macintosh HD"
        }
    } else if mnt.mnton == "/System/Volumes/Data" {
        "Macintosh HD - Data"
    } else if mnt.mnton == "/dev" {
        "devfs"
    } else {
        "RXNU Volume"
    }
}

fn deterministic_vol_uuid(fsid0: i32) -> [u8; 16] {
    let f = fsid0.to_be_bytes();
    [
        0x52, 0x58, 0x4E, 0x55, 0x15, 0x02, 0x47, 0x10, 0x80, 0x00, 0x00, 0x11, f[0], f[1], f[2],
        f[3],
    ]
}

impl RamFs {
    /// Evaluates Darwin `getattrlist` / `fgetattrlist` / `getattrlistat` on `norm_path`.
    pub fn pack_getattrlist_for_path(
        &self,
        norm_path: &str,
        alp: &AttrListReq,
        user_cap: usize,
        options: u64,
    ) -> BsdResult<Vec<u8>> {
        if user_cap == 0 {
            return Err(Errno::Einval);
        }
        if user_cap < 4 {
            return Err(Errno::Erange);
        }
        let use_ext = (options & FSOPT_ATTR_CMN_EXTENDED) != 0;
        let return_valid = (alp.commonattr & ATTR_CMN_RETURNED_ATTRS) != 0;
        let pack_invalid = (options & FSOPT_PACK_INVAL_ATTRS) != 0;
        if pack_invalid && (!return_valid || (alp.forkattr != 0 && !use_ext)) {
            return Err(Errno::Einval);
        }
        if !return_valid && (alp.commonattr & ATTR_CMN_ERROR) != 0 {
            return Err(Errno::Einval);
        }
        let follow = (options & (FSOPT_NOFOLLOW | FSOPT_NOFOLLOW_ANY)) == 0;
        let resolved_path = self.resolve_path_with_symlinks(norm_path, follow)?;
        if (options & FSOPT_NOFOLLOW_ANY) != 0 && resolved_path != norm_path {
            return Err(Errno::Eloop);
        }
        let st = self.stat_path_ex(&resolved_path, follow)?;
        let mnt = self.statfs_for_path(&resolved_path);
        if alp.volattr != 0 {
            if alp.fileattr != 0 || alp.dirattr != 0 || (alp.forkattr != 0 && !use_ext) {
                return Err(Errno::Einval);
            }
            return Ok(self.pack_volume_attrlist(&mnt, &st, alp, user_cap, options));
        }
        const UNSUPPORTED_OBJ_CMN: u32 =
            ATTR_CMN_EXTENDED_SECURITY | ATTR_CMN_UUID | ATTR_CMN_GRPUUID;
        if !return_valid && (alp.commonattr & UNSUPPORTED_OBJ_CMN) != 0 {
            return Err(Errno::Einval);
        }
        Ok(self.pack_object_attrlist(
            &resolved_path,
            None,
            &mnt,
            &st,
            alp,
            user_cap,
            options,
            false,
        ))
    }

    fn pack_volume_attrlist(
        &self,
        mnt: &VfsMountStatEntry,
        root_st: &VfsStatInfo,
        alp: &AttrListReq,
        user_cap: usize,
        options: u64,
    ) -> Vec<u8> {
        let return_valid = (alp.commonattr & ATTR_CMN_RETURNED_ATTRS) != 0;
        let pack_invalid = (options & FSOPT_PACK_INVAL_ATTRS) != 0;
        let mut b = AttrRecordBuilder::new(return_valid);
        let cmn = alp.commonattr;
        let vol = alp.volattr;
        let vol_name = volume_display_name(mnt);
        let vtag = fstype_to_vtag(mnt.fstype_id);
        let mtime = root_st.mtime_sec as i64;

        // Exact XNU `getvolattrlist` common attribute order (`xnu/bsd/vfs/vfs_attrlist.c`):
        // `ATTR_CMN_ERROR` is omitted when `error == 0`.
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
            b.push_u32(0, ATTR_CMN_SCRIPT, 0x7E); // kTextEncodingMacUnicode
        }
        if (cmn & ATTR_CMN_CRTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_CRTIME, mtime);
        }
        if (cmn & ATTR_CMN_MODTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_MODTIME, mtime);
        }
        if (cmn & ATTR_CMN_CHGTIME) != 0 && (!return_valid || pack_invalid) {
            b.push_timespec64(0, 0, mtime);
        }
        if (cmn & ATTR_CMN_ACCTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_ACCTIME, mtime);
        }
        if (cmn & ATTR_CMN_BKUPTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_BKUPTIME, 0);
        }
        if (cmn & ATTR_CMN_FNDRINFO) != 0 {
            b.push_fixed_bytes(0, ATTR_CMN_FNDRINFO, &[0u8; 32]);
        }
        if (cmn & ATTR_CMN_OWNERID) != 0 {
            b.push_u32(0, ATTR_CMN_OWNERID, 0);
        }
        if (cmn & ATTR_CMN_GRPID) != 0 {
            b.push_u32(0, ATTR_CMN_GRPID, 0);
        }
        if (cmn & ATTR_CMN_ACCESSMASK) != 0 {
            b.push_u32(0, ATTR_CMN_ACCESSMASK, u32::from(root_st.mode));
        }
        if (cmn & ATTR_CMN_FLAGS) != 0 {
            b.push_u32(0, ATTR_CMN_FLAGS, 0);
        }
        if (cmn & ATTR_CMN_USERACCESS) != 0 {
            b.push_u32(0, ATTR_CMN_USERACCESS, 7);
        }

        // Exact XNU `getvolattrlist` volume attribute order (`ATTR_VOL_SPACEUSED` follows `SPACEAVAIL`!)
        let bsz = (mnt.bsize as i64).max(512);
        let total_bytes = (mnt.blocks as i64).saturating_mul(bsz);
        let free_bytes = (mnt.bfree as i64).saturating_mul(bsz);
        let used_bytes = total_bytes.saturating_sub(free_bytes);

        if (vol & ATTR_VOL_FSTYPE) != 0 {
            b.push_u32(1, ATTR_VOL_FSTYPE, mnt.fstype_id);
        }
        if (vol & ATTR_VOL_SIGNATURE) != 0 {
            let sig: u32 = if mnt.fstype_id == 0x11 { 0x482B } else { 0x4150 };
            b.push_u32(1, ATTR_VOL_SIGNATURE, sig);
        }
        if (vol & ATTR_VOL_SIZE) != 0 {
            b.push_i64(1, ATTR_VOL_SIZE, total_bytes);
        }
        if (vol & ATTR_VOL_SPACEFREE) != 0 {
            b.push_i64(1, ATTR_VOL_SPACEFREE, free_bytes);
        }
        if (vol & ATTR_VOL_SPACEAVAIL) != 0 {
            b.push_i64(1, ATTR_VOL_SPACEAVAIL, free_bytes);
        }
        if (vol & ATTR_VOL_SPACEUSED) != 0 {
            b.push_i64(1, ATTR_VOL_SPACEUSED, used_bytes);
        }
        if (vol & ATTR_VOL_MINALLOCATION) != 0 {
            b.push_i64(1, ATTR_VOL_MINALLOCATION, bsz);
        }
        if (vol & ATTR_VOL_ALLOCATIONCLUMP) != 0 {
            b.push_i64(1, ATTR_VOL_ALLOCATIONCLUMP, bsz);
        }
        if (vol & ATTR_VOL_IOBLOCKSIZE) != 0 {
            b.push_u32(1, ATTR_VOL_IOBLOCKSIZE, 65_536);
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
            b.push_fixed_bytes(1, ATTR_VOL_UUID, &deterministic_vol_uuid(mnt.fsid0));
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
            let valid_file = 0x0000_363Fu32;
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
            b.push_u32(1, ATTR_VOL_OWNER, 0);
        }
        if (vol & ATTR_VOL_INFO) != 0 {
            b.actual[1] |= ATTR_VOL_INFO;
        }
        b.finalize(user_cap, options, false)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn pack_object_attrlist(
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
        let mtime = st.mtime_sec as i64;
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
            b.push_timespec64(0, ATTR_CMN_CRTIME, mtime);
        }
        if (cmn & ATTR_CMN_MODTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_MODTIME, mtime);
        }
        if (cmn & ATTR_CMN_CHGTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_CHGTIME, mtime);
        }
        if (cmn & ATTR_CMN_ACCTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_ACCTIME, mtime);
        }
        if (cmn & ATTR_CMN_BKUPTIME) != 0 {
            b.push_timespec64(0, ATTR_CMN_BKUPTIME, 0);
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
            b.push_timespec64(0, ATTR_CMN_ADDEDTIME, mtime);
        }
        if (cmn & ATTR_CMN_DATA_PROTECT_FLAGS) != 0 {
            b.push_u32(0, ATTR_CMN_DATA_PROTECT_FLAGS, 0);
        }

        // Directory attributes (`vtype == VDIR`)
        if vtype == VDIR_DARWIN && alp.dirattr != 0 {
            let da = alp.dirattr;
            let child_cnt = if is_bulk {
                0u32
            } else {
                self.list_dir_entries_typed(full_path)
                    .map(|v| v.len() as u32)
                    .unwrap_or(0)
            };
            if (da & ATTR_DIR_LINKCOUNT) != 0 {
                b.push_u32(2, ATTR_DIR_LINKCOUNT, child_cnt + 2);
            }
            if (da & ATTR_DIR_ENTRYCOUNT) != 0 {
                b.push_u32(2, ATTR_DIR_ENTRYCOUNT, child_cnt);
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
                b.push_u32(3, ATTR_FILE_LINKCOUNT, 1);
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
            String::from(super::xattr_firmlink::DATA_VOLUME_MOUNT_POINT)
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
                    if off + 8 <= buf.len() {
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
            super::fsevents_consts::NOTE_ATTRIB,
            0,
            Some(super::fsevents_consts::FSE_STAT_CHANGED),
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

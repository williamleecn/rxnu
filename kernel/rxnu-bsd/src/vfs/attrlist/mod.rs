#![forbid(unsafe_code)]

//! Stage M41 (`v7.1.0`), Phase LVIII (`M287c`), & Phase LXIV (`M317`) — 100% `#![forbid(unsafe_code)]`
//! Darwin 25 VFS `getattrlist` (`#220`), `fgetattrlist` (`#228`), `getattrlistat` (`#476`),
//! `setattrlist` (`#221`/`#229`/`#524`), and `getattrlistbulk` (`#461`) Wire Packer
//! (`xnu/bsd/vfs/vfs_attrlist.c`, macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`).

use super::attrlist_consts::*;
use super::xattr_firmlink::VfsMountStatEntry;
use super::*;

#[path = "attrlist_p63.rs"]
mod attrlist_p63;
mod object_bulk;
mod object_bulk_p64;

static VNODE_BIRTHTIME_MAP: IrqSpinLock<BTreeMap<(usize, String), (i64, i64)>> =
    IrqSpinLock::new(BTreeMap::new());

#[inline]
fn attrlist_vfs_key(vfs: &RamFs) -> usize {
    core::ptr::from_ref(vfs) as usize
}

/// Computes effective Darwin `ATTR_CMN_USERACCESS` (`R_OK(4) | W_OK(2) | X_OK(1)`) flags
/// from the vnode's effective POSIX mode, `(vnode_uid, vnode_gid)`, and caller `(euid, egid)`.
#[inline]
pub(super) fn compute_vnode_useraccess(
    mode: u16,
    vnode_uid: u32,
    vnode_gid: u32,
    caller_euid: u32,
    caller_egid: u32,
) -> u32 {
    if caller_euid == 0 {
        let is_dir = (mode & 0o170000) == 0o040000;
        let has_exec = is_dir || (mode & 0o0111) != 0;
        return 0x4 | 0x2 | u32::from(has_exec);
    }
    let triad = if caller_euid == vnode_uid {
        (mode >> 6) & 0o7
    } else if caller_egid == vnode_gid {
        (mode >> 3) & 0o7
    } else {
        mode & 0o7
    };
    u32::from(triad)
}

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

pub(super) struct AttrRecordBuilder {
    return_valid: bool,
    pub(super) actual: [u32; 5],
    fixed: Vec<u8>,
    /// `(slot_offset_in_fixed, payload_bytes, logical_attr_len)`
    vars: Vec<(usize, Vec<u8>, u32)>,
}

impl AttrRecordBuilder {
    pub(super) fn new(return_valid: bool) -> Self {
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
    pub(super) fn push_u32(&mut self, group: usize, bit: u32, val: u32) {
        self.fixed.extend_from_slice(&val.to_le_bytes());
        self.actual[group] |= bit;
    }

    #[inline]
    pub(super) fn push_i32(&mut self, group: usize, bit: u32, val: i32) {
        self.fixed.extend_from_slice(&val.to_le_bytes());
        self.actual[group] |= bit;
    }

    #[inline]
    pub(super) fn push_u64(&mut self, group: usize, bit: u32, val: u64) {
        self.fixed.extend_from_slice(&val.to_le_bytes());
        self.actual[group] |= bit;
    }

    #[inline]
    pub(super) fn push_i64(&mut self, group: usize, bit: u32, val: i64) {
        self.fixed.extend_from_slice(&val.to_le_bytes());
        self.actual[group] |= bit;
    }

    #[inline]
    pub(super) fn push_timespec64(&mut self, group: usize, bit: u32, sec: i64, nsec: i64) {
        self.fixed.extend_from_slice(&sec.to_le_bytes());
        self.fixed
            .extend_from_slice(&nsec.clamp(0, 999_999_999).to_le_bytes());
        self.actual[group] |= bit;
    }

    #[inline]
    pub(super) fn push_fixed_bytes(&mut self, group: usize, bit: u32, raw: &[u8]) {
        self.fixed.extend_from_slice(raw);
        while (self.fixed.len() & 3) != 0 {
            self.fixed.push(0);
        }
        self.actual[group] |= bit;
    }

    pub(super) fn push_cstring(&mut self, group: usize, bit: u32, s: &str) {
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

    pub(super) fn push_var_bytes(&mut self, group: usize, bit: u32, data: &[u8]) {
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

    pub(super) fn finalize(mut self, user_cap: usize, options: u64, is_bulk: bool) -> Vec<u8> {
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

pub(super) fn mode_to_darwin_vtype(mode: u32) -> u32 {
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

pub(super) fn fstype_to_vtag(fstype_id: u32) -> u32 {
    match fstype_id {
        0x11 => VT_HFS_DARWIN,
        0x13 => VT_DEVFS_DARWIN,
        0x10 => VT_MSDOSFS_DARWIN,
        _ => VT_APFS_DARWIN,
    }
}

pub(super) fn volume_display_name(mnt: &VfsMountStatEntry) -> &str {
    if let Some(ref name) = mnt.vol_name {
        if !name.is_empty() {
            return name.as_str();
        }
    }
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

pub(super) fn deterministic_vol_uuid(fsid0: i32) -> [u8; 16] {
    let f = fsid0.to_be_bytes();
    [
        0x52, 0x58, 0x4E, 0x55, 0x15, 0x02, 0x47, 0x10, 0x80, 0x00, 0x00, 0x11, f[0], f[1], f[2],
        f[3],
    ]
}

impl RamFs {
    pub(super) fn effective_vnode_mode(&self, full_path: &str, raw_mode: u16) -> u16 {
        if (raw_mode & 0o170000) == 0o040000 {
            if matches!(full_path, "/private/var/db/mds" | "/var/db/mds") {
                0o040755
            } else if let Some(dir_perm) = self.get_dir_mode_override(full_path, false) {
                0o040000 | (dir_perm & 0o7777)
            } else {
                raw_mode
            }
        } else {
            raw_mode
        }
    }

    pub(super) fn birthtime_for_vnode(&self, full_path: &str, st: &VfsStatInfo) -> (i64, i64) {
        let folded = self.fold_firmlink_path(full_path);
        let key = (attrlist_vfs_key(self), folded);
        let mut g = VNODE_BIRTHTIME_MAP.lock();
        *g.entry(key)
            .or_insert((st.mtime_sec, st.mtime_nsec.clamp(0, 999_999_999)))
    }

    pub(super) fn set_birthtime_for_vnode(&self, full_path: &str, sec: i64, nsec: i64) {
        let folded = self.fold_firmlink_path(full_path);
        let key = (attrlist_vfs_key(self), folded);
        VNODE_BIRTHTIME_MAP
            .lock()
            .insert(key, (sec, nsec.clamp(0, 999_999_999)));
    }

    pub(crate) fn cred_for_pid(&self, pid: u32) -> Option<(u32, u32)> {
        if pid == 0 {
            return None;
        }
        let g = self.proc_signals.lock();
        let meta = g.get(&pid).filter(|m| m.sigs.strong_count() > 0)?;
        let euid = meta.uid.load(Ordering::Acquire);
        let egid = meta.effective_gid();
        Some((euid, egid))
    }

    pub(crate) fn active_caller_cred(&self) -> (u32, u32) {
        let sched_cred = crate::sched::with_global_preempt_sched(|opt| {
            opt.as_ref().and_then(|s| {
                s.router.current_active_process().map(|p| {
                    (
                        p.euid.load(Ordering::Acquire),
                        p.egid.load(Ordering::Acquire),
                    )
                })
            })
        });
        if let Some(c) = sched_cred {
            return c;
        }
        self.cred_for_pid(self.fsevents.actor_pid()).unwrap_or((0, 0))
    }

    /// Evaluates Darwin `getattrlist` / `fgetattrlist` / `getattrlistat` on `norm_path`.
    pub fn pack_getattrlist_for_path(
        &self,
        norm_path: &str,
        alp: &AttrListReq,
        user_cap: usize,
        options: u64,
    ) -> BsdResult<Vec<u8>> {
        let (caller_euid, caller_egid) = self.active_caller_cred();
        self.pack_getattrlist_for_path_with_cred(
            norm_path,
            alp,
            user_cap,
            options,
            caller_euid,
            caller_egid,
        )
    }

    /// Evaluates Darwin `getattrlist` on `norm_path` using explicit `(caller_euid, caller_egid)`.
    pub fn pack_getattrlist_for_path_with_cred(
        &self,
        norm_path: &str,
        alp: &AttrListReq,
        user_cap: usize,
        options: u64,
        caller_euid: u32,
        caller_egid: u32,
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
            return Ok(self.pack_volume_attrlist(
                &resolved_path,
                &mnt,
                &st,
                alp,
                user_cap,
                options,
                (caller_euid, caller_egid),
            ));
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
            (caller_euid, caller_egid),
        ))
    }
}

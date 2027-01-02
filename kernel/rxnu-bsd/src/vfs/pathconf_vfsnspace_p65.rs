#![forbid(unsafe_code)]

//! Phase LXV (`M321`, `v64.0.0` GA) — Darwin 25 `pathconf`/`fpathconf` Mount-Aware Evaluator,
//! Sparse `FSIOC_FIOSEEKHOLE` / `FSIOC_FIOSEEKDATA` Extent Calculator, `vfs.generic.conf` Live
//! Refcount Helpers, & `vfs.generic.nspace` (`[3, 0, 10]`) State for macOS 26.7.3 Tahoe (`25G342`).

use super::xattr_firmlink::VfsMountStatEntry;
use super::*;

pub const _PC_LINK_MAX: i32 = 1;
pub const _PC_MAX_CANON: i32 = 2;
pub const _PC_MAX_INPUT: i32 = 3;
pub const _PC_NAME_MAX: i32 = 4;
pub const _PC_PATH_MAX: i32 = 5;
pub const _PC_PIPE_BUF: i32 = 6;
pub const _PC_CHOWN_RESTRICTED: i32 = 7;
pub const _PC_NO_TRUNC: i32 = 8;
pub const _PC_VDISABLE: i32 = 9;
pub const _PC_NAME_CHARS_MAX: i32 = 10;
pub const _PC_CASE_SENSITIVE: i32 = 11;
pub const _PC_CASE_PRESERVING: i32 = 12;
pub const _PC_EXTENDED_SECURITY_NP: i32 = 13;
pub const _PC_AUTH_OPAQUE_NP: i32 = 14;
pub const _PC_2_SYMLINKS: i32 = 15;
pub const _PC_ALLOC_SIZE_MIN: i32 = 16;
pub const _PC_ASYNC_IO: i32 = 17;
pub const _PC_FILESIZEBITS: i32 = 18;
pub const _PC_PRIO_IO: i32 = 19;
pub const _PC_REC_INCR_XFER_SIZE: i32 = 20;
pub const _PC_REC_MAX_XFER_SIZE: i32 = 21;
pub const _PC_REC_MIN_ALIGN: i32 = 22;
pub const _PC_REC_MIN_XFER_SIZE: i32 = 22; // exact `xnu-12377.121.6/bsd/sys/unistd.h:167` name
pub const _PC_REC_XFER_ALIGN: i32 = 23;
pub const _PC_SYMLINK_MAX: i32 = 24;
pub const _PC_SYNC_IO: i32 = 25;
pub const _PC_XATTR_SIZE_BITS: i32 = 26;
pub const _PC_MIN_HOLE_SIZE: i32 = 27;
pub const _PC_MAX_SELECTOR_DARWIN: i32 = _PC_MIN_HOLE_SIZE;

pub const DARWIN_POSIX_VERSION_200112: i64 = 200_112;
pub const DARWIN_PIPE_BUF_BYTES: i64 = 512;
pub const DARWIN_VDISABLE_BYTE: i64 = 0xFF;
pub const DARWIN_MAX_NAME_LEN: i64 = 255;
pub const DARWIN_MAX_PATH_LEN: i64 = 1024;
pub const DARWIN_SYMLINK_MAX_LEN: i64 = 1024;

pub const APFS_LINK_MAX: i64 = 65_535;
pub const HFSPLUS_LINK_MAX: i64 = 32_767;
pub const FAT32_LINK_MAX: i64 = 1;

/// `vfs.generic.nspace` (`[3, 0, 10]`) default read-only state: bit0=enabled(1).
pub const VFS_GENERIC_NSPACE_MIB: &[i32] = &[3, 0, 10];
pub const VFS_GENERIC_NSPACE_DEFAULT: i32 = 1;

/// Fixed `vfs.generic.conf.<idx>` typenum mapping aligned with `sysctl_meta.rs`.
pub const VFSCONF_TYPENUM_APFS: i32 = 1;
pub const VFSCONF_TYPENUM_HFS: i32 = 2;
pub const VFSCONF_TYPENUM_DEVFS: i32 = 3;
pub const VFSCONF_TYPENUM_AUTOFS: i32 = 4;
pub const VFSCONF_TYPENUM_MSDOS: i32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfsFsKind {
    Apfs,
    HfsPlus,
    Msdos,
    Devfs,
    Other,
}

impl VfsFsKind {
    pub fn from_fstype_name(name: &[u8]) -> Self {
        if name == b"apfs" {
            Self::Apfs
        } else if name == b"hfs" || name == b"hfsplus" {
            Self::HfsPlus
        } else if name == b"msdos" || name == b"fat32" {
            Self::Msdos
        } else if name == b"devfs" {
            Self::Devfs
        } else {
            Self::Other
        }
    }
}

/// Pure function: evaluates Darwin 25 `pathconf` / `fpathconf` selectors against a mount entry.
pub fn eval_pathconf_for_mount(mnt: &VfsMountStatEntry, name: i32) -> BsdResult<i64> {
    let kind = VfsFsKind::from_fstype_name(mnt.fstype_name);
    let bsize = (mnt.bsize.max(512)) as i64;
    let iosize = (mnt.iosize.max(mnt.bsize).max(512)) as i64;
    let val = match name {
        _PC_LINK_MAX => match kind {
            VfsFsKind::Apfs => APFS_LINK_MAX,
            VfsFsKind::HfsPlus => HFSPLUS_LINK_MAX,
            VfsFsKind::Msdos | VfsFsKind::Devfs | VfsFsKind::Other => FAT32_LINK_MAX,
        },
        _PC_MAX_CANON | _PC_MAX_INPUT | _PC_PATH_MAX => DARWIN_MAX_PATH_LEN,
        _PC_NAME_MAX | _PC_NAME_CHARS_MAX => DARWIN_MAX_NAME_LEN,
        _PC_PIPE_BUF => DARWIN_PIPE_BUF_BYTES,
        _PC_CHOWN_RESTRICTED | _PC_NO_TRUNC => DARWIN_POSIX_VERSION_200112,
        _PC_VDISABLE => DARWIN_VDISABLE_BYTE,
        _PC_CASE_SENSITIVE => match kind {
            VfsFsKind::Apfs => {
                if mnt.fssubtype == 2 {
                    1
                } else {
                    0
                }
            }
            VfsFsKind::Devfs => 1,
            VfsFsKind::HfsPlus | VfsFsKind::Msdos | VfsFsKind::Other => 0,
        },
        _PC_CASE_PRESERVING => 1,
        _PC_EXTENDED_SECURITY_NP => match kind {
            VfsFsKind::Apfs | VfsFsKind::HfsPlus => 1,
            VfsFsKind::Msdos | VfsFsKind::Devfs | VfsFsKind::Other => 0,
        },
        _PC_AUTH_OPAQUE_NP | _PC_ASYNC_IO | _PC_PRIO_IO | _PC_SYNC_IO => 0,
        _PC_2_SYMLINKS => match kind {
            VfsFsKind::Msdos => 0,
            _ => 1,
        },
        _PC_ALLOC_SIZE_MIN | _PC_REC_MIN_XFER_SIZE | _PC_REC_XFER_ALIGN => bsize,
        _PC_FILESIZEBITS => match kind {
            VfsFsKind::Apfs | VfsFsKind::HfsPlus => 64,
            VfsFsKind::Msdos | VfsFsKind::Devfs | VfsFsKind::Other => 32,
        },
        _PC_REC_INCR_XFER_SIZE | _PC_REC_MAX_XFER_SIZE => iosize,
        _PC_SYMLINK_MAX => match kind {
            VfsFsKind::Msdos => 0,
            _ => DARWIN_SYMLINK_MAX_LEN,
        },
        _PC_XATTR_SIZE_BITS => match kind {
            VfsFsKind::Apfs => 64,
            VfsFsKind::HfsPlus => 32,
            VfsFsKind::Msdos | VfsFsKind::Devfs | VfsFsKind::Other => 0,
        },
        _PC_MIN_HOLE_SIZE => match kind {
            VfsFsKind::Apfs => bsize,
            _ => 0,
        },
        _ => return Err(Errno::Einval),
    };
    Ok(val)
}

/// Normalizes `(offset, length)` hole ranges: clamps to `[0, file_size]`, drops empty spans,
/// sorts ascending, and merges overlapping or adjacent `[start, end)` intervals.
fn normalize_hole_intervals(file_size: u64, holes: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut intervals: Vec<(u64, u64)> = holes
        .iter()
        .filter_map(|&(off, len)| {
            if len == 0 || off >= file_size {
                return None;
            }
            let end = off.saturating_add(len).min(file_size);
            if end > off {
                Some((off, end))
            } else {
                None
            }
        })
        .collect();
    if intervals.len() <= 1 {
        return intervals;
    }
    intervals.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (s, e) in intervals {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

/// Computes the next `SEEK_HOLE` offset at or after `start` given `(offset, length)` hole spans.
pub fn compute_seek_hole_offset(file_size: u64, holes: &[(u64, u64)], start: i64) -> BsdResult<i64> {
    if start < 0 {
        return Err(Errno::Einval);
    }
    let pos = start as u64;
    if pos >= file_size {
        return Err(Errno::Enxio);
    }
    let merged = normalize_hole_intervals(file_size, holes);
    for (h_start, h_end) in merged {
        if pos >= h_start && pos < h_end {
            return Ok(start);
        }
        if h_start > pos {
            return Ok(h_start as i64);
        }
    }
    Ok(file_size as i64)
}

/// Computes the next `SEEK_DATA` offset at or after `start` given `(offset, length)` hole spans.
pub fn compute_seek_data_offset(file_size: u64, holes: &[(u64, u64)], start: i64) -> BsdResult<i64> {
    if start < 0 {
        return Err(Errno::Einval);
    }
    let pos = start as u64;
    if pos >= file_size {
        return Err(Errno::Enxio);
    }
    let merged = normalize_hole_intervals(file_size, holes);
    for (h_start, h_end) in merged {
        if pos < h_start {
            return Ok(start);
        }
        if pos >= h_start && pos < h_end {
            return if h_end < file_size {
                Ok(h_end as i64)
            } else {
                Err(Errno::Enxio)
            };
        }
    }
    Ok(start)
}

/// Encodes a 40-byte Darwin LP64 `struct vfsconf` (`sysctl_meta.rs` wire layout).
pub fn encode_vfsconf_40b(name: &[u8], typenum: i32, refcount: i32, flags: i32) -> [u8; 40] {
    let mut b = [0u8; 40];
    let n = name.len().min(15);
    b[4..4 + n].copy_from_slice(&name[..n]);
    b[20..24].copy_from_slice(&typenum.to_le_bytes());
    b[24..28].copy_from_slice(&refcount.to_le_bytes());
    b[28..32].copy_from_slice(&flags.to_le_bytes());
    b
}

impl RamFs {
    /// Checks path existence via `stat_path_ex(path, true)` and evaluates Darwin `_PC_*` selector.
    pub fn pathconf_for_path(&self, raw_path: &str, name: i32) -> BsdResult<i64> {
        let _ = self.stat_path_ex(raw_path, true)?;
        let mnt = self.statfs_for_path(raw_path);
        eval_pathconf_for_mount(&mnt, name)
    }

    /// Evaluates `FSIOC_FIOSEEKHOLE` (`seek_hole = true`) or `FSIOC_FIOSEEKDATA` (`false`).
    pub fn eval_fio_seek_hole_data(
        &self,
        target_path: &str,
        start_off: i64,
        seek_hole: bool,
    ) -> BsdResult<i64> {
        let st = self.stat_path_ex(target_path, false)?;
        if (st.mode & 0o170000) == 0o040000 {
            return Err(Errno::Eisdir);
        }
        let folded = self.fold_firmlink_path(target_path);
        let nofirm = self.getpath_nofirmlink(target_path);
        let mut holes = self.punched_hole_ranges_for_path(target_path);
        if folded != target_path {
            holes.extend(self.punched_hole_ranges_for_path(&folded));
        }
        if nofirm != target_path && nofirm != folded {
            holes.extend(self.punched_hole_ranges_for_path(&nofirm));
        }
        if seek_hole {
            compute_seek_hole_offset(st.size, &holes, start_off)
        } else {
            compute_seek_data_offset(st.size, &holes, start_off)
        }
    }

    /// Counts live mounts in `active_mount_entries()` whose `fstype_name` matches `fstype_name`.
    pub fn live_vfsconf_refcount(&self, fstype_name: &[u8]) -> i32 {
        self.active_mount_entries()
            .into_iter()
            .filter(|m| m.fstype_name == fstype_name)
            .count() as i32
    }
}

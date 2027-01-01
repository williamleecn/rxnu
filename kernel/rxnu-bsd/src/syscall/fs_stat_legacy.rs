#![forbid(unsafe_code)]

//! Legacy LP64 `!__DARWIN_64_BIT_INO_T` Wire Encoders (`xnu-12377.121.6/bsd/sys/{stat.h,mount.h,dirent.h}`):
//! - `120`-byte `struct stat` (`#188 stat`, `#189 fstat`, `#190 lstat`, `#469 fstatat`, `#279..#281 *_extended`)
//! - `336`-byte `struct statfs` (`#157 statfs`, `#158 fstatfs`, `#18 getfsstat`)
//! - `8`-byte-header `struct dirent` (`#196 getdirentries`).

use alloc::vec::Vec;

/// Converts a `144`-byte Darwin `struct stat64` wire buffer into the exact `120`-byte legacy LP64 `struct stat`.
pub(crate) fn encode_stat_legacy_120(s64: &[u8; 144]) -> [u8; 120] {
    let mut out = [0u8; 120];
    out[0..4].copy_from_slice(&s64[0..4]); // st_dev (dev_t, +0, 4B)
    out[4..8].copy_from_slice(&s64[8..12]); // st_ino (uint32_t, +4, 4B, truncated low 32 bits)
    out[8..10].copy_from_slice(&s64[4..6]); // st_mode (mode_t, +8, 2B)
    out[10..12].copy_from_slice(&s64[6..8]); // st_nlink (nlink_t, +10, 2B)
    out[12..16].copy_from_slice(&s64[16..20]); // st_uid (uid_t, +12, 4B)
    out[16..20].copy_from_slice(&s64[20..24]); // st_gid (gid_t, +16, 4B)
    out[20..24].copy_from_slice(&s64[24..28]); // st_rdev (dev_t, +20, 4B)
    out[24..40].copy_from_slice(&s64[32..48]); // st_atimespec (+24, 16B)
    out[40..56].copy_from_slice(&s64[48..64]); // st_mtimespec (+40, 16B)
    out[56..72].copy_from_slice(&s64[64..80]); // st_ctimespec (+56, 16B)
    out[72..80].copy_from_slice(&s64[96..104]); // st_size (off_t, +72, 8B)
    out[80..88].copy_from_slice(&s64[104..112]); // st_blocks (blkcnt_t, +80, 8B)
    out[88..92].copy_from_slice(&s64[112..116]); // st_blksize (blksize_t, +88, 4B)
    out[92..96].copy_from_slice(&s64[116..120]); // st_flags (uint32_t, +92, 4B)
    out[96..100].copy_from_slice(&s64[120..124]); // st_gen (uint32_t, +96, 4B)
    out
}

/// Converts a `2168`-byte Darwin `struct statfs64` wire buffer into the exact `336`-byte legacy LP64 `struct statfs`.
pub(crate) fn encode_statfs_legacy_336(s64: &[u8; 2168]) -> [u8; 336] {
    let mut out = [0u8; 336];
    let bsize = i32::from_le_bytes([s64[0], s64[1], s64[2], s64[3]]) as i64;
    let iosize = i32::from_le_bytes([s64[4], s64[5], s64[6], s64[7]]) as i64;
    let fstype = u32::from_le_bytes([s64[60], s64[61], s64[62], s64[63]]) as i16;
    let flags = u32::from_le_bytes([s64[64], s64[65], s64[66], s64[67]]) as i64;

    out[0..2].copy_from_slice(&fstype.to_le_bytes()); // f_otype (+0, 2B)
    out[2..4].copy_from_slice(&(flags as i16).to_le_bytes()); // f_oflags (+2, 2B)
    out[8..16].copy_from_slice(&bsize.to_le_bytes()); // f_bsize (+8, 8B)
    out[16..24].copy_from_slice(&iosize.to_le_bytes()); // f_iosize (+16, 8B)
    out[24..32].copy_from_slice(&s64[8..16]); // f_blocks (+24, 8B)
    out[32..40].copy_from_slice(&s64[16..24]); // f_bfree (+32, 8B)
    out[40..48].copy_from_slice(&s64[24..32]); // f_bavail (+40, 8B)
    out[48..56].copy_from_slice(&s64[32..40]); // f_files (+48, 8B)
    out[56..64].copy_from_slice(&s64[40..48]); // f_ffree (+56, 8B)
    out[64..72].copy_from_slice(&s64[48..56]); // f_fsid (+64, 8B)
    out[72..76].copy_from_slice(&s64[56..60]); // f_owner (+72, 4B)
    out[78..80].copy_from_slice(&fstype.to_le_bytes()); // f_type (+78, 2B)
    out[80..88].copy_from_slice(&flags.to_le_bytes()); // f_flags (+80, 8B)
    out[104..119].copy_from_slice(&s64[72..87]); // f_fstypename[15] (+104, 15B)
    out[119..208].copy_from_slice(&s64[88..177]); // f_mntonname[90] (+119, NUL at 208)
    out[209..298].copy_from_slice(&s64[1112..1201]); // f_mntfromname[90] (+209, NUL at 298)
    out
}

/// Writes Darwin 25 `statfs64.f_flags_ext` at offset `2136..2140` (`f_reserved[7]` remains zeroed).
#[inline]
pub(crate) fn apply_statfs64_extflags(
    s64: &mut [u8; 2168],
    mnton: &str,
    fstype_name: &[u8],
    extra_extflags: u32,
) {
    let ext = crate::fh_mac_mount_consts::compute_mount_extflags(mnton, fstype_name, extra_extflags);
    let off = crate::vfs::consts::STATFS64_F_FLAGS_EXT_OFFSET;
    s64[off..off + 4].copy_from_slice(&ext.to_le_bytes());
}

/// Serializes a `VfsMountStatEntry` into a 2168-byte Darwin LP64 `struct statfs64` with `f_flags_ext`.
#[inline]
pub(crate) fn encode_statfs64_entry_with_extflags(
    entry: &crate::vfs::xattr_firmlink::VfsMountStatEntry,
    extra_extflags: u32,
) -> [u8; 2168] {
    let mut s64 = entry.encode_statfs64();
    apply_statfs64_extflags(&mut s64, &entry.mnton, entry.fstype_name, extra_extflags);
    s64
}


/// Transcodes a `direntry64` page (`21`-byte header) into legacy `struct dirent` records (`8`-byte header, 4-byte aligned).
pub(crate) fn transcode_direntries64_to_legacy(d64: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(d64.len());
    let mut pos = 0usize;
    while pos + 21 <= d64.len() {
        let ino64 = u64::from_le_bytes(d64[pos..pos + 8].try_into().unwrap());
        let reclen64 = u16::from_le_bytes([d64[pos + 16], d64[pos + 17]]) as usize;
        let namlen64 = u16::from_le_bytes([d64[pos + 18], d64[pos + 19]]) as usize;
        let dtype = d64[pos + 20];
        if reclen64 < 21 || pos + reclen64 > d64.len() {
            break;
        }
        let avail_name = namlen64.min(reclen64.saturating_sub(21)).min(255);
        let name_bytes = &d64[pos + 21..pos + 21 + avail_name];
        let leg_reclen = (8 + avail_name + 1 + 3) & !3usize;
        let ino32 = if (ino64 as u32) == 0 && ino64 != 0 {
            1u32
        } else {
            ino64 as u32
        };
        let start = out.len();
        out.resize(start + leg_reclen, 0);
        out[start..start + 4].copy_from_slice(&ino32.to_le_bytes());
        out[start + 4..start + 6].copy_from_slice(&(leg_reclen as u16).to_le_bytes());
        out[start + 6] = dtype;
        out[start + 7] = avail_name as u8;
        out[start + 8..start + 8 + avail_name].copy_from_slice(name_bytes);
        pos += reclen64;
    }
    out
}

#![forbid(unsafe_code)]

//! Stage M110 (`v21.0.0` Major Milestone GA) — Darwin `#424 __mac_mount` / `#425 __mac_get_mount` /
//! `#426 __mac_getfsstat` Mount-Level MAC Policy Engine, `#161 getfh` / `#248 fhopen` (`fhandle_t`,
//! `NFSV4_MAX_FH_SIZE = 128`) Cryptographically Tagged File Handles, `#66 vfork` Accounting,
//! & `sysctl kern.fh_mac_mount_summary` (`[1, 191]`) Constants and Wire Codecs.

/// Darwin BSD syscall `#66 vfork(void)`.
pub const SYS_VFORK: u32 = 66;

/// Darwin BSD syscall `#161 getfh(const char *fname, fhandle_t *fhp)`.
pub const SYS_GETFH: u32 = 161;

/// Darwin BSD syscall `#248 fhopen(const struct fhandle *u_fhp, int flags)`.
pub const SYS_FHOPEN: u32 = 248;

/// Darwin BSD syscall `#424 __mac_mount(const char *type, const char *path, int flags, void *data, struct mac *mac_p)`.
pub const SYS_MAC_MOUNT: u32 = 424;

/// Darwin BSD syscall `#425 __mac_get_mount(const char *path, struct mac *mac_p)`.
pub const SYS_MAC_GET_MOUNT: u32 = 425;

/// Darwin BSD syscall `#426 __mac_getfsstat(user_addr_t buf, int bufsize, user_addr_t mac, int macsize, int flags)`.
pub const SYS_MAC_GETFSSTAT: u32 = 426;

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.fh_mac_mount_summary` (`[1, 191]`).
pub const KERN_FH_MAC_MOUNT_SUMMARY_OID: i32 = 191;

/// Stage M110 (`Phase XXII`) Major Milestone GA release tag (`"v21.0.0"`).
pub const RXNU_V21_RELEASE_TAG: &str = "v21.0.0";

/// Cumulative completed RXNU milestone count at `v21.0.0` GA (`110`).
pub const RXNU_V21_MILESTONE_COUNT: u32 = 110;

/// Cumulative hardware VT-d / IOMMU isolation domain count at `v21.0.0` GA (`22`).
pub const RXNU_V21_VTD_DOMAINS: u32 = 22;

/// Maximum opaque payload byte capacity in Darwin `fhandle_t` (`xnu/bsd/sys/mount.h`, `NFSV4_MAX_FH_SIZE = 128`).
pub const NFSV4_MAX_FH_SIZE: usize = 128;

/// Minimum valid `fh_len` accepted by `FhandleWire::decode` (`4` bytes).
pub const MIN_FHANDLE_DATA_LEN: i32 = 4;

/// Canonical RXNU cryptographic file handle payload byte length (`32` bytes):
/// `[0..8] fsid: u64 LE`, `[8..16] obj_id: u64 LE`, `[16..24] gen: u64 LE`, `[24..32] auth_tag: u64 LE`.
pub const RXNU_CANONICAL_FH_LEN: i32 = 32;

/// Total wire byte size of Darwin LP64 `fhandle_t` (`4`-byte `fh_len: i32 LE` + `128`-byte `fh_data`).
pub const FHANDLE_WIRE_LEN: usize = 132;

/// Total wire byte size of Darwin LP64 `struct user64_mac` header (`m_buflen: u64 LE`, `m_string_va: u64 LE`).
pub const USER64_MAC_HDR_LEN: usize = 16;

/// Maximum non-NUL byte length of a per-mount MAC policy label (`128` bytes).
pub const MAX_MOUNT_MAC_LABEL_LEN: usize = 128;

/// Default MAC policy label reported for the root (`"/"`) mount unless overridden via `#424 __mac_mount`.
pub const DEFAULT_ROOT_MOUNT_MAC_LABEL: &str = "seatbelt/mount.root.ro";

/// Default MAC policy label reported for non-root active mounts unless overridden via `#424 __mac_mount`.
pub const DEFAULT_DATA_MOUNT_MAC_LABEL: &str = "seatbelt/mount.data.rw";

/// Effective UID required for privileged `getfh`, `fhopen`, and `__mac_mount` operations (`0`).
pub const SUPERUSER_EUID: u32 = 0;

/// `O_CREAT` (`0x0200`) flag forbidden on `#248 fhopen` (`EINVAL`).
pub const FHOPEN_FORBIDDEN_O_CREAT: i32 = 0x0200;

/// Maximum C-string path length copied from user space for `#161`/`#424`/`#425` (`1024` bytes).
pub const MAX_FH_MAC_PATH_LEN: usize = 1024;

/// Byte length of each LP64 `struct statfs64` record emitted by `#426 __mac_getfsstat` (`2168` bytes).
pub const STATFS64_WIRE_LEN: usize = 2168;

pub use crate::vfs::consts::{
    MNT_ASYNC, MNT_AUTOMOUNTED, MNT_CMDFLAGS, MNT_CPROTECT, MNT_DEFWRITE, MNT_DONTBROWSE,
    MNT_DOVOLFS, MNT_DWAIT, MNT_EXPORTED, MNT_EXT_FSKIT, MNT_EXT_ROOT_DATA_VOL, MNT_EXT_VALID_MASK,
    MNT_FORCE, MNT_IGNORE_OWNERSHIP, MNT_IMGSRC_BY_INDEX, MNT_JOURNALED, MNT_LOCAL, MNT_MULTILABEL,
    MNT_NOATIME, MNT_NOBLOCK, MNT_NODEV, MNT_NOEXEC, MNT_NOFOLLOW, MNT_NOSUID, MNT_NOUSERXATTR,
    MNT_NOWAIT, MNT_QUARANTINE, MNT_QUOTA, MNT_RDONLY, MNT_RELOAD, MNT_REMOVABLE, MNT_ROOTFS,
    MNT_SNAPSHOT, MNT_STRICTATIME, MNT_SYNCHRONOUS, MNT_UNION, MNT_UNKNOWNPERMISSIONS, MNT_UPDATE,
    MNT_VISFLAGMASK, MNT_WAIT, STATFS64_F_FLAGS_EXT_OFFSET, STATFS64_F_FLAGS_OFFSET,
    STATFS64_F_RESERVED_LEN, STATFS64_F_RESERVED_OFFSET,
};

/// Returns `true` when `flags` is an accepted `getfsstat` / `getfsstat64` / `__mac_getfsstat`
/// wait mode (`0`, `MNT_WAIT = 1`, `MNT_NOWAIT = 2`, or `MNT_DWAIT = 4`).
#[inline]
pub const fn is_valid_getfsstat_flags(flags: i32) -> bool {
    matches!(flags, 0 | MNT_WAIT | MNT_NOWAIT | MNT_DWAIT)
}

/// Computes `statfs64.f_flags_ext` (`MNT_EXT_*`) for a mountpoint from its mount path,
/// filesystem type name, and any explicitly tracked per-mount extended flags.
#[inline]
pub fn compute_mount_extflags(mnton: &str, fstype_name: &[u8], extra_extflags: u32) -> u32 {
    let mut ext = extra_extflags & MNT_EXT_VALID_MASK;
    if mnton == "/System/Volumes/Data" {
        ext |= MNT_EXT_ROOT_DATA_VOL;
    }
    if fstype_name == b"fskit" || fstype_name.starts_with(b"fskit") {
        ext |= MNT_EXT_FSKIT;
    }
    ext
}


/// POSIX `st_mode` file-type mask (`S_IFMT = 0o170000`) and directory mode (`S_IFDIR = 0o040000`).
pub const S_IFMT_MASK: u16 = 0o170000;
pub const S_IFDIR_MODE: u16 = 0o040000;

/// Keyed 64-bit FNV/SplitMix constants for per-boot `fhandle_t` authentication tags.
pub const FH_BOOT_SECRET_SEED: u64 = 0x9E37_79B9_7F4A_7C15;
pub const FH_BOOT_SECRET_STEP: u64 = 0xBF58_476D_1CE4_E5B9;
pub const FNV64_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325;
pub const FNV64_PRIME: u64 = 0x0000_0100_0000_01B3;
pub const SPLITMIX64_MUL_A: u64 = 0xBF58_476D_1CE4_E5B9;
pub const SPLITMIX64_MUL_B: u64 = 0x94D0_49BB_1331_11EB;

/// Computes a 64-bit boot-secret-keyed FNV/SipHash-style authentication tag over `(fsid, obj_id, gen)`.
#[inline]
pub const fn compute_fh_tag(secret: u64, fsid: u64, obj_id: u64, gen: u64) -> u64 {
    let mut h = FNV64_OFFSET_BASIS ^ secret;
    h = (h ^ fsid).wrapping_mul(FNV64_PRIME);
    h = (h ^ h.rotate_right(29) ^ obj_id).wrapping_mul(SPLITMIX64_MUL_A);
    h = (h ^ h.rotate_right(31) ^ gen).wrapping_mul(SPLITMIX64_MUL_B);
    h ^= secret.rotate_left(13);
    h ^ (h >> 31)
}

/// Computes a non-zero 64-bit FNV-1a object identifier seed from a normalized VFS path.
#[inline]
pub fn fnv1a_path_obj_id(norm_path: &str) -> u64 {
    let mut h = FNV64_OFFSET_BASIS;
    for &b in norm_path.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(FNV64_PRIME);
    }
    if h == 0 {
        1
    } else {
        h
    }
}

/// 132-byte Darwin LP64 `fhandle_t` wire representation (`[0..4] fh_len: i32 LE`, `[4..132] fh_data: [u8; 128]`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FhandleWire {
    pub fh_len: i32,
    pub fh_data: [u8; NFSV4_MAX_FH_SIZE],
}

const _: () = assert!(core::mem::size_of::<FhandleWire>() == FHANDLE_WIRE_LEN);

impl Default for FhandleWire {
    fn default() -> Self {
        Self {
            fh_len: 0,
            fh_data: [0u8; NFSV4_MAX_FH_SIZE],
        }
    }
}

impl FhandleWire {
    /// Serializes `self` into a 132-byte little-endian `fhandle_t` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; FHANDLE_WIRE_LEN] {
        let mut out = [0u8; FHANDLE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.fh_len.to_le_bytes());
        out[4..FHANDLE_WIRE_LEN].copy_from_slice(&self.fh_data);
        out
    }

    /// Deserializes a 132-byte little-endian `fhandle_t` wire buffer, validating `4 <= fh_len <= 128`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < FHANDLE_WIRE_LEN {
            return None;
        }
        let fh_len = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        if !(MIN_FHANDLE_DATA_LEN..=(NFSV4_MAX_FH_SIZE as i32)).contains(&fh_len) {
            return None;
        }
        let mut fh_data = [0u8; NFSV4_MAX_FH_SIZE];
        fh_data.copy_from_slice(&raw[4..FHANDLE_WIRE_LEN]);
        Some(Self { fh_len, fh_data })
    }
}

/// 16-byte LP64 `struct user64_mac` mount policy wire header (`[0..8] m_buflen`, `[8..16] m_string_va`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct User64MountMacHdr {
    pub m_buflen: u64,
    pub m_string_va: u64,
}

const _: () = assert!(core::mem::size_of::<User64MountMacHdr>() == USER64_MAC_HDR_LEN);

impl User64MountMacHdr {
    /// Encodes `self` into a 16-byte little-endian `struct user64_mac` header.
    #[inline]
    pub fn encode(&self) -> [u8; USER64_MAC_HDR_LEN] {
        let mut out = [0u8; USER64_MAC_HDR_LEN];
        out[0..8].copy_from_slice(&self.m_buflen.to_le_bytes());
        out[8..16].copy_from_slice(&self.m_string_va.to_le_bytes());
        out
    }

    /// Decodes a 16-byte little-endian `struct user64_mac` header from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < USER64_MAC_HDR_LEN {
            return None;
        }
        Some(Self {
            m_buflen: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            m_string_va: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        })
    }
}

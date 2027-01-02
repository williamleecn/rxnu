#![forbid(unsafe_code)]

//! Stage M98 (`v18.3.0`) — Darwin VFS Copy-on-Write File Cloning (`#462 clonefileat`,
//! `#517 fclonefileat`, `xnu/bsd/sys/clonefile.h`), File-ID Direct Open (`#479 openbyid_np`),
//! `#293 identitysvc` Deterministic Darwin `UID <-> UUID` Identity Mapper, `#445 usrctl`
//! User-Space Policy Flags Controller, & `sysctl kern.vfs_clone_usrctl_summary` (`[1, 179]`)
//! Protocol/ABI Constants & Wire Codecs.

/// Darwin BSD syscall `#293 identitysvc(int opcode, void *message)`.
pub const SYS_IDENTITYSVC_NUM: u32 = 293;

/// Darwin BSD syscall `#445 usrctl(uint32_t flags)`.
pub const SYS_USRCTL_NUM: u32 = 445;

/// Darwin BSD syscall `#462 clonefileat(int src_dirfd, user_addr_t src, int dst_dirfd, user_addr_t dst, uint32_t flags)`.
pub const SYS_CLONEFILEAT_NUM: u32 = 462;

/// Darwin BSD syscall `#479 openbyid_np(user_addr_t fsid, user_addr_t objid, int oflags)`.
pub const SYS_OPENBYID_NP_NUM: u32 = 479;

/// Darwin BSD syscall `#517 fclonefileat(int src_fd, int dst_dirfd, user_addr_t dst, uint32_t flags)`.
pub const SYS_FCLONEFILEAT_NUM: u32 = 517;

/// `CTL_KERN` leaf OID for `sysctl kern.vfs_clone_usrctl_summary` (`[1, 179]`).
pub const KERN_VFS_CLONE_USRCTL_SUMMARY_OID: i32 = 179;
pub const CTL_KERN_VFS_CLONE_USRCTL_SUMMARY: i32 = KERN_VFS_CLONE_USRCTL_SUMMARY_OID;

/// Darwin `AT_FDCWD` sentinel (`xnu/bsd/sys/fcntl.h`: `#define AT_FDCWD -2`).
pub const AT_FDCWD_DARWIN: i32 = -2;

/// `clonefileat` / `fclonefileat` flag (`xnu/bsd/sys/clonefile.h`): do not follow leaf symbolic link (`0x0001`).
pub const CLONE_NOFOLLOW: u32 = 0x0001;

/// `clonefileat` / `fclonefileat` flag (`xnu/bsd/sys/clonefile.h`): do not copy ownership if non-root (`0x0002`).
pub const CLONE_NOOWNERCOPY: u32 = 0x0002;

/// `clonefileat` / `fclonefileat` flag (`xnu/bsd/sys/clonefile.h`): preserve extended security / ACLs (`0x0004`).
pub const CLONE_ACL: u32 = 0x0004;

/// `clonefileat` / `fclonefileat` flag (`xnu/bsd/sys/clonefile.h`): do not traverse any symbolic link (`0x0008`).
pub const CLONE_NOFOLLOW_ANY: u32 = 0x0008;

/// `clonefileat` / `fclonefileat` flag (`xnu/bsd/sys/clonefile.h`): resolve strictly beneath dirfd (`0x0010`).
pub const CLONE_RESOLVE_BENEATH: u32 = 0x0010;

/// Bitmask of all valid Darwin `clonefileat` / `fclonefileat` flags (`0x001F`).
pub const CLONE_VALID_FLAGS_MASK: u32 =
    CLONE_NOFOLLOW | CLONE_NOOWNERCOPY | CLONE_ACL | CLONE_NOFOLLOW_ANY | CLONE_RESOLVE_BENEATH;

// Darwin 25 `bsd/sys/snapshot.h` (`xnu-12377.121.6`) `#518 fs_snapshot` flags & opcodes
pub const SYS_FS_SNAPSHOT_NUM: u32 = 518;

pub const SNAPSHOT_MNT_RESERVED1: u32 = 0x0000_0001;
pub const SNAPSHOT_MNT_NOEXEC: u32 = 0x0000_0004;
pub const SNAPSHOT_MNT_NOSUID: u32 = 0x0000_0008;
pub const SNAPSHOT_MNT_NODEV: u32 = 0x0000_0010;
pub const SNAPSHOT_MNT_DONTBROWSE: u32 = 0x0010_0000;
pub const SNAPSHOT_MNT_IGNORE_OWNERSHIP: u32 = 0x0020_0000;
pub const SNAPSHOT_MNT_NOFOLLOW: u32 = 0x0800_0000;
pub const SNAPSHOT_MNT_VALIDMASK: u32 = 0x0830_001D;

pub const SNAPSHOT_OP_CREATE: u32 = 0x01;
pub const SNAPSHOT_OP_DELETE: u32 = 0x02;
pub const SNAPSHOT_OP_RENAME: u32 = 0x03;
pub const SNAPSHOT_OP_MOUNT: u32 = 0x04;
pub const SNAPSHOT_OP_REVERT: u32 = 0x05;
pub const SNAPSHOT_OP_ROOT: u32 = 0x06;

/// Maps a Darwin 25 `bsd/sys/snapshot.h` `SNAPSHOT_OP_*` opcode to its canonical name.
#[inline]
pub const fn snapshot_op_name(op: u32) -> &'static str {
    match op {
        SNAPSHOT_OP_CREATE => "SNAPSHOT_OP_CREATE",
        SNAPSHOT_OP_DELETE => "SNAPSHOT_OP_DELETE",
        SNAPSHOT_OP_RENAME => "SNAPSHOT_OP_RENAME",
        SNAPSHOT_OP_MOUNT => "SNAPSHOT_OP_MOUNT",
        SNAPSHOT_OP_REVERT => "SNAPSHOT_OP_REVERT",
        SNAPSHOT_OP_ROOT => "SNAPSHOT_OP_ROOT",
        _ => "SNAPSHOT_OP_UNKNOWN",
    }
}

/// Maximum user C-string pathname length accepted by `clonefileat` and `fclonefileat` (`1024`).
pub const CLONE_PATH_MAX_LEN: usize = 1024;

/// Maximum recursive directory tree cloning depth in `RamFs` (`32`).
pub const CLONE_MAX_TREE_DEPTH: usize = 32;

/// Wire byte size of Darwin `fsid_t` (`int32_t val[2]`, `8` bytes) for `#479 openbyid_np`.
pub const OPENBYID_FSID_WIRE_LEN: usize = 8;

/// Wire byte size of Darwin 64-bit `fsobj_id_t` / `ino64_t` (`8` bytes) for `#479 openbyid_np`.
pub const OPENBYID_OBJID_WIRE_LEN: usize = 8;

/// Maximum VFS nodes visited during a full `RamFs` directory-tree `objid` scan (`8192`).
pub const OPENBYID_MAX_SCAN_NODES: usize = 8192;

/// Darwin `dirent` `DT_DIR` type tag returned by `RamFs::list_dir_entries_typed` (`4`).
pub const VFS_DTYPE_DIR: u8 = 4;

/// 64-bit FNV-1a offset basis matching `RamFs` deterministic `st_ino` computation.
pub const FNV1A_64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

/// 64-bit FNV-1a prime matching `RamFs` deterministic `st_ino` computation.
pub const FNV1A_64_PRIME: u64 = 0x0100_0000_01b3;

/// `#293 identitysvc` opcode: map 32-bit POSIX `uid_t` to 16-byte Darwin `uuid_t` (`1`).
pub const IDENTITYSVC_OP_MAP_UID_TO_UUID: i32 = 1;

/// `#293 identitysvc` opcode: map 16-byte Darwin `uuid_t` back to 32-bit POSIX `uid_t` (`2`).
pub const IDENTITYSVC_OP_MAP_UUID_TO_UID: i32 = 2;

/// Wire byte length of a 16-byte Darwin `uuid_t` (`16`).
pub const IDENTITYSVC_UUID_WIRE_LEN: usize = 16;

/// Canonical wire byte length of `IdentitySvcMsgWire` (`24` bytes).
pub const IDENTITYSVC_MSG_WIRE_LEN: usize = 24;

/// XNU `kauth_cred` local UID->UUID leading 10-byte prefix `FFEEEEBB-DDDD-CCCC-BBBB`.
pub const DARWIN_UID_UUID_PREFIX_10: [u8; 10] = [
    0xFF, 0xEE, 0xEE, 0xBB, 0xDD, 0xDD, 0xCC, 0xCC, 0xBB, 0xBB,
];

/// XNU `g_guid_prefix` canonical bytes `[10..12]` (`0xAAAA`) before the 4-byte big-endian `uid`.
pub const DARWIN_UID_UUID_NODE_TAG: [u8; 2] = [0xAA, 0xAA];

/// Zero-padded bytes `[10..12]` (`0x0000`) also accepted when decoding `FFEEEEBB-DDDD-CCCC-BBBB-<8-hex-uid>`.
pub const DARWIN_UID_UUID_ZERO_TAG: [u8; 2] = [0x00, 0x00];

/// Bitmask of valid `#445 usrctl` 32-bit policy flags (`0x00FF`).
pub const USRCTL_VALID_FLAGS_MASK: u32 = 0x00FF;

/// Spec-exact mixed-case alias for `USRCTL_VALID_FLAGS_MASK` (`0x00FF`).
#[allow(non_upper_case_globals)]
pub const USRCTL_Valid_Flags_Mask: u32 = USRCTL_VALID_FLAGS_MASK;

/// Computes the deterministic 64-bit FNV-1a `RamFs` `st_ino` / `objid` for a normalized VFS path.
#[inline]
pub fn vfs_fnv1a_objid(norm_path: &str) -> u64 {
    let mut h = FNV1A_64_OFFSET_BASIS;
    for &b in norm_path.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(FNV1A_64_PRIME);
    }
    h
}

/// Maps a 32-bit Darwin `uid_t` to its deterministic 16-byte UUID (`FFEEEEBB-DDDD-CCCC-BBBB-AAAA<8-hex-uid>`).
#[inline]
pub const fn darwin_uid_to_uuid(uid: u32) -> [u8; IDENTITYSVC_UUID_WIRE_LEN] {
    let be = uid.to_be_bytes();
    [
        DARWIN_UID_UUID_PREFIX_10[0],
        DARWIN_UID_UUID_PREFIX_10[1],
        DARWIN_UID_UUID_PREFIX_10[2],
        DARWIN_UID_UUID_PREFIX_10[3],
        DARWIN_UID_UUID_PREFIX_10[4],
        DARWIN_UID_UUID_PREFIX_10[5],
        DARWIN_UID_UUID_PREFIX_10[6],
        DARWIN_UID_UUID_PREFIX_10[7],
        DARWIN_UID_UUID_PREFIX_10[8],
        DARWIN_UID_UUID_PREFIX_10[9],
        DARWIN_UID_UUID_NODE_TAG[0],
        DARWIN_UID_UUID_NODE_TAG[1],
        be[0],
        be[1],
        be[2],
        be[3],
    ]
}

/// Maps a deterministic 16-byte Darwin local identity UUID back to its 32-bit `uid_t`.
#[inline]
pub fn darwin_uuid_to_uid(uuid: &[u8; IDENTITYSVC_UUID_WIRE_LEN]) -> Option<u32> {
    if uuid[0..10] != DARWIN_UID_UUID_PREFIX_10 {
        return None;
    }
    if uuid[10..12] != DARWIN_UID_UUID_NODE_TAG && uuid[10..12] != DARWIN_UID_UUID_ZERO_TAG {
        return None;
    }
    Some(u32::from_be_bytes([uuid[12], uuid[13], uuid[14], uuid[15]]))
}

/// 8-byte Darwin `fsid_t` (`int32_t val[2]`) wire descriptor read by `#479 openbyid_np`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OpenByIdFsidWire {
    pub val0: i32,
    pub val1: i32,
}

const _: () = assert!(core::mem::size_of::<OpenByIdFsidWire>() == OPENBYID_FSID_WIRE_LEN);

impl OpenByIdFsidWire {
    pub const SIZE: usize = OPENBYID_FSID_WIRE_LEN;

    #[inline]
    pub const fn new(val0: i32, val1: i32) -> Self {
        Self { val0, val1 }
    }

    #[inline]
    pub fn encode(&self) -> [u8; OPENBYID_FSID_WIRE_LEN] {
        let mut out = [0u8; OPENBYID_FSID_WIRE_LEN];
        out[0..4].copy_from_slice(&self.val0.to_le_bytes());
        out[4..8].copy_from_slice(&self.val1.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < OPENBYID_FSID_WIRE_LEN {
            return None;
        }
        Some(Self {
            val0: i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            val1: i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}

/// 24-byte `#293 identitysvc` wire message:
/// - `[0..4]`  `uid`: 32-bit little-endian POSIX `uid_t`
/// - `[4..8]`  `flags`: 32-bit little-endian identity mapping flags
/// - `[8..24]` `uuid`: 16-byte Darwin `uuid_t` (`FFEEEEBB-DDDD-CCCC-BBBB-AAAA<8-hex-uid>`)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IdentitySvcMsgWire {
    pub uid: u32,
    pub flags: u32,
    pub uuid: [u8; IDENTITYSVC_UUID_WIRE_LEN],
}

const _: () = assert!(core::mem::size_of::<IdentitySvcMsgWire>() == IDENTITYSVC_MSG_WIRE_LEN);

impl IdentitySvcMsgWire {
    pub const SIZE: usize = IDENTITYSVC_MSG_WIRE_LEN;

    #[inline]
    pub const fn new(uid: u32, flags: u32, uuid: [u8; IDENTITYSVC_UUID_WIRE_LEN]) -> Self {
        Self { uid, flags, uuid }
    }

    #[inline]
    pub const fn from_uid(uid: u32, flags: u32) -> Self {
        Self {
            uid,
            flags,
            uuid: [0u8; IDENTITYSVC_UUID_WIRE_LEN],
        }
    }

    #[inline]
    pub const fn from_uuid(uuid: [u8; IDENTITYSVC_UUID_WIRE_LEN], flags: u32) -> Self {
        Self {
            uid: 0,
            flags,
            uuid,
        }
    }

    /// Encodes `self` into a 24-byte little-endian `IdentitySvcMsgWire` buffer.
    #[inline]
    pub fn encode(&self) -> [u8; IDENTITYSVC_MSG_WIRE_LEN] {
        let mut out = [0u8; IDENTITYSVC_MSG_WIRE_LEN];
        out[0..4].copy_from_slice(&self.uid.to_le_bytes());
        out[4..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..24].copy_from_slice(&self.uuid);
        out
    }

    /// Decodes a 24-byte little-endian `IdentitySvcMsgWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IDENTITYSVC_MSG_WIRE_LEN {
            return None;
        }
        let mut uuid = [0u8; IDENTITYSVC_UUID_WIRE_LEN];
        uuid.copy_from_slice(&raw[8..24]);
        Some(Self {
            uid: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            flags: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            uuid,
        })
    }
}

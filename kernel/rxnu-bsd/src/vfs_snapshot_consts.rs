#![forbid(unsafe_code)]

//! Stage M107 (`v20.2.0`) — Darwin Generic VFS Point-in-Time Directory-Tree Snapshots
//! (`#518 fs_snapshot`: `SNAPSHOT_OP_CREATE/DELETE/RENAME/MOUNT/REVERT/ROOT/LIST`),
//! Atomic Two-File Data Swap (`#223 exchangedata`), Fast Catalog Subtree Search (`#225 searchfs`),
//! Metadata-Preserving File Copy (`#227 copyfile`), & `sysctl kern.vfs_snapshot_summary` (`[1, 188]`)
//! ABI Constants & Wire Codecs.

/// Darwin BSD syscall `#223 exchangedata(const char *path1, const char *path2, uint32_t options)`.
pub const SYS_EXCHANGEDATA: u32 = 223;
pub const SYS_EXCHANGEDATA_NUM: u32 = SYS_EXCHANGEDATA;

/// Darwin BSD syscall `#225 searchfs(const char *path, const uint8_t *needle, size_t needle_len, SearchfsMatchWire *out, size_t max_matches, uint32_t *out_count)`.
pub const SYS_SEARCHFS: u32 = 225;
pub const SYS_SEARCHFS_NUM: u32 = SYS_SEARCHFS;

/// Darwin BSD syscall `#227 copyfile(const char *from, const char *to, int state, uint32_t flags)`.
pub const SYS_COPYFILE: u32 = 227;
pub const SYS_COPYFILE_NUM: u32 = SYS_COPYFILE;

/// Darwin BSD syscall `#518 fs_snapshot(uint32_t op, int dirfd, const char *name1, const char *name2, void *data, uint32_t flags)`.
pub const SYS_FS_SNAPSHOT: u32 = 518;
pub const SYS_FS_SNAPSHOT_NUM: u32 = SYS_FS_SNAPSHOT;

/// `CTL_KERN` leaf OID for `sysctl kern.vfs_snapshot_summary` (`[1, 188]`).
pub const KERN_VFS_SNAPSHOT_SUMMARY_OID: i32 = 188;
pub const CTL_KERN_VFS_SNAPSHOT_SUMMARY: i32 = KERN_VFS_SNAPSHOT_SUMMARY_OID;

/// `#518 fs_snapshot` opcode (`xnu/bsd/sys/snapshot.h`): create a point-in-time CoW snapshot (`0x01`).
pub const SNAPSHOT_OP_CREATE: u32 = 0x01;

/// `#518 fs_snapshot` opcode (`xnu/bsd/sys/snapshot.h`): delete an existing snapshot (`0x02`).
pub const SNAPSHOT_OP_DELETE: u32 = 0x02;

/// `#518 fs_snapshot` opcode (`xnu/bsd/sys/snapshot.h`): rename an existing snapshot (`0x03`).
pub const SNAPSHOT_OP_RENAME: u32 = 0x03;

/// `#518 fs_snapshot` opcode (`xnu/bsd/sys/snapshot.h`): validate/mount an existing snapshot (`0x04`).
pub const SNAPSHOT_OP_MOUNT: u32 = 0x04;

/// `#518 fs_snapshot` opcode (`xnu/bsd/sys/snapshot.h`): revert directory tree to snapshot state (`0x05`).
pub const SNAPSHOT_OP_REVERT: u32 = 0x05;

/// `#518 fs_snapshot` opcode (`xnu/bsd/sys/snapshot.h`): tag snapshot as root snapshot (`0x06`).
pub const SNAPSHOT_OP_ROOT: u32 = 0x06;

/// `#518 fs_snapshot` opcode: list NUL-separated snapshot names attached to `dirfd` (`0x07`).
pub const SNAPSHOT_OP_LIST: u32 = 0x07;

/// Maximum concurrent generic VFS point-in-time snapshots across the kernel (`16`).
pub const MAX_VFS_SNAPSHOTS: usize = 16;

/// Maximum UTF-8 byte length of a VFS snapshot name (`64`).
pub const MAX_SNAPSHOT_NAME_LEN: usize = 64;

/// Maximum user C-string pathname length accepted by VFS snapshot/copy/exchange/search syscalls (`1024`).
pub const VFS_SNAP_PATH_MAX: usize = 1024;

/// Maximum recursive directory tree capture depth for `create_snapshot_raw` (`8`).
pub const VFS_SNAP_MAX_DEPTH: usize = 8;

/// Maximum recursive directory tree scan depth for `searchfs_raw` (`32`).
pub const SEARCHFS_MAX_TREE_DEPTH: usize = 32;

/// Hard upper bound on matches returned by a single `searchfs_raw` query (`64`).
pub const SEARCHFS_MAX_MATCHES: usize = 64;

/// `#227 copyfile` flag (`copyfile.h`): propagate extended ACL / `kauth_filesec` security (`1 << 0`).
pub const COPYFILE_ACL: u32 = 1 << 0;

/// `#227 copyfile` flag (`copyfile.h`): propagate POSIX file permission bits (`1 << 1`).
pub const COPYFILE_STAT: u32 = 1 << 1;

/// `#227 copyfile` flag (`copyfile.h`): propagate extended attributes (`xattrs`) (`1 << 2`).
pub const COPYFILE_XATTR: u32 = 1 << 2;

/// `#227 copyfile` flag (`copyfile.h`): copy regular file data payload (`1 << 3`).
pub const COPYFILE_DATA: u32 = 1 << 3;

/// `#227 copyfile` composite mask (`COPYFILE_ACL | COPYFILE_STAT | COPYFILE_XATTR | COPYFILE_DATA = 0x0F`).
pub const COPYFILE_ALL: u32 = 0x0F;

/// `#227 copyfile` flag (`copyfile.h`): fail with `EEXIST` if destination path already exists (`1 << 17`).
pub const COPYFILE_EXCL: u32 = 1 << 17;

/// Darwin `FSOPT_NOFOLLOW` (`xnu/bsd/sys/attr.h`): do not follow leaf symbolic links (`0x01`).
pub const FSOPT_NOFOLLOW: u32 = 0x01;

/// Fixed UTF-8 preview buffer capacity inside `SearchfsMatchWire` (`40` bytes).
pub const SEARCHFS_PREVIEW_CAP: usize = 40;

/// Canonical wire byte size of `SearchfsMatchWire` (`64` bytes).
pub const SEARCHFS_MATCH_WIRE_LEN: usize = 64;

/// Default regular-file mode (`S_IFREG | 0644`) applied when `copyfile` creates a destination without `COPYFILE_STAT`.
pub const COPYFILE_DEFAULT_REG_MODE: u16 = 0o100644;

/// 64-byte `#225 searchfs` catalog match wire record:
/// - `[0..8]`   `ino`: 64-bit little-endian `st_ino`
/// - `[8..16]`  `size`: 64-bit little-endian file byte length
/// - `[16..20]` `mode`: 32-bit little-endian POSIX `st_mode`
/// - `[20..24]` `path_len`: 32-bit little-endian full matched path byte length
/// - `[24..64]` `path_preview`: 40-byte NUL-padded UTF-8 matched path preview
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchfsMatchWire {
    pub ino: u64,
    pub size: u64,
    pub mode: u32,
    pub path_len: u32,
    pub path_preview: [u8; 40],
}

const _: () = assert!(core::mem::size_of::<SearchfsMatchWire>() == SEARCHFS_MATCH_WIRE_LEN);

impl Default for SearchfsMatchWire {
    #[inline]
    fn default() -> Self {
        Self {
            ino: 0,
            size: 0,
            mode: 0,
            path_len: 0,
            path_preview: [0u8; SEARCHFS_PREVIEW_CAP],
        }
    }
}

impl SearchfsMatchWire {
    pub const SIZE: usize = SEARCHFS_MATCH_WIRE_LEN;

    /// Constructs a `SearchfsMatchWire` from stat metadata and a matched VFS path,
    /// truncating `path_preview` cleanly on a UTF-8 codepoint boundary when `full_path.len() > 40`.
    pub fn from_match(ino: u64, size: u64, mode: u32, full_path: &str) -> Self {
        let mut path_preview = [0u8; SEARCHFS_PREVIEW_CAP];
        let mut take = full_path.len().min(SEARCHFS_PREVIEW_CAP);
        while take > 0 && !full_path.is_char_boundary(take) {
            take -= 1;
        }
        path_preview[..take].copy_from_slice(&full_path.as_bytes()[..take]);
        Self {
            ino,
            size,
            mode,
            path_len: full_path.len() as u32,
            path_preview,
        }
    }

    /// Encodes `self` into a 64-byte little-endian `SearchfsMatchWire` buffer.
    #[inline]
    pub fn encode(&self) -> [u8; 64] {
        let mut out = [0u8; SEARCHFS_MATCH_WIRE_LEN];
        out[0..8].copy_from_slice(&self.ino.to_le_bytes());
        out[8..16].copy_from_slice(&self.size.to_le_bytes());
        out[16..20].copy_from_slice(&self.mode.to_le_bytes());
        out[20..24].copy_from_slice(&self.path_len.to_le_bytes());
        out[24..64].copy_from_slice(&self.path_preview);
        out
    }

    /// Decodes a 64-byte little-endian `SearchfsMatchWire` record from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < SEARCHFS_MATCH_WIRE_LEN {
            return None;
        }
        let mut path_preview = [0u8; SEARCHFS_PREVIEW_CAP];
        path_preview.copy_from_slice(&raw[24..64]);
        Some(Self {
            ino: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            size: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            mode: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            path_len: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            path_preview,
        })
    }

    /// Returns the valid UTF-8 path preview slice stored in `path_preview`.
    #[inline]
    pub fn preview_str(&self) -> &str {
        let limit = if self.path_len == 0 {
            self.path_preview.len()
        } else {
            (self.path_len as usize).min(self.path_preview.len())
        };
        let slice = &self.path_preview[..limit];
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        match core::str::from_utf8(&slice[..end]) {
            Ok(s) => s,
            Err(e) => core::str::from_utf8(&slice[..e.valid_up_to()]).unwrap_or(""),
        }
    }
}

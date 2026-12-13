#![forbid(unsafe_code)]

//! Stage M112 (`v21.2.0`) — Darwin Generic VFS `#165 quotactl` (`QCMD` / `dqblk` UID/GID Quota
//! Governance), `#196 getdirentries` / `#222 getdirentriesattr`, `#226 delete` & `#205 undelete`
//! Whiteout Recovery, & `sysctl kern.vfs_quota_summary` (`[1, 193]`) ABI Constants & Wire Codecs.

/// Darwin BSD syscall `#165 quotactl(const char *path, int cmd, int uid, caddr_t arg)`.
pub const SYS_QUOTACTL: u32 = 165;
pub const SYS_QUOTACTL_NUM: u32 = SYS_QUOTACTL;

/// Darwin BSD syscall `#196 getdirentries(int fd, char *buf, u_int count, long *basep)`.
pub const SYS_GETDIRENTRIES: u32 = 196;
pub const SYS_GETDIRENTRIES_NUM: u32 = SYS_GETDIRENTRIES;

/// Darwin BSD syscall `#205 undelete(user_addr_t path)`.
pub const SYS_UNDELETE: u32 = 205;
pub const SYS_UNDELETE_NUM: u32 = SYS_UNDELETE;

/// Darwin BSD syscall `#222 getdirentriesattr(int fd, struct attrlist *alist, void *attrbuf, size_t attrbufsize, u_long *count, u_long *basep, u_long *newstate, u_long options)`.
pub const SYS_GETDIRENTRIESATTR: u32 = 222;
pub const SYS_GETDIRENTRIESATTR_NUM: u32 = SYS_GETDIRENTRIESATTR;

/// Darwin BSD syscall `#226 delete(user_addr_t path)`.
pub const SYS_DELETE: u32 = 226;
pub const SYS_DELETE_NUM: u32 = SYS_DELETE;

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.vfs_quota_summary` (`[1, 193]`).
pub const KERN_VFS_QUOTA_SUMMARY_OID: i32 = 193;
pub const CTL_KERN_VFS_QUOTA_SUMMARY: i32 = KERN_VFS_QUOTA_SUMMARY_OID;

/// Darwin quota subject type (`xnu/bsd/sys/quota.h`): per-UID user quota (`0`).
pub const USRQUOTA: i32 = 0;

/// Darwin quota subject type (`xnu/bsd/sys/quota.h`): per-GID group quota (`1`).
pub const GRPQUOTA: i32 = 1;

/// Total supported Darwin quota classes (`USRQUOTA` and `GRPQUOTA`).
pub const MAXQUOTAS: usize = 2;

/// `quotactl` major command (`xnu/bsd/sys/quota.h`): enable quotas (`0x0100`).
pub const Q_QUOTAON: i32 = 0x0100;

/// `quotactl` major command (`xnu/bsd/sys/quota.h`): disable quotas (`0x0200`).
pub const Q_QUOTAOFF: i32 = 0x0200;

/// `quotactl` major command (`xnu/bsd/sys/quota.h`): query quota limits and usage (`0x0300`).
pub const Q_GETQUOTA: i32 = 0x0300;

/// `quotactl` major command (`xnu/bsd/sys/quota.h`): configure quota limits and usage (`0x0400`).
pub const Q_SETQUOTA: i32 = 0x0400;

/// `quotactl` major command (`xnu/bsd/sys/quota.h`): update current quota usage counters (`0x0500`).
pub const Q_SETUSE: i32 = 0x0500;

/// `quotactl` major command (`xnu/bsd/sys/quota.h`): flush in-core quota state (`0x0600`).
pub const Q_SYNC: i32 = 0x0600;

/// `quotactl` major command (`xnu/bsd/sys/quota.h`): query active quota enablement status (`0x0700`).
pub const Q_QUOTASTAT: i32 = 0x0700;

/// Encodes a Darwin `QCMD(cmd, type)` composite `#165 quotactl` command integer.
#[inline]
pub const fn qcmd(cmd: i32, qtype: i32) -> i32 {
    (cmd & !0xFF) | (qtype & 0xFF)
}

/// Splits a composite Darwin `QCMD(cmd, type)` integer into `(cmd, qtype)`.
#[inline]
pub const fn split_qcmd(full_cmd: i32) -> (i32, i32) {
    (full_cmd & !0xFF, full_cmd & 0xFF)
}

/// Canonical wire byte length of a 64-byte Darwin 64-bit `dqblk` (`DqBlk64Wire`) payload.
pub const DQBLK64_WIRE_LEN: usize = 64;

/// Bounded capacity of the kernel-wide `#226 delete` / `#205 undelete` whiteout recovery table (`32`).
pub const MAX_WHITEOUT_STASH: usize = 32;

/// Maximum user C-string pathname length accepted by `#165 quotactl`, `#226 delete`, and `#205 undelete`.
pub const VFS_QUOTA_PATH_MAX: usize = 1024;

/// Legacy 32-bit Darwin `struct dirent` fixed header length (`d_ino: u32`, `d_reclen: u16`, `d_type: u8`, `d_namlen: u8`).
pub const DIRENT32_HDR_LEN: usize = 8;

/// Maximum entry name byte length in a legacy 32-bit Darwin `struct dirent` (`255`).
pub const DIRENT32_MAX_NAMLEN: usize = 255;

/// 64-byte Darwin LP64 `dqblk` quota wire record (`#165 quotactl` `Q_GETQUOTA` / `Q_SETQUOTA` / `Q_SETUSE`):
/// - `[0..8]`   `dqb_bhardlimit`: absolute byte hard limit (`0` = unlimited)
/// - `[8..16]`  `dqb_bsoftlimit`: byte soft limit
/// - `[16..24]` `dqb_curbytes`:   current charged byte usage
/// - `[24..28]` `dqb_ihardlimit`: absolute inode hard limit (`0` = unlimited)
/// - `[28..32]` `dqb_isoftlimit`: inode soft limit
/// - `[32..36]` `dqb_curinodes`:  current charged inode count
/// - `[36..40]` `dqb_btime`:      byte grace expiration timestamp
/// - `[40..44]` `dqb_itime`:      inode grace expiration timestamp
/// - `[44..48]` `dqb_id`:         subject UID (`USRQUOTA`) or GID (`GRPQUOTA`)
/// - `[48..52]` `dqb_flags`:      quota state/validity flags
/// - `[52..64]` `reserved[..12]`: trailing zero-padded wire reservation
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DqBlk64Wire {
    pub dqb_bhardlimit: u64,
    pub dqb_bsoftlimit: u64,
    pub dqb_curbytes: u64,
    pub dqb_ihardlimit: u32,
    pub dqb_isoftlimit: u32,
    pub dqb_curinodes: u32,
    pub dqb_btime: u32,
    pub dqb_itime: u32,
    pub dqb_id: u32,
    pub dqb_flags: u32,
    pub reserved: [u8; 16],
}

impl Default for DqBlk64Wire {
    #[inline]
    fn default() -> Self {
        Self {
            dqb_bhardlimit: 0,
            dqb_bsoftlimit: 0,
            dqb_curbytes: 0,
            dqb_ihardlimit: 0,
            dqb_isoftlimit: 0,
            dqb_curinodes: 0,
            dqb_btime: 0,
            dqb_itime: 0,
            dqb_id: 0,
            dqb_flags: 0,
            reserved: [0u8; 16],
        }
    }
}

impl DqBlk64Wire {
    pub const SIZE: usize = DQBLK64_WIRE_LEN;

    /// Encodes `self` into a 64-byte little-endian `DqBlk64Wire` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; 64] {
        let mut out = [0u8; DQBLK64_WIRE_LEN];
        out[0..8].copy_from_slice(&self.dqb_bhardlimit.to_le_bytes());
        out[8..16].copy_from_slice(&self.dqb_bsoftlimit.to_le_bytes());
        out[16..24].copy_from_slice(&self.dqb_curbytes.to_le_bytes());
        out[24..28].copy_from_slice(&self.dqb_ihardlimit.to_le_bytes());
        out[28..32].copy_from_slice(&self.dqb_isoftlimit.to_le_bytes());
        out[32..36].copy_from_slice(&self.dqb_curinodes.to_le_bytes());
        out[36..40].copy_from_slice(&self.dqb_btime.to_le_bytes());
        out[40..44].copy_from_slice(&self.dqb_itime.to_le_bytes());
        out[44..48].copy_from_slice(&self.dqb_id.to_le_bytes());
        out[48..52].copy_from_slice(&self.dqb_flags.to_le_bytes());
        out[52..64].copy_from_slice(&self.reserved[..12]);
        out
    }

    /// Decodes a 64-byte little-endian `DqBlk64Wire` wire buffer.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DQBLK64_WIRE_LEN {
            return None;
        }
        let mut reserved = [0u8; 16];
        reserved[..12].copy_from_slice(&raw[52..64]);
        Some(Self {
            dqb_bhardlimit: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            dqb_bsoftlimit: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            dqb_curbytes: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            dqb_ihardlimit: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            dqb_isoftlimit: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            dqb_curinodes: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            dqb_btime: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            dqb_itime: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            dqb_id: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
            dqb_flags: u32::from_le_bytes([raw[48], raw[49], raw[50], raw[51]]),
            reserved,
        })
    }
}

/// Computes the 4-byte-aligned record size of a legacy 32-bit Darwin `struct dirent`.
#[inline]
pub const fn dirent32_reclen(namlen: usize) -> usize {
    let clamped = if namlen > DIRENT32_MAX_NAMLEN {
        DIRENT32_MAX_NAMLEN
    } else {
        namlen
    };
    (DIRENT32_HDR_LEN + clamped + 1 + 3) & !3usize
}

/// Legacy 32-bit Darwin `struct dirent` (`!__DARWIN_64_BIT_INO_T`, `xnu/bsd/sys/dirent.h`) wire codec.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dirent32Wire {
    pub d_ino: u32,
    pub d_reclen: u16,
    pub d_type: u8,
    pub d_namlen: u8,
    pub d_name: [u8; 256],
}

impl Default for Dirent32Wire {
    #[inline]
    fn default() -> Self {
        Self {
            d_ino: 0,
            d_reclen: dirent32_reclen(0) as u16,
            d_type: 0,
            d_namlen: 0,
            d_name: [0u8; 256],
        }
    }
}

impl Dirent32Wire {
    /// Builds a 32-bit `Dirent32Wire` from `(ino, dtype, name)`.
    #[inline]
    pub fn from_entry(ino: u32, dtype: u8, name: &str) -> Self {
        let mut d_name = [0u8; 256];
        let take = name.len().min(DIRENT32_MAX_NAMLEN);
        d_name[..take].copy_from_slice(&name.as_bytes()[..take]);
        Self {
            d_ino: ino,
            d_reclen: dirent32_reclen(take) as u16,
            d_type: dtype,
            d_namlen: take as u8,
            d_name,
        }
    }

    /// Encodes `self` into `dst`, returning the number of bytes written (`d_reclen`).
    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> Option<usize> {
        let namlen = (self.d_namlen as usize).min(DIRENT32_MAX_NAMLEN);
        let reclen = dirent32_reclen(namlen);
        if dst.len() < reclen {
            return None;
        }
        dst[..reclen].fill(0);
        dst[0..4].copy_from_slice(&self.d_ino.to_le_bytes());
        dst[4..6].copy_from_slice(&(reclen as u16).to_le_bytes());
        dst[6] = self.d_type;
        dst[7] = namlen as u8;
        dst[8..8 + namlen].copy_from_slice(&self.d_name[..namlen]);
        Some(reclen)
    }

    /// Decodes a single 32-bit Darwin `struct dirent` record from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<(Self, usize)> {
        if raw.len() < DIRENT32_HDR_LEN {
            return None;
        }
        let d_ino = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let d_reclen = u16::from_le_bytes([raw[4], raw[5]]);
        let reclen = d_reclen as usize;
        let d_type = raw[6];
        let d_namlen = raw[7];
        let namlen = d_namlen as usize;
        if reclen < DIRENT32_HDR_LEN + namlen + 1 || raw.len() < reclen {
            return None;
        }
        let mut d_name = [0u8; 256];
        d_name[..namlen].copy_from_slice(&raw[8..8 + namlen]);
        Some((
            Self {
                d_ino,
                d_reclen,
                d_type,
                d_namlen,
                d_name,
            },
            reclen,
        ))
    }
}

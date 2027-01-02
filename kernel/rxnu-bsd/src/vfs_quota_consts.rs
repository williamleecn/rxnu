#![forbid(unsafe_code)]

//! Stage M112 (`v21.2.0`) & Wave 24 Track 7 (Phase 146) — Darwin Generic VFS `#165 quotactl`
//! (`bsd/sys/quota.h`: `QCMD` / `dqblk` UID/GID Quota Governance), `bsd/sys/ioccom.h` ioctl
//! encoding helpers, `bsd/sys/poll.h` poll event masks, `bsd/sys/file_internal.h` `DTYPE_*`
//! descriptor types, `#196 getdirentries` / `#222 getdirentriesattr`, `#226 delete` &
//! `#205 undelete` Whiteout Recovery, & `sysctl kern.vfs_quota_summary` (`[1, 193]`).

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

// ---- Darwin 25 `bsd/sys/quota.h` constants ----

/// Default inode quota grace time (`7 * 24 * 60 * 60` seconds = 1 week).
pub const MAX_IQ_TIME: u32 = 7 * 24 * 60 * 60;

/// Default disk byte quota grace time (`7 * 24 * 60 * 60` seconds = 1 week).
pub const MAX_DQ_TIME: u32 = 7 * 24 * 60 * 60;

/// Darwin quota subject type (`xnu/bsd/sys/quota.h`): per-UID user quota (`0`).
pub const USRQUOTA: i32 = 0;

/// Darwin quota subject type (`xnu/bsd/sys/quota.h`): per-GID group quota (`1`).
pub const GRPQUOTA: i32 = 1;

/// Total supported Darwin quota classes (`USRQUOTA` and `GRPQUOTA`).
pub const MAXQUOTAS: usize = 2;

/// Mask extracting the quota subcommand (type) from a `quotactl` `cmd` integer (`0x00ff`).
pub const SUBCMDMASK: i32 = 0x00ff;

/// Bit shift separating the major `Q_*` command from the quota subcommand (`8`).
pub const SUBCMDSHIFT: u32 = 8;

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

/// Quota hash file format version (`QF_VERSION = 1`).
pub const QF_VERSION: u32 = 1;

/// Quota hash file header tag string (`QF_STRING_TAG`).
pub const QF_STRING_TAG: &str = "QUOTA HASH FILE";

/// `quotafile.qf_qflags`: `Q_QUOTAON` in progress (`0x01`).
pub const QTF_OPENING: u8 = 0x01;

/// `quotafile.qf_qflags`: `Q_QUOTAOFF` in progress (`0x02`).
pub const QTF_CLOSING: u8 = 0x02;

/// `quotafile.qf_qflags`: waiting for quota state transition (`0x04`).
pub const QTF_WANTED: u8 = 0x04;

/// `dquot.dq_lflags`: this quota locked (no modifications, `0x01`).
pub const DQ_LLOCK: u16 = 0x01;

/// `dquot.dq_lflags`: wakeup on unlock (`0x02`).
pub const DQ_LWANT: u16 = 0x02;

/// `dquot.dq_flags`: this quota modified since read (`0x01`).
pub const DQ_MOD: u16 = 0x01;

/// `dquot.dq_flags`: no limits here, just usage (`0x02`).
pub const DQ_FAKE: u16 = 0x02;

/// `dquot.dq_flags`: has been warned about block limit (`0x04`).
pub const DQ_BLKS: u16 = 0x04;

/// `dquot.dq_flags`: has been warned about inode limit (`0x08`).
pub const DQ_INODS: u16 = 0x08;

/// Encodes a Darwin `QCMD(cmd, type)` composite `#165 quotactl` command integer.
#[inline]
pub const fn qcmd(cmd: i32, qtype: i32) -> i32 {
    (cmd & !SUBCMDMASK) | (qtype & SUBCMDMASK)
}

/// Splits a composite Darwin `QCMD(cmd, type)` integer into `(cmd, qtype)`.
#[inline]
pub const fn split_qcmd(full_cmd: i32) -> (i32, i32) {
    (full_cmd & !SUBCMDMASK, full_cmd & SUBCMDMASK)
}

/// Alias for [`split_qcmd`]: splits a composite Darwin `QCMD` into `(cmd, qtype)`.
#[inline]
pub const fn qcmd_split(full_cmd: i32) -> (i32, i32) {
    split_qcmd(full_cmd)
}

// ---- Darwin 25 `bsd/sys/ioccom.h` ioctl encoding constants & helpers ----

/// Parameter length mask in bits `[16..29]` (13 bits, `0x1fff`).
pub const IOCPARM_MASK: u64 = 0x1fff;

/// Maximum ioctl argument size (`IOCPARM_MASK + 1 = 8192` bytes, `xnu/bsd/sys/ioccom.h`).
pub const IOCPARM_MAX: usize = (IOCPARM_MASK + 1) as usize;

/// No parameters (`_IO`).
pub const IOC_VOID: u64 = 0x2000_0000;

/// Copy parameters out (`_IOR`).
pub const IOC_OUT: u64 = 0x4000_0000;

/// Copy parameters in (`_IOW`).
pub const IOC_IN: u64 = 0x8000_0000;

/// Copy parameters in and out (`_IOWR`).
pub const IOC_INOUT: u64 = IOC_IN | IOC_OUT;

/// Direction bit mask (`IOC_VOID | IOC_OUT | IOC_IN`).
pub const IOC_DIRMASK: u64 = 0xe000_0000;

/// Encodes a Darwin `_IOC(inout, group, num, size)` ioctl request number.
#[inline]
pub const fn darwin_ioc(inout: u64, group: u8, num: u8, size: usize) -> u64 {
    inout | (((size as u64) & IOCPARM_MASK) << 16) | ((group as u64) << 8) | (num as u64)
}

/// Encodes a Darwin `_IO(group, num)` ioctl request number (no parameter).
#[inline]
pub const fn darwin_io(group: u8, num: u8) -> u64 {
    darwin_ioc(IOC_VOID, group, num, 0)
}

/// Encodes a Darwin `_IOR(group, num, size)` ioctl request number (read from kernel).
#[inline]
pub const fn darwin_ior(group: u8, num: u8, size: usize) -> u64 {
    darwin_ioc(IOC_OUT, group, num, size)
}

/// Encodes a Darwin `_IOW(group, num, size)` ioctl request number (write to kernel).
#[inline]
pub const fn darwin_iow(group: u8, num: u8, size: usize) -> u64 {
    darwin_ioc(IOC_IN, group, num, size)
}

/// Encodes a Darwin `_IOWR(group, num, size)` ioctl request number (bidirectional).
#[inline]
pub const fn darwin_iowr(group: u8, num: u8, size: usize) -> u64 {
    darwin_ioc(IOC_INOUT, group, num, size)
}

/// Extracts the parameter byte length from a Darwin ioctl request (`IOCPARM_LEN`).
#[inline]
pub const fn darwin_iocparm_len(cmd: u64) -> usize {
    ((cmd >> 16) & IOCPARM_MASK) as usize
}

/// Extracts the ioctl group byte from a Darwin ioctl request (`IOCGROUP`).
#[inline]
pub const fn darwin_iocgroup(cmd: u64) -> u8 {
    ((cmd >> 8) & 0xff) as u8
}

/// Masks out the parameter length bits of a Darwin ioctl request (`IOCBASECMD`).
#[inline]
pub const fn darwin_iocbasecmd(cmd: u64) -> u64 {
    cmd & !(IOCPARM_MASK << 16)
}

// ---- Darwin 25 `bsd/sys/poll.h` event masks ----

/// Any readable data available (`0x0001`).
pub const POLLIN: i16 = 0x0001;

/// OOB/Urgent readable data (`0x0002`).
pub const POLLPRI: i16 = 0x0002;

/// File descriptor is writeable (`0x0004`).
pub const POLLOUT: i16 = 0x0004;

/// Non-OOB/URG data available (`0x0040`).
pub const POLLRDNORM: i16 = 0x0040;

/// No write type differentiation (`POLLOUT`).
pub const POLLWRNORM: i16 = POLLOUT;

/// OOB/Urgent readable data (`0x0080`).
pub const POLLRDBAND: i16 = 0x0080;

/// OOB/Urgent data can be written (`0x0100`).
pub const POLLWRBAND: i16 = 0x0100;

/// File may have been extended (`0x0200`).
pub const POLLEXTEND: i16 = 0x0200;

/// File attributes may have changed (`0x0400`).
pub const POLLATTRIB: i16 = 0x0400;

/// (Un)link/rename may have happened (`0x0800`).
pub const POLLNLINK: i16 = 0x0800;

/// File's contents may have changed (`0x1000`).
pub const POLLWRITE: i16 = 0x1000;

/// Some poll error occurred (`0x0008`).
pub const POLLERR: i16 = 0x0008;

/// File descriptor was "hung up" (`0x0010`).
pub const POLLHUP: i16 = 0x0010;

/// Requested events invalid (`0x0020`).
pub const POLLNVAL: i16 = 0x0020;

/// Standard POSIX/Darwin poll event mask (`POLLSTANDARD`).
pub const POLLSTANDARD: i16 = POLLIN
    | POLLPRI
    | POLLOUT
    | POLLRDNORM
    | POLLRDBAND
    | POLLWRBAND
    | POLLERR
    | POLLHUP
    | POLLNVAL;

// ---- Darwin 25 `bsd/sys/file_internal.h` descriptor `file_type_t` values ----

/// Descriptor type: vnode / file (`DTYPE_VNODE = 1`).
pub const DTYPE_VNODE: u32 = 1;

/// Descriptor type: socket (`DTYPE_SOCKET = 2`).
pub const DTYPE_SOCKET: u32 = 2;

/// Descriptor type: POSIX shared memory (`DTYPE_PSXSHM = 3`).
pub const DTYPE_PSXSHM: u32 = 3;

/// Descriptor type: POSIX semaphore (`DTYPE_PSXSEM = 4`).
pub const DTYPE_PSXSEM: u32 = 4;

/// Descriptor type: kqueue (`DTYPE_KQUEUE = 5`).
pub const DTYPE_KQUEUE: u32 = 5;

/// Descriptor type: pipe (`DTYPE_PIPE = 6`).
pub const DTYPE_PIPE: u32 = 6;

/// Descriptor type: fsevents (`DTYPE_FSEVENTS = 7`).
pub const DTYPE_FSEVENTS: u32 = 7;

/// Descriptor type: AppleTalk, obsolete (`DTYPE_ATALK = 8`).
pub const DTYPE_ATALK: u32 = 8;

/// Descriptor type: networking policy (`DTYPE_NETPOLICY = 9`).
pub const DTYPE_NETPOLICY: u32 = 9;

/// Descriptor type: Skywalk channel (`DTYPE_CHANNEL = 10`).
pub const DTYPE_CHANNEL: u32 = 10;

/// Descriptor type: Skywalk nexus (`DTYPE_NEXUS = 11`).
pub const DTYPE_NEXUS: u32 = 11;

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

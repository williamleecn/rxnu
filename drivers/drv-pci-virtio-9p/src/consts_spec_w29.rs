#![forbid(unsafe_code)]

//! Wave 29 Track 2 (Phase 176) — OASIS VirtIO 1.2 §5.9 `virtio-9p` & Complete `9P2000.L`
//! Message Type IDs, QID Type Bits, `DOTL` Open Flags, `GETATTR` Mask Bits, and Pure LE
//! Wire Codecs.

use super::*;

/// OASIS VirtIO 1.2 Device ID for `virtio-9p` (`9`).
pub const VIRTIO_ID_9P: u32 = 9;
/// OASIS VirtIO 1.2 §5.9.3 `VIRTIO_9P_F_MOUNT_TAG` feature bit position (`0`).
pub const VIRTIO_9P_F_MOUNT_TAG_BIT: u32 = 0;
/// Driver-side practical maximum mount tag length (`32` bytes).
pub const VIRTIO_9P_MAX_TAG_LEN: usize = 32;
/// OASIS VirtIO 1.2 §5.9.4 `tag_len` field is a `le16`, allowing up to `u16::MAX` bytes.
pub const VIRTIO_9P_SPEC_MAX_TAG_LEN: u16 = u16::MAX;

/// `9P2000.L` QID wire size in bytes (`[type: u8, version: u32 LE, path: u64 LE]`).
pub const P9_QID_BYTES: usize = 13;
/// `9P2000.L` `Rlerror` (`7`) wire size in bytes (`[header: 7, ecode: u32 LE]`).
pub const P9_RLERROR_MSG_BYTES: usize = P9_HEADER_BYTES + 4;

/// Complete `9P2000.L` Request (`T*`) and Response (`R* = T* + 1`) message type IDs.
pub const P9_TLERROR: u8 = 6;
pub const P9_TSTATFS: u8 = 8;
pub const P9_RSTATFS: u8 = 9;
pub const P9_TLOPEN: u8 = 12;
pub const P9_RLOPEN: u8 = 13;
pub const P9_TLCREATE: u8 = 14;
pub const P9_RLCREATE: u8 = 15;
pub const P9_TSYMLINK: u8 = 16;
pub const P9_RSYMLINK: u8 = 17;
pub const P9_TMKNOD: u8 = 18;
pub const P9_RMKNOD: u8 = 19;
pub const P9_TRENAME: u8 = 20;
pub const P9_RRENAME: u8 = 21;
pub const P9_TREADLINK: u8 = 22;
pub const P9_RREADLINK: u8 = 23;
pub const P9_TGETATTR: u8 = 24;
pub const P9_RGETATTR: u8 = 25;
pub const P9_TSETATTR: u8 = 26;
pub const P9_RSETATTR: u8 = 27;
pub const P9_TXATTRWALK: u8 = 30;
pub const P9_RXATTRWALK: u8 = 31;
pub const P9_TXATTRCREATE: u8 = 32;
pub const P9_RXATTRCREATE: u8 = 33;
pub const P9_TREADDIR: u8 = 40;
pub const P9_RREADDIR: u8 = 41;
pub const P9_TFSYNC: u8 = 50;
pub const P9_RFSYNC: u8 = 51;
pub const P9_TLOCK: u8 = 52;
pub const P9_RLOCK: u8 = 53;
pub const P9_TGETLOCK: u8 = 54;
pub const P9_RGETLOCK: u8 = 55;
pub const P9_TLINK: u8 = 70;
pub const P9_RLINK: u8 = 71;
pub const P9_TMKDIR: u8 = 72;
pub const P9_RMKDIR: u8 = 73;
pub const P9_TRENAMEAT: u8 = 74;
pub const P9_RRENAMEAT: u8 = 75;
pub const P9_TUNLINKAT: u8 = 76;
pub const P9_RUNLINKAT: u8 = 77;
pub const P9_TAUTH: u8 = 102;
pub const P9_RAUTH: u8 = 103;
pub const P9_TERROR: u8 = 106;
pub const P9_TFLUSH: u8 = 108;
pub const P9_RFLUSH: u8 = 109;
pub const P9_TWALK: u8 = 110;
pub const P9_RWALK: u8 = 111;
pub const P9_TOPEN: u8 = 112;
pub const P9_ROPEN: u8 = 113;
pub const P9_TCREATE: u8 = 114;
pub const P9_RCREATE: u8 = 115;
pub const P9_TREAD: u8 = 116;
pub const P9_RREAD: u8 = 117;
pub const P9_TWRITE: u8 = 118;
pub const P9_RWRITE: u8 = 119;
pub const P9_TREMOVE: u8 = 122;
pub const P9_RREMOVE: u8 = 123;
pub const P9_TSTAT: u8 = 124;
pub const P9_RSTAT: u8 = 125;
pub const P9_TWSTAT: u8 = 126;
pub const P9_RWSTAT: u8 = 127;

/// `9P2000.L` QID type bits (`P9_QTDIR = 0x80` defined in `consts.rs`).
pub const P9_QTAPPEND: u8 = 0x40;
pub const P9_QTEXCL: u8 = 0x20;
pub const P9_QTMOUNT: u8 = 0x10;
pub const P9_QTAUTH: u8 = 0x08;
pub const P9_QTTMP: u8 = 0x04;
pub const P9_QTSYMLINK: u8 = 0x02;
pub const P9_QTFILE: u8 = 0x00;

/// `9P2000.L` `DOTL` open flags (`Tlopen` / `Tlcreate`).
pub const P9_DOTL_RDONLY: u32 = 0x0000_0000;
pub const P9_DOTL_WRONLY: u32 = 0x0000_0001;
pub const P9_DOTL_RDWR: u32 = 0x0000_0002;
pub const P9_DOTL_NOACCESS: u32 = 0x0000_0003;
pub const P9_DOTL_CREATE: u32 = 0x0000_0040;
pub const P9_DOTL_EXCL: u32 = 0x0000_0080;
pub const P9_DOTL_NOCTTY: u32 = 0x0000_0100;
pub const P9_DOTL_TRUNC: u32 = 0x0000_0200;
pub const P9_DOTL_APPEND: u32 = 0x0000_0400;
pub const P9_DOTL_NONBLOCK: u32 = 0x0000_0800;
pub const P9_DOTL_DSYNC: u32 = 0x0000_1000;
pub const P9_DOTL_FASYNC: u32 = 0x0000_2000;
pub const P9_DOTL_DIRECT: u32 = 0x0000_4000;
pub const P9_DOTL_LARGEFILE: u32 = 0x0000_8000;
pub const P9_DOTL_DIRECTORY: u32 = 0x0001_0000;
pub const P9_DOTL_NOFOLLOW: u32 = 0x0002_0000;
pub const P9_DOTL_NOATIME: u32 = 0x0004_0000;
pub const P9_DOTL_CLOEXEC: u32 = 0x0008_0000;
pub const P9_DOTL_SYNC: u32 = 0x0010_0000;

/// `9P2000.L` `Tgetattr` request mask bits and aggregate masks.
pub const P9_GETATTR_MODE: u64 = 0x0000_0001;
pub const P9_GETATTR_NLINK: u64 = 0x0000_0002;
pub const P9_GETATTR_UID: u64 = 0x0000_0004;
pub const P9_GETATTR_GID: u64 = 0x0000_0008;
pub const P9_GETATTR_RDEV: u64 = 0x0000_0010;
pub const P9_GETATTR_ATIME: u64 = 0x0000_0020;
pub const P9_GETATTR_MTIME: u64 = 0x0000_0040;
pub const P9_GETATTR_CTIME: u64 = 0x0000_0080;
pub const P9_GETATTR_INO: u64 = 0x0000_0100;
pub const P9_GETATTR_SIZE: u64 = 0x0000_0200;
pub const P9_GETATTR_BLOCKS: u64 = 0x0000_0400;
pub const P9_GETATTR_BTIME: u64 = 0x0000_0800;
pub const P9_GETATTR_GEN: u64 = 0x0000_1000;
pub const P9_GETATTR_DATA_VERSION: u64 = 0x0000_2000;
pub const P9_GETATTR_BASIC: u64 = 0x0000_07FF;
pub const P9_GETATTR_ALL: u64 = 0x0000_3FFF;

/// Returns `true` if `msg_id` is a valid `9P2000.L` request (`T*`, even ID).
#[inline]
pub const fn p9_msg_is_request(msg_id: u8) -> bool {
    matches!(
        msg_id,
        P9_TSTATFS
            | P9_TLOPEN
            | P9_TLCREATE
            | P9_TSYMLINK
            | P9_TMKNOD
            | P9_TRENAME
            | P9_TREADLINK
            | P9_TGETATTR
            | P9_TSETATTR
            | P9_TXATTRWALK
            | P9_TXATTRCREATE
            | P9_TREADDIR
            | P9_TFSYNC
            | P9_TLOCK
            | P9_TGETLOCK
            | P9_TLINK
            | P9_TMKDIR
            | P9_TRENAMEAT
            | P9_TUNLINKAT
            | P9_TVERSION
            | P9_TAUTH
            | P9_TATTACH
            | P9_TFLUSH
            | P9_TWALK
            | P9_TOPEN
            | P9_TCREATE
            | P9_TREAD
            | P9_TWRITE
            | P9_TCLUNK
            | P9_TREMOVE
            | P9_TSTAT
            | P9_TWSTAT
    )
}

/// Maps a valid `9P2000.L` request (`T*`) ID to its paired reply (`R* = T* + 1`).
#[inline]
pub const fn p9_reply_for_request(t_id: u8) -> Option<u8> {
    if p9_msg_is_request(t_id) {
        Some(t_id + 1)
    } else {
        None
    }
}

/// `11`-byte `9P2000.L` `Rlerror` (`7`) pure LE wire codec (`[size:u32, id:u8, tag:u16, ecode:u32]`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct P9RlerrorWire {
    pub tag: u16,
    pub ecode: u32,
}

impl P9RlerrorWire {
    pub const SIZE: usize = P9_RLERROR_MSG_BYTES;

    #[inline]
    pub const fn new(tag: u16, ecode: u32) -> Self {
        Self { tag, ecode }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        let hdr = P9HeaderWire::new(Self::SIZE as u32, P9_RLERROR, self.tag).encode();
        out[0..7].copy_from_slice(&hdr);
        out[7..11].copy_from_slice(&self.ecode.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let hdr = P9HeaderWire::decode(raw)?;
        if hdr.ptype != P9_RLERROR || (hdr.size as usize) < Self::SIZE {
            return None;
        }
        Some(Self {
            tag: hdr.tag,
            ecode: u32::from_le_bytes([raw[7], raw[8], raw[9], raw[10]]),
        })
    }
}

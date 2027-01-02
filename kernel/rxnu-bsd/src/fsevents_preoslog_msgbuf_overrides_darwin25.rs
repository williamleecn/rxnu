#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity module covering:
//! - `bsd/sys/fsevents.h` (constants, ioctl codes, `/dev/fsevents` binary TLV codec)
//! - `bsd/sys/fslog.h` (`FSLOG_KEY_LEVEL`, `FSLOG_VAL_FACILITY`)
//! - `bsd/sys/preoslog.h` (`PREOSLOG_MAGIC`, packed 14-byte `preoslog_header_t`)
//! - `bsd/sys/msgbuf.h` (`MSG_MAGIC`, circular `KernelMsgBufRing`)
//! - `bsd/sys/kern_overrides.h` (`SYS_OVERRIDE_*`, `SystemOverrideMaskTracker`)
//! - `bsd/sys/pgo.h` (`PGO_*`, network-order `pgo_metadata_footer`)
//!
//! Verified header names in `xnu-12377.121.6`:
//! - `fsevents.h` defines `FSE_IGNORE`/`FSE_REPORT`/`FSE_ASK` (no `FSE_ACTION_*`)
//!   and `FSEVENTS_GET_CURRENT_ID` (no `FSEVENTS_CURRENT_EVENT_ID`).
//! - `pgo.h` defines `PGO_RESET_ALL = 8` (no `PGO_RESET_COUNTERS`).

use alloc::vec::Vec;

pub const EINVAL: i32 = 22;

// --- bsd/sys/fsevents.h ---
pub const FSE_INVALID: i32 = -1;
pub const FSE_CREATE_FILE: i32 = 0;
pub const FSE_DELETE: i32 = 1;
pub const FSE_STAT_CHANGED: i32 = 2;
pub const FSE_RENAME: i32 = 3;
pub const FSE_CONTENT_MODIFIED: i32 = 4;
pub const FSE_EXCHANGE: i32 = 5;
pub const FSE_FINDER_INFO_CHANGED: i32 = 6;
pub const FSE_CREATE_DIR: i32 = 7;
pub const FSE_CHOWN: i32 = 8;
pub const FSE_XATTR_MODIFIED: i32 = 9;
pub const FSE_XATTR_REMOVED: i32 = 10;
pub const FSE_DOCID_CREATED: i32 = 11;
pub const FSE_DOCID_CHANGED: i32 = 12;
pub const FSE_UNMOUNT_PENDING: i32 = 13;
pub const FSE_CLONE: i32 = 14;
pub const FSE_ACTIVITY: i32 = 15;
pub const FSE_MAX_EVENTS: i32 = 16;
pub const FSE_ACCESS_GRANTED: i32 = FSE_INVALID;
pub const FSE_CONTENT_MODIFIED_NO_HLINK: i32 = 997;
pub const FSE_ALL_EVENTS: i32 = 998;
pub const FSE_EVENTS_DROPPED: i32 = 999;

pub const FSE_ACTIVITY_VERSION_1: u32 = 1;
pub const FSE_ACTIVITY_ATTR_DEV: u32 = 0x0000_0001;
pub const FSE_ACTIVITY_ATTR_INO: u32 = 0x0000_0002;
pub const FSE_ACTIVITY_ATTR_ORIGIN_ID: u32 = 0x0000_0004;
pub const FSE_ACTIVITY_ATTR_AGE: u32 = 0x0000_0008;
pub const FSE_ACTIVITY_ATTR_USE_STATE: u32 = 0x0000_0010;
pub const FSE_ACTIVITY_ATTR_URGENCY: u32 = 0x0000_0020;
pub const FSE_ACTIVITY_ATTR_SIZE: u32 = 0x0000_0040;

pub const FSE_TYPE_MASK: u16 = 0x0fff;
pub const FSE_FLAG_MASK: u16 = 0xf000;
pub const FSE_FLAG_SHIFT: u32 = 12;
pub const FSE_COMBINED_EVENTS: u16 = 0x0001;
pub const FSE_CONTAINS_DROPPED_EVENTS: u16 = 0x0002;

pub const fn fse_get_flags(raw_type: u16) -> u16 {
    (raw_type >> FSE_FLAG_SHIFT) & 0x000f
}

pub const FSE_IGNORE: u8 = 0;
pub const FSE_REPORT: u8 = 1;
pub const FSE_ASK: u8 = 2;

pub const fn fse_report_default(event_type: i32) -> u8 {
    if event_type == FSE_ACCESS_GRANTED { FSE_IGNORE } else { FSE_REPORT }
}

pub const FSE_ARG_VNODE: u16 = 0x0001;
pub const FSE_ARG_STRING: u16 = 0x0002;
pub const FSE_ARG_PATH: u16 = 0x0003;
pub const FSE_ARG_INT32: u16 = 0x0004;
pub const FSE_ARG_INT64: u16 = 0x0005;
pub const FSE_ARG_RAW: u16 = 0x0006;
pub const FSE_ARG_INO: u16 = 0x0007;
pub const FSE_ARG_UID: u16 = 0x0008;
pub const FSE_ARG_DEV: u16 = 0x0009;
pub const FSE_ARG_MODE: u16 = 0x000a;
pub const FSE_ARG_GID: u16 = 0x000b;
pub const FSE_ARG_FINFO: u16 = 0x000c;
pub const FSE_ARG_AUDIT_TOKEN: u16 = 0x000d;
pub const FSE_ARG_DONE: u16 = 0xb33f;
pub const FSE_MAX_ARGS: usize = 13;

pub const FSE_MODE_HLINK: u32 = 1u32 << 31;
pub const FSE_MODE_LAST_HLINK: u32 = 1u32 << 30;
pub const FSE_REMOTE_DIR_EVENT: u32 = 1u32 << 29;
pub const FSE_TRUNCATED_PATH: u32 = 1u32 << 28;
pub const FSE_MODE_CLONE: u32 = 1u32 << 27;

const IOCPARM_MASK: u64 = 0x1fff;
const IOC_VOID: u64 = 0x2000_0000;
const IOC_OUT: u64 = 0x4000_0000;
const IOC_IN: u64 = 0x8000_0000;

const fn darwin_io(group: u8, num: u8) -> u64 {
    IOC_VOID | ((group as u64) << 8) | (num as u64)
}
const fn darwin_ior(group: u8, num: u8, size: usize) -> u64 {
    IOC_OUT | (((size as u64) & IOCPARM_MASK) << 16) | ((group as u64) << 8) | (num as u64)
}
const fn darwin_iow(group: u8, num: u8, size: usize) -> u64 {
    IOC_IN | (((size as u64) & IOCPARM_MASK) << 16) | ((group as u64) << 8) | (num as u64)
}

/// LP64 `sizeof(fsevent_clone_args)` = 24; packed `sizeof(fsevent_dev_filter_args)` = 12.
pub const FSEVENT_CLONE_ARGS_SIZE: usize = 24;
pub const FSEVENT_DEV_FILTER_ARGS_SIZE: usize = 12;

pub const FSEVENTS_CLONE: u64 = darwin_iow(b's', 1, FSEVENT_CLONE_ARGS_SIZE);
pub const FSEVENTS_DEVICE_FILTER: u64 = darwin_iow(b's', 100, FSEVENT_DEV_FILTER_ARGS_SIZE);
pub const FSEVENTS_WANT_COMPACT_EVENTS: u64 = darwin_io(b's', 101);
pub const FSEVENTS_WANT_EXTENDED_INFO: u64 = darwin_io(b's', 102);
pub const FSEVENTS_GET_CURRENT_ID: u64 = darwin_ior(b's', 103, 8);
pub const FSEVENTS_UNMOUNT_PENDING_ACK: u64 = darwin_iow(b's', 104, 4);

/// A single TLV argument within a `/dev/fsevents` binary wire record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FseWireArg {
    pub arg_type: u16,
    pub data: Vec<u8>,
}

/// A decoded `/dev/fsevents` binary wire event record:
/// `[type: i32 LE][pid: i32 LE][args...][FSE_ARG_DONE: u16 LE]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FseWireRecord {
    pub event_type: i32,
    pub pid: i32,
    pub args: Vec<FseWireArg>,
}

/// Encodes an [`FseWireRecord`] into little-endian `/dev/fsevents` wire format,
/// terminating the argument list with `u16` `FSE_ARG_DONE` (`0xb33f`).
pub fn encode_fsevent_wire_record(record: &FseWireRecord) -> Result<Vec<u8>, i32> {
    if record.args.len() > FSE_MAX_ARGS {
        return Err(EINVAL);
    }
    let mut out = Vec::with_capacity(10 + record.args.len() * 8);
    out.extend_from_slice(&record.event_type.to_le_bytes());
    out.extend_from_slice(&record.pid.to_le_bytes());
    for arg in &record.args {
        if arg.arg_type == FSE_ARG_DONE {
            return Err(EINVAL);
        }
        let len = u16::try_from(arg.data.len()).map_err(|_| EINVAL)?;
        out.extend_from_slice(&arg.arg_type.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&arg.data);
    }
    out.extend_from_slice(&FSE_ARG_DONE.to_le_bytes());
    Ok(out)
}

/// Decodes consecutive `/dev/fsevents` wire records terminated by `FSE_ARG_DONE` (`0xb33f`).
pub fn decode_fsevent_wire_stream(bytes: &[u8]) -> Result<Vec<FseWireRecord>, i32> {
    let mut records = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if pos + 8 > bytes.len() {
            return Err(EINVAL);
        }
        let event_type = i32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        let pid = i32::from_le_bytes([bytes[pos + 4], bytes[pos + 5], bytes[pos + 6], bytes[pos + 7]]);
        pos += 8;

        let mut args = Vec::new();
        let mut terminated = false;
        while pos + 2 <= bytes.len() {
            let arg_type = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
            pos += 2;
            if arg_type == FSE_ARG_DONE {
                terminated = true;
                break;
            }
            if args.len() >= FSE_MAX_ARGS || pos + 2 > bytes.len() {
                return Err(EINVAL);
            }
            let arg_len = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]) as usize;
            pos += 2;
            if pos + arg_len > bytes.len() {
                return Err(EINVAL);
            }
            args.push(FseWireArg { arg_type, data: bytes[pos..pos + arg_len].to_vec() });
            pos += arg_len;
        }
        if !terminated {
            return Err(EINVAL);
        }
        records.push(FseWireRecord { event_type, pid, args });
    }
    Ok(records)
}

// --- bsd/sys/fslog.h ---
pub const FSLOG_KEY_LEVEL: &str = "Level";
pub const FSLOG_VAL_FACILITY: &str = "com.apple.system.fs";

// --- bsd/sys/preoslog.h ---
pub const PREOSLOG_MAGIC: u32 = u32::from_be_bytes(*b"LSOP");
pub const PREOSLOG_SYSCTL: &str = "kern.preoslog";
pub const PREOSLOG_SOURCE_IBOOT: u8 = 0;
pub const PREOSLOG_SOURCE_MACEFI: u8 = 1;
pub const PREOSLOG_SOURCE_MAX: u8 = 2;
pub const PREOSLOG_HEADER_SIZE: usize = 14;

/// Mirrors packed 14-byte `preoslog_header_t` in `bsd/sys/preoslog.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreoslogHeader {
    pub magic: u32,
    pub size: u32,
    pub offset: u32,
    pub source: u8,
    pub wrapped: u8,
}

impl PreoslogHeader {
    pub const fn new(size: u32, offset: u32, source: u8, wrapped: u8) -> Self {
        Self { magic: PREOSLOG_MAGIC, size, offset, source, wrapped }
    }

    pub const fn is_valid(&self) -> bool {
        self.magic == PREOSLOG_MAGIC
            && (self.size as usize) >= PREOSLOG_HEADER_SIZE
            && self.source < PREOSLOG_SOURCE_MAX
            && self.wrapped <= 1
    }

    pub fn to_le_bytes(&self) -> [u8; PREOSLOG_HEADER_SIZE] {
        let mut buf = [0u8; PREOSLOG_HEADER_SIZE];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..8].copy_from_slice(&self.size.to_le_bytes());
        buf[8..12].copy_from_slice(&self.offset.to_le_bytes());
        buf[12] = self.source;
        buf[13] = self.wrapped;
        buf
    }

    pub fn from_le_bytes(buf: &[u8]) -> Result<Self, i32> {
        if buf.len() < PREOSLOG_HEADER_SIZE {
            return Err(EINVAL);
        }
        let header = Self {
            magic: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            size: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            offset: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            source: buf[12],
            wrapped: buf[13],
        };
        if !header.is_valid() {
            return Err(EINVAL);
        }
        Ok(header)
    }
}

// --- bsd/sys/msgbuf.h ---
pub const MAX_MSG_BSIZE: usize = 1024 * 1024;
pub const MSG_MAGIC: u32 = 0x063061;

/// Circular kernel message buffer (`struct msgbuf`) supporting wrap-around
/// writes and reads without losing unread bytes until overwritten when full.
#[derive(Debug, Clone)]
pub struct KernelMsgBufRing {
    pub msg_magic: u32,
    buf: Vec<u8>,
    msg_bufx: usize,
    msg_bufr: usize,
    unread: usize,
}

impl KernelMsgBufRing {
    pub fn new(capacity: usize) -> Result<Self, i32> {
        if capacity == 0 || capacity > MAX_MSG_BSIZE {
            return Err(EINVAL);
        }
        Ok(Self {
            msg_magic: MSG_MAGIC,
            buf: alloc::vec![0u8; capacity],
            msg_bufx: 0,
            msg_bufr: 0,
            unread: 0,
        })
    }

    pub fn capacity(&self) -> usize { self.buf.len() }
    pub fn write_ptr(&self) -> usize { self.msg_bufx }
    pub fn read_ptr(&self) -> usize { self.msg_bufr }
    pub fn unread_len(&self) -> usize { self.unread }

    pub fn putc(&mut self, ch: u8) {
        let cap = self.buf.len();
        self.buf[self.msg_bufx] = ch;
        self.msg_bufx = (self.msg_bufx + 1) % cap;
        if self.unread == cap {
            self.msg_bufr = (self.msg_bufr + 1) % cap;
        } else {
            self.unread += 1;
        }
    }

    pub fn write_bytes(&mut self, data: &[u8]) {
        for &b in data {
            self.putc(b);
        }
    }

    pub fn read_unread(&mut self, max_len: usize) -> Vec<u8> {
        let to_read = max_len.min(self.unread);
        let cap = self.buf.len();
        let mut out = Vec::with_capacity(to_read);
        for _ in 0..to_read {
            out.push(self.buf[self.msg_bufr]);
            self.msg_bufr = (self.msg_bufr + 1) % cap;
        }
        self.unread -= to_read;
        out
    }

    pub fn peek_all(&self) -> Vec<u8> {
        let cap = self.buf.len();
        let mut out = Vec::with_capacity(self.unread);
        let mut idx = self.msg_bufr;
        for _ in 0..self.unread {
            out.push(self.buf[idx]);
            idx = (idx + 1) % cap;
        }
        out
    }
}

// --- bsd/sys/kern_overrides.h ---
pub const SYS_OVERRIDE_DISABLE: u64 = 1u64 << 63;
pub const SYS_OVERRIDE_IO_THROTTLE: u64 = 0x1;
pub const SYS_OVERRIDE_CPU_THROTTLE: u64 = 0x2;
pub const SYS_OVERRIDE_FAST_JETSAM: u64 = 0x4;
pub const SYS_OVERRIDE_FLAGS_MASK: u64 = SYS_OVERRIDE_DISABLE
    | SYS_OVERRIDE_IO_THROTTLE
    | SYS_OVERRIDE_CPU_THROTTLE
    | SYS_OVERRIDE_FAST_JETSAM;
const SYS_OVERRIDE_MECHANISM_MASK: u64 =
    SYS_OVERRIDE_IO_THROTTLE | SYS_OVERRIDE_CPU_THROTTLE | SYS_OVERRIDE_FAST_JETSAM;

/// Reference-counted tracker for concurrent `system_override()` calls.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SystemOverrideMaskTracker {
    io_throttle_refs: u32,
    cpu_throttle_refs: u32,
    fast_jetsam_refs: u32,
}

impl SystemOverrideMaskTracker {
    pub const fn new() -> Self {
        Self { io_throttle_refs: 0, cpu_throttle_refs: 0, fast_jetsam_refs: 0 }
    }

    pub const fn active_mask(&self) -> u64 {
        let mut mask = 0u64;
        if self.io_throttle_refs > 0 { mask |= SYS_OVERRIDE_IO_THROTTLE; }
        if self.cpu_throttle_refs > 0 { mask |= SYS_OVERRIDE_CPU_THROTTLE; }
        if self.fast_jetsam_refs > 0 { mask |= SYS_OVERRIDE_FAST_JETSAM; }
        mask
    }

    pub fn apply(&mut self, flags: u64) -> Result<u64, i32> {
        if (flags & !SYS_OVERRIDE_FLAGS_MASK) != 0 {
            return Err(EINVAL);
        }
        let mechanisms = flags & SYS_OVERRIDE_MECHANISM_MASK;
        if mechanisms == 0 {
            return Err(EINVAL);
        }
        let disabling = (flags & SYS_OVERRIDE_DISABLE) != 0;
        let bump = |slot: &mut u32| {
            *slot = if disabling { slot.saturating_sub(1) } else { slot.saturating_add(1) };
        };
        if (mechanisms & SYS_OVERRIDE_IO_THROTTLE) != 0 { bump(&mut self.io_throttle_refs); }
        if (mechanisms & SYS_OVERRIDE_CPU_THROTTLE) != 0 { bump(&mut self.cpu_throttle_refs); }
        if (mechanisms & SYS_OVERRIDE_FAST_JETSAM) != 0 { bump(&mut self.fast_jetsam_refs); }
        Ok(self.active_mask())
    }
}

// --- bsd/sys/pgo.h ---
pub const PGO_HIB: u32 = 1;
pub const PGO_WAIT_FOR_UNLOAD: u32 = 2;
pub const PGO_METADATA: u32 = 4;
/// Verbatim name in `bsd/sys/pgo.h` (not `PGO_RESET_COUNTERS`).
pub const PGO_RESET_ALL: u32 = 8;
pub const PGO_ALL_FLAGS: u32 = PGO_HIB | PGO_WAIT_FOR_UNLOAD | PGO_METADATA | PGO_RESET_ALL;
pub const PGO_METADATA_MAGIC: u32 = 0x6d65_7461;
pub const PGO_METADATA_FOOTER_SIZE: usize = 12;

/// Mirrors `struct pgo_metadata_footer` in `bsd/sys/pgo.h` (network byte order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PgoMetadataFooter {
    pub number_of_pairs: u32,
    pub offset_to_pairs: u32,
    pub magic: u32,
}

impl PgoMetadataFooter {
    pub const fn new(number_of_pairs: u32, offset_to_pairs: u32) -> Self {
        Self { number_of_pairs, offset_to_pairs, magic: PGO_METADATA_MAGIC }
    }

    pub fn to_be_bytes(&self) -> [u8; PGO_METADATA_FOOTER_SIZE] {
        let mut out = [0u8; PGO_METADATA_FOOTER_SIZE];
        out[0..4].copy_from_slice(&self.number_of_pairs.to_be_bytes());
        out[4..8].copy_from_slice(&self.offset_to_pairs.to_be_bytes());
        out[8..12].copy_from_slice(&self.magic.to_be_bytes());
        out
    }

    pub fn from_be_bytes(buf: &[u8]) -> Result<Self, i32> {
        if buf.len() < PGO_METADATA_FOOTER_SIZE {
            return Err(EINVAL);
        }
        let magic = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
        if magic != PGO_METADATA_MAGIC {
            return Err(EINVAL);
        }
        Ok(Self {
            number_of_pairs: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            offset_to_pairs: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            magic,
        })
    }
}

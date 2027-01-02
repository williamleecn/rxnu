#![forbid(unsafe_code)]

//! `ThreadSnapshotWire`, `MicroStackshotRecordWire`, Apple KCData Stackshot Stream Validator,
//! and Darwin 25 (`xnu-12377.121.6`) `osfmk/kern/kcdata.h` ABI Constants.

use super::*;

// ---------------------------------------------------------------------------
// Darwin 25 `osfmk/kern/kcdata.h` — Generic `KCDATA_TYPE_*` tags (lines 400..449)
// ---------------------------------------------------------------------------

pub const KCDATA_DESC_MAXLEN: usize = 32;
pub const KCDATA_FLAGS_STRUCT_PADDING_MASK: u64 = 0xF;
pub const KCDATA_FLAGS_STRUCT_HAS_PADDING: u64 = 0x80;
pub const KCDATA_ALIGNMENT_SIZE: usize = 0x10;

pub const KCDATA_TYPE_INVALID: u32 = 0x0;
pub const KCDATA_TYPE_STRING_DESC: u32 = 0x1;
pub const KCDATA_TYPE_UINT32_DESC: u32 = 0x2;
pub const KCDATA_TYPE_UINT64_DESC: u32 = 0x3;
pub const KCDATA_TYPE_INT32_DESC: u32 = 0x4;
pub const KCDATA_TYPE_INT64_DESC: u32 = 0x5;
pub const KCDATA_TYPE_BINDATA_DESC: u32 = 0x6;

pub const KCDATA_TYPE_ARRAY: u32 = 0x11;
/// Exact XNU spelling (`osfmk/kern/kcdata.h:412`).
pub const KCDATA_TYPE_TYPEDEFINTION: u32 = 0x12;
pub const KCDATA_TYPE_TYPEDEFINITION: u32 = KCDATA_TYPE_TYPEDEFINTION;
pub const KCDATA_TYPE_CONTAINER_BEGIN: u32 = 0x13;
pub const KCDATA_TYPE_CONTAINER_END: u32 = 0x14;

pub const KCDATA_TYPE_ARRAY_PAD0: u32 = 0x20;
pub const KCDATA_TYPE_ARRAY_PAD1: u32 = 0x21;
pub const KCDATA_TYPE_ARRAY_PAD2: u32 = 0x22;
pub const KCDATA_TYPE_ARRAY_PAD3: u32 = 0x23;
pub const KCDATA_TYPE_ARRAY_PAD4: u32 = 0x24;
pub const KCDATA_TYPE_ARRAY_PAD5: u32 = 0x25;
pub const KCDATA_TYPE_ARRAY_PAD6: u32 = 0x26;
pub const KCDATA_TYPE_ARRAY_PAD7: u32 = 0x27;
pub const KCDATA_TYPE_ARRAY_PAD8: u32 = 0x28;
pub const KCDATA_TYPE_ARRAY_PAD9: u32 = 0x29;
pub const KCDATA_TYPE_ARRAY_PADA: u32 = 0x2A;
pub const KCDATA_TYPE_ARRAY_PADB: u32 = 0x2B;
pub const KCDATA_TYPE_ARRAY_PADC: u32 = 0x2C;
pub const KCDATA_TYPE_ARRAY_PADD: u32 = 0x2D;
pub const KCDATA_TYPE_ARRAY_PADE: u32 = 0x2E;
pub const KCDATA_TYPE_ARRAY_PADF: u32 = 0x2F;

pub const KCDATA_TYPE_LIBRARY_LOADINFO: u32 = 0x30;
pub const KCDATA_TYPE_LIBRARY_LOADINFO64: u32 = 0x31;
pub const KCDATA_TYPE_TIMEBASE: u32 = 0x32;
pub const KCDATA_TYPE_MACH_ABSOLUTE_TIME: u32 = 0x33;
pub const KCDATA_TYPE_TIMEVAL: u32 = 0x34;
pub const KCDATA_TYPE_USECS_SINCE_EPOCH: u32 = 0x35;
/// Authentic Darwin 25 `KCDATA_TYPE_PID` (`osfmk/kern/kcdata.h:446`).
/// Legacy RXNU `stackshot_consts::KCDATA_TYPE_PID` (`0x0901`) is preserved in the parent module.
pub const KCDATA_TYPE_PID_DARWIN25: u32 = 0x36;
pub const KCDATA_TYPE_PROCNAME: u32 = 0x37;
pub const KCDATA_TYPE_NESTED_KCDATA: u32 = 0x38;
pub const KCDATA_TYPE_LIBRARY_AOTINFO: u32 = 0x39;

// ---------------------------------------------------------------------------
// Darwin 25 `KCDATA_BUFFER_BEGIN_*` magic markers (`osfmk/kern/kcdata.h:459..472`)
// (`KCDATA_BUFFER_BEGIN_STACKSHOT = 0x59A2_5807` is defined in `stackshot_consts.rs`.)
// ---------------------------------------------------------------------------

pub const KCDATA_BUFFER_BEGIN_CRASHINFO: u32 = 0xDEAD_F157;
pub const KCDATA_BUFFER_BEGIN_COMPRESSED: u32 = 0x434F_4D50;
pub const KCDATA_BUFFER_BEGIN_DELTA_STACKSHOT: u32 = 0xDE17_A59A;
pub const KCDATA_BUFFER_BEGIN_BTINFO: u32 = 0x4641_4E47;
pub const KCDATA_BUFFER_BEGIN_OS_REASON: u32 = 0x53A2_0900;
pub const KCDATA_BUFFER_BEGIN_XNUPOST_CONFIG: u32 = 0x1E21_C09F;
pub const XNUPOST_KCTYPE_TESTCONFIG: u32 = 0x1040;

// ---------------------------------------------------------------------------
// Darwin 25 `STACKSHOT_KCTYPE_*` & `STACKSHOT_KCCONTAINER_*` (`kcdata.h:481..575`)
// ---------------------------------------------------------------------------

pub const STACKSHOT_IO_NUM_PRIORITIES: usize = 4;
pub const STACKSHOT_MAX_THREAD_NAME_SIZE: usize = 64;

pub const STACKSHOT_KCTYPE_IOSTATS: u32 = 0x901;
pub const STACKSHOT_KCTYPE_GLOBAL_MEM_STATS: u32 = 0x902;
pub const STACKSHOT_KCCONTAINER_TASK: u32 = 0x903;
pub const STACKSHOT_KCCONTAINER_THREAD: u32 = 0x904;
pub const STACKSHOT_KCTYPE_TASK_SNAPSHOT: u32 = 0x905;
pub const STACKSHOT_KCTYPE_THREAD_SNAPSHOT: u32 = 0x906;
pub const STACKSHOT_KCTYPE_DONATING_PIDS: u32 = 0x907;
pub const STACKSHOT_KCTYPE_SHAREDCACHE_LOADINFO: u32 = 0x908;
pub const STACKSHOT_KCTYPE_THREAD_NAME: u32 = 0x909;
pub const STACKSHOT_KCTYPE_KERN_STACKFRAME: u32 = 0x90A;
pub const STACKSHOT_KCTYPE_KERN_STACKFRAME64: u32 = 0x90B;
pub const STACKSHOT_KCTYPE_USER_STACKFRAME: u32 = 0x90C;
pub const STACKSHOT_KCTYPE_USER_STACKFRAME64: u32 = 0x90D;
pub const STACKSHOT_KCTYPE_BOOTARGS: u32 = 0x90E;
pub const STACKSHOT_KCTYPE_OSVERSION: u32 = 0x90F;
pub const STACKSHOT_KCTYPE_KERN_PAGE_SIZE: u32 = 0x910;
pub const STACKSHOT_KCTYPE_JETSAM_LEVEL: u32 = 0x911;
pub const STACKSHOT_KCTYPE_DELTA_SINCE_TIMESTAMP: u32 = 0x912;
pub const STACKSHOT_KCTYPE_KERN_STACKLR: u32 = 0x913;
pub const STACKSHOT_KCTYPE_KERN_STACKLR64: u32 = 0x914;
pub const STACKSHOT_KCTYPE_USER_STACKLR: u32 = 0x915;
pub const STACKSHOT_KCTYPE_USER_STACKLR64: u32 = 0x916;
pub const STACKSHOT_KCTYPE_NONRUNNABLE_TIDS: u32 = 0x917;
pub const STACKSHOT_KCTYPE_NONRUNNABLE_TASKS: u32 = 0x918;
pub const STACKSHOT_KCTYPE_CPU_TIMES: u32 = 0x919;
pub const STACKSHOT_KCTYPE_STACKSHOT_DURATION: u32 = 0x91A;
pub const STACKSHOT_KCTYPE_STACKSHOT_FAULT_STATS: u32 = 0x91B;
pub const STACKSHOT_KCTYPE_KERNELCACHE_LOADINFO: u32 = 0x91C;
pub const STACKSHOT_KCTYPE_THREAD_WAITINFO: u32 = 0x91D;
pub const STACKSHOT_KCTYPE_THREAD_GROUP_SNAPSHOT: u32 = 0x91E;
pub const STACKSHOT_KCTYPE_THREAD_GROUP: u32 = 0x91F;
pub const STACKSHOT_KCTYPE_JETSAM_COALITION_SNAPSHOT: u32 = 0x920;
pub const STACKSHOT_KCTYPE_JETSAM_COALITION: u32 = 0x921;
pub const STACKSHOT_KCTYPE_THREAD_POLICY_VERSION: u32 = 0x922;
pub const STACKSHOT_KCTYPE_INSTRS_CYCLES: u32 = 0x923;
pub const STACKSHOT_KCTYPE_USER_STACKTOP: u32 = 0x924;
pub const STACKSHOT_KCTYPE_ASID: u32 = 0x925;
pub const STACKSHOT_KCTYPE_PAGE_TABLES: u32 = 0x926;
pub const STACKSHOT_KCTYPE_SYS_SHAREDCACHE_LAYOUT: u32 = 0x927;
pub const STACKSHOT_KCTYPE_THREAD_DISPATCH_QUEUE_LABEL: u32 = 0x928;
pub const STACKSHOT_KCTYPE_THREAD_TURNSTILEINFO: u32 = 0x929;
pub const STACKSHOT_KCTYPE_TASK_CPU_ARCHITECTURE: u32 = 0x92A;
pub const STACKSHOT_KCTYPE_LATENCY_INFO: u32 = 0x92B;
pub const STACKSHOT_KCTYPE_LATENCY_INFO_TASK: u32 = 0x92C;
pub const STACKSHOT_KCTYPE_LATENCY_INFO_THREAD: u32 = 0x92D;
pub const STACKSHOT_KCTYPE_LOADINFO64_TEXT_EXEC: u32 = 0x92E;
pub const STACKSHOT_KCTYPE_AOTCACHE_LOADINFO: u32 = 0x92F;
pub const STACKSHOT_KCTYPE_TRANSITIONING_TASK_SNAPSHOT: u32 = 0x930;
pub const STACKSHOT_KCCONTAINER_TRANSITIONING_TASK: u32 = 0x931;
pub const STACKSHOT_KCTYPE_USER_ASYNC_START_INDEX: u32 = 0x932;
pub const STACKSHOT_KCTYPE_USER_ASYNC_STACKLR64: u32 = 0x933;
pub const STACKSHOT_KCCONTAINER_PORTLABEL: u32 = 0x934;
pub const STACKSHOT_KCTYPE_PORTLABEL: u32 = 0x935;
pub const STACKSHOT_KCTYPE_PORTLABEL_NAME: u32 = 0x936;
pub const STACKSHOT_KCTYPE_DYLD_COMPACTINFO: u32 = 0x937;
pub const STACKSHOT_KCTYPE_SUSPENSION_INFO: u32 = 0x938;
pub const STACKSHOT_KCTYPE_SUSPENSION_SOURCE: u32 = 0x939;

pub const STACKSHOT_KCTYPE_TASK_DELTA_SNAPSHOT: u32 = 0x940;
pub const STACKSHOT_KCTYPE_THREAD_DELTA_SNAPSHOT: u32 = 0x941;
pub const STACKSHOT_KCCONTAINER_SHAREDCACHE: u32 = 0x942;
pub const STACKSHOT_KCTYPE_SHAREDCACHE_INFO: u32 = 0x943;
pub const STACKSHOT_KCTYPE_SHAREDCACHE_AOTINFO: u32 = 0x944;
pub const STACKSHOT_KCTYPE_SHAREDCACHE_ID: u32 = 0x945;
pub const STACKSHOT_KCTYPE_CODESIGNING_INFO: u32 = 0x946;
pub const STACKSHOT_KCTYPE_OS_BUILD_VERSION: u32 = 0x947;
pub const STACKSHOT_KCTYPE_KERN_EXCLAVES_THREADINFO: u32 = 0x948;
pub const STACKSHOT_KCCONTAINER_EXCLAVES: u32 = 0x949;
pub const STACKSHOT_KCCONTAINER_EXCLAVE_SCRESULT: u32 = 0x94A;
pub const STACKSHOT_KCTYPE_EXCLAVE_SCRESULT_INFO: u32 = 0x94B;
pub const STACKSHOT_KCCONTAINER_EXCLAVE_IPCSTACKENTRY: u32 = 0x94C;
pub const STACKSHOT_KCTYPE_EXCLAVE_IPCSTACKENTRY_INFO: u32 = 0x94D;
pub const STACKSHOT_KCTYPE_EXCLAVE_IPCSTACKENTRY_ECSTACK: u32 = 0x94E;
pub const STACKSHOT_KCCONTAINER_EXCLAVE_ADDRESSSPACE: u32 = 0x94F;
pub const STACKSHOT_KCTYPE_EXCLAVE_ADDRESSSPACE_INFO: u32 = 0x950;
pub const STACKSHOT_KCTYPE_EXCLAVE_ADDRESSSPACE_NAME: u32 = 0x951;
pub const STACKSHOT_KCCONTAINER_EXCLAVE_TEXTLAYOUT: u32 = 0x952;
pub const STACKSHOT_KCTYPE_EXCLAVE_TEXTLAYOUT_INFO: u32 = 0x953;
pub const STACKSHOT_KCTYPE_EXCLAVE_TEXTLAYOUT_SEGMENTS: u32 = 0x954;
pub const STACKSHOT_KCTYPE_KERN_EXCLAVES_CRASH_THREADINFO: u32 = 0x955;
pub const STACKSHOT_KCTYPE_LATENCY_INFO_CPU: u32 = 0x956;
pub const STACKSHOT_KCTYPE_TASK_EXEC_META: u32 = 0x957;
pub const STACKSHOT_KCTYPE_TASK_MEMORYSTATUS: u32 = 0x958;
pub const STACKSHOT_KCTYPE_MTEINFO_CELL: u32 = 0x959;
pub const STACKSHOT_KCTYPE_LATENCY_INFO_BUFFER: u32 = 0x95A;
pub const STACKSHOT_KCTYPE_VMRL_BLOCKING_RELS: u32 = 0x95B;
pub const STACKSHOT_KCTYPE_LOCK_STATE: u32 = 0x95C;

/// Bounds-checked parser for a 16-byte `kcdata_item` header.
///
/// Returns `Some((kcd_type, kcd_length, kcd_flags))` only if `buf` holds both
/// the 16-byte header and its declared `kcd_length` payload (`16 + kcd_length <= buf.len()`).
#[inline]
pub fn parse_kcdata_item_header(buf: &[u8]) -> Option<(u32, u32, u64)> {
    let (kcd_type, kcd_length, kcd_flags) = decode_kcdata_item_header(buf)?;
    let total = KCDATA_ITEM_HEADER_LEN.checked_add(kcd_length as usize)?;
    if total > buf.len() {
        return None;
    }
    Some((kcd_type, kcd_length, kcd_flags))
}

/// 32-byte `KCDATA_TYPE_THREAD_SNAPSHOT` (`0x0903`) wire payload.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadSnapshotWire {
    pub tid: u64,
    pub pid: u32,
    pub state: u32,
    pub user_rip: u64,
    pub user_rsp: u64,
}

const _: () = assert!(core::mem::size_of::<ThreadSnapshotWire>() == THREAD_SNAPSHOT_WIRE_LEN);

impl Default for ThreadSnapshotWire {
    fn default() -> Self {
        Self {
            tid: 0,
            pid: 0,
            state: STACKSHOT_THREAD_STATE_WAITING,
            user_rip: 0,
            user_rsp: 0,
        }
    }
}

impl ThreadSnapshotWire {
    pub const SIZE: usize = THREAD_SNAPSHOT_WIRE_LEN;

    /// Encodes `self` into a 32-byte little-endian `KCDATA_TYPE_THREAD_SNAPSHOT` payload.
    #[inline]
    pub fn encode(&self) -> [u8; THREAD_SNAPSHOT_WIRE_LEN] {
        let mut out = [0u8; THREAD_SNAPSHOT_WIRE_LEN];
        out[0..8].copy_from_slice(&self.tid.to_le_bytes());
        out[8..12].copy_from_slice(&self.pid.to_le_bytes());
        out[12..16].copy_from_slice(&self.state.to_le_bytes());
        out[16..24].copy_from_slice(&self.user_rip.to_le_bytes());
        out[24..32].copy_from_slice(&self.user_rsp.to_le_bytes());
        out
    }

    /// Decodes a 32-byte little-endian `KCDATA_TYPE_THREAD_SNAPSHOT` payload.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < THREAD_SNAPSHOT_WIRE_LEN {
            return None;
        }
        Some(Self {
            tid: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            pid: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            state: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            user_rip: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            user_rsp: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// 32-byte `#492 microstackshot` PMU ring record (`MICROSTACKSHOT_MAGIC = 0x5553_5348`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MicroStackshotRecordWire {
    pub magic: u32,
    pub cpu_id: u16,
    pub flags: u16,
    pub pid: u32,
    pub reserved: u32,
    pub user_rip: u64,
    pub timestamp_ns: u64,
}

const _: () = assert!(core::mem::size_of::<MicroStackshotRecordWire>() == MICROSTACKSHOT_RECORD_LEN);

impl Default for MicroStackshotRecordWire {
    fn default() -> Self {
        Self {
            magic: MICROSTACKSHOT_MAGIC,
            cpu_id: 0,
            flags: 0,
            pid: 0,
            reserved: 0,
            user_rip: 0,
            timestamp_ns: 1,
        }
    }
}

impl MicroStackshotRecordWire {
    pub const SIZE: usize = MICROSTACKSHOT_RECORD_LEN;

    /// Creates a `MicroStackshotRecordWire` tagged with `MICROSTACKSHOT_MAGIC`.
    #[inline]
    pub const fn new(
        cpu_id: u16,
        flags: u16,
        pid: u32,
        user_rip: u64,
        timestamp_ns: u64,
    ) -> Self {
        Self {
            magic: MICROSTACKSHOT_MAGIC,
            cpu_id,
            flags,
            pid,
            reserved: 0,
            user_rip,
            timestamp_ns,
        }
    }

    /// Encodes `self` into a 32-byte little-endian PMU trace record.
    #[inline]
    pub fn encode(&self) -> [u8; MICROSTACKSHOT_RECORD_LEN] {
        let mut out = [0u8; MICROSTACKSHOT_RECORD_LEN];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..6].copy_from_slice(&self.cpu_id.to_le_bytes());
        out[6..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.pid.to_le_bytes());
        out[12..16].copy_from_slice(&self.reserved.to_le_bytes());
        out[16..24].copy_from_slice(&self.user_rip.to_le_bytes());
        out[24..32].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        out
    }

    /// Decodes a 32-byte little-endian PMU trace record if `magic == MICROSTACKSHOT_MAGIC`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MICROSTACKSHOT_RECORD_LEN {
            return None;
        }
        let magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        if magic != MICROSTACKSHOT_MAGIC {
            return None;
        }
        Some(Self {
            magic,
            cpu_id: u16::from_le_bytes([raw[4], raw[5]]),
            flags: u16::from_le_bytes([raw[6], raw[7]]),
            pid: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            reserved: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            user_rip: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            timestamp_ns: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// Validates a complete Apple KCData stackshot binary buffer (`0x59A2_5807 .. 0xF191_58ED`),
/// returning `Some((task_count, thread_count))` on valid framing and item payloads.
pub fn validate_kcdata_stackshot(buf: &[u8]) -> Option<(usize, usize)> {
    if buf.len() < KCDATA_ITEM_HEADER_LEN * 2 {
        return None;
    }
    let (begin_type, begin_size, _begin_flags) = decode_kcdata_item_header(buf)?;
    if begin_type != KCDATA_BUFFER_BEGIN_STACKSHOT {
        return None;
    }
    let mut offset = KCDATA_ITEM_HEADER_LEN.checked_add(begin_size as usize)?;
    if offset > buf.len() {
        return None;
    }

    let mut task_count = 0usize;
    let mut thread_count = 0usize;

    while offset < buf.len() {
        let hdr_end = offset.checked_add(KCDATA_ITEM_HEADER_LEN)?;
        if hdr_end > buf.len() {
            return None;
        }
        let (item_type, item_size, _item_flags) = decode_kcdata_item_header(&buf[offset..hdr_end])?;
        let payload_end = hdr_end.checked_add(item_size as usize)?;
        if payload_end > buf.len() {
            return None;
        }
        let payload = &buf[hdr_end..payload_end];

        match item_type {
            KCDATA_BUFFER_BEGIN_STACKSHOT => return None,
            KCDATA_TYPE_BUFFER_END => {
                if item_size != 0 || payload_end != buf.len() {
                    return None;
                }
                return Some((task_count, thread_count));
            }
            KCDATA_TYPE_PID => {
                if payload.len() != KCDATA_TYPE_PID_WIRE_LEN {
                    return None;
                }
            }
            KCDATA_TYPE_TASK_SNAPSHOT => {
                if payload.len() != TASK_SNAPSHOT_WIRE_LEN {
                    return None;
                }
                let _ = TaskSnapshotWire::decode(payload)?;
                task_count += 1;
            }
            KCDATA_TYPE_THREAD_SNAPSHOT => {
                if payload.len() != THREAD_SNAPSHOT_WIRE_LEN {
                    return None;
                }
                let _ = ThreadSnapshotWire::decode(payload)?;
                thread_count += 1;
            }
            KCDATA_TYPE_KERNEL_FRAMES64 => {
                if payload.is_empty() || (payload.len() % 8) != 0 {
                    return None;
                }
            }
            _ => {}
        }

        offset = payload_end;
    }

    None
}

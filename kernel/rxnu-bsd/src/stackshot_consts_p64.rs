#![forbid(unsafe_code)]

//! `ThreadSnapshotWire`, `MicroStackshotRecordWire`, & Apple KCData Stackshot Stream Validator.

use super::*;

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

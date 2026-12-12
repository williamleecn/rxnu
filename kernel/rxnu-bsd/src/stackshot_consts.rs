#![forbid(unsafe_code)]

//! Stage M88 (`v16.3.0`) — Darwin `#491 stack_snapshot_with_config` & `#492 microstackshot`
//! (`xnu/osfmk/kern/kcdata.h`, `xnu/osfmk/kern/stackshot.c`, `xnu/bsd/kern/kern_stackshot.c`)
//! Apple KCData (`0x59A2_5807`) Binary Callstack Snapshot, PMU Ring Buffer Wire Codecs,
//! and `sysctl kern.stackshot_summary` (`[1, 169]`) ABI Constants.

/// Darwin BSD syscall `#491 stack_snapshot_with_config(int stackshot_config_version, user_addr_t stackshot_config, size_t stackshot_config_size)`.
pub const SYS_STACK_SNAPSHOT_WITH_CONFIG_NUM: u32 = 491;

/// Darwin BSD syscall `#492 microstackshot(user_addr_t tracebuf, uint32_t tracebuf_size, uint32_t flags)`.
pub const SYS_MICROSTACKSHOT_NUM: u32 = 492;

/// `CTL_KERN` leaf OID for `sysctl kern.stackshot_summary` (`[1, 169]`).
pub const KERN_STACKSHOT_SUMMARY_OID: i32 = 169;
pub const CTL_KERN_STACKSHOT_SUMMARY: i32 = KERN_STACKSHOT_SUMMARY_OID;

/// Supported `stack_snapshot_with_config` ABI version (`STACKSHOT_CONFIG_TYPE = 1`).
pub const STACKSHOT_CONFIG_VERSION: i32 = 1;

/// Exact LP64 wire size (`32` bytes) of `StackshotConfigWire`.
pub const STACKSHOT_CONFIG_WIRE_LEN: usize = 32;

/// Minimum user output buffer capacity (`64` bytes) accepted by `#491 stack_snapshot_with_config`.
pub const STACKSHOT_MIN_OUT_BUFFER_SIZE: u32 = 64;

/// Sentinel `target_pid` (`-1`) requesting a system-wide snapshot across all live tasks.
pub const STACKSHOT_TARGET_ALL_PIDS: i32 = -1;

/// `STACKSHOT_*` request flags (`xnu/osfmk/kern/debug.h`).
pub const STACKSHOT_FLAG_KCDATA_FORMAT: u32 = 0x01;
pub const STACKSHOT_FLAG_GET_GLOBAL_MEM_STATS: u32 = 0x02;
pub const STACKSHOT_FLAG_SAVE_LOADINFO: u32 = 0x04;
pub const STACKSHOT_VALID_FLAGS_MASK: u32 = 0xFF;

/// Apple KCData 16-byte item header size (`[0..4] item_type: u32 LE, [4..8] size: u32 LE, [8..16] flags: u64 LE`).
pub const KCDATA_ITEM_HEADER_LEN: usize = 16;

/// KCData root magic marker beginning a Darwin stackshot buffer (`osfmk/kern/kcdata.h`).
pub const KCDATA_BUFFER_BEGIN_STACKSHOT: u32 = 0x59A2_5807;

/// KCData `4`-byte `i32` target/caller PID item type (`0x0901`).
pub const KCDATA_TYPE_PID: u32 = 0x0901;
pub const KCDATA_TYPE_PID_WIRE_LEN: usize = 4;

/// KCData `48`-byte `TaskSnapshotWire` item type (`0x0902`).
pub const KCDATA_TYPE_TASK_SNAPSHOT: u32 = 0x0902;
pub const TASK_SNAPSHOT_COMM_LEN: usize = 32;
pub const TASK_SNAPSHOT_WIRE_LEN: usize = 48;

/// KCData `32`-byte `ThreadSnapshotWire` item type (`0x0903`).
pub const KCDATA_TYPE_THREAD_SNAPSHOT: u32 = 0x0903;
pub const THREAD_SNAPSHOT_WIRE_LEN: usize = 32;

/// Darwin `TH_RUN` / `TH_WAIT` thread snapshot states emitted in `ThreadSnapshotWire.state`.
pub const STACKSHOT_THREAD_STATE_RUNNING: u32 = 1;
pub const STACKSHOT_THREAD_STATE_WAITING: u32 = 2;

/// KCData `16`-byte 64-bit kernel callstack frame PCs item type (`0x0904`).
pub const KCDATA_TYPE_KERNEL_FRAMES64: u32 = 0x0904;
pub const KERNEL_FRAMES64_WIRE_LEN: usize = 16;
pub const STACKSHOT_KERNEL_FRAME_PC_LEAF: u64 = 0xFFFF_FF80_0020_1000;
pub const STACKSHOT_KERNEL_FRAME_PC_CALLER: u64 = 0xFFFF_FF80_0020_2400;
pub const STACKSHOT_DEFAULT_KERNEL_FRAMES64: [u64; 2] = [
    STACKSHOT_KERNEL_FRAME_PC_LEAF,
    STACKSHOT_KERNEL_FRAME_PC_CALLER,
];

/// KCData `0`-byte payload trailer terminating a valid KCData stream (`0xF191_58ED`).
pub const KCDATA_TYPE_BUFFER_END: u32 = 0xF191_58ED;

/// `#492 microstackshot` 32-byte PMU sample record magic (`"HSSU"` LE / `0x5553_5348`) and geometry.
pub const MICROSTACKSHOT_MAGIC: u32 = 0x5553_5348;
pub const MICROSTACKSHOT_RECORD_LEN: usize = 32;
pub const MICROSTACKSHOT_MAX_CPUS_SAMPLED: usize = 4;

/// Default main-thread TID derivation shift (`((pid as u64) << 16) | 1`).
pub const STACKSHOT_TID_PID_SHIFT: u32 = 16;
pub const STACKSHOT_MAIN_TID_INDEX: u64 = 1;

/// Computes the canonical main-thread TID for `pid` when thread list metadata is unavailable.
#[inline]
pub const fn canonical_main_tid(pid: u32) -> u64 {
    ((pid as u64) << STACKSHOT_TID_PID_SHIFT) | STACKSHOT_MAIN_TID_INDEX
}

/// Encodes a 16-byte Apple KCData item header (`item_type`, `size`, `flags`) in little-endian layout.
#[inline]
pub fn encode_kcdata_item_header(
    item_type: u32,
    size: u32,
    flags: u64,
) -> [u8; KCDATA_ITEM_HEADER_LEN] {
    let mut out = [0u8; KCDATA_ITEM_HEADER_LEN];
    out[0..4].copy_from_slice(&item_type.to_le_bytes());
    out[4..8].copy_from_slice(&size.to_le_bytes());
    out[8..16].copy_from_slice(&flags.to_le_bytes());
    out
}

/// Decodes a 16-byte Apple KCData item header into `(item_type, size, flags)`.
#[inline]
pub fn decode_kcdata_item_header(raw: &[u8]) -> Option<(u32, u32, u64)> {
    if raw.len() < KCDATA_ITEM_HEADER_LEN {
        return None;
    }
    let item_type = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let size = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let flags = u64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    Some((item_type, size, flags))
}

/// Encodes the two canonical 64-bit RXNU kernel callstack frame PCs (`16` bytes LE).
#[inline]
pub fn encode_default_kernel_frames64() -> [u8; KERNEL_FRAMES64_WIRE_LEN] {
    let mut out = [0u8; KERNEL_FRAMES64_WIRE_LEN];
    out[0..8].copy_from_slice(&STACKSHOT_DEFAULT_KERNEL_FRAMES64[0].to_le_bytes());
    out[8..16].copy_from_slice(&STACKSHOT_DEFAULT_KERNEL_FRAMES64[1].to_le_bytes());
    out
}

/// 32-byte user configuration structure passed to `#491 stack_snapshot_with_config`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackshotConfigWire {
    pub target_pid: i32,
    pub flags: u32,
    pub out_buffer_va: u64,
    pub out_buffer_size: u32,
    pub reserved: u32,
    pub out_size_ptr_va: u64,
}

const _: () = assert!(core::mem::size_of::<StackshotConfigWire>() == STACKSHOT_CONFIG_WIRE_LEN);

impl Default for StackshotConfigWire {
    fn default() -> Self {
        Self {
            target_pid: STACKSHOT_TARGET_ALL_PIDS,
            flags: STACKSHOT_FLAG_KCDATA_FORMAT,
            out_buffer_va: 0,
            out_buffer_size: 0,
            reserved: 0,
            out_size_ptr_va: 0,
        }
    }
}

impl StackshotConfigWire {
    pub const SIZE: usize = STACKSHOT_CONFIG_WIRE_LEN;

    /// Encodes `self` into a 32-byte little-endian `stack_snapshot_with_config` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; STACKSHOT_CONFIG_WIRE_LEN] {
        let mut out = [0u8; STACKSHOT_CONFIG_WIRE_LEN];
        out[0..4].copy_from_slice(&self.target_pid.to_le_bytes());
        out[4..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.out_buffer_va.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_buffer_size.to_le_bytes());
        out[20..24].copy_from_slice(&self.reserved.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_size_ptr_va.to_le_bytes());
        out
    }

    /// Decodes a 32-byte little-endian `stack_snapshot_with_config` wire buffer.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < STACKSHOT_CONFIG_WIRE_LEN {
            return None;
        }
        Some(Self {
            target_pid: i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            flags: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_buffer_va: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            out_buffer_size: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            reserved: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_size_ptr_va: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// 48-byte `KCDATA_TYPE_TASK_SNAPSHOT` (`0x0902`) wire payload.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskSnapshotWire {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub flags: u32,
    pub comm: [u8; TASK_SNAPSHOT_COMM_LEN],
}

const _: () = assert!(core::mem::size_of::<TaskSnapshotWire>() == TASK_SNAPSHOT_WIRE_LEN);

impl Default for TaskSnapshotWire {
    fn default() -> Self {
        Self {
            pid: 0,
            ppid: 0,
            uid: 0,
            flags: 0,
            comm: [0u8; TASK_SNAPSHOT_COMM_LEN],
        }
    }
}

impl TaskSnapshotWire {
    pub const SIZE: usize = TASK_SNAPSHOT_WIRE_LEN;

    /// Constructs a `TaskSnapshotWire` with NUL-padded UTF-8 `comm` bytes.
    #[inline]
    pub fn from_task_meta(pid: u32, ppid: u32, uid: u32, flags: u32, comm_name: &str) -> Self {
        let mut comm = [0u8; TASK_SNAPSHOT_COMM_LEN];
        let bytes = comm_name.as_bytes();
        let take = bytes.len().min(TASK_SNAPSHOT_COMM_LEN - 1);
        comm[..take].copy_from_slice(&bytes[..take]);
        Self {
            pid,
            ppid,
            uid,
            flags,
            comm,
        }
    }

    /// Extracts the NUL-terminated UTF-8 process `comm` name.
    #[inline]
    pub fn comm_str(&self) -> &str {
        let len = self
            .comm
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(TASK_SNAPSHOT_COMM_LEN);
        core::str::from_utf8(&self.comm[..len]).unwrap_or("")
    }

    /// Encodes `self` into a 48-byte little-endian `KCDATA_TYPE_TASK_SNAPSHOT` payload.
    #[inline]
    pub fn encode(&self) -> [u8; TASK_SNAPSHOT_WIRE_LEN] {
        let mut out = [0u8; TASK_SNAPSHOT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.pid.to_le_bytes());
        out[4..8].copy_from_slice(&self.ppid.to_le_bytes());
        out[8..12].copy_from_slice(&self.uid.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..48].copy_from_slice(&self.comm);
        out
    }

    /// Decodes a 48-byte little-endian `KCDATA_TYPE_TASK_SNAPSHOT` payload.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TASK_SNAPSHOT_WIRE_LEN {
            return None;
        }
        let mut comm = [0u8; TASK_SNAPSHOT_COMM_LEN];
        comm.copy_from_slice(&raw[16..48]);
        Some(Self {
            pid: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            ppid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            uid: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            flags: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            comm,
        })
    }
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

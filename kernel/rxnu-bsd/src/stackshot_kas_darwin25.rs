#![forbid(unsafe_code)]

//! Phase 187 — Darwin 25 (`xnu-12377.121.6`) Kernel Introspection Private ABI Parity:
//! - `bsd/sys/kas_info.h`: `KAS_INFO_*_SELECTOR`
//! - `bsd/sys/proc_info_private.h` & `bsd/sys/proc_info.h`: `PROC_INFO_CALL_*`, `PROC_PID*`,
//!   `WQ_EXCEEDED_*`, and 16-byte `proc_workqueueinfo` LP64 wire codec
//! - `bsd/pthread/workqueue_syscalls.h`: `WQ_FLAG_THREAD_*`
//! - `osfmk/kern/debug.h`: `stackshot_flags_t` & `microstackshot_flags_t`
//! - `osfmk/kern/kcdata.h`: 16-byte `struct kcdata_item` header & stream encoder/walker

use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// `bsd/sys/kas_info.h` (lines 45-51)
// ---------------------------------------------------------------------------

pub const KAS_INFO_KERNEL_TEXT_SLIDE_SELECTOR: i32 = 0;
pub const KAS_INFO_KERNEL_SEGMENT_VMADDR_SELECTOR: i32 = 1;
pub const KAS_INFO_SPTM_TEXT_SLIDE_SELECTOR: i32 = 2;
pub const KAS_INFO_TXM_TEXT_SLIDE_SELECTOR: i32 = 3;
pub const KAS_INFO_MAX_SELECTOR: i32 = 4;

/// Returns `true` if `selector` is in `[0, KAS_INFO_MAX_SELECTOR)`.
#[inline]
pub const fn kas_info_selector_valid(selector: i32) -> bool {
    selector >= 0 && selector < KAS_INFO_MAX_SELECTOR
}

// ---------------------------------------------------------------------------
// `bsd/sys/proc_info_private.h` — `__proc_info()` call numbers (lines 279-298)
// ---------------------------------------------------------------------------

pub const PROC_INFO_CALL_LISTPIDS: u32 = 0x01;
pub const PROC_INFO_CALL_PIDINFO: u32 = 0x02;
pub const PROC_INFO_CALL_PIDFDINFO: u32 = 0x03;
pub const PROC_INFO_CALL_KERNMSGBUF: u32 = 0x04;
pub const PROC_INFO_CALL_SETCONTROL: u32 = 0x05;
pub const PROC_INFO_CALL_PIDFILEPORTINFO: u32 = 0x06;
pub const PROC_INFO_CALL_TERMINATE: u32 = 0x07;
pub const PROC_INFO_CALL_DIRTYCONTROL: u32 = 0x08;
pub const PROC_INFO_CALL_PIDRUSAGE: u32 = 0x09;
pub const PROC_INFO_CALL_PIDORIGINATORINFO: u32 = 0x0A;
pub const PROC_INFO_CALL_LISTCOALITIONS: u32 = 0x0B;
pub const PROC_INFO_CALL_CANUSEFGHW: u32 = 0x0C;
pub const PROC_INFO_CALL_PIDDYNKQUEUEINFO: u32 = 0x0D;
pub const PROC_INFO_CALL_UDATA_INFO: u32 = 0x0E;
pub const PROC_INFO_CALL_SET_DYLD_IMAGES: u32 = 0x0F;
pub const PROC_INFO_CALL_TERMINATE_RSR: u32 = 0x10;
pub const PROC_INFO_CALL_SIGNAL_AUDITTOKEN: u32 = 0x11;
pub const PROC_INFO_CALL_TERMINATE_AUDITTOKEN: u32 = 0x12;
pub const PROC_INFO_CALL_DELEGATE_SIGNAL: u32 = 0x13;
pub const PROC_INFO_CALL_DELEGATE_TERMINATE: u32 = 0x14;

/// Alias for `PROC_INFO_CALL_PIDDYNKQUEUEINFO` (`0x0D`).
pub const PROC_PIDDYNKQUEUEINFO: u32 = PROC_INFO_CALL_PIDDYNKQUEUEINFO;

// ---------------------------------------------------------------------------
// `bsd/sys/proc_info.h` & `proc_info_private.h` — `proc_pidinfo()` flavors
// ---------------------------------------------------------------------------

pub const PROC_PIDWORKQUEUEINFO: i32 = 12;
pub const PROC_PIDWORKQUEUEINFO_SIZE: usize = 16;

pub const PROC_PIDUNIQIDENTIFIERINFO: i32 = 17;
pub const PROC_PIDUNIQIDENTIFIERINFO_SIZE: usize = 56;
pub const PROC_PIDT_BSDINFOWITHUNIQID: i32 = 18;
pub const PROC_PIDCOALITIONINFO: i32 = 20;
pub const PROC_PIDNOTEEXIT: i32 = 21;
pub const PROC_PIDNOTEEXIT_SIZE: usize = 4;
pub const PROC_PIDREGIONPATHINFO2: i32 = 22;
pub const PROC_PIDREGIONPATHINFO3: i32 = 23;
pub const PROC_PIDEXITREASONINFO: i32 = 24;
pub const PROC_PIDEXITREASONBASICINFO: i32 = 25;
/// Exact `sizeof(struct proc_exitreasonbasicinfo)` (namespace: u32, code: u64, flags: u64 = 20/24;
/// XNU uses `PROC_PIDEXITREASONBASICINFOSIZE` macro name). Exposed as flavor constant.
pub const PROC_PIDEXITREASONBASICINFOSIZE: usize = 24;
pub const PROC_PIDLISTUPTRS: i32 = 26;
pub const PROC_PIDLISTUPTRS_SIZE: usize = 8;
pub const PROC_PIDLISTDYNKQUEUES: i32 = 27;
pub const PROC_PIDLISTDYNKQUEUES_SIZE: usize = 8;
pub const PROC_PIDLISTTHREADIDS: i32 = 28;
pub const PROC_PIDLISTTHREADIDS_SIZE: usize = 8;
pub const PROC_PIDVMRTFAULTINFO: i32 = 29;
pub const PROC_PIDPLATFORMINFO: i32 = 30;
pub const PROC_PIDPLATFORMINFO_SIZE: usize = 4;
pub const PROC_PIDREGIONPATH: i32 = 31;
pub const PROC_PIDIPCTABLEINFO: i32 = 32;
/// `sizeof(struct proc_ipctableinfo)` (`table_size: u32, table_free: u32`).
pub const PROC_PIDIPCTABLEINFO_SIZE: usize = 8;
pub const PROC_IPC_TABLE_SIZE: usize = PROC_PIDIPCTABLEINFO_SIZE;
pub const PROC_PIDTHREADSCHEDINFO: i32 = 33;
pub const PROC_PIDTHREADSCHEDINFO_SIZE: usize = 8;
pub const PROC_THREAD_SCHEDINFO: i32 = PROC_PIDTHREADSCHEDINFO;
pub const PROC_PIDTHREADCOUNTS: i32 = 34;

/// `proc_piddynkqueueinfo()` flavors (`proc_info_private.h:273-275`).
pub const PROC_PIDDYNKQUEUE_INFO: i32 = 0;
pub const PROC_PIDDYNKQUEUE_EXTINFO: i32 = 1;

/// `osfmk/mach/coalition.h:83` (`COALITION_TYPE_MAX + 1`).
pub const COALITION_NUM_TYPES: usize = 2;

/// `__proc_info_extended_id()` flags (`proc_info_private.h:301-302`).
pub const PIF_COMPARE_IDVERSION: u32 = 0x01;
pub const PIF_COMPARE_UNIQUEID: u32 = 0x02;

// ---------------------------------------------------------------------------
// `bsd/pthread/workqueue_syscalls.h` — `WQ_FLAG_THREAD_*` (lines 51-63)
// ---------------------------------------------------------------------------

pub const WQ_FLAG_THREAD_PRIO_MASK: u32 = 0x0000_0FFF;
pub const WQ_FLAG_THREAD_PRIOMASK: u32 = WQ_FLAG_THREAD_PRIO_MASK;
pub const WQ_FLAG_THREAD_PRIO_QOS: u32 = 0x0000_4000;
pub const WQ_FLAG_THREAD_PRIO_SCHED: u32 = 0x0000_8000;
pub const WQ_FLAG_THREAD_OVERCOMMIT: u32 = 0x0001_0000;
pub const WQ_FLAG_THREAD_REUSE: u32 = 0x0002_0000;
pub const WQ_FLAG_THREAD_NEWSPI: u32 = 0x0004_0000;
pub const WQ_FLAG_THREAD_KEVENT: u32 = 0x0008_0000;
pub const WQ_FLAG_THREAD_EVENT_MANAGER: u32 = 0x0010_0000;
pub const WQ_FLAG_THREAD_TSD_BASE_SET: u32 = 0x0020_0000;
pub const WQ_FLAG_THREAD_WORKLOOP: u32 = 0x0040_0000;
pub const WQ_FLAG_THREAD_OUTSIDEQOS: u32 = 0x0080_0000;
pub const WQ_FLAG_THREAD_COOPERATIVE: u32 = 0x0100_0000;

/// `proc_workqueueinfo.pwq_state` bits (`bsd/sys/proc_info.h:235-249`).
pub const WQ_EXCEEDED_CONSTRAINED_THREAD_LIMIT: u32 = 0x01;
pub const WQ_EXCEEDED_TOTAL_THREAD_LIMIT: u32 = 0x02;
pub const WQ_FLAGS_AVAILABLE: u32 = 0x04;
pub const WQ_EXCEEDED_COOPERATIVE_THREAD_LIMIT: u32 = 0x08;
pub const WQ_EXCEEDED_ACTIVE_CONSTRAINED_THREAD_LIMIT: u32 = 0x10;

/// 16-byte LP64 wire codec for `struct proc_workqueueinfo` (`bsd/sys/proc_info.h:225-230`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcWorkqueueInfoWire {
    pub pwq_nthreads: u32,
    pub pwq_runthreads: u32,
    pub pwq_blockedthreads: u32,
    pub pwq_state: u32,
}

const _: () =
    assert!(core::mem::size_of::<ProcWorkqueueInfoWire>() == PROC_PIDWORKQUEUEINFO_SIZE);

impl ProcWorkqueueInfoWire {
    pub const SIZE: usize = PROC_PIDWORKQUEUEINFO_SIZE;

    #[inline]
    pub const fn new(
        pwq_nthreads: u32,
        pwq_runthreads: u32,
        pwq_blockedthreads: u32,
        pwq_state: u32,
    ) -> Self {
        Self {
            pwq_nthreads,
            pwq_runthreads,
            pwq_blockedthreads,
            pwq_state,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; PROC_PIDWORKQUEUEINFO_SIZE] {
        let mut out = [0u8; PROC_PIDWORKQUEUEINFO_SIZE];
        out[0..4].copy_from_slice(&self.pwq_nthreads.to_le_bytes());
        out[4..8].copy_from_slice(&self.pwq_runthreads.to_le_bytes());
        out[8..12].copy_from_slice(&self.pwq_blockedthreads.to_le_bytes());
        out[12..16].copy_from_slice(&self.pwq_state.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < PROC_PIDWORKQUEUEINFO_SIZE {
            return None;
        }
        Some(Self {
            pwq_nthreads: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            pwq_runthreads: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            pwq_blockedthreads: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            pwq_state: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        })
    }
}

// ---------------------------------------------------------------------------
// `osfmk/kern/debug.h` — `stackshot_flags_t` (lines 256-302)
// Note: `STACKSHOT_COLLECT_SFI_METRICS` is absent in `xnu-12377.121.6`.
// Note: `STACKSHOT_GET_LATENCY_INFO` was replaced by `STACKSHOT_DISABLE_LATENCY_INFO` (0x4000_0000).
// ---------------------------------------------------------------------------

pub const STACKSHOT_GET_DQ: u64 = 0x0000_0001;
pub const STACKSHOT_SAVE_LOADINFO: u64 = 0x0000_0002;
pub const STACKSHOT_GET_GLOBAL_MEM_STATS: u64 = 0x0000_0004;
pub const STACKSHOT_SAVE_KEXT_LOADINFO: u64 = 0x0000_0008;
pub const STACKSHOT_ACTIVE_KERNEL_THREADS_ONLY: u64 = 0x0000_0100;
pub const STACKSHOT_GET_BOOT_PROFILE: u64 = 0x0000_0200;
pub const STACKSHOT_DO_COMPRESS: u64 = 0x0000_0400;
pub const STACKSHOT_SAVE_IMP_DONATION_PIDS: u64 = 0x0000_2000;
pub const STACKSHOT_SAVE_IN_KERNEL_BUFFER: u64 = 0x0000_4000;
pub const STACKSHOT_RETRIEVE_EXISTING_BUFFER: u64 = 0x0000_8000;
pub const STACKSHOT_KCDATA_FORMAT: u64 = 0x0001_0000;
pub const STACKSHOT_ENABLE_BT_FAULTING: u64 = 0x0002_0000;
pub const STACKSHOT_COLLECT_DELTA_SNAPSHOT: u64 = 0x0004_0000;
pub const STACKSHOT_COLLECT_SHAREDCACHE_LAYOUT: u64 = 0x0008_0000;
pub const STACKSHOT_TRYLOCK: u64 = 0x0010_0000;
pub const STACKSHOT_ENABLE_UUID_FAULTING: u64 = 0x0020_0000;
pub const STACKSHOT_FROM_PANIC: u64 = 0x0040_0000;
pub const STACKSHOT_NO_IO_STATS: u64 = 0x0080_0000;
pub const STACKSHOT_THREAD_WAITINFO: u64 = 0x0100_0000;
pub const STACKSHOT_THREAD_GROUP: u64 = 0x0200_0000;
pub const STACKSHOT_SAVE_JETSAM_COALITIONS: u64 = 0x0400_0000;
pub const STACKSHOT_INSTRS_CYCLES: u64 = 0x0800_0000;
pub const STACKSHOT_ASID: u64 = 0x1000_0000;
pub const STACKSHOT_PAGE_TABLES: u64 = 0x2000_0000;
pub const STACKSHOT_DISABLE_LATENCY_INFO: u64 = 0x4000_0000;
pub const STACKSHOT_SAVE_DYLD_COMPACTINFO: u64 = 0x8000_0000;
pub const STACKSHOT_INCLUDE_DRIVER_THREADS_IN_KERNEL: u64 = 0x1_0000_0000;
pub const STACKSHOT_EXCLAVES: u64 = 0x2_0000_0000;
pub const STACKSHOT_SKIP_EXCLAVES: u64 = 0x4_0000_0000;
pub const STACKSHOT_MTEINFO: u64 = 0x8_0000_0000;

/// Bitwise union of all defined Darwin 25 `stackshot_flags_t` bits.
pub const STACKSHOT_KNOWN_FLAGS_MASK: u64 = STACKSHOT_GET_DQ
    | STACKSHOT_SAVE_LOADINFO
    | STACKSHOT_GET_GLOBAL_MEM_STATS
    | STACKSHOT_SAVE_KEXT_LOADINFO
    | STACKSHOT_ACTIVE_KERNEL_THREADS_ONLY
    | STACKSHOT_GET_BOOT_PROFILE
    | STACKSHOT_DO_COMPRESS
    | STACKSHOT_SAVE_IMP_DONATION_PIDS
    | STACKSHOT_SAVE_IN_KERNEL_BUFFER
    | STACKSHOT_RETRIEVE_EXISTING_BUFFER
    | STACKSHOT_KCDATA_FORMAT
    | STACKSHOT_ENABLE_BT_FAULTING
    | STACKSHOT_COLLECT_DELTA_SNAPSHOT
    | STACKSHOT_COLLECT_SHAREDCACHE_LAYOUT
    | STACKSHOT_TRYLOCK
    | STACKSHOT_ENABLE_UUID_FAULTING
    | STACKSHOT_FROM_PANIC
    | STACKSHOT_NO_IO_STATS
    | STACKSHOT_THREAD_WAITINFO
    | STACKSHOT_THREAD_GROUP
    | STACKSHOT_SAVE_JETSAM_COALITIONS
    | STACKSHOT_INSTRS_CYCLES
    | STACKSHOT_ASID
    | STACKSHOT_PAGE_TABLES
    | STACKSHOT_DISABLE_LATENCY_INFO
    | STACKSHOT_SAVE_DYLD_COMPACTINFO
    | STACKSHOT_INCLUDE_DRIVER_THREADS_IN_KERNEL
    | STACKSHOT_EXCLAVES
    | STACKSHOT_SKIP_EXCLAVES
    | STACKSHOT_MTEINFO;

// `osfmk/kern/debug.h` — `microstackshot_flags_t` (lines 304-322)
pub const STACKSHOT_GET_KERNEL_MICROSTACKSHOT: u32 = 0x0008;
pub const STACKSHOT_GET_MICROSTACKSHOT: u32 = 0x0010;
pub const STACKSHOT_GLOBAL_MICROSTACKSHOT_ENABLE: u32 = 0x0020;
pub const STACKSHOT_GLOBAL_MICROSTACKSHOT_DISABLE: u32 = 0x0040;
pub const STACKSHOT_SET_MICROSTACKSHOT_MARK: u32 = 0x0080;

// ---------------------------------------------------------------------------
// `osfmk/kern/kcdata.h` — 16-byte `struct kcdata_item` header & stream codec
// ---------------------------------------------------------------------------

pub const KCDATA_HDR_LEN: usize = 16;
pub const KCDATA_BEGIN_STACKSHOT: u32 = 0x59A2_5807;
pub const KCDATA_BEGIN_COMPRESSED: u32 = 0x434F_4D50;
pub const KCDATA_END_BUFFER: u32 = 0xF191_58ED;

/// 16-byte `struct kcdata_item` wire header (`type: u32 LE, size: u32 LE, flags: u64 LE`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KcdataItemHdrWire {
    pub type_id: u32,
    pub size: u32,
    pub flags: u64,
}

const _: () = assert!(core::mem::size_of::<KcdataItemHdrWire>() == KCDATA_HDR_LEN);

impl KcdataItemHdrWire {
    pub const SIZE: usize = KCDATA_HDR_LEN;

    #[inline]
    pub const fn new(type_id: u32, size: u32, flags: u64) -> Self {
        Self {
            type_id,
            size,
            flags,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; KCDATA_HDR_LEN] {
        let mut out = [0u8; KCDATA_HDR_LEN];
        out[0..4].copy_from_slice(&self.type_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.size.to_le_bytes());
        out[8..16].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < KCDATA_HDR_LEN {
            return None;
        }
        Some(Self {
            type_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            size: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            flags: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        })
    }
}

/// Encodes a KCData buffer framed by `begin_magic` (`KCDATA_BEGIN_STACKSHOT` or
/// `KCDATA_BEGIN_COMPRESSED`) and terminated by `KCDATA_END_BUFFER`.
pub fn encode_kcdata_stream(
    begin_magic: u32,
    items: &[(u32, u64, &[u8])],
) -> Result<Vec<u8>, &'static str> {
    if begin_magic != KCDATA_BEGIN_STACKSHOT && begin_magic != KCDATA_BEGIN_COMPRESSED {
        return Err("invalid KCData begin magic");
    }
    let mut out = Vec::new();
    out.extend_from_slice(&KcdataItemHdrWire::new(begin_magic, 0, 0).encode());
    for &(type_id, flags, payload) in items {
        let size = u32::try_from(payload.len()).map_err(|_| "KCData payload exceeds u32")?;
        out.extend_from_slice(&KcdataItemHdrWire::new(type_id, size, flags).encode());
        out.extend_from_slice(payload);
    }
    out.extend_from_slice(&KcdataItemHdrWire::new(KCDATA_END_BUFFER, 0, 0).encode());
    Ok(out)
}

/// Walks a KCData buffer starting with `KCDATA_BEGIN_STACKSHOT` or `KCDATA_BEGIN_COMPRESSED`
/// and returns `(type_id, flags, payload)` for each interior item up to `KCDATA_END_BUFFER`.
pub fn walk_kcdata_items(buf: &[u8]) -> Result<Vec<(u32, u64, &[u8])>, &'static str> {
    if buf.len() < KCDATA_HDR_LEN * 2 {
        return Err("KCData buffer too short");
    }
    let begin = KcdataItemHdrWire::decode(&buf[..KCDATA_HDR_LEN])
        .ok_or("failed to decode KCData begin header")?;
    if begin.type_id != KCDATA_BEGIN_STACKSHOT && begin.type_id != KCDATA_BEGIN_COMPRESSED {
        return Err("unexpected KCData begin magic");
    }
    let mut off = KCDATA_HDR_LEN
        .checked_add(begin.size as usize)
        .ok_or("KCData begin header overflow")?;
    if off > buf.len() {
        return Err("KCData begin header truncated");
    }

    let mut items = Vec::new();
    while off < buf.len() {
        let hdr_end = off
            .checked_add(KCDATA_HDR_LEN)
            .ok_or("KCData item header overflow")?;
        if hdr_end > buf.len() {
            return Err("truncated KCData item header");
        }
        let hdr = KcdataItemHdrWire::decode(&buf[off..hdr_end])
            .ok_or("failed to decode KCData item header")?;
        let payload_end = hdr_end
            .checked_add(hdr.size as usize)
            .ok_or("KCData item payload overflow")?;
        if payload_end > buf.len() {
            return Err("truncated KCData item payload");
        }
        if hdr.type_id == KCDATA_END_BUFFER {
            if hdr.size != 0 {
                return Err("non-empty KCData buffer end marker");
            }
            if payload_end != buf.len() {
                return Err("trailing bytes after KCData buffer end");
            }
            return Ok(items);
        }
        items.push((hdr.type_id, hdr.flags, &buf[hdr_end..payload_end]));
        off = payload_end;
    }

    Err("missing KCData buffer end marker")
}

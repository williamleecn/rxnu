#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) `iokit/IOKit/{IOMemoryCursor,IOStatistics,
//! IOStatisticsPrivate,IOKitDiagnosticsUserClient}.h` parity:
//! natural/big/little DMA scatter-gather segmentation, `#pragma pack(4)`
//! `IOST`/`IOSU`/`IOSW` v2 wire codecs, and diagnostics instance/leak accounting.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

// ============================================================================
// IOMemoryCursor.h: PhysicalSegment & Natural/Big/Little DMA Segmenters
// ============================================================================

/// `IOMemoryCursor::PhysicalSegment` (`IOPhysicalSegment`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysicalSegment {
    pub location: u64,
    pub length: u64,
}

impl PhysicalSegment {
    pub fn to_ne_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.location.to_ne_bytes());
        out[8..16].copy_from_slice(&self.length.to_ne_bytes());
        out
    }

    pub fn to_be_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.location.to_be_bytes());
        out[8..16].copy_from_slice(&self.length.to_be_bytes());
        out
    }

    pub fn to_le_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.location.to_le_bytes());
        out[8..16].copy_from_slice(&self.length.to_le_bytes());
        out
    }

    pub fn from_be_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 16 { return None; }
        Some(Self { location: read_u64_be(bytes, 0), length: read_u64_be(bytes, 8) })
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 16 { return None; }
        Some(Self { location: read_u64_le(bytes, 0), length: read_u64_le(bytes, 8) })
    }
}

/// Output byte-order selector matching `IONaturalMemoryCursor`,
/// `IOBigMemoryCursor`, and `IOLittleMemoryCursor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CursorByteOrder {
    Natural,
    BigEndian,
    LittleEndian,
}

/// Error returned when configuring or running [`IoMemoryCursor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryCursorError {
    InvalidAlignment(u64),
    UnalignedAddress { location: u64, alignment: u64 },
    InvalidBoundary(u64),
    AddressOverflow,
}

/// Pure-Rust scatter-gather DMA segmenter matching `IOMemoryCursor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoMemoryCursor {
    pub max_segment_size: u64,
    pub max_transfer_size: u64,
    pub alignment: u64,
    pub boundary_size: u64,
    pub byte_order: CursorByteOrder,
}

impl IoMemoryCursor {
    /// Creates a cursor with optional `max_segment_size` (`0` = unlimited),
    /// `max_transfer_size` (`0` = unlimited), power-of-two `alignment`, and
    /// optional `boundary_size` (`0` = no boundary crossing split).
    pub fn with_specification(
        max_segment_size: u64,
        max_transfer_size: u64,
        alignment: u64,
        boundary_size: u64,
        byte_order: CursorByteOrder,
    ) -> Result<Self, MemoryCursorError> {
        let eff_align = if alignment == 0 { 1 } else { alignment };
        if !eff_align.is_power_of_two() {
            return Err(MemoryCursorError::InvalidAlignment(alignment));
        }
        if boundary_size != 0 && !boundary_size.is_power_of_two() {
            return Err(MemoryCursorError::InvalidBoundary(boundary_size));
        }
        Ok(Self {
            max_segment_size,
            max_transfer_size,
            alignment: eff_align,
            boundary_size,
            byte_order,
        })
    }

    pub fn natural(max_segment_size: u64, max_transfer_size: u64) -> Self {
        Self { max_segment_size, max_transfer_size, alignment: 1, boundary_size: 0, byte_order: CursorByteOrder::Natural }
    }

    pub fn big_endian(max_segment_size: u64, max_transfer_size: u64) -> Self {
        Self { max_segment_size, max_transfer_size, alignment: 1, boundary_size: 0, byte_order: CursorByteOrder::BigEndian }
    }

    pub fn little_endian(max_segment_size: u64, max_transfer_size: u64) -> Self {
        Self { max_segment_size, max_transfer_size, alignment: 1, boundary_size: 0, byte_order: CursorByteOrder::LittleEndian }
    }

    /// Splits input physical runs starting at `from_position` into bounded DMA
    /// segments, returning `(segments, total_transfer_bytes)`.
    pub fn gen_physical_segments(
        &self,
        runs: &[PhysicalSegment],
        from_position: u64,
        max_segments: usize,
        override_max_transfer: u64,
    ) -> Result<(Vec<PhysicalSegment>, u64), MemoryCursorError> {
        if max_segments == 0 {
            return Ok((Vec::new(), 0));
        }
        let transfer_cap = match (self.max_transfer_size, override_max_transfer) {
            (0, 0) => u64::MAX,
            (0, o) => o,
            (m, 0) => m,
            (m, o) => m.min(o),
        };
        let seg_cap = if self.max_segment_size == 0 { u64::MAX } else { self.max_segment_size };
        let align_mask = self.alignment - 1;
        let boundary_mask = if self.boundary_size == 0 { 0 } else { self.boundary_size - 1 };

        let mut out: Vec<PhysicalSegment> = Vec::new();
        let mut skip = from_position;
        let mut total: u64 = 0;

        for &run in runs {
            if out.len() >= max_segments || total >= transfer_cap {
                break;
            }
            if run.length == 0 {
                continue;
            }
            let _ = run.location.checked_add(run.length).ok_or(MemoryCursorError::AddressOverflow)?;
            if skip >= run.length {
                skip -= run.length;
                continue;
            }
            let mut cur_addr = run.location + skip;
            let mut remaining = run.length - skip;
            skip = 0;

            while remaining > 0 && out.len() < max_segments && total < transfer_cap {
                if (cur_addr & align_mask) != 0 {
                    return Err(MemoryCursorError::UnalignedAddress { location: cur_addr, alignment: self.alignment });
                }
                let mut chunk = remaining.min(seg_cap).min(transfer_cap - total);
                if boundary_mask != 0 {
                    let until_boundary = self.boundary_size - (cur_addr & boundary_mask);
                    chunk = chunk.min(until_boundary);
                }
                // Also prevent crossing 4 GiB when a single segment exceeds 32-bit length
                let cur_hi = cur_addr >> 32;
                let end_minus_one_hi = (cur_addr + chunk - 1) >> 32;
                if self.boundary_size == 0 && cur_hi != end_minus_one_hi {
                    let next_4g = (cur_hi + 1) << 32;
                    chunk = chunk.min(next_4g - cur_addr);
                }
                out.push(PhysicalSegment { location: cur_addr, length: chunk });
                cur_addr += chunk;
                remaining -= chunk;
                total = total.saturating_add(chunk);
            }
        }
        Ok((out, total))
    }

    /// Encodes segments into packed 16-byte wire descriptors using the cursor's byte order.
    pub fn encode_segments(&self, segments: &[PhysicalSegment]) -> Vec<u8> {
        let mut out = Vec::with_capacity(segments.len() * 16);
        for &seg in segments {
            let bytes = match self.byte_order {
                CursorByteOrder::Natural => seg.to_ne_bytes(),
                CursorByteOrder::BigEndian => seg.to_be_bytes(),
                CursorByteOrder::LittleEndian => seg.to_le_bytes(),
            };
            out.extend_from_slice(&bytes);
        }
        out
    }
}

// ============================================================================
// IOStatistics.h & IOStatisticsPrivate.h: Constants & #pragma pack(4) Codecs
// ============================================================================

pub const IOSTATISTICS_SIG: u32 = 0x494F_5354; // 'IOST'
pub const IOSTATISTICS_SIG_USERCLIENT: u32 = 0x494F_5355; // 'IOSU'
pub const IOSTATISTICS_SIG_WORKLOOP: u32 = 0x494F_5357; // 'IOSW'
pub const IOSTATISTICS_VER: u32 = 0x2;

pub const K_IO_STATISTICS_DRIVER_NAME_LENGTH: usize = 64;
pub const K_IO_STATISTICS_CLASS_NAME_LENGTH: usize = 64;
pub const K_IO_STATISTICS_PROCESS_NAME_LENGTH: usize = 20;
pub const IOKIT_STATISTICS_RECORDED_USERCLIENT_PROCS: usize = 20;

// Counter types (0..=5)
pub const K_IO_STATISTICS_DERIVED_EVENT_SOURCE_COUNTER: u32 = 0;
pub const K_IO_STATISTICS_TIMER_EVENT_SOURCE_COUNTER: u32 = 1;
pub const K_IO_STATISTICS_COMMAND_GATE_COUNTER: u32 = 2;
pub const K_IO_STATISTICS_COMMAND_QUEUE_COUNTER: u32 = 3;
pub const K_IO_STATISTICS_INTERRUPT_EVENT_SOURCE_COUNTER: u32 = 4;
pub const K_IO_STATISTICS_FILTER_INTERRUPT_EVENT_SOURCE_COUNTER: u32 = 5;

// Modes (0..=2)
pub const K_IO_STATISTICS_GENERAL: u32 = 0;
pub const K_IO_STATISTICS_WORKLOOP: u32 = 1;
pub const K_IO_STATISTICS_USERCLIENT: u32 = 2;

// Allocation counter indices (IOStatisticsPrivate.h)
pub const K_IO_STATISTICS_MALLOC: usize = 0;
pub const K_IO_STATISTICS_FREE: usize = 1;
pub const K_IO_STATISTICS_MALLOC_ALIGNED: usize = 2;
pub const K_IO_STATISTICS_FREE_ALIGNED: usize = 3;
pub const K_IO_STATISTICS_MALLOC_CONTIGUOUS: usize = 4;
pub const K_IO_STATISTICS_FREE_CONTIGUOUS: usize = 5;
pub const K_IO_STATISTICS_MALLOC_PAGEABLE: usize = 6;
pub const K_IO_STATISTICS_FREE_PAGEABLE: usize = 7;
pub const K_IO_STATISTICS_ALLOC_COUNT: usize = 8;

pub const IOSTATISTICS_HEADER_SIZE: usize = 40;
pub const IOSTATISTICS_GLOBAL_SIZE: usize = 12;
pub const IOSTATISTICS_KEXT_PREFIX_SIZE: usize = 16;
pub const IOSTATISTICS_CLASS_SIZE: usize = 12;
pub const IOSTATISTICS_COUNTER_SIZE: usize = 120;
pub const IOSTATISTICS_WORKLOOP_PREFIX_SIZE: usize = 20;
pub const IOSTATISTICS_USERCLIENT_HEADER_PREFIX_SIZE: usize = 16;
pub const IOSTATISTICS_USERCLIENT_CALL_SIZE: usize = 28;

#[inline]
fn read_u32_le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
#[inline]
fn read_u64_le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]])
}
#[inline]
fn read_u64_be(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]])
}
#[inline]
fn push_u32(out: &mut Vec<u8>, v: u32) { out.extend_from_slice(&v.to_le_bytes()); }
#[inline]
fn push_u64(out: &mut Vec<u8>, v: u64) { out.extend_from_slice(&v.to_le_bytes()); }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoStatisticsError {
    BufferTooShort,
    InvalidSignature(u32),
    UnsupportedVersion(u32),
    TruncatedArray,
}

/// `#pragma pack(4)` `struct IOStatisticsHeader` (40 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoStatisticsHeader {
    pub sig: u32,
    pub ver: u32,
    pub seq: u32,
    pub global_stats_offset: u32,
    pub kext_stats_offset: u32,
    pub memory_stats_offset: u32,
    pub class_stats_offset: u32,
    pub counter_stats_offset: u32,
    pub kext_identifiers_offset: u32,
    pub class_names_offset: u32,
}

impl IoStatisticsHeader {
    pub fn encode(&self) -> [u8; IOSTATISTICS_HEADER_SIZE] {
        let mut out = [0u8; IOSTATISTICS_HEADER_SIZE];
        let vals = [
            self.sig, self.ver, self.seq, self.global_stats_offset, self.kext_stats_offset,
            self.memory_stats_offset, self.class_stats_offset, self.counter_stats_offset,
            self.kext_identifiers_offset, self.class_names_offset,
        ];
        for (i, v) in vals.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, IoStatisticsError> {
        if b.len() < IOSTATISTICS_HEADER_SIZE { return Err(IoStatisticsError::BufferTooShort); }
        let hdr = Self {
            sig: read_u32_le(b, 0),
            ver: read_u32_le(b, 4),
            seq: read_u32_le(b, 8),
            global_stats_offset: read_u32_le(b, 12),
            kext_stats_offset: read_u32_le(b, 16),
            memory_stats_offset: read_u32_le(b, 20),
            class_stats_offset: read_u32_le(b, 24),
            counter_stats_offset: read_u32_le(b, 28),
            kext_identifiers_offset: read_u32_le(b, 32),
            class_names_offset: read_u32_le(b, 36),
        };
        if hdr.sig != IOSTATISTICS_SIG { return Err(IoStatisticsError::InvalidSignature(hdr.sig)); }
        if hdr.ver != IOSTATISTICS_VER { return Err(IoStatisticsError::UnsupportedVersion(hdr.ver)); }
        Ok(hdr)
    }
}

/// `#pragma pack(4)` `struct IOStatisticsGlobal` (12 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoStatisticsGlobal {
    pub kext_count: u32,
    pub class_count: u32,
    pub workloops: u32,
}

impl IoStatisticsGlobal {
    pub fn encode(&self) -> [u8; IOSTATISTICS_GLOBAL_SIZE] {
        let mut out = [0u8; IOSTATISTICS_GLOBAL_SIZE];
        out[0..4].copy_from_slice(&self.kext_count.to_le_bytes());
        out[4..8].copy_from_slice(&self.class_count.to_le_bytes());
        out[8..12].copy_from_slice(&self.workloops.to_le_bytes());
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, IoStatisticsError> {
        if b.len() < IOSTATISTICS_GLOBAL_SIZE { return Err(IoStatisticsError::BufferTooShort); }
        Ok(Self { kext_count: read_u32_le(b, 0), class_count: read_u32_le(b, 4), workloops: read_u32_le(b, 8) })
    }
}

/// `#pragma pack(4)` `struct IOStatisticsKext` (16-byte prefix + `class_indexes`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoStatisticsKext {
    pub load_tag: u32,
    pub load_size: u32,
    pub wired_size: u32,
    pub class_indexes: Vec<u32>,
}

impl IoStatisticsKext {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(IOSTATISTICS_KEXT_PREFIX_SIZE + self.class_indexes.len() * 4);
        push_u32(&mut out, self.load_tag);
        push_u32(&mut out, self.load_size);
        push_u32(&mut out, self.wired_size);
        push_u32(&mut out, self.class_indexes.len() as u32);
        for &idx in &self.class_indexes { push_u32(&mut out, idx); }
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, IoStatisticsError> {
        if b.len() < IOSTATISTICS_KEXT_PREFIX_SIZE { return Err(IoStatisticsError::BufferTooShort); }
        let count = read_u32_le(b, 12) as usize;
        let needed = count.checked_mul(4).and_then(|n| n.checked_add(IOSTATISTICS_KEXT_PREFIX_SIZE))
            .ok_or(IoStatisticsError::TruncatedArray)?;
        if b.len() < needed { return Err(IoStatisticsError::TruncatedArray); }
        let mut class_indexes = Vec::with_capacity(count);
        for i in 0..count { class_indexes.push(read_u32_le(b, 16 + i * 4)); }
        Ok(Self { load_tag: read_u32_le(b, 0), load_size: read_u32_le(b, 4), wired_size: read_u32_le(b, 8), class_indexes })
    }
}

/// `#pragma pack(4)` `struct IOStatisticsClass` (12 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoStatisticsClass {
    pub class_id: u32,
    pub super_class_id: u32,
    pub class_size: u32,
}

impl IoStatisticsClass {
    pub fn encode(&self) -> [u8; IOSTATISTICS_CLASS_SIZE] {
        let mut out = [0u8; IOSTATISTICS_CLASS_SIZE];
        out[0..4].copy_from_slice(&self.class_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.super_class_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.class_size.to_le_bytes());
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, IoStatisticsError> {
        if b.len() < IOSTATISTICS_CLASS_SIZE { return Err(IoStatisticsError::BufferTooShort); }
        Ok(Self { class_id: read_u32_le(b, 0), super_class_id: read_u32_le(b, 4), class_size: read_u32_le(b, 8) })
    }
}

/// `#pragma pack(4)` `struct IOStatisticsCounter` (120 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoStatisticsCounter {
    pub class_id: u32,
    pub class_instance_count: u32,
    pub user_client_created: u32,
    pub user_client_calls: u32,
    pub intr_created: u32,
    pub intr_produced: u32,
    pub intr_checks_for_work: u32,
    pub filter_intr_created: u32,
    pub filter_intr_produced: u32,
    pub filter_intr_checks_for_work: u32,
    pub timer_created: u32,
    pub timer_open_gate_calls: u32,
    pub timer_close_gate_calls: u32,
    pub timer_time_on_gate: u64,
    pub timer_timeouts: u32,
    pub timer_checks_for_work: u32,
    pub gate_created: u32,
    pub gate_open_gate_calls: u32,
    pub gate_close_gate_calls: u32,
    pub gate_time_on_gate: u64,
    pub gate_action_calls: u32,
    pub queue_created: u32,
    pub queue_action_calls: u32,
    pub derived_created: u32,
    pub derived_open_gate_calls: u32,
    pub derived_close_gate_calls: u32,
    pub derived_time_on_gate: u64,
}

impl IoStatisticsCounter {
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(IOSTATISTICS_COUNTER_SIZE);
        for v in [
            self.class_id, self.class_instance_count, self.user_client_created, self.user_client_calls,
            self.intr_created, self.intr_produced, self.intr_checks_for_work,
            self.filter_intr_created, self.filter_intr_produced, self.filter_intr_checks_for_work,
            self.timer_created, self.timer_open_gate_calls, self.timer_close_gate_calls,
        ] { push_u32(&mut o, v); }
        push_u64(&mut o, self.timer_time_on_gate);
        for v in [
            self.timer_timeouts, self.timer_checks_for_work,
            self.gate_created, self.gate_open_gate_calls, self.gate_close_gate_calls,
        ] { push_u32(&mut o, v); }
        push_u64(&mut o, self.gate_time_on_gate);
        for v in [
            self.gate_action_calls, self.queue_created, self.queue_action_calls,
            self.derived_created, self.derived_open_gate_calls, self.derived_close_gate_calls,
        ] { push_u32(&mut o, v); }
        push_u64(&mut o, self.derived_time_on_gate);
        o
    }

    pub fn decode(b: &[u8]) -> Result<Self, IoStatisticsError> {
        if b.len() < IOSTATISTICS_COUNTER_SIZE { return Err(IoStatisticsError::BufferTooShort); }
        Ok(Self {
            class_id: read_u32_le(b, 0),
            class_instance_count: read_u32_le(b, 4),
            user_client_created: read_u32_le(b, 8),
            user_client_calls: read_u32_le(b, 12),
            intr_created: read_u32_le(b, 16),
            intr_produced: read_u32_le(b, 20),
            intr_checks_for_work: read_u32_le(b, 24),
            filter_intr_created: read_u32_le(b, 28),
            filter_intr_produced: read_u32_le(b, 32),
            filter_intr_checks_for_work: read_u32_le(b, 36),
            timer_created: read_u32_le(b, 40),
            timer_open_gate_calls: read_u32_le(b, 44),
            timer_close_gate_calls: read_u32_le(b, 48),
            timer_time_on_gate: read_u64_le(b, 52),
            timer_timeouts: read_u32_le(b, 60),
            timer_checks_for_work: read_u32_le(b, 64),
            gate_created: read_u32_le(b, 68),
            gate_open_gate_calls: read_u32_le(b, 72),
            gate_close_gate_calls: read_u32_le(b, 76),
            gate_time_on_gate: read_u64_le(b, 80),
            gate_action_calls: read_u32_le(b, 88),
            queue_created: read_u32_le(b, 92),
            queue_action_calls: read_u32_le(b, 96),
            derived_created: read_u32_le(b, 100),
            derived_open_gate_calls: read_u32_le(b, 104),
            derived_close_gate_calls: read_u32_le(b, 108),
            derived_time_on_gate: read_u64_le(b, 112),
        })
    }
}

/// `#pragma pack(4)` `struct IOStatisticsWorkLoop` (20-byte prefix + tags).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoStatisticsWorkLoop {
    pub attached_event_sources: u32,
    pub time_on_gate: u64,
    pub kext_load_tag: u32,
    pub dependent_kext_load_tags: Vec<u32>,
}

impl IoStatisticsWorkLoop {
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(IOSTATISTICS_WORKLOOP_PREFIX_SIZE + self.dependent_kext_load_tags.len() * 4);
        push_u32(&mut o, self.attached_event_sources);
        push_u64(&mut o, self.time_on_gate);
        push_u32(&mut o, self.kext_load_tag);
        push_u32(&mut o, self.dependent_kext_load_tags.len() as u32);
        for &t in &self.dependent_kext_load_tags { push_u32(&mut o, t); }
        o
    }

    pub fn decode(b: &[u8]) -> Result<Self, IoStatisticsError> {
        if b.len() < IOSTATISTICS_WORKLOOP_PREFIX_SIZE { return Err(IoStatisticsError::BufferTooShort); }
        let count = read_u32_le(b, 16) as usize;
        let needed = count.checked_mul(4).and_then(|n| n.checked_add(IOSTATISTICS_WORKLOOP_PREFIX_SIZE))
            .ok_or(IoStatisticsError::TruncatedArray)?;
        if b.len() < needed { return Err(IoStatisticsError::TruncatedArray); }
        let mut tags = Vec::with_capacity(count);
        for i in 0..count { tags.push(read_u32_le(b, 20 + i * 4)); }
        Ok(Self {
            attached_event_sources: read_u32_le(b, 0),
            time_on_gate: read_u64_le(b, 4),
            kext_load_tag: read_u32_le(b, 12),
            dependent_kext_load_tags: tags,
        })
    }
}

/// `#pragma pack(4)` `struct IOStatisticsWorkLoopHeader` header prefix (`'IOSW'`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoStatisticsWorkLoopHeader {
    pub sig: u32,
    pub ver: u32,
    pub seq: u32,
    pub workloop_count: u32,
}

impl IoStatisticsWorkLoopHeader {
    pub fn new(seq: u32, workloop_count: u32) -> Self {
        Self { sig: IOSTATISTICS_SIG_WORKLOOP, ver: IOSTATISTICS_VER, seq, workloop_count }
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&self.sig.to_le_bytes());
        out[4..8].copy_from_slice(&self.ver.to_le_bytes());
        out[8..12].copy_from_slice(&self.seq.to_le_bytes());
        out[12..16].copy_from_slice(&self.workloop_count.to_le_bytes());
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, IoStatisticsError> {
        if b.len() < 16 { return Err(IoStatisticsError::BufferTooShort); }
        let hdr = Self { sig: read_u32_le(b, 0), ver: read_u32_le(b, 4), seq: read_u32_le(b, 8), workloop_count: read_u32_le(b, 12) };
        if hdr.sig != IOSTATISTICS_SIG_WORKLOOP { return Err(IoStatisticsError::InvalidSignature(hdr.sig)); }
        if hdr.ver != IOSTATISTICS_VER { return Err(IoStatisticsError::UnsupportedVersion(hdr.ver)); }
        Ok(hdr)
    }
}

/// `#pragma pack(4)` `struct IOStatisticsUserClientCall` (28 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoStatisticsUserClientCall {
    pub process_name: [u8; K_IO_STATISTICS_PROCESS_NAME_LENGTH],
    pub pid: i32,
    pub calls: u32,
}

/// `#pragma pack(4)` `struct IOStatisticsUserClientHeader` (`'IOSU'`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoStatisticsUserClientHeader {
    pub sig: u32,
    pub ver: u32,
    pub seq: u32,
    pub user_client_calls: Vec<IoStatisticsUserClientCall>,
}

impl IoStatisticsUserClientHeader {
    pub fn new(seq: u32, calls: Vec<IoStatisticsUserClientCall>) -> Self {
        Self { sig: IOSTATISTICS_SIG_USERCLIENT, ver: IOSTATISTICS_VER, seq, user_client_calls: calls }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(IOSTATISTICS_USERCLIENT_HEADER_PREFIX_SIZE + self.user_client_calls.len() * IOSTATISTICS_USERCLIENT_CALL_SIZE);
        push_u32(&mut o, self.sig);
        push_u32(&mut o, self.ver);
        push_u32(&mut o, self.seq);
        push_u32(&mut o, self.user_client_calls.len() as u32);
        for c in &self.user_client_calls {
            o.extend_from_slice(&c.process_name);
            push_u32(&mut o, c.pid as u32);
            push_u32(&mut o, c.calls);
        }
        o
    }

    pub fn decode(b: &[u8]) -> Result<Self, IoStatisticsError> {
        if b.len() < IOSTATISTICS_USERCLIENT_HEADER_PREFIX_SIZE { return Err(IoStatisticsError::BufferTooShort); }
        let sig = read_u32_le(b, 0);
        let ver = read_u32_le(b, 4);
        if sig != IOSTATISTICS_SIG_USERCLIENT { return Err(IoStatisticsError::InvalidSignature(sig)); }
        if ver != IOSTATISTICS_VER { return Err(IoStatisticsError::UnsupportedVersion(ver)); }
        let seq = read_u32_le(b, 8);
        let count = read_u32_le(b, 12) as usize;
        let needed = count.checked_mul(IOSTATISTICS_USERCLIENT_CALL_SIZE)
            .and_then(|n| n.checked_add(IOSTATISTICS_USERCLIENT_HEADER_PREFIX_SIZE))
            .ok_or(IoStatisticsError::TruncatedArray)?;
        if b.len() < needed { return Err(IoStatisticsError::TruncatedArray); }
        let mut calls = Vec::with_capacity(count);
        for i in 0..count {
            let off = IOSTATISTICS_USERCLIENT_HEADER_PREFIX_SIZE + i * IOSTATISTICS_USERCLIENT_CALL_SIZE;
            let mut process_name = [0u8; K_IO_STATISTICS_PROCESS_NAME_LENGTH];
            process_name.copy_from_slice(&b[off..off + K_IO_STATISTICS_PROCESS_NAME_LENGTH]);
            let pid = read_u32_le(b, off + 20) as i32;
            let cnt = read_u32_le(b, off + 24);
            calls.push(IoStatisticsUserClientCall { process_name, pid, calls: cnt });
        }
        Ok(Self { sig, ver, seq, user_client_calls: calls })
    }
}

// ============================================================================
// IOKitDiagnosticsUserClient.h: Allocation / Class / Kext Leak Accounting
// ============================================================================

/// Allocation & instance snapshot backing `IOKitDiagnosticsClient`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IoKitDiagnosticsSnapshot {
    pub instance_counts: BTreeMap<String, u32>,
    pub kext_alloc_bytes: BTreeMap<String, u64>,
    pub kext_freed_bytes: BTreeMap<String, u64>,
    pub container_alloc_bytes: u64,
    pub iomalloc_bytes: u64,
    pub pageable_bytes: u64,
}

impl IoKitDiagnosticsSnapshot {
    pub fn new() -> Self { Self::default() }

    pub fn record_instance_created(&mut self, class_name: &str) {
        *self.instance_counts.entry(class_name.to_string()).or_insert(0) += 1;
    }

    pub fn record_instance_destroyed(&mut self, class_name: &str) {
        if let Some(cnt) = self.instance_counts.get_mut(class_name) {
            *cnt = cnt.saturating_sub(1);
        }
    }

    pub fn record_kext_alloc(&mut self, bundle_id: &str, bytes: u64) {
        *self.kext_alloc_bytes.entry(bundle_id.to_string()).or_insert(0) += bytes;
        self.iomalloc_bytes = self.iomalloc_bytes.saturating_add(bytes);
    }

    pub fn record_kext_free(&mut self, bundle_id: &str, bytes: u64) {
        *self.kext_freed_bytes.entry(bundle_id.to_string()).or_insert(0) += bytes;
        self.iomalloc_bytes = self.iomalloc_bytes.saturating_sub(bytes);
    }

    /// Returns outstanding (potentially leaked) bytes for `bundle_id`.
    pub fn outstanding_kext_bytes(&self, bundle_id: &str) -> u64 {
        let alloc = self.kext_alloc_bytes.get(bundle_id).copied().unwrap_or(0);
        let freed = self.kext_freed_bytes.get(bundle_id).copied().unwrap_or(0);
        alloc.saturating_sub(freed)
    }

    /// Returns `(bundle_id, outstanding_bytes)` pairs sorted by bundle id for non-zero balances.
    pub fn leaked_kexts(&self) -> Vec<(String, u64)> {
        self.kext_alloc_bytes
            .keys()
            .filter_map(|k| {
                let rem = self.outstanding_kext_bytes(k);
                if rem > 0 { Some((k.clone(), rem)) } else { None }
            })
            .collect()
    }
}

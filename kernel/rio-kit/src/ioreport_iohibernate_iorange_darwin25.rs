#![forbid(unsafe_code)]

//! Wave 35 Track 3 (Phase 231): Darwin 25 (`xnu-12377.121.6`)
//! `iokit/IOKit/{IOReportTypes,IOKernelReportStructs,IOHibernatePrivate,
//! IORangeAllocator,IOInterruptAccounting}.h` parity in `rio-kit`.

use alloc::vec;
use alloc::vec::Vec;

// ============================================================================
// IOReportTypes.h & IOKernelReportStructs.h: Telemetry Aggregators
// ============================================================================

pub const IOR_VALUES_PER_ELEMENT: usize = 4;
pub const K_IO_REPORT_INVALID_INT_VALUE: i64 = i64::MIN;
pub const K_IO_REPORT_INVALID_VALUE: u64 = K_IO_REPORT_INVALID_INT_VALUE as u64;

pub const K_IO_REPORT_CATEGORY_POWER: u16 = 1 << 1;
pub const K_IO_REPORT_CATEGORY_TRAFFIC: u16 = 1 << 2;
pub const K_IO_REPORT_CATEGORY_PERFORMANCE: u16 = 1 << 3;
pub const K_IO_REPORT_CATEGORY_PERIPHERAL: u16 = 1 << 4;
pub const K_IO_REPORT_CATEGORY_FIELD: u16 = 1 << 8;
pub const K_IO_REPORT_CATEGORY_DEBUG: u16 = 1 << 15;
pub const K_IO_REPORT_INVALID_CATEGORY: u16 = u16::MAX;

pub const K_IO_REPORT_INVALID_FORMAT: u8 = 0;
pub const K_IO_REPORT_FORMAT_SIMPLE: u8 = 1;
pub const K_IO_REPORT_FORMAT_STATE: u8 = 2;
pub const K_IO_REPORT_FORMAT_HISTOGRAM: u8 = 3;
pub const K_IO_REPORT_FORMAT_SIMPLE_ARRAY: u8 = 4;

pub const K_IO_REPORT_DISABLE: u32 = 0x00;
pub const K_IO_REPORT_ENABLE: u32 = 0x01;
pub const K_IO_REPORT_GET_DIMENSIONS: u32 = 0x02;
pub const K_IO_REPORT_NOTIFY_HUB_ON_CHANGE: u32 = 0x10;
pub const K_IO_REPORT_TRACE_ON_CHANGE: u32 = 0x20;

/// Packs up to 8 ASCII bytes into a 64-bit `IOReport` channel ID (`IOREPORT_MAKEID`).
#[inline]
pub const fn ioreport_make_id(chars: [u8; 8]) -> u64 {
    ((chars[0] as u64) << 56)
        | ((chars[1] as u64) << 48)
        | ((chars[2] as u64) << 40)
        | ((chars[3] as u64) << 32)
        | ((chars[4] as u64) << 24)
        | ((chars[5] as u64) << 16)
        | ((chars[6] as u64) << 8)
        | (chars[7] as u64)
}

/// Simple scalar telemetry report value (`IOSimpleReportValues`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoSimpleReportValue {
    pub simple_value: i64,
}

impl IoSimpleReportValue {
    pub const fn new(initial: i64) -> Self {
        Self {
            simple_value: initial,
        }
    }

    pub fn add(&mut self, delta: i64) {
        self.simple_value = self.simple_value.saturating_add(delta);
    }

    pub fn set(&mut self, value: i64) {
        self.simple_value = value;
    }
}

/// Per-state residency entry (`IOStateReportValues`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoStateReportEntry {
    pub state_id: u64,
    pub intransitions: u64,
    pub residency_ticks: u64,
    pub last_intransition: u64,
}

/// State-residency machine tracking transitions and tick residency across states.
pub struct IoStateReportMachine {
    current_state: usize,
    states: Vec<IoStateReportEntry>,
}

impl IoStateReportMachine {
    pub fn new(state_ids: &[u64], initial_state: usize, start_ticks: u64) -> Option<Self> {
        if state_ids.is_empty() || initial_state >= state_ids.len() {
            return None;
        }
        let mut states = Vec::with_capacity(state_ids.len());
        for (idx, &id) in state_ids.iter().enumerate() {
            states.push(IoStateReportEntry {
                state_id: id,
                intransitions: if idx == initial_state { 1 } else { 0 },
                residency_ticks: 0,
                last_intransition: if idx == initial_state { start_ticks } else { 0 },
            });
        }
        Some(Self {
            current_state: initial_state,
            states,
        })
    }

    pub fn transition_to(&mut self, next_state: usize, now_ticks: u64) -> bool {
        if next_state >= self.states.len() {
            return false;
        }
        let cur = &mut self.states[self.current_state];
        if now_ticks >= cur.last_intransition {
            cur.residency_ticks = cur
                .residency_ticks
                .saturating_add(now_ticks - cur.last_intransition);
        }
        let nxt = &mut self.states[next_state];
        nxt.intransitions = nxt.intransitions.saturating_add(1);
        nxt.last_intransition = now_ticks;
        self.current_state = next_state;
        true
    }

    pub fn current_state(&self) -> usize {
        self.current_state
    }

    pub fn states(&self) -> &[IoStateReportEntry] {
        &self.states
    }
}

/// Single histogram bucket matching `IOHistogramReportValues`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoHistogramBucket {
    pub bucket_hits: u64,
    pub bucket_min: i64,
    pub bucket_max: i64,
    pub bucket_sum: i64,
}

impl Default for IoHistogramBucket {
    fn default() -> Self {
        Self {
            bucket_hits: 0,
            bucket_min: i64::MAX,
            bucket_max: i64::MIN,
            bucket_sum: 0,
        }
    }
}

/// Bounded log2/linear histogram bucket table for `IOReport` channels.
pub struct IoHistogramBucketTable {
    bucket_width: i64,
    log2_mode: bool,
    buckets: Vec<IoHistogramBucket>,
}

impl IoHistogramBucketTable {
    pub fn linear(bucket_count: usize, bucket_width: i64) -> Option<Self> {
        if bucket_count == 0 || bucket_width <= 0 {
            return None;
        }
        Some(Self {
            bucket_width,
            log2_mode: false,
            buckets: vec![IoHistogramBucket::default(); bucket_count],
        })
    }

    pub fn log2(bucket_count: usize) -> Option<Self> {
        if bucket_count == 0 {
            return None;
        }
        Some(Self {
            bucket_width: 1,
            log2_mode: true,
            buckets: vec![IoHistogramBucket::default(); bucket_count],
        })
    }

    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    pub fn record(&mut self, value: i64) -> usize {
        let idx = if value <= 0 {
            0
        } else if self.log2_mode {
            (63 - (value as u64).leading_zeros()) as usize
        } else {
            (value / self.bucket_width) as usize
        }
        .min(self.buckets.len() - 1);

        let b = &mut self.buckets[idx];
        b.bucket_hits = b.bucket_hits.saturating_add(1);
        if value < b.bucket_min {
            b.bucket_min = value;
        }
        if value > b.bucket_max {
            b.bucket_max = value;
        }
        b.bucket_sum = b.bucket_sum.saturating_add(value);
        idx
    }

    pub fn bucket(&self, idx: usize) -> Option<&IoHistogramBucket> {
        self.buckets.get(idx)
    }
}

// ============================================================================
// IOHibernatePrivate.h: Signatures, States & Physical Page Bitmap Codec
// ============================================================================

pub const K_IO_HIBERNATE_HEADER_SIGNATURE: u32 = 0x7369_6d65; // "sime"
pub const K_IO_HIBERNATE_HEADER_INVALID_SIGNATURE: u32 = 0x7a7a_7a7a;
pub const K_IO_HIBERNATE_HEADER_OPEN_SIGNATURE: u32 = 0xf1e0_be9d;
pub const K_IO_HIBERNATE_HEADER_DEBUG_DATA_SIGNATURE: u32 = 0xfcdd_fcdd;

pub const K_IO_HIBERNATE_STATE_INACTIVE: u32 = 0;
pub const K_IO_HIBERNATE_STATE_HIBERNATING: u32 = 1;
pub const K_IO_HIBERNATE_STATE_WAKING_FROM_HIBERNATE: u32 = 2;

pub const K_IO_HIBERNATE_PAGE_STATE_FREE: u32 = 0;
pub const K_IO_HIBERNATE_PAGE_STATE_WIRED_SAVE: u32 = 1;
pub const K_IO_HIBERNATE_PAGE_STATE_UNWIRED_SAVE: u32 = 2;

/// Physical page bitmap (`hibernate_bitmap_t`) supporting run-length encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoHibernateBitmap {
    pub first_page: u32,
    pub last_page: u32,
    words: Vec<u32>,
}

impl IoHibernateBitmap {
    pub fn new(first_page: u32, last_page: u32) -> Option<Self> {
        if last_page < first_page {
            return None;
        }
        let span = (last_page as u64 - first_page as u64) + 1;
        let nwords = span.div_ceil(32) as usize;
        Some(Self {
            first_page,
            last_page,
            words: vec![0u32; nwords],
        })
    }

    pub fn set_page(&mut self, ppn: u32, dirty: bool) -> bool {
        if ppn < self.first_page || ppn > self.last_page {
            return false;
        }
        let rel = (ppn - self.first_page) as usize;
        let word = rel / 32;
        let bit = rel % 32;
        if dirty {
            self.words[word] |= 1u32 << bit;
        } else {
            self.words[word] &= !(1u32 << bit);
        }
        true
    }

    pub fn is_dirty(&self, ppn: u32) -> bool {
        if ppn < self.first_page || ppn > self.last_page {
            return false;
        }
        let rel = (ppn - self.first_page) as usize;
        (self.words[rel / 32] & (1u32 << (rel % 32))) != 0
    }

    /// Encodes `(start_ppn, len)` contiguous dirty runs.
    pub fn encode_dirty_runs(&self) -> Vec<(u32, u32)> {
        let mut runs = Vec::new();
        let mut cur_start: Option<u32> = None;
        let mut cur_len: u32 = 0;
        for ppn in self.first_page..=self.last_page {
            if self.is_dirty(ppn) {
                if cur_start.is_none() {
                    cur_start = Some(ppn);
                    cur_len = 1;
                } else {
                    cur_len += 1;
                }
            } else if let Some(start) = cur_start.take() {
                runs.push((start, cur_len));
                cur_len = 0;
            }
        }
        if let Some(start) = cur_start {
            runs.push((start, cur_len));
        }
        runs
    }

    /// Reconstructs a bitmap from `(start_ppn, len)` dirty runs.
    pub fn decode_dirty_runs(first_page: u32, last_page: u32, runs: &[(u32, u32)]) -> Option<Self> {
        let mut bm = Self::new(first_page, last_page)?;
        for &(start, len) in runs {
            for i in 0..len {
                let ppn = start.checked_add(i)?;
                if !bm.set_page(ppn, true) {
                    return None;
                }
            }
        }
        Some(bm)
    }
}

// ============================================================================
// IORangeAllocator.h: Coalescing MMIO / Bus Address Range Allocator
// ============================================================================

/// Pure safe coalescing range allocator modeled on `IORangeAllocator`.
pub struct IoRangeAllocator {
    default_alignment: u64,
    /// Sorted, non-overlapping, non-adjacent free `(start, size)` fragments.
    free_list: Vec<(u64, u64)>,
}

impl IoRangeAllocator {
    pub fn new(total_size: u64, default_alignment: u64) -> Self {
        let align = if default_alignment == 0 {
            1
        } else {
            default_alignment
        };
        let free_list = if total_size > 0 {
            vec![(0, total_size)]
        } else {
            Vec::new()
        };
        Self {
            default_alignment: align,
            free_list,
        }
    }

    pub fn get_fragment_count(&self) -> usize {
        self.free_list.len()
    }

    pub fn get_free_count(&self) -> u64 {
        self.free_list
            .iter()
            .fold(0u64, |acc, &(_, len)| acc.saturating_add(len))
    }

    pub fn allocate(&mut self, size: u64, alignment: u64) -> Option<u64> {
        if size == 0 {
            return None;
        }
        let align = if alignment == 0 {
            self.default_alignment
        } else {
            alignment
        };
        if !align.is_power_of_two() {
            return None;
        }
        let mask = align - 1;
        for i in 0..self.free_list.len() {
            let (start, len) = self.free_list[i];
            let end = start.checked_add(len)?;
            let aligned_start = start.checked_add(mask)? & !mask;
            let alloc_end = aligned_start.checked_add(size)?;
            if alloc_end <= end {
                self.free_list.remove(i);
                let mut idx = i;
                if aligned_start > start {
                    self.free_list.insert(idx, (start, aligned_start - start));
                    idx += 1;
                }
                if alloc_end < end {
                    self.free_list.insert(idx, (alloc_end, end - alloc_end));
                }
                return Some(aligned_start);
            }
        }
        None
    }

    pub fn allocate_fixed(&mut self, start: u64, size: u64) -> bool {
        if size == 0 {
            return false;
        }
        let Some(alloc_end) = start.checked_add(size) else {
            return false;
        };
        for i in 0..self.free_list.len() {
            let (f_start, f_len) = self.free_list[i];
            let f_end = f_start.saturating_add(f_len);
            if start >= f_start && alloc_end <= f_end {
                self.free_list.remove(i);
                let mut idx = i;
                if start > f_start {
                    self.free_list.insert(idx, (f_start, start - f_start));
                    idx += 1;
                }
                if alloc_end < f_end {
                    self.free_list.insert(idx, (alloc_end, f_end - alloc_end));
                }
                return true;
            }
        }
        false
    }

    pub fn deallocate(&mut self, start: u64, size: u64) -> bool {
        if size == 0 {
            return false;
        }
        let Some(end) = start.checked_add(size) else {
            return false;
        };
        // Reject overlaps with existing free fragments.
        for &(f_start, f_len) in &self.free_list {
            let f_end = f_start.saturating_add(f_len);
            if start < f_end && end > f_start {
                return false;
            }
        }
        let pos = self.free_list.partition_point(|&(f_start, _)| f_start < start);
        self.free_list.insert(pos, (start, size));

        // Coalesce with next fragment.
        if pos + 1 < self.free_list.len() {
            let (cur_s, cur_l) = self.free_list[pos];
            let (nxt_s, nxt_l) = self.free_list[pos + 1];
            if cur_s.saturating_add(cur_l) == nxt_s {
                self.free_list[pos].1 = cur_l.saturating_add(nxt_l);
                self.free_list.remove(pos + 1);
            }
        }
        // Coalesce with previous fragment.
        if pos > 0 {
            let (prev_s, prev_l) = self.free_list[pos - 1];
            let (cur_s, cur_l) = self.free_list[pos];
            if prev_s.saturating_add(prev_l) == cur_s {
                self.free_list[pos - 1].1 = prev_l.saturating_add(cur_l);
                self.free_list.remove(pos);
            }
        }
        true
    }
}

// ============================================================================
// IOInterruptAccounting.h: Indices, Channel IDs & Accumulator Record
// ============================================================================

pub const IA_INDEX_MAX: u64 = 255;
pub const IA_INDEX_MASK: u64 = 0xFF;
pub const IA_STATISTIC_INDEX_SHIFT: u64 = 0;
pub const IA_INTERRUPT_INDEX_SHIFT: u64 = 16;
pub const IA_NUM_INTERRUPT_ACCOUNTING_STATISTICS: usize = 10;

pub const IA_BASE_CHANNEL_ID: u64 = ioreport_make_id(*b"Intr\0\0\0\0");
pub const IA_MAX_CHANNEL_ID: u64 = ioreport_make_id([b'I', b'n', b't', b'r', 0xFF, 0xFF, 0xFF, 0xFF]);

pub const K_INTERRUPT_ACCOUNTING_FIRST_LEVEL_COUNT_INDEX: usize = 0;
pub const K_INTERRUPT_ACCOUNTING_SECOND_LEVEL_COUNT_INDEX: usize = 1;
pub const K_INTERRUPT_ACCOUNTING_FIRST_LEVEL_TIME_INDEX: usize = 2;
pub const K_INTERRUPT_ACCOUNTING_SECOND_LEVEL_CPU_TIME_INDEX: usize = 3;
pub const K_INTERRUPT_ACCOUNTING_SECOND_LEVEL_SYSTEM_TIME_INDEX: usize = 4;
pub const K_INTERRUPT_ACCOUNTING_NO_THREAD_WAKEUPS_INDEX: usize = 5;
pub const K_INTERRUPT_ACCOUNTING_TOTAL_THREAD_WAKEUPS_INDEX: usize = 6;
pub const K_INTERRUPT_ACCOUNTING_PACKAGE_WAKEUPS_INDEX: usize = 7;
pub const K_INTERRUPT_ACCOUNTING_CPU_WAKEUPS_INDEX: usize = 8;
pub const K_INTERRUPT_ACCOUNTING_IDLE_EXITS_INDEX: usize = 9;
pub const K_INTERRUPT_ACCOUNTING_INVALID_STATISTIC_INDEX: usize = 10;

pub const K_INTERRUPT_ACCOUNTING_GROUP_NAME: &str = "Interrupt Statistics (by index)";

/// Note: XNU's `IOInterruptAccounting.h` writes `% IA_INDEX_MASK` (255), which causes
/// `(interrupt_index << 16) % 255 == interrupt_index` to leak into the statistic index.
/// We use `& IA_INDEX_MASK` (`0xFF`) for lossless 8-bit lane packing and extraction.
#[inline]
pub const fn ia_get_channel_id(interrupt_index: u64, statistic_index: u64) -> u64 {
    IA_BASE_CHANNEL_ID
        + ((interrupt_index & IA_INDEX_MASK) << IA_INTERRUPT_INDEX_SHIFT)
        + ((statistic_index & IA_INDEX_MASK) << IA_STATISTIC_INDEX_SHIFT)
}

#[inline]
pub const fn ia_get_interrupt_index(channel_id: u64) -> u64 {
    ((channel_id.wrapping_sub(IA_BASE_CHANNEL_ID)) >> IA_INTERRUPT_INDEX_SHIFT) & IA_INDEX_MASK
}

#[inline]
pub const fn ia_get_statistic_index(channel_id: u64) -> u64 {
    ((channel_id.wrapping_sub(IA_BASE_CHANNEL_ID)) >> IA_STATISTIC_INDEX_SHIFT) & IA_INDEX_MASK
}

/// Accumulates the 10 standard `IOInterruptAccounting` counters for a single vector.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoInterruptAccountingRecord {
    pub stats: [u64; IA_NUM_INTERRUPT_ACCOUNTING_STATISTICS],
}

impl IoInterruptAccountingRecord {
    pub fn record_stat(&mut self, index: usize, delta: u64) -> bool {
        if index >= IA_NUM_INTERRUPT_ACCOUNTING_STATISTICS {
            return false;
        }
        self.stats[index] = self.stats[index].saturating_add(delta);
        true
    }

    pub fn get_stat(&self, index: usize) -> Option<u64> {
        self.stats.get(index).copied()
    }
}

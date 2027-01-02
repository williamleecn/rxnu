#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity: `affinity.h`, `thread_policy.h`,
//! `backtrace.h`, `btlog.h`, `compact_id.h`, `block_hint.h`, and `cpc.h`.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

// 1. Thread Affinity (`osfmk/kern/affinity.h`, `osfmk/mach/thread_policy.h`)
pub const THREAD_AFFINITY_TAG_NULL: i32 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AffinityPlacementHint {
    pub pset_id: u32,
    pub l2_group: u16,
    pub llc_group: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffinitySetInfo {
    pub aset_tag: i32,
    pub aset_num: u32,
    pub aset_thread_count: usize,
    pub placement: AffinityPlacementHint,
}

#[derive(Debug, Default)]
pub struct AffinitySetRegistry {
    next_aset_num: u32,
    thread_to_tag: BTreeMap<u64, i32>,
    sets: BTreeMap<i32, (u32, AffinityPlacementHint, Vec<u64>)>,
}

impl AffinitySetRegistry {
    pub fn new() -> Self { Self::default() }
    pub const fn is_supported(&self) -> bool { true }

    pub fn set_affinity(&mut self, thread_id: u64, tag: i32, hint: AffinityPlacementHint) {
        if let Some(prev_tag) = self.thread_to_tag.remove(&thread_id) {
            self.remove_from_set(prev_tag, thread_id);
        }
        if tag == THREAD_AFFINITY_TAG_NULL { return; }
        self.thread_to_tag.insert(thread_id, tag);
        let entry = self.sets.entry(tag).or_insert_with(|| {
            let num = self.next_aset_num;
            self.next_aset_num = self.next_aset_num.wrapping_add(1);
            (num, hint, Vec::new())
        });
        entry.2.push(thread_id);
    }

    pub fn get_affinity(&self, thread_id: u64) -> i32 {
        self.thread_to_tag.get(&thread_id).copied().unwrap_or(THREAD_AFFINITY_TAG_NULL)
    }

    pub fn dup_affinity(&mut self, parent_tid: u64, child_tid: u64) {
        let tag = self.get_affinity(parent_tid);
        if tag == THREAD_AFFINITY_TAG_NULL {
            self.terminate_thread(child_tid);
            return;
        }
        if let Some((_, hint, _)) = self.sets.get(&tag).map(|(n, h, v)| (*n, *h, v.len())) {
            self.set_affinity(child_tid, tag, hint);
        }
    }

    pub fn terminate_thread(&mut self, thread_id: u64) {
        if let Some(prev_tag) = self.thread_to_tag.remove(&thread_id) {
            self.remove_from_set(prev_tag, thread_id);
        }
    }

    pub fn set_info(&self, tag: i32) -> Option<AffinitySetInfo> {
        let (aset_num, placement, threads) = self.sets.get(&tag)?;
        Some(AffinitySetInfo {
            aset_tag: tag,
            aset_num: *aset_num,
            aset_thread_count: threads.len(),
            placement: *placement,
        })
    }

    pub fn threads_in_tag(&self, tag: i32) -> &[u64] {
        self.sets.get(&tag).map(|(_, _, threads)| threads.as_slice()).unwrap_or(&[])
    }

    fn remove_from_set(&mut self, tag: i32, thread_id: u64) {
        let empty = if let Some((_, _, threads)) = self.sets.get_mut(&tag) {
            if let Some(pos) = threads.iter().position(|&t| t == thread_id) {
                threads.swap_remove(pos);
            }
            threads.is_empty()
        } else {
            false
        };
        if empty { self.sets.remove(&tag); }
    }
}

// 2. Backtrace & Btlog (`osfmk/kern/backtrace.h`, `osfmk/kern/btlog.h`)
pub const BTF_NONE: u32 = 0x0;
pub const BTF_KERN_INTERRUPTED: u32 = 0x1;
pub const BTCTL_ASYNC_ADDR_OFFSET: i64 = 1;
pub const BTI_NONE: u32 = 0x0;
pub const BTI_64_BIT: u32 = 0x1;
pub const BTI_TRUNCATED: u32 = 0x2;
pub const BTP_NONE: u32 = 0x0;
pub const BTP_KERN_OFFSET_32: u32 = 0x01;
/// Darwin 64-bit Swift-async extended frame-pointer marker bit (bit 60).
pub const ASYNC_FRAME_MASK: u64 = 1u64 << 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BacktraceResult {
    pub frames: Vec<u64>,
    pub info_flags: u32,
    pub async_start_index: Option<usize>,
    pub next_frame_addr: u64,
    pub cycle_or_invalid: bool,
}

/// Bounds-, alignment-, and monotonicity-checked frame-pointer chain unwinder.
pub fn unwind_fp_chain_checked<F>(
    initial_fp: u64,
    stack_low: u64,
    stack_high: u64,
    max_depth: usize,
    mut read_frame: F,
) -> BacktraceResult
where
    F: FnMut(u64) -> Option<(u64, u64)>,
{
    let mut frames = Vec::new();
    let mut visited = Vec::new();
    let mut info_flags = BTI_64_BIT;
    let mut async_start_index = None;
    let mut cur_fp = initial_fp;
    let mut cycle_or_invalid = false;
    let mut in_async_chain = false;

    while cur_fp != 0 {
        if frames.len() >= max_depth {
            info_flags |= BTI_TRUNCATED;
            break;
        }
        let is_async = (cur_fp & ASYNC_FRAME_MASK) != 0;
        let addr = cur_fp & !ASYNC_FRAME_MASK;
        if is_async && async_start_index.is_none() {
            async_start_index = Some(frames.len());
            in_async_chain = true;
        }
        if (addr & 0x7) != 0 || (!in_async_chain && (addr < stack_low || addr >= stack_high)) || visited.contains(&addr) {
            cycle_or_invalid = true;
            break;
        }
        visited.push(addr);
        let Some((saved_fp, ret_pc)) = read_frame(addr) else {
            cycle_or_invalid = true;
            break;
        };
        if ret_pc != 0 { frames.push(ret_pc); }
        let next_is_async = (saved_fp & ASYNC_FRAME_MASK) != 0;
        let next_addr = saved_fp & !ASYNC_FRAME_MASK;
        if saved_fp != 0 && !in_async_chain && !next_is_async && next_addr <= addr {
            cycle_or_invalid = true;
            break;
        }
        cur_fp = saved_fp;
    }

    BacktraceResult { frames, info_flags, async_start_index, next_frame_addr: cur_fp, cycle_or_invalid }
}

pub const BTLOG_MAX_DEPTH: usize = 15;
pub const BTREF_NULL: u32 = 0;
pub const BTREF_GET_PERMANENT: u32 = 0x0001;
pub const BTREF_GET_NOWAIT: u32 = 0x0002;
pub const BTREF_GET_NEW_ONLY: u32 = 0x0004;
pub const BTLOG_LOG: u8 = 1;
pub const BTLOG_HASH: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BtlogRecord {
    pub elem_addr_xor: u64,
    pub op_tag: u8,
    pub bt_hash32: u32,
}

#[derive(Debug)]
pub struct BtlogRecordRing {
    capacity: usize,
    xor_key: u64,
    ring: Vec<Option<BtlogRecord>>,
    head: usize,
    count: usize,
    active_allocs: BTreeMap<u64, u32>,
}

impl BtlogRecordRing {
    pub fn new(capacity: usize, xor_key: u64) -> Self {
        let cap = capacity.max(1);
        Self { capacity: cap, xor_key, ring: vec![None; cap], head: 0, count: 0, active_allocs: BTreeMap::new() }
    }
    pub const fn capacity(&self) -> usize { self.capacity }
    pub fn len(&self) -> usize { self.count }
    pub fn is_empty(&self) -> bool { self.count == 0 }

    /// Convention: `op_tag == 0` is free/dealloc, non-zero is alloc/acquire.
    pub fn record(&mut self, elem_addr: u64, op_tag: u8, bt_hash32: u32) {
        let elem_addr_xor = elem_addr ^ self.xor_key;
        self.ring[self.head] = Some(BtlogRecord { elem_addr_xor, op_tag, bt_hash32 });
        self.head = (self.head + 1) % self.capacity;
        if self.count < self.capacity { self.count += 1; }
        if op_tag == 0 {
            self.active_allocs.remove(&elem_addr_xor);
        } else {
            self.active_allocs.insert(elem_addr_xor, bt_hash32);
        }
    }

    pub fn active_leaks(&self) -> Vec<(u64, u32)> {
        self.active_allocs.iter().map(|(&k, &v)| (k, v)).collect()
    }

    pub fn guess_top_leak_site(&self) -> Option<(u32, u32)> {
        let mut counts: BTreeMap<u32, u32> = BTreeMap::new();
        for &bt_hash in self.active_allocs.values() {
            *counts.entry(bt_hash).or_insert(0) += 1;
        }
        counts.into_iter().max_by_key(|&(hash, cnt)| (cnt, core::cmp::Reverse(hash)))
    }

    pub fn iter_records(&self) -> Vec<BtlogRecord> {
        let mut out = Vec::with_capacity(self.count);
        let start = if self.count < self.capacity { 0 } else { self.head };
        for i in 0..self.count {
            if let Some(rec) = self.ring[(start + i) % self.capacity] {
                out.push(rec);
            }
        }
        out
    }
}

// 3. Compact ID Table (`osfmk/kern/compact_id.h`)
pub const COMPACT_ID_SHIFT_BASE: u32 = 10;
pub const COMPACT_ID_COUNT_BASE: u32 = 1u32 << COMPACT_ID_SHIFT_BASE;
pub const COMPACT_ID_SLAB_COUNT: usize = 12;
pub const COMPACT_ID_MAX: u32 = (COMPACT_ID_COUNT_BASE << (COMPACT_ID_SLAB_COUNT - 1)) - 1;

/// XNU power-of-two slab index formula (reordered to avoid `u32` underflow on slab 0).
pub const fn compact_id_slab_index(compact_id: u32) -> usize {
    let base_lz = COMPACT_ID_COUNT_BASE.leading_zeros();
    let masked_lz = (compact_id | (COMPACT_ID_COUNT_BASE - 1)).leading_zeros();
    (base_lz + 1 - masked_lz) as usize
}

pub const fn compact_id_slab_capacity(slab_index: usize) -> usize {
    if slab_index <= 1 {
        COMPACT_ID_COUNT_BASE as usize
    } else {
        (COMPACT_ID_COUNT_BASE as usize) << (slab_index - 1)
    }
}

#[derive(Debug)]
pub struct CompactIdTable<T> {
    slabs: Vec<Option<Vec<Option<T>>>>,
    free_list: Vec<u32>,
    next_fresh: u32,
    count: usize,
    limit: u32,
}

impl<T> CompactIdTable<T> {
    pub fn new(limit: u32) -> Self {
        let mut slabs = Vec::with_capacity(COMPACT_ID_SLAB_COUNT);
        for _ in 0..COMPACT_ID_SLAB_COUNT { slabs.push(None); }
        Self { slabs, free_list: Vec::new(), next_fresh: 0, count: 0, limit: limit.min(COMPACT_ID_MAX) }
    }
    pub fn len(&self) -> usize { self.count }
    pub fn is_empty(&self) -> bool { self.count == 0 }

    pub fn alloc(&mut self, value: T) -> Option<u32> {
        let id = if let Some(reused) = self.free_list.pop() {
            reused
        } else {
            if self.next_fresh > self.limit { return None; }
            let fresh = self.next_fresh;
            self.next_fresh = self.next_fresh.saturating_add(1);
            fresh
        };
        let (slab_idx, offset) = Self::decompose(id)?;
        if self.slabs[slab_idx].is_none() {
            let cap = compact_id_slab_capacity(slab_idx);
            let mut v = Vec::with_capacity(cap);
            v.resize_with(cap, || None);
            self.slabs[slab_idx] = Some(v);
        }
        self.slabs[slab_idx].as_mut()?[offset] = Some(value);
        self.count += 1;
        Some(id)
    }

    pub fn get(&self, id: u32) -> Option<&T> {
        let (slab_idx, offset) = Self::decompose(id)?;
        self.slabs.get(slab_idx)?.as_ref()?.get(offset)?.as_ref()
    }

    pub fn get_mut(&mut self, id: u32) -> Option<&mut T> {
        let (slab_idx, offset) = Self::decompose(id)?;
        self.slabs.get_mut(slab_idx)?.as_mut()?.get_mut(offset)?.as_mut()
    }

    pub fn release(&mut self, id: u32) -> Option<T> {
        let (slab_idx, offset) = Self::decompose(id)?;
        let prev = self.slabs.get_mut(slab_idx)?.as_mut()?.get_mut(offset)?.take()?;
        self.count -= 1;
        self.free_list.push(id);
        Some(prev)
    }

    fn decompose(id: u32) -> Option<(usize, usize)> {
        if id > COMPACT_ID_MAX { return None; }
        let slab_idx = compact_id_slab_index(id);
        if slab_idx >= COMPACT_ID_SLAB_COUNT { return None; }
        let base = if slab_idx == 0 { 0 } else { COMPACT_ID_COUNT_BASE << (slab_idx - 1) };
        Some((slab_idx, (id - base) as usize))
    }
}

// 4. Thread Wait Block Hints (`osfmk/kern/block_hint.h`)
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockHint {
    None = 0x00,
    KernelMutex = 0x01,
    PortReceive = 0x02,
    PortSetReceive = 0x03,
    PortSend = 0x04,
    PortSendInTransit = 0x05,
    Semaphore = 0x06,
    KernelRWLockRead = 0x07,
    KernelRWLockWrite = 0x08,
    KernelRWLockUpgrade = 0x09,
    UserLock = 0x0a,
    PThreadMutex = 0x0b,
    PThreadRWLockRead = 0x0c,
    PThreadRWLockWrite = 0x0d,
    PThreadCondVar = 0x0e,
    ParkedWorkQueue = 0x0f,
    WorkloopSyncWait = 0x10,
    OnProcess = 0x11,
    SleepWithInheritor = 0x12,
    Eventlink = 0x13,
    Compressor = 0x14,
    ParkedBoundWorkQueue = 0x15,
    PageBusy = 0x16,
    PLReqInProgress = 0x17,
    PagerReady = 0x18,
    PagingActivity = 0x19,
    MappingInProgress = 0x1a,
    MemoryBlocked = 0x1b,
    PagingInProgress = 0x1c,
    PageInThrottle = 0x1d,
    ExclaveCore = 0x1e,
    ExclaveKit = 0x1f,
    VMEntryExclEvent = 0x20,
    VMEntrySharedEvent = 0x21,
    VMEntryKUnwireEvent = 0x22,
}

impl BlockHint {
    pub const MAX_RAW: u16 = 0x22;

    pub const fn from_raw(raw: u16) -> Option<Self> {
        Some(match raw {
            0x00 => Self::None, 0x01 => Self::KernelMutex, 0x02 => Self::PortReceive,
            0x03 => Self::PortSetReceive, 0x04 => Self::PortSend, 0x05 => Self::PortSendInTransit,
            0x06 => Self::Semaphore, 0x07 => Self::KernelRWLockRead, 0x08 => Self::KernelRWLockWrite,
            0x09 => Self::KernelRWLockUpgrade, 0x0a => Self::UserLock, 0x0b => Self::PThreadMutex,
            0x0c => Self::PThreadRWLockRead, 0x0d => Self::PThreadRWLockWrite, 0x0e => Self::PThreadCondVar,
            0x0f => Self::ParkedWorkQueue, 0x10 => Self::WorkloopSyncWait, 0x11 => Self::OnProcess,
            0x12 => Self::SleepWithInheritor, 0x13 => Self::Eventlink, 0x14 => Self::Compressor,
            0x15 => Self::ParkedBoundWorkQueue, 0x16 => Self::PageBusy, 0x17 => Self::PLReqInProgress,
            0x18 => Self::PagerReady, 0x19 => Self::PagingActivity, 0x1a => Self::MappingInProgress,
            0x1b => Self::MemoryBlocked, 0x1c => Self::PagingInProgress, 0x1d => Self::PageInThrottle,
            0x1e => Self::ExclaveCore, 0x1f => Self::ExclaveKit, 0x20 => Self::VMEntryExclEvent,
            0x21 => Self::VMEntrySharedEvent, 0x22 => Self::VMEntryKUnwireEvent,
            _ => return None,
        })
    }
}

// 5. CPU Performance Counters (`osfmk/kern/cpc.h`)
pub const CPC_MAX_CALLS: usize = 8;
pub const CPC_MAX_CYCLICS: usize = 32;
pub const CPC_HW_CPMU: u32 = 0;
pub const CPC_HW_UPMU: u32 = 1;
pub const CPC_HW_COUNT: u32 = 2;
pub const CPC_FEVT_CYCLES: u32 = 0;
pub const CPC_FEVT_INSTRUCTIONS: u32 = 1;
pub const CPC_CF_NONE: u32 = 0x00;
pub const CPC_CF_PC_PRECISE: u32 = 0x01;
pub const CPC_CS_KERNEL: u32 = 0;
pub const CPC_CS_USER: u32 = 1;
pub const CPC_CS_GUARDED: u32 = 2;
pub const CPC_EF_NONE: u32 = 0x0000;
pub const CPC_EF_NO_KERNEL: u32 = 0x0001;
pub const CPC_EF_NO_USER: u32 = 0x0002;
pub const CPC_SET_BASE: u32 = 0x0;
pub const CPC_SET_ALLOW_ANY_EVENT: u32 = 0x1;
pub const CPC_EVENT_INVALID: u32 = u32::MAX;

pub fn cpc_is_event_allowed(
    hw: u32,
    event_selector: u16,
    event_flags: u32,
    set_options: u32,
    secure_mode: bool,
    allowlist: &[(u32, u16)],
) -> bool {
    if hw >= CPC_HW_COUNT { return false; }
    if (event_flags & (CPC_EF_NO_KERNEL | CPC_EF_NO_USER)) == (CPC_EF_NO_KERNEL | CPC_EF_NO_USER) {
        return false;
    }
    if !secure_mode && (set_options & CPC_SET_ALLOW_ANY_EVENT) != 0 {
        return true;
    }
    allowlist.contains(&(hw, event_selector))
}

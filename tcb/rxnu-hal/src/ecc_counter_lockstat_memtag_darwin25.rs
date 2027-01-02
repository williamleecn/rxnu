#![forbid(unsafe_code)]

//! Authoritative Darwin 25 (`xnu-12377.121.6`) parity for:
//! - `osfmk/kern/ecc.h` & `osfmk/kern/llc_error.h` (ECC ring, PFN retirement, LLC telemetry)
//! - `osfmk/kern/counter.h` (64-byte cacheline-isolated per-CPU atomic counter)
//! - `osfmk/kern/lock_stat.h` & `lock_group.h` (lock-group contention telemetry)
//! - `osfmk/vm/vm_memtag.h` (pointer metadata tags bits `[59:56]` & canonicalization)

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

// 1. ECC & LLC Error Telemetry (`osfmk/kern/ecc.h`, `osfmk/kern/llc_error.h`)
pub const ECC_EVENT_INFO_DATA_ENTRIES: usize = 8;
pub const VM_ECC_PAGE_POISON_GRANULE_SHIFT: u32 = 7;
pub const VM_ECC_PAGE_POISON_GRANULE: usize = 1 << VM_ECC_PAGE_POISON_GRANULE_SHIFT;

pub const ECC_NONE: u32 = 0x0000_0000;
pub const ECC_IS_CORRECTABLE: u32 = 0x0000_0001;
pub const ECC_DB_CORRUPTED: u32 = 0x0000_0002;
pub const ECC_IS_TEST_ERROR: u32 = 0x0000_0004;
pub const ECC_DB_ONLY: u32 = 0x0000_0008;
pub const ECC_REMOVE_ADDR: u32 = 0x0000_0010;

pub const ECC_V1: u32 = 0;
pub const MCC_ECC_V1: u32 = 0;
pub const MCC_NONE: u32 = 0;
pub const MCC_IS_SINGLE_BIT: u32 = 1;
pub const MCC_IS_MULTI_BIT: u32 = 2;
pub const LLC_EVENT_V1: u8 = 0;

/// 40-byte `ecc_event_t` wire descriptor (`osfmk/kern/ecc.h:93-107`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EccEventWire {
    pub version: u32,
    pub flags: u32,
    pub physaddr: u64,
    pub ce_count: u32,
    pub vendor: u32,
    pub reserved: [u32; 4],
}

/// 40-byte `llc_event_t` wire descriptor (`osfmk/kern/llc_error.h:49-66`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LlcEventWire {
    pub version: u8,
    pub sts: u64,
    pub inf: u64,
    pub adr: u64,
    pub syn: u32,
    pub way: u32,
}

/// Legacy `struct ecc_event` (`osfmk/kern/ecc.h:226-230`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyEccEvent {
    pub id: u8,
    pub count: u8,
    pub data: [u64; ECC_EVENT_INFO_DATA_ENTRIES],
}

impl LegacyEccEvent {
    pub const fn new(id: u8, data: &[u64]) -> Self {
        let mut buf = [0u64; ECC_EVENT_INFO_DATA_ENTRIES];
        let n = if data.len() < ECC_EVENT_INFO_DATA_ENTRIES {
            data.len()
        } else {
            ECC_EVENT_INFO_DATA_ENTRIES
        };
        let mut i = 0;
        while i < n {
            buf[i] = data[i];
            i += 1;
        }
        Self {
            id,
            count: n as u8,
            data: buf,
        }
    }
}

/// Bounded ECC event FIFO + physical PFN retirement tracker + LLC error counters.
#[derive(Clone, Debug)]
pub struct EccTelemetryRing {
    capacity: usize,
    events: VecDeque<LegacyEccEvent>,
    dropped_events: u64,
    correction_count: u32,
    uncorrectable_count: u32,
    db_corrupted: bool,
    retired_pfns: Vec<u64>,
    llc_error_count: u64,
    last_llc_event: Option<LlcEventWire>,
}

impl EccTelemetryRing {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            events: VecDeque::new(),
            dropped_events: 0,
            correction_count: 0,
            uncorrectable_count: 0,
            db_corrupted: false,
            retired_pfns: Vec::new(),
            llc_error_count: 0,
            last_llc_event: None,
        }
    }

    pub fn record_event(&mut self, ev: LegacyEccEvent) {
        if self.events.len() == self.capacity {
            let _ = self.events.pop_front();
            self.dropped_events = self.dropped_events.saturating_add(1);
        }
        self.events.push_back(ev);
    }

    pub fn next_event(&mut self) -> Option<LegacyEccEvent> {
        self.events.pop_front()
    }

    pub fn dropped_events(&self) -> u64 {
        self.dropped_events
    }

    pub fn correction_count(&self) -> u32 {
        self.correction_count
    }

    pub fn uncorrectable_count(&self) -> u32 {
        self.uncorrectable_count
    }

    pub fn is_db_corrupted(&self) -> bool {
        self.db_corrupted
    }

    pub fn retired_pfns(&self) -> &[u64] {
        &self.retired_pfns
    }

    pub fn is_pfn_retired(&self, pfn: u64) -> bool {
        self.retired_pfns.contains(&pfn)
    }

    /// Log an ECC memory error per XNU `ecc_log_memory_error` semantics:
    /// uncorrectable errors (`ECC_IS_CORRECTABLE == 0`) retire the 4 KiB PFN.
    pub fn log_memory_error(&mut self, phys_addr: u64, flags: u32, ce_count: u32) {
        if (flags & ECC_DB_CORRUPTED) != 0 {
            self.db_corrupted = true;
        }
        let pfn = phys_addr >> 12;
        if (flags & ECC_REMOVE_ADDR) != 0 {
            if let Some(pos) = self.retired_pfns.iter().position(|&p| p == pfn) {
                self.retired_pfns.swap_remove(pos);
            }
            return;
        }
        if (flags & ECC_IS_CORRECTABLE) != 0 {
            self.correction_count = self.correction_count.saturating_add(ce_count.max(1));
        } else {
            self.uncorrectable_count = self.uncorrectable_count.saturating_add(1);
            if !self.retired_pfns.contains(&pfn) {
                self.retired_pfns.push(pfn);
            }
        }
    }

    pub fn log_llc_error(&mut self, event: LlcEventWire) {
        self.llc_error_count = self.llc_error_count.saturating_add(1);
        self.last_llc_event = Some(event);
    }

    pub fn llc_error_count(&self) -> u64 {
        self.llc_error_count
    }

    pub fn last_llc_event(&self) -> Option<LlcEventWire> {
        self.last_llc_event
    }
}

// 2. Scalable Per-CPU Counter (`osfmk/kern/counter.h`)
/// Single 64-byte cacheline-padded atomic counter slot preventing false sharing.
#[repr(align(64))]
pub struct CacheAlignedCounterSlot {
    value: AtomicU64,
}

impl CacheAlignedCounterSlot {
    pub const fn new(val: u64) -> Self {
        Self {
            value: AtomicU64::new(val),
        }
    }
}

/// Lock-free sharded per-CPU counter (`scalable_counter_t` parity).
pub struct ScalablePerCpuCounter<const CPUS: usize> {
    slots: [CacheAlignedCounterSlot; CPUS],
}

impl<const CPUS: usize> ScalablePerCpuCounter<CPUS> {
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| CacheAlignedCounterSlot::new(0)),
        }
    }

    #[inline]
    pub fn add(&self, cpu: usize, amount: u64) {
        let idx = cpu % CPUS;
        self.slots[idx].value.fetch_add(amount, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc(&self, cpu: usize) {
        self.add(cpu, 1);
    }

    #[inline]
    pub fn dec(&self, cpu: usize) {
        let idx = cpu % CPUS;
        self.slots[idx].value.fetch_sub(1, Ordering::Relaxed);
    }

    /// Synchronize and sum all per-CPU counter shards.
    pub fn load(&self) -> u64 {
        let mut total = 0u64;
        for slot in &self.slots {
            total = total.wrapping_add(slot.value.load(Ordering::Acquire));
        }
        total
    }
}

impl<const CPUS: usize> Default for ScalablePerCpuCounter<CPUS> {
    fn default() -> Self {
        Self::new()
    }
}

// 3. Lock-Stat Telemetry (`osfmk/kern/lock_stat.h`, `osfmk/kern/lock_group.h`)
pub const LCK_GRP_MAX_NAME: usize = 64;
pub const LOCKGROUP_MAX_NAME: usize = LCK_GRP_MAX_NAME;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockStatProbeId {
    NoProbe = 0,
    SpinLockAcquire = 1,
    SpinLockSpin = 2,
    SpinUnlockRelease = 3,
    MtxLockAcquire = 4,
    MtxLockSpinAcquire = 5,
    MtxTryLockAcquire = 6,
    MtxTryLockSpinAcquire = 7,
    MtxUnlockRelease = 8,
    MtxLockBlock = 9,
    MtxLockAdaptiveSpin = 10,
    MtxLockSpinSpin = 11,
    RwLockSharedAcquire = 12,
    RwLockSharedBlock = 13,
    RwLockSharedSpin = 14,
    RwLockExclAcquire = 15,
    RwLockExclBlock = 16,
    RwLockExclSpin = 17,
    RwDoneRelease = 18,
    TicketLockAcquire = 19,
    TicketLockRelease = 20,
    TicketLockSpin = 21,
}

/// Snapshot record for lock-group contention, miss, wait, and direct acquisitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockGroupStatEntry {
    pub name: [u8; LOCKGROUP_MAX_NAME],
    pub name_len: usize,
    pub direct: u64,
    pub miss: u64,
    pub wait_ticks: u64,
    pub held: u64,
}

impl LockGroupStatEntry {
    pub fn new(label: &str) -> Self {
        let mut name = [0u8; LOCKGROUP_MAX_NAME];
        let bytes = label.as_bytes();
        let len = bytes.len().min(LOCKGROUP_MAX_NAME);
        name[..len].copy_from_slice(&bytes[..len]);
        Self {
            name,
            name_len: len,
            direct: 0,
            miss: 0,
            wait_ticks: 0,
            held: 0,
        }
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("invalid")
    }

    pub fn record_direct(&mut self, count: u64) {
        self.direct = self.direct.saturating_add(count);
        self.held = self.held.saturating_add(count);
    }

    pub fn record_miss(&mut self, count: u64, wait_ticks: u64) {
        self.miss = self.miss.saturating_add(count);
        self.wait_ticks = self.wait_ticks.saturating_add(wait_ticks);
        self.held = self.held.saturating_add(count);
    }

    pub fn merge_from(&mut self, other: &Self) {
        self.direct = self.direct.saturating_add(other.direct);
        self.miss = self.miss.saturating_add(other.miss);
        self.wait_ticks = self.wait_ticks.saturating_add(other.wait_ticks);
        self.held = self.held.saturating_add(other.held);
    }

    /// Contention rate in permille (`miss * 1000 / (direct + miss)`).
    pub fn contention_permille(&self) -> u32 {
        let total = self.direct.saturating_add(self.miss);
        if total == 0 {
            return 0;
        }
        ((self.miss as u128 * 1000) / total as u128) as u32
    }

    pub fn format_summary(&self) -> String {
        format!(
            "lockgrp={} held={} direct={} miss={} wait_ticks={} contention_pm={}",
            self.name_str(),
            self.held,
            self.direct,
            self.miss,
            self.wait_ticks,
            self.contention_permille()
        )
    }
}

// 4. Memory Tagging (`osfmk/vm/vm_memtag.h`)
pub const VM_MEMTAG_PTR_SIZE: u32 = 56;
pub const VM_MEMTAG_TAG_SIZE: u32 = 4;
pub const VM_MEMTAG_UPPER_SIZE: u32 = 4;
pub const VM_MEMTAG_SHIFT: u32 = VM_MEMTAG_PTR_SIZE;
pub const VM_MEMTAG_MASK: u64 = ((1u64 << VM_MEMTAG_TAG_SIZE) - 1) << VM_MEMTAG_SHIFT;

/// Insert a 4-bit metadata tag into bits `[59:56]` of `naked_ptr`.
#[inline]
pub const fn vm_memtag_insert_tag(naked_ptr: u64, tag: u8) -> u64 {
    let t = (tag as u64) & ((1u64 << VM_MEMTAG_TAG_SIZE) - 1);
    (naked_ptr & !VM_MEMTAG_MASK) | (t << VM_MEMTAG_SHIFT)
}

/// Alias matching requested API name.
#[inline]
pub const fn vm_memtag_assign_tag(naked_ptr: u64, tag: u8) -> u64 {
    vm_memtag_insert_tag(naked_ptr, tag)
}

/// Extract the 4-bit metadata tag from bits `[59:56]` of `tagged_ptr`.
#[inline]
pub const fn vm_memtag_extract_tag(tagged_ptr: u64) -> u8 {
    ((tagged_ptr & VM_MEMTAG_MASK) >> VM_MEMTAG_SHIFT) as u8
}

/// Canonicalize a kernel pointer by forcing tag nibble `[59:56]` to `0xF`.
#[inline]
pub const fn vm_memtag_canonicalize_kernel(addr: u64) -> u64 {
    vm_memtag_insert_tag(addr, 0xF)
}

/// Canonicalize a user pointer by forcing tag nibble `[59:56]` to `0x0`.
#[inline]
pub const fn vm_memtag_canonicalize_user(addr: u64) -> u64 {
    vm_memtag_insert_tag(addr, 0x0)
}

/// Verify that `tagged_ptr` carries `expected_tag & 0xF` in bits `[59:56]`.
#[inline]
pub const fn vm_memtag_verify_match(tagged_ptr: u64, expected_tag: u8) -> bool {
    vm_memtag_extract_tag(tagged_ptr) == (expected_tag & 0x0F)
}

#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity in `rxnu-hal`:
//! - `osfmk/kern/mpsc_queue.h` — lock-free index-backed MPSC batch queue
//! - `osfmk/kern/mpsc_ring.h` — power-of-two MPSC ring buffer with commit cursor
//! - `osfmk/kern/mpqueue.h` — multi-priority/deadline count-tracked queue head
//! - `osfmk/kern/ticket_lock.h` — `hw_lck_ticket_t` FIFO ticket word & poison state
//! - `osfmk/kern/percpu.h` — 64B cache-line-aligned per-CPU slot offsets & mask iterator
//! - `osfmk/kern/timer_queue.h` — deadline timer queue with leeway coalescing

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

// 1. osfmk/kern/mpsc_queue.h — lock-free slot-indexed MPSC batch queue
pub const MPSC_QUEUE_NONE: u32 = 0;
pub const MPSC_QUEUE_DISABLE_PREEMPTION: u32 = 1 << 0;
pub const MPSC_QUEUE_NOTQUEUED_MARKER: usize = usize::MAX;
const MPSC_SENTINEL: usize = 0;

struct MpscSlot {
    next: AtomicUsize,
    payload: AtomicU64,
    used: AtomicBool,
}

impl MpscSlot {
    fn new() -> Self {
        Self {
            next: AtomicUsize::new(MPSC_QUEUE_NOTQUEUED_MARKER),
            payload: AtomicU64::new(0),
            used: AtomicBool::new(false),
        }
    }
}

/// Safe lock-free MPSC queue modeled on XNU `mpsc_queue_head_t` atomic tail swap.
/// Slot `0` is the sentinel head; producer slots are `1..=capacity`.
pub struct IndexMpscQueue {
    slots: Vec<MpscSlot>,
    tail: AtomicUsize,
    alloc_cursor: AtomicUsize,
    head_next: AtomicUsize,
}

impl IndexMpscQueue {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let mut slots = Vec::with_capacity(cap + 1);
        for _ in 0..=cap {
            slots.push(MpscSlot::new());
        }
        slots[MPSC_SENTINEL].next.store(MPSC_SENTINEL, Ordering::Relaxed);
        Self {
            slots,
            tail: AtomicUsize::new(MPSC_SENTINEL),
            alloc_cursor: AtomicUsize::new(1),
            head_next: AtomicUsize::new(MPSC_SENTINEL),
        }
    }

    pub fn capacity(&self) -> usize {
        self.slots.len() - 1
    }

    fn alloc_slot(&self) -> Option<usize> {
        let cap = self.capacity();
        for _ in 0..cap {
            let raw = self.alloc_cursor.fetch_add(1, Ordering::Relaxed);
            let idx = (raw.wrapping_sub(1) % cap) + 1;
            if self.slots[idx]
                .used
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return Some(idx);
            }
        }
        None
    }

    /// Atomic tail-swap append; returns `Err(payload)` when the slot pool is full.
    pub fn enqueue(&self, payload: u64) -> Result<(), u64> {
        let Some(idx) = self.alloc_slot() else {
            return Err(payload);
        };
        let slot = &self.slots[idx];
        slot.payload.store(payload, Ordering::Relaxed);
        slot.next.store(MPSC_SENTINEL, Ordering::Relaxed);

        let prev = self.tail.swap(idx, Ordering::AcqRel);
        if prev == MPSC_SENTINEL {
            self.head_next.store(idx, Ordering::Release);
        } else {
            self.slots[prev].next.store(idx, Ordering::Release);
        }
        Ok(())
    }

    /// Single-consumer batch drain returning payloads in FIFO enqueue order.
    pub fn dequeue_batch(&self) -> Vec<u64> {
        let mut out = Vec::new();
        loop {
            let cur = self.head_next.load(Ordering::Acquire);
            if cur == MPSC_SENTINEL {
                break;
            }
            let tail = self.tail.load(Ordering::Acquire);
            let val = self.slots[cur].payload.load(Ordering::Relaxed);
            out.push(val);

            if cur == tail {
                self.head_next.store(MPSC_SENTINEL, Ordering::Release);
                if self
                    .tail
                    .compare_exchange(cur, MPSC_SENTINEL, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    self.slots[cur].next.store(MPSC_QUEUE_NOTQUEUED_MARKER, Ordering::Relaxed);
                    self.slots[cur].used.store(false, Ordering::Release);
                    break;
                }
                // Concurrent producer swapped tail; wait briefly for its prev->next link.
                let mut next = self.slots[cur].next.load(Ordering::Acquire);
                while next == MPSC_SENTINEL {
                    core::hint::spin_loop();
                    next = self.slots[cur].next.load(Ordering::Acquire);
                }
                self.head_next.store(next, Ordering::Release);
                self.slots[cur].next.store(MPSC_QUEUE_NOTQUEUED_MARKER, Ordering::Relaxed);
                self.slots[cur].used.store(false, Ordering::Release);
            } else {
                let mut next = self.slots[cur].next.load(Ordering::Acquire);
                while next == MPSC_SENTINEL {
                    core::hint::spin_loop();
                    next = self.slots[cur].next.load(Ordering::Acquire);
                }
                self.head_next.store(next, Ordering::Release);
                self.slots[cur].next.store(MPSC_QUEUE_NOTQUEUED_MARKER, Ordering::Relaxed);
                self.slots[cur].used.store(false, Ordering::Release);
            }
        }
        out
    }
}

// 2. osfmk/kern/mpsc_ring.h — power-of-two MPSC ring buffer with sequence commit
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MpscRingCursor {
    pub commit_pos: u32,
    pub pos: u32,
    pub limit: u32,
}

/// Safe lock-free bounded MPSC ring buffer of `u64` records with power-of-two capacity.
pub struct MpscRing {
    buf: Vec<AtomicU64>,
    seq: Vec<AtomicU32>,
    mask: u32,
    head: AtomicU32,
    tail: AtomicU32,
}

impl MpscRing {
    pub fn new(capacity_pow_2: u8) -> Self {
        let cap = 1usize << (capacity_pow_2.clamp(1, 20) as usize);
        let mut buf = Vec::with_capacity(cap);
        let mut seq = Vec::with_capacity(cap);
        for i in 0..cap {
            buf.push(AtomicU64::new(0));
            seq.push(AtomicU32::new(i as u32));
        }
        Self {
            buf,
            seq,
            mask: (cap - 1) as u32,
            head: AtomicU32::new(0),
            tail: AtomicU32::new(0),
        }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Reserves a slot via CAS on `head` and commits `value`; returns `false` if full.
    pub fn try_write(&self, value: u64) -> bool {
        let cap = self.buf.len() as u32;
        loop {
            let h = self.head.load(Ordering::Relaxed);
            let t = self.tail.load(Ordering::Acquire);
            if h.wrapping_sub(t) >= cap {
                return false;
            }
            let idx = (h & self.mask) as usize;
            if self.seq[idx].load(Ordering::Acquire) != h {
                core::hint::spin_loop();
                continue;
            }
            if self
                .head
                .compare_exchange_weak(h, h.wrapping_add(1), Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                self.buf[idx].store(value, Ordering::Relaxed);
                self.seq[idx].store(h.wrapping_add(1), Ordering::Release);
                return true;
            }
        }
    }

    pub fn read_start(&self) -> MpscRingCursor {
        let t = self.tail.load(Ordering::Relaxed);
        let h = self.head.load(Ordering::Acquire);
        MpscRingCursor { commit_pos: t, pos: t, limit: h }
    }

    pub fn cursor_advance(&self, cursor: &mut MpscRingCursor) -> Option<u64> {
        if cursor.pos == cursor.limit {
            return None;
        }
        let idx = (cursor.pos & self.mask) as usize;
        if self.seq[idx].load(Ordering::Acquire) != cursor.pos.wrapping_add(1) {
            return None;
        }
        let val = self.buf[idx].load(Ordering::Relaxed);
        cursor.pos = cursor.pos.wrapping_add(1);
        Some(val)
    }

    pub fn read_finish(&self, cursor: MpscRingCursor) {
        let cap = self.buf.len() as u32;
        let mut p = cursor.commit_pos;
        while p != cursor.pos {
            let idx = (p & self.mask) as usize;
            self.seq[idx].store(p.wrapping_add(cap), Ordering::Release);
            p = p.wrapping_add(1);
        }
        self.tail.store(cursor.pos, Ordering::Release);
    }

    /// Single-consumer drain of all committed contiguous records.
    pub fn drain_all(&self) -> Vec<u64> {
        let mut cur = self.read_start();
        let mut out = Vec::new();
        while let Some(v) = self.cursor_advance(&mut cur) {
            out.push(v);
        }
        self.read_finish(cur);
        out
    }
}

// 3. osfmk/kern/mpqueue.h — multi-priority/deadline count-tracked queue head
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MpQueueEntry {
    pub id: u64,
    pub deadline: u64,
}

#[derive(Clone, Debug)]
pub struct MpQueueHead {
    entries: Vec<MpQueueEntry>,
    pub earliest_soft_deadline: u64,
}

impl Default for MpQueueHead {
    fn default() -> Self {
        Self::new()
    }
}

impl MpQueueHead {
    pub const fn new() -> Self {
        Self { entries: Vec::new(), earliest_soft_deadline: u64::MAX }
    }

    #[inline] pub fn count(&self) -> usize { self.entries.len() }
    #[inline] pub fn is_empty(&self) -> bool { self.entries.is_empty() }

    pub fn enqueue(&mut self, id: u64, deadline: u64) {
        self.entries.push(MpQueueEntry { id, deadline });
        if deadline < self.earliest_soft_deadline {
            self.earliest_soft_deadline = deadline;
        }
    }

    pub fn dequeue_earliest(&mut self) -> Option<MpQueueEntry> {
        if self.entries.is_empty() {
            return None;
        }
        let mut best = 0usize;
        for i in 1..self.entries.len() {
            if self.entries[i].deadline < self.entries[best].deadline {
                best = i;
            }
        }
        let item = self.entries.swap_remove(best);
        self.recompute_earliest();
        Some(item)
    }

    pub fn cancel(&mut self, id: u64) -> bool {
        if let Some(pos) = self.entries.iter().position(|e| e.id == id) {
            self.entries.swap_remove(pos);
            self.recompute_earliest();
            true
        } else {
            false
        }
    }

    fn recompute_earliest(&mut self) {
        self.earliest_soft_deadline = self.entries.iter().map(|e| e.deadline).min().unwrap_or(u64::MAX);
    }
}

// 4. osfmk/kern/ticket_lock.h — hw_lck_ticket_t word packing & fairness state machine
pub const TICKET_LOCK_TYPE: u8 = 0x44;
pub const TICKET_LOCK_VALID_BIT: u32 = 1 << 8;
pub const TICKET_LOCK_PV_BIT: u32 = 1 << 9;
pub const TICKET_LOCK_INC_WORD: u32 = 1 << 24;
pub const TICKET_LOCK_POISON_WORD: u32 = 0xDEAD_0000;

#[inline]
pub const fn ticket_pack(lck_type: u8, valid: bool, is_pv: bool, cticket: u8, nticket: u8) -> u32 {
    (lck_type as u32)
        | (if valid { TICKET_LOCK_VALID_BIT } else { 0 })
        | (if is_pv { TICKET_LOCK_PV_BIT } else { 0 })
        | ((cticket as u32) << 16)
        | ((nticket as u32) << 24)
}

#[inline] pub const fn ticket_cticket(word: u32) -> u8 { (word >> 16) as u8 }
#[inline] pub const fn ticket_nticket(word: u32) -> u8 { (word >> 24) as u8 }
#[inline] pub const fn ticket_is_valid(word: u32) -> bool { (word & TICKET_LOCK_VALID_BIT) != 0 }
#[inline] pub const fn ticket_queue_depth(word: u32) -> u8 { ticket_nticket(word).wrapping_sub(ticket_cticket(word)) }

/// Pure-safe atomic ticket-lock word matching `hw_lck_ticket_t` layout (no spin-wait blocking).
pub struct TicketLockWord {
    word: AtomicU32,
}

impl TicketLockWord {
    pub const fn new() -> Self {
        Self { word: AtomicU32::new(ticket_pack(TICKET_LOCK_TYPE, true, false, 0, 0)) }
    }

    pub fn load(&self) -> u32 {
        self.word.load(Ordering::Acquire)
    }

    /// Atomically reserves the next FIFO ticket; returns `Err(word)` if invalidated/destroyed.
    pub fn reserve_ticket(&self) -> Result<(u8, bool), u32> {
        loop {
            let cur = self.word.load(Ordering::Acquire);
            if !ticket_is_valid(cur) || cur == TICKET_LOCK_POISON_WORD {
                return Err(cur);
            }
            let c = ticket_cticket(cur);
            let n = ticket_nticket(cur);
            let next_word = (cur & 0x00FF_FFFF) | ((n.wrapping_add(1) as u32) << 24);
            if self
                .word
                .compare_exchange_weak(cur, next_word, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok((n, n == c));
            }
        }
    }

    pub fn is_turn(&self, ticket: u8) -> bool {
        let cur = self.word.load(Ordering::Acquire);
        ticket_is_valid(cur) && ticket_cticket(cur) == ticket
    }

    pub fn unlock(&self) -> u8 {
        loop {
            let cur = self.word.load(Ordering::Acquire);
            let next_c = ticket_cticket(cur).wrapping_add(1);
            let next_word = (cur & 0xFF00_FFFF) | ((next_c as u32) << 16);
            if self
                .word
                .compare_exchange_weak(cur, next_word, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return next_c;
            }
        }
    }

    pub fn invalidate(&self) {
        self.word.fetch_and(!TICKET_LOCK_VALID_BIT, Ordering::AcqRel);
    }

    pub fn destroy(&self) {
        self.word.store(TICKET_LOCK_POISON_WORD, Ordering::Release);
    }
}

impl Default for TicketLockWord {
    fn default() -> Self {
        Self::new()
    }
}

// 5. osfmk/kern/percpu.h — 64B cache-line-aligned per-CPU arena offset & mask iterator
pub const PERCPU_CACHELINE_BYTES: usize = 64;

#[inline]
pub const fn percpu_align_stride(size_bytes: usize) -> usize {
    let rem = size_bytes % PERCPU_CACHELINE_BYTES;
    if rem == 0 { size_bytes } else { size_bytes + (PERCPU_CACHELINE_BYTES - rem) }
}

#[inline]
pub const fn percpu_slot_offset(cpu_id: usize, raw_stride: usize) -> usize {
    cpu_id * percpu_align_stride(raw_stride)
}

#[derive(Clone, Copy, Debug)]
pub struct PerCpuMaskIter {
    mask: u64,
}

impl PerCpuMaskIter {
    pub const fn new(active_mask: u64) -> Self {
        Self { mask: active_mask }
    }
}

impl Iterator for PerCpuMaskIter {
    type Item = u32;
    fn next(&mut self) -> Option<Self::Item> {
        if self.mask == 0 {
            return None;
        }
        let cpu = self.mask.trailing_zeros();
        self.mask &= self.mask - 1;
        Some(cpu)
    }
}

// 6. osfmk/kern/timer_queue.h — deadline timer queue with leeway coalescing
pub const NUM_LATENCY_QOS_TIERS: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerQueueEntry {
    pub id: u64,
    pub soft_deadline: u64,
    pub hard_deadline: u64,
}

#[derive(Clone, Debug, Default)]
pub struct TimerQueue {
    entries: Vec<TimerQueueEntry>,
}

impl TimerQueue {
    pub const fn new() -> Self {
        Self { entries: Vec::new() }
    }

    pub fn len(&self) -> usize { self.entries.len() }
    pub fn is_empty(&self) -> bool { self.entries.is_empty() }

    pub fn assign(&mut self, id: u64, deadline: u64, leeway: u64) {
        self.cancel(id);
        self.entries.push(TimerQueueEntry {
            id,
            soft_deadline: deadline,
            hard_deadline: deadline.saturating_add(leeway),
        });
    }

    pub fn cancel(&mut self, id: u64) -> bool {
        if let Some(pos) = self.entries.iter().position(|e| e.id == id) {
            self.entries.swap_remove(pos);
            true
        } else {
            false
        }
    }

    pub fn earliest_hard_deadline(&self) -> Option<u64> {
        self.entries.iter().map(|e| e.hard_deadline).min()
    }

    /// Expires timers due at `now`. When `coalesce` is true, any timer whose
    /// `soft_deadline <= max_due` (where `max_due = max(now, earliest_hard_deadline_due)`)
    /// is expired together in the same batch.
    /// Returns `(expired_ids, next_armed_hard_deadline)`.
    pub fn expire_with_options(&mut self, now: u64, coalesce: bool) -> (Vec<u64>, Option<u64>) {
        let mut cutoff = now;
        if coalesce {
            for e in &self.entries {
                if e.hard_deadline <= now && e.hard_deadline > cutoff {
                    cutoff = e.hard_deadline;
                }
            }
        }
        let mut expired = Vec::new();
        let mut kept = Vec::new();
        for e in self.entries.drain(..) {
            let due = if coalesce {
                e.soft_deadline <= cutoff
            } else {
                e.hard_deadline <= now
            };
            if due {
                expired.push(e.id);
            } else {
                kept.push(e);
            }
        }
        expired.sort_unstable();
        self.entries = kept;
        let next = self.earliest_hard_deadline();
        (expired, next)
    }
}

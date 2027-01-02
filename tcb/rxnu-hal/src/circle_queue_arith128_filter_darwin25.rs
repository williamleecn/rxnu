#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity in `rxnu-hal`:
//! - `osfmk/kern/circle_queue.h` — safe arena/slot-indexed circular doubly-linked queue
//! - `osfmk/kern/arithmetic_128.h` — 128-bit widened multiply-divide & tick/ns scaling
//! - `osfmk/kern/bits.h` — bitmask extract/deposit, MSB/LSB scans & multi-word bitmap ops
//! - `osfmk/kern/locks_internal.h` — lock-type tags, MCS IDs, adaptive spin & lock-word state
//! - `osfmk/kern/mach_filter.h` — Mach message port/kobject/msgid sandbox filter policy

extern crate alloc;
use alloc::vec::Vec;

// 1. osfmk/kern/circle_queue.h — safe index-backed circular doubly-linked queue
#[derive(Clone, Debug)]
struct CircleNode<T> {
    value: Option<T>,
    next: usize,
    prev: usize,
    in_queue: bool,
}

#[derive(Clone, Debug)]
pub struct IndexCircleQueue<T> {
    nodes: Vec<CircleNode<T>>,
    free_list: Vec<usize>,
    head: Option<usize>,
    len: usize,
}

impl<T> Default for IndexCircleQueue<T> {
    fn default() -> Self { Self::new() }
}

impl<T> IndexCircleQueue<T> {
    pub const fn new() -> Self {
        Self { nodes: Vec::new(), free_list: Vec::new(), head: None, len: 0 }
    }
    pub fn is_empty(&self) -> bool { self.head.is_none() }
    pub fn len(&self) -> usize { self.len }
    pub fn first_index(&self) -> Option<usize> { self.head }
    pub fn last_index(&self) -> Option<usize> { Some(self.nodes[self.head?].prev) }
    pub fn next_index(&self, idx: usize) -> Option<usize> {
        let h = self.head?;
        let node = self.nodes.get(idx)?;
        if !node.in_queue || node.next == h { None } else { Some(node.next) }
    }
    pub fn get(&self, idx: usize) -> Option<&T> {
        self.nodes.get(idx).filter(|n| n.in_queue)?.value.as_ref()
    }

    fn alloc_slot(&mut self, value: T) -> usize {
        if let Some(idx) = self.free_list.pop() {
            let n = &mut self.nodes[idx];
            *n = CircleNode { value: Some(value), next: idx, prev: idx, in_queue: true };
            idx
        } else {
            let idx = self.nodes.len();
            self.nodes.push(CircleNode { value: Some(value), next: idx, prev: idx, in_queue: true });
            idx
        }
    }

    pub fn enqueue_tail(&mut self, value: T) -> (usize, bool) {
        let idx = self.alloc_slot(value);
        match self.head {
            None => { self.head = Some(idx); self.len = 1; (idx, true) }
            Some(head) => {
                let tail = self.nodes[head].prev;
                self.nodes[idx].next = head;
                self.nodes[idx].prev = tail;
                self.nodes[tail].next = idx;
                self.nodes[head].prev = idx;
                self.len += 1;
                (idx, false)
            }
        }
    }

    pub fn enqueue_head(&mut self, value: T) -> (usize, bool) {
        let (idx, was_empty) = self.enqueue_tail(value);
        self.head = Some(idx);
        (idx, was_empty)
    }

    pub fn remove(&mut self, idx: usize) -> Option<T> {
        let head = self.head?;
        let node = self.nodes.get(idx)?;
        if !node.in_queue { return None; }
        let (prev, next) = (node.prev, node.next);
        if idx == next {
            self.head = None;
        } else {
            self.nodes[prev].next = next;
            self.nodes[next].prev = prev;
            if head == idx { self.head = Some(next); }
        }
        let val = self.nodes[idx].value.take();
        self.nodes[idx].in_queue = false;
        self.nodes[idx].next = idx;
        self.nodes[idx].prev = idx;
        self.free_list.push(idx);
        self.len -= 1;
        val
    }

    pub fn dequeue_head(&mut self) -> Option<T> { self.remove(self.head?) }
    pub fn dequeue_tail(&mut self) -> Option<T> { self.remove(self.last_index()?) }
    pub fn rotate_head_forward(&mut self) {
        if let Some(h) = self.head { self.head = Some(self.nodes[h].next); }
    }
    pub fn rotate_head_backward(&mut self) {
        if let Some(h) = self.head { self.head = Some(self.nodes[h].prev); }
    }

    pub fn iter_indices(&self) -> Vec<usize> {
        let mut out = Vec::with_capacity(self.len);
        let mut cur = self.first_index();
        while let Some(idx) = cur {
            out.push(idx);
            if out.len() > self.len { break; }
            cur = self.next_index(idx);
        }
        out
    }

    pub fn iter_rev_indices(&self) -> Vec<usize> {
        let mut out = Vec::with_capacity(self.len);
        let Some(head) = self.head else { return out; };
        let mut cur = self.nodes[head].prev;
        loop {
            out.push(cur);
            if cur == head || out.len() > self.len { break; }
            cur = self.nodes[cur].prev;
        }
        out
    }

    pub fn verify_invariants(&self) -> bool {
        let Some(head) = self.head else {
            return self.len == 0 && self.nodes.iter().all(|n| !n.in_queue);
        };
        if head >= self.nodes.len() || !self.nodes[head].in_queue { return false; }
        let (mut visited, mut cur) = (0usize, head);
        loop {
            let n = &self.nodes[cur];
            if !n.in_queue || n.next >= self.nodes.len() || n.prev >= self.nodes.len() { return false; }
            if self.nodes[n.next].prev != cur || self.nodes[n.prev].next != cur { return false; }
            visited += 1;
            if visited > self.nodes.len() { return false; }
            cur = n.next;
            if cur == head { break; }
        }
        visited == self.len && self.nodes.iter().filter(|n| n.in_queue).count() == self.len
    }
}

// 2. osfmk/kern/arithmetic_128.h — 128-bit carry / mul-div helpers
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uint128Data { pub high: u64, pub low: u64 }

impl Uint128Data {
    #[inline] pub const fn from_u128(v: u128) -> Self { Self { high: (v >> 64) as u64, low: v as u64 } }
    #[inline] pub const fn to_u128(self) -> u128 { ((self.high as u128) << 64) | (self.low as u128) }
}

#[inline]
pub fn add128_128(acc: &mut Uint128Data, add: Uint128Data) {
    let (low, carry) = acc.low.overflowing_add(add.low);
    acc.low = low;
    acc.high = acc.high.wrapping_add(add.high).wrapping_add(carry as u64);
}
#[inline] pub const fn mul64x64(x: u64, y: u64) -> Uint128Data { Uint128Data::from_u128((x as u128) * (y as u128)) }
#[inline] pub const fn multi_overflow(a: u64, b: u64) -> u64 { (((a as u128) * (b as u128)) >> 64) as u64 }
#[inline] pub const fn mul_add_u128(a: u64, b: u64, c: u64) -> u128 { (a as u128) * (b as u128) + (c as u128) }
#[inline] pub const fn narrow_u128_saturating(v: u128) -> u64 { if v > u64::MAX as u128 { u64::MAX } else { v as u64 } }
#[inline] pub const fn narrow_u128_checked(v: u128) -> Option<u64> { if v > u64::MAX as u128 { None } else { Some(v as u64) } }
#[inline] pub const fn mul_div_u128(a: u64, b: u64, denom: u64) -> Option<u64> {
    if denom == 0 { None } else { narrow_u128_checked(((a as u128) * (b as u128)) / (denom as u128)) }
}
#[inline] pub fn mul_div_i128(a: i64, b: i64, denom: i64) -> Option<i64> {
    if denom == 0 { None } else { i64::try_from(((a as i128) * (b as i128)) / (denom as i128)).ok() }
}
#[inline] pub const fn scale_ticks_to_ns(ticks: u64, numer: u64, denom: u64) -> Option<u64> {
    mul_div_u128(ticks, numer, denom)
}

// 3. osfmk/kern/bits.h — bitfield & multi-word bitmap operations
#[inline] pub const fn bit(b: u32) -> u64 { if b >= 64 { 0 } else { 1u64 << b } }
#[inline] pub const fn bits_mask(width: u32) -> u64 { if width >= 64 { u64::MAX } else { (1u64 << width) - 1 } }
#[inline] pub const fn bits_extract(x: u64, shift: u32, width: u32) -> u64 { if shift >= 64 { 0 } else { (x >> shift) & bits_mask(width) } }
#[inline] pub const fn bits_range(x: u64, hi: u32, lo: u32) -> u64 { if hi < lo || lo >= 64 { 0 } else { bits_extract(x, lo, hi - lo + 1) } }
#[inline] pub const fn bits_deposit(orig: u64, value: u64, shift: u32, width: u32) -> u64 {
    if shift >= 64 { orig } else { let m = bits_mask(width) << shift; (orig & !m) | ((value << shift) & m) }
}
#[inline] pub const fn bit_ror64(x: u64, n: u32) -> u64 { x.rotate_right(n) }
#[inline] pub const fn bit_rol64(x: u64, n: u32) -> u64 { x.rotate_left(n) }
#[inline] pub const fn bit_first(x: u64) -> i32 { if x == 0 { -1 } else { 63 - (x.leading_zeros() as i32) } }
#[inline] pub const fn bit_next(x: u64, prev: u32) -> i32 { if prev == 0 { -1 } else { bit_first(x & bits_mask(prev)) } }
#[inline] pub const fn lsb_first(x: u64) -> i32 { if x == 0 { -1 } else { x.trailing_zeros() as i32 } }
#[inline] pub const fn lsb_next(x: u64, prev: i32) -> i32 {
    let shift = prev + 1;
    if shift >= 64 { return -1; }
    lsb_first(x & !(if shift <= 0 { 0 } else { bits_mask(shift as u32) }))
}
#[inline] pub const fn bit_count(x: u64) -> u32 { x.count_ones() }
#[inline] pub const fn bitmap_len(nbits: usize) -> usize { (nbits + 63) >> 6 }
#[inline] pub fn bitmap_set(map: &mut [u64], n: usize) { map[n >> 6] |= 1u64 << (n & 63); }
#[inline] pub fn bitmap_clear(map: &mut [u64], n: usize) { map[n >> 6] &= !(1u64 << (n & 63)); }
#[inline] pub fn bitmap_test(map: &[u64], n: usize) -> bool { (map[n >> 6] & (1u64 << (n & 63))) != 0 }

pub fn bitmap_and_not(out: &mut [u64], in1: &[u64], in2: &[u64], nbits: usize) {
    for i in 0..bitmap_len(nbits) { out[i] = in1[i] & !in2[i]; }
}
pub fn bitmap_first(map: &[u64], nbits: usize) -> i32 {
    if nbits == 0 { return -1; }
    for i in (0..=((nbits - 1) >> 6)).rev() {
        if map[i] != 0 { return ((i << 6) as i32) + bit_first(map[i]); }
    }
    -1
}
pub fn bitmap_lsb_first(map: &[u64], nbits: usize) -> i32 {
    if nbits == 0 { return -1; }
    for i in 0..=((nbits - 1) >> 6) {
        if map[i] != 0 { return ((i << 6) as i32) + lsb_first(map[i]); }
    }
    -1
}
pub fn bitmap_lsb_next(map: &[u64], nbits: usize, prev: usize) -> i32 {
    if prev + 1 >= nbits { return -1; }
    let start_word = (prev + 1) >> 6;
    let first = lsb_next(map[start_word], ((prev + 1) & 63) as i32 - 1);
    if first >= 0 { return ((start_word << 6) as i32) + first; }
    for i in (start_word + 1)..=((nbits - 1) >> 6) {
        if map[i] != 0 { return ((i << 6) as i32) + lsb_first(map[i]); }
    }
    -1
}

// 4. osfmk/kern/locks_internal.h — lock tags, MCS IDs, bitpacked lock word & backoff
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LckType { None = 0x00, Rw = 0x11, Mutex = 0x22, RwLegacy = 0x33, Ticket = 0x44, Gate = 0x55 }

#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LckMcsSlot { Head = 0, Sleepable = 1, Spinning0 = 2, Spinning1 = 3 }

pub const LCK_MCS_ID_NULL: u16 = 0x0000;
pub const LCK_MCS_ID_INVALID: u16 = 0xFFFF;
pub const LCK_MCS_ID_CPU_MASK: u16 = 0xFFFC;
pub const LCK_MCS_ID_CPU_SHIFT: u32 = 2;
#[inline] pub const fn lck_mcs_id_make(cpu: u16, slot: LckMcsSlot) -> u16 { (cpu << LCK_MCS_ID_CPU_SHIFT) | (slot as u16) }
#[inline] pub const fn lck_mcs_id_cpu(id: u16) -> u16 { (id & LCK_MCS_ID_CPU_MASK) >> LCK_MCS_ID_CPU_SHIFT }

pub const LOCK_WORD_INTERLOCK: u32 = 1 << 0;
pub const LOCK_WORD_HAS_WAITERS: u32 = 1 << 1;
pub const LOCK_WORD_UPGRADE_REQ: u32 = 1 << 2;
pub const LOCK_WORD_PROMOTED: u32 = 1 << 3;
pub const LOCK_WORD_WRITER_HELD: u32 = 1 << 4;
pub const LOCK_WORD_SHARED_SHIFT: u32 = 8;
pub const LOCK_WORD_SHARED_MASK: u32 = 0x00FF_FF00;
pub const LOCK_WORD_TYPE_SHIFT: u32 = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockWord(pub u32);

impl LockWord {
    #[inline] pub const fn new(kind: LckType) -> Self { Self((kind as u32) << LOCK_WORD_TYPE_SHIFT) }
    #[inline] pub const fn lock_type(self) -> u8 { (self.0 >> LOCK_WORD_TYPE_SHIFT) as u8 }
    #[inline] pub const fn shared_count(self) -> u32 { (self.0 & LOCK_WORD_SHARED_MASK) >> LOCK_WORD_SHARED_SHIFT }
    #[inline] pub const fn is_interlocked(self) -> bool { (self.0 & LOCK_WORD_INTERLOCK) != 0 }
    #[inline] pub const fn has_waiters(self) -> bool { (self.0 & LOCK_WORD_HAS_WAITERS) != 0 }
    #[inline] pub const fn upgrade_requested(self) -> bool { (self.0 & LOCK_WORD_UPGRADE_REQ) != 0 }
    #[inline] pub const fn is_promoted(self) -> bool { (self.0 & LOCK_WORD_PROMOTED) != 0 }
    #[inline] pub const fn writer_held(self) -> bool { (self.0 & LOCK_WORD_WRITER_HELD) != 0 }

    pub fn try_acquire_shared(&mut self) -> bool {
        if self.writer_held() || self.upgrade_requested() { return false; }
        match self.shared_count().checked_add(1) {
            Some(c) if c <= 0xFFFF => {
                self.0 = (self.0 & !LOCK_WORD_SHARED_MASK) | (c << LOCK_WORD_SHARED_SHIFT);
                true
            }
            _ => false,
        }
    }
    pub fn release_shared(&mut self) -> bool {
        let c = self.shared_count();
        if c == 0 { return false; }
        self.0 = (self.0 & !LOCK_WORD_SHARED_MASK) | ((c - 1) << LOCK_WORD_SHARED_SHIFT);
        true
    }
    pub fn set_flag(&mut self, flag: u32, enabled: bool) {
        if enabled { self.0 |= flag; } else { self.0 &= !flag; }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdaptiveSpinCtx {
    pub start: u64,
    pub deadline: u64,
    pub snoops: u32,
    pub backoff: u16,
    pub max_backoff: u16,
    pub expired: bool,
}

impl AdaptiveSpinCtx {
    pub const fn new(start: u64, spin_budget: u64, max_backoff: u16) -> Self {
        Self {
            start,
            deadline: start.saturating_add(spin_budget),
            snoops: 0,
            backoff: 1,
            max_backoff: if max_backoff == 0 { 1 } else { max_backoff },
            expired: false,
        }
    }
    pub fn step(&mut self, now: u64, urgent_preempt: bool) -> u16 {
        if urgent_preempt || now > self.deadline { self.expired = true; return 0; }
        self.snoops = self.snoops.saturating_add(1);
        let budget = self.backoff;
        self.backoff = self.backoff.saturating_mul(2).min(self.max_backoff);
        budget
    }
}

// 5. osfmk/kern/mach_filter.h — Mach message sandbox filter policy evaluator
pub const MACH_MSG_FILTER_CALLBACKS_VERSION_0: u32 = 0;
pub const MACH_MSG_FILTER_CALLBACKS_VERSION_1: u32 = 1;
pub const MACH_MSG_FILTER_CALLBACKS_CURRENT: u32 = MACH_MSG_FILTER_CALLBACKS_VERSION_1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterVerdict { Allow, Deny, Audit }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachMsgFilterRule {
    pub port_label: u32,
    pub kobject_kind: u16,
    pub msgid_start: u32,
    pub msgid_end: u32,
    pub policy_id: u32,
    pub verdict: FilterVerdict,
}

impl MachMsgFilterRule {
    #[inline]
    pub const fn matches(&self, port_label: u32, kobject_kind: u16, msgid: u32) -> bool {
        self.port_label == port_label
            && self.kobject_kind == kobject_kind
            && msgid >= self.msgid_start
            && msgid <= self.msgid_end
    }
}

#[derive(Clone, Debug)]
pub struct MachMsgFilterTable {
    pub version: u32,
    pub default_verdict: FilterVerdict,
    rules: Vec<MachMsgFilterRule>,
}

impl MachMsgFilterTable {
    pub const fn new(version: u32, default_verdict: FilterVerdict) -> Self {
        Self { version, default_verdict, rules: Vec::new() }
    }
    #[inline] pub const fn at_least(&self, required_version: u32) -> bool { self.version >= required_version }
    pub fn add_rule(&mut self, rule: MachMsgFilterRule) { self.rules.push(rule); }
    pub fn evaluate(&self, port_label: u32, kobject_kind: u16, msgid: u32) -> (FilterVerdict, u32) {
        for r in &self.rules {
            if r.matches(port_label, kobject_kind, msgid) { return (r.verdict, r.policy_id); }
        }
        (self.default_verdict, 0)
    }
}

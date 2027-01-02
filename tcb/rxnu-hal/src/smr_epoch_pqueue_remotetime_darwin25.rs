#![forbid(unsafe_code)]

//! Authoritative Darwin 25 (`xnu-12377.121.6`) parity for:
//! - `osfmk/kern/smr.h` & `osfmk/kern/smr_types.h` (lock-free SMR grace-period tracker)
//! - `osfmk/kern/epoch_sync.h` (stale-epoch wait check, pre-posted wakes, owner handoff)
//! - `osfmk/kern/priority_queue.h` (arena-backed Pairing Heap min/max + stable scheduler keys)
//! - `osfmk/kern/remote_time.h` (`BtParams` + pure-integer IEEE-754 `mach_bridge_compute_timestamp`)

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

// 1. SMR Safe Memory Reclamation (`osfmk/kern/smr.h`, `osfmk/kern/smr_types.h`)
pub type SmrSeq = u64;
pub type SmrDelta = i64;

pub const SMR_SEQ_INVALID: SmrSeq = 0;
pub const SMR_SEQ_SLEEPABLE: SmrSeq = 1;
pub const SMR_SEQ_INIT: SmrSeq = 2;
pub const SMR_SEQ_INC: SmrSeq = 4;

#[inline]
pub const fn smr_seq_delta(a: SmrSeq, b: SmrSeq) -> SmrDelta {
    a.wrapping_sub(b) as SmrDelta
}

#[inline]
pub const fn smr_seq_lt(a: SmrSeq, b: SmrSeq) -> bool {
    smr_seq_delta(a, b) < 0
}

#[inline]
pub const fn smr_seq_le(a: SmrSeq, b: SmrSeq) -> bool {
    smr_seq_delta(a, b) <= 0
}

#[inline]
pub const fn smr_seq_cmp(a: SmrSeq, b: SmrSeq) -> Ordering {
    let d = smr_seq_delta(a, b);
    if d < 0 {
        Ordering::Less
    } else if d > 0 {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

/// Lock-free per-CPU SMR grace-period domain (zero `IrqSpinLock`).
pub struct SmrDomain<const CPUS: usize> {
    rd_seq: AtomicU64,
    wr_seq: AtomicU64,
    pcpu_rd_seq: [AtomicU64; CPUS],
}

impl<const CPUS: usize> SmrDomain<CPUS> {
    pub fn new() -> Self {
        Self::new_at_seq(SMR_SEQ_INIT)
    }

    pub fn new_at_seq(initial_seq: SmrSeq) -> Self {
        Self {
            rd_seq: AtomicU64::new(initial_seq),
            wr_seq: AtomicU64::new(initial_seq),
            pcpu_rd_seq: core::array::from_fn(|_| AtomicU64::new(SMR_SEQ_INVALID)),
        }
    }

    pub fn read_seq(&self) -> SmrSeq {
        self.rd_seq.load(AtomicOrdering::Acquire)
    }

    pub fn write_seq(&self) -> SmrSeq {
        self.wr_seq.load(AtomicOrdering::Acquire)
    }

    /// Enter an SMR read section on `cpu`, returning the observed sequence number.
    pub fn enter(&self, cpu: usize) -> Option<SmrSeq> {
        if cpu >= CPUS {
            return None;
        }
        let s = self.wr_seq.load(AtomicOrdering::Acquire);
        self.pcpu_rd_seq[cpu].store(s, AtomicOrdering::SeqCst);
        Some(s)
    }

    /// Leave an SMR read section on `cpu`.
    pub fn leave(&self, cpu: usize) -> bool {
        if cpu >= CPUS {
            return false;
        }
        self.pcpu_rd_seq[cpu].store(SMR_SEQ_INVALID, AtomicOrdering::Release);
        true
    }

    /// Advance writer sequence by `SMR_SEQ_INC` and return the new goal sequence.
    pub fn advance(&self) -> SmrSeq {
        let prev = self.wr_seq.fetch_add(SMR_SEQ_INC, AtomicOrdering::AcqRel);
        prev.wrapping_add(SMR_SEQ_INC)
    }

    /// Poll whether grace period `goal` has elapsed across all CPUs.
    pub fn poll(&self, goal: SmrSeq) -> bool {
        if goal == SMR_SEQ_INVALID {
            return true;
        }
        let cur_rd = self.rd_seq.load(AtomicOrdering::Acquire);
        if smr_seq_le(goal, cur_rd) {
            return true;
        }
        let cur_wr = self.wr_seq.load(AtomicOrdering::Acquire);
        let mut oldest = cur_wr;
        for slot in &self.pcpu_rd_seq {
            let s = slot.load(AtomicOrdering::SeqCst);
            if s != SMR_SEQ_INVALID && s != SMR_SEQ_SLEEPABLE && smr_seq_lt(s, oldest) {
                oldest = s;
            }
        }
        // Only move rd_seq forward (modularly).
        if smr_seq_lt(cur_rd, oldest) {
            let _ = self.rd_seq.compare_exchange(
                cur_rd,
                oldest,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Relaxed,
            );
        }
        let updated_rd = self.rd_seq.load(AtomicOrdering::Acquire);
        smr_seq_le(goal, updated_rd)
    }

    /// Bounded poll loop waiting for `goal` grace period completion.
    pub fn try_wait(&self, goal: SmrSeq, max_polls: usize) -> bool {
        for _ in 0..max_polls {
            if self.poll(goal) {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }
}

impl<const CPUS: usize> Default for SmrDomain<CPUS> {
    fn default() -> Self {
        Self::new()
    }
}

// 2. Epoch Sync (`osfmk/kern/epoch_sync.h`)
pub const ESYNC_SPACE_TEST: u32 = 0;
pub const ESYNC_SPACE_EXCLAVES_Q: u32 = 1;
pub const ESYNC_SPACE_EXCLAVES_T: u32 = 2;
pub const ESYNC_SPACE_MAX: u32 = ESYNC_SPACE_EXCLAVES_T;

pub const ESYNC_POLICY_NONE: u32 = 0;
pub const ESYNC_POLICY_USER: u32 = 1;
pub const ESYNC_POLICY_KERNEL: u32 = 2;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EsyncWakeMode {
    WakeOne = 1,
    WakeAll = 2,
    WakeOneWithOwner = 3,
    WakeThread = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EsyncWaitResult {
    NotWaitingStaleEpoch,
    NotWaitingPrePosted,
    Blocked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EsyncWakeResult {
    Woken { count: usize, new_owner: Option<u64> },
    NotWaitingPrePosted,
}

/// Pure state machine modeling Darwin 25 `esync_wait`/`esync_wake` semantics.
#[derive(Clone, Debug)]
pub struct EsyncStateMachine {
    pub space: u32,
    pub id: u64,
    pub policy: u32,
    pub owner_ctid: Option<u64>,
    pub preposted_wakes: u64,
    waiters: VecDeque<u64>,
}

impl EsyncStateMachine {
    pub fn new(space: u32, id: u64, policy: u32) -> Option<Self> {
        if space > ESYNC_SPACE_MAX || policy > ESYNC_POLICY_KERNEL {
            return None;
        }
        Some(Self {
            space,
            id,
            policy,
            owner_ctid: None,
            preposted_wakes: 0,
            waiters: VecDeque::new(),
        })
    }

    pub fn waiter_count(&self) -> usize {
        self.waiters.len()
    }

    pub fn wait(
        &mut self,
        waiter_ctid: u64,
        epoch: u64,
        current_counter: u64,
        owner_ctid: u64,
    ) -> EsyncWaitResult {
        if epoch != current_counter {
            return EsyncWaitResult::NotWaitingStaleEpoch;
        }
        if self.preposted_wakes > 0 {
            self.preposted_wakes -= 1;
            return EsyncWaitResult::NotWaitingPrePosted;
        }
        self.owner_ctid = Some(owner_ctid);
        self.waiters.push_back(waiter_ctid);
        EsyncWaitResult::Blocked
    }

    pub fn wake(
        &mut self,
        mode: EsyncWakeMode,
        ctid: u64,
    ) -> EsyncWakeResult {
        if self.waiters.is_empty() {
            self.preposted_wakes = self.preposted_wakes.saturating_add(1);
            return EsyncWakeResult::NotWaitingPrePosted;
        }
        match mode {
            EsyncWakeMode::WakeOne => {
                let _ = self.waiters.pop_front();
                if self.waiters.is_empty() {
                    self.owner_ctid = None;
                }
                EsyncWakeResult::Woken {
                    count: 1,
                    new_owner: self.owner_ctid,
                }
            }
            EsyncWakeMode::WakeOneWithOwner => {
                let woken = self.waiters.pop_front();
                let next_owner = if self.waiters.is_empty() {
                    None
                } else if ctid != 0 {
                    Some(ctid)
                } else {
                    woken
                };
                self.owner_ctid = next_owner;
                EsyncWakeResult::Woken {
                    count: 1,
                    new_owner: next_owner,
                }
            }
            EsyncWakeMode::WakeAll => {
                let count = self.waiters.len();
                self.waiters.clear();
                self.owner_ctid = None;
                EsyncWakeResult::Woken {
                    count,
                    new_owner: None,
                }
            }
            EsyncWakeMode::WakeThread => {
                if let Some(pos) = self.waiters.iter().position(|&t| t == ctid) {
                    let _ = self.waiters.remove(pos);
                    EsyncWakeResult::Woken {
                        count: 1,
                        new_owner: None,
                    }
                } else {
                    self.preposted_wakes = self.preposted_wakes.saturating_add(1);
                    EsyncWakeResult::NotWaitingPrePosted
                }
            }
        }
    }
}

// 3. Pairing-Heap Priority Queue (`osfmk/kern/priority_queue.h`)
pub const PRIORITY_QUEUE_KEY_NONE: u16 = 0;
pub type PriorityQueueKey = u16;

/// Stable scheduler key matching Darwin `priority_queue_entry_stable`.
/// Ordering places higher `prio` first; ties break by `preempted == true`, then earlier `timestamp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedStableKey {
    pub prio: u16,
    pub preempted: bool,
    pub timestamp: u64,
}

impl Ord for SchedStableKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.prio
            .cmp(&other.prio)
            .then_with(|| self.preempted.cmp(&other.preempted))
            .then_with(|| other.timestamp.cmp(&self.timestamp))
    }
}

impl PartialOrd for SchedStableKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

struct HeapNode<K, V> {
    key: K,
    val: V,
    child: Option<usize>,
    sibling: Option<usize>,
}

/// Safe arena-backed Pairing Heap (`O(1)` insert, amortized `O(log n)` pop via two-pass merge).
pub struct PairingHeap<K: Ord, V, const MAX_HEAP: bool> {
    nodes: Vec<Option<HeapNode<K, V>>>,
    free: Vec<usize>,
    root: Option<usize>,
    len: usize,
}

pub type PairingHeapMax<K, V> = PairingHeap<K, V, true>;
pub type PairingHeapMin<K, V> = PairingHeap<K, V, false>;

impl<K: Ord, V, const MAX_HEAP: bool> Default for PairingHeap<K, V, MAX_HEAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Ord, V, const MAX_HEAP: bool> PairingHeap<K, V, MAX_HEAP> {
    pub const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            free: Vec::new(),
            root: None,
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn wins(&self, a: usize, b: usize) -> bool {
        let ka = &self.nodes[a].as_ref().unwrap().key;
        let kb = &self.nodes[b].as_ref().unwrap().key;
        if MAX_HEAP {
            ka >= kb
        } else {
            ka <= kb
        }
    }

    fn meld(&mut self, a: Option<usize>, b: Option<usize>) -> Option<usize> {
        match (a, b) {
            (None, x) | (x, None) => x,
            (Some(ia), Some(ib)) => {
                let (parent, child) = if self.wins(ia, ib) {
                    (ia, ib)
                } else {
                    (ib, ia)
                };
                let old_child = self.nodes[parent].as_ref().unwrap().child;
                self.nodes[child].as_mut().unwrap().sibling = old_child;
                self.nodes[parent].as_mut().unwrap().child = Some(child);
                Some(parent)
            }
        }
    }

    fn merge_pairs(&mut self, first: Option<usize>) -> Option<usize> {
        let mut pairs = Vec::new();
        let mut cur = first;
        while let Some(a) = cur {
            let b = self.nodes[a].as_mut().unwrap().sibling.take();
            if let Some(ib) = b {
                cur = self.nodes[ib].as_mut().unwrap().sibling.take();
                pairs.push(self.meld(Some(a), Some(ib)));
            } else {
                pairs.push(Some(a));
                cur = None;
            }
        }
        let mut acc = None;
        while let Some(p) = pairs.pop() {
            acc = self.meld(p, acc);
        }
        acc
    }

    pub fn insert(&mut self, key: K, val: V) {
        let node = HeapNode {
            key,
            val,
            child: None,
            sibling: None,
        };
        let idx = if let Some(slot) = self.free.pop() {
            self.nodes[slot] = Some(node);
            slot
        } else {
            let i = self.nodes.len();
            self.nodes.push(Some(node));
            i
        };
        self.root = self.meld(self.root, Some(idx));
        self.len += 1;
    }

    pub fn peek(&self) -> Option<(&K, &V)> {
        let r = self.root?;
        let node = self.nodes[r].as_ref()?;
        Some((&node.key, &node.val))
    }

    pub fn pop(&mut self) -> Option<(K, V)> {
        let r = self.root?;
        let node = self.nodes[r].take()?;
        self.free.push(r);
        self.root = self.merge_pairs(node.child);
        self.len -= 1;
        Some((node.key, node.val))
    }
}

// 4. Remote-Time Bridge (`osfmk/kern/remote_time.h`)
/// Wire-compatible `struct bt_params` storing IEEE-754 binary64 `rate` as raw bits
/// so `x86_64-unknown-none` requires zero soft-float compiler runtime helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtParams {
    pub rate_bits: u64,
    pub base_local_ts: u64,
    pub base_remote_ts: u64,
}

const F64_EXP_MASK: u64 = 0x7FF;
const F64_FRAC_MASK: u64 = (1u64 << 52) - 1;
const F64_ONE_BITS: u64 = 0x3FF0_0000_0000_0000;

impl BtParams {
    pub const fn from_rate_bits(rate_bits: u64, base_local_ts: u64, base_remote_ts: u64) -> Self {
        Self {
            rate_bits,
            base_local_ts,
            base_remote_ts,
        }
    }

    pub const fn rate_is_zero(&self) -> bool {
        (self.rate_bits & 0x7FFF_FFFF_FFFF_FFFF) == 0
    }

    pub const fn rate_is_one(&self) -> bool {
        self.rate_bits == F64_ONE_BITS
    }
}

/// Pure-integer multiply of signed `delta` by IEEE-754 binary64 `rate_bits`, truncating toward zero.
fn mul_i64_by_f64_bits(delta: i64, rate_bits: u64) -> Option<i64> {
    let neg_rate = (rate_bits >> 63) != 0;
    let exp_raw = (rate_bits >> 52) & F64_EXP_MASK;
    let frac = rate_bits & F64_FRAC_MASK;
    if exp_raw == F64_EXP_MASK {
        return None; // NaN or Inf
    }
    let (mant, exp2): (u128, i32) = if exp_raw == 0 {
        if frac == 0 {
            return Some(0);
        }
        (frac as u128, 1 - 1023 - 52)
    } else {
        (((1u64 << 52) | frac) as u128, (exp_raw as i32) - 1023 - 52)
    };
    let neg_out = (delta < 0) ^ neg_rate;
    let abs_delta = delta.unsigned_abs() as u128;
    let prod = abs_delta.checked_mul(mant)?;
    let mag: u128 = if exp2 >= 0 {
        if exp2 >= 128 {
            return None;
        }
        let sh = exp2 as u32;
        if prod > (u128::MAX >> sh) {
            return None;
        }
        prod << sh
    } else {
        let sh = (-exp2) as u32;
        if sh >= 128 {
            0
        } else {
            prod >> sh
        }
    };
    if neg_out {
        if mag > (i64::MAX as u128) + 1 {
            return None;
        }
        if mag == (i64::MAX as u128) + 1 {
            Some(i64::MIN)
        } else {
            Some(-(mag as i64))
        }
    } else if mag > i64::MAX as u128 {
        None
    } else {
        Some(mag as i64)
    }
}

/// Pure-integer port of XNU `mach_bridge_compute_timestamp` (`osfmk/kern/remote_time.h:46-69`).
pub fn mach_bridge_compute_timestamp(local_ts_ns: u64, params: Option<&BtParams>) -> u64 {
    let p = match params {
        Some(p) if !p.rate_is_zero() => p,
        _ => return 0,
    };
    let delta = (local_ts_ns as i64).wrapping_sub(p.base_local_ts as i64);
    let rate_prod = if p.rate_is_one() {
        delta
    } else {
        match mul_i64_by_f64_bits(delta, p.rate_bits) {
            Some(v) => v,
            None => return 0,
        }
    };
    match (p.base_remote_ts as i64).checked_add(rate_prod) {
        Some(remote_ts) => remote_ts as u64,
        None => 0,
    }
}

#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity: `ipc_importance.h`, `ipc_service_port.h`,
//! `ipc_eventlink.h`, and `ipc_mqueue.h`.

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

// 1. IPC Importance Donation (`osfmk/ipc/ipc_importance.h`)
pub const IIE_TYPE_BITS: u32 = 1;
pub const IIE_TYPE_MASK: u32 = (1u32 << IIE_TYPE_BITS) - 1;
pub const IIE_TYPE_TASK: u32 = 0x0000_0000;
pub const IIE_TYPE_INHERIT: u32 = 0x0000_0001;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcImportanceElem {
    pub iie_bits: u32,
    pub iie_externcnt: u32,
    pub iie_externdrop: u32,
}

impl IpcImportanceElem {
    pub const fn new(elem_type: u32, initial_refs: u32) -> Self {
        let bits = (initial_refs << IIE_TYPE_BITS) | (elem_type & IIE_TYPE_MASK);
        Self { iie_bits: bits, iie_externcnt: 0, iie_externdrop: 0 }
    }

    pub const fn elem_type(&self) -> u32 {
        self.iie_bits & IIE_TYPE_MASK
    }

    pub const fn refs(&self) -> u32 {
        self.iie_bits >> IIE_TYPE_BITS
    }

    /// Net externalized boosts (`iie_externcnt - iie_externdrop`).
    pub const fn extern_net(&self) -> u32 {
        self.iie_externcnt.saturating_sub(self.iie_externdrop)
    }

    pub fn add_extern(&mut self, count: u32) {
        self.iie_externcnt = self.iie_externcnt.saturating_add(count);
    }

    pub fn drop_extern(&mut self, count: u32) -> bool {
        if count > self.extern_net() {
            return false;
        }
        self.iie_externdrop = self.iie_externdrop.saturating_add(count);
        true
    }
}

/// Task importance state mirroring `struct ipc_importance_task`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcImportanceTask {
    pub task_id: u64,
    pub elem: IpcImportanceElem,
    pub iit_assertcnt: u32,
    pub iit_receiver: bool,
    pub iit_denap: bool,
    pub iit_donor: bool,
    pub iit_live_donor: bool,
}

impl IpcImportanceTask {
    pub const fn new(task_id: u64, receiver: bool, donor: bool) -> Self {
        Self {
            task_id,
            elem: IpcImportanceElem::new(IIE_TYPE_TASK, 1),
            iit_assertcnt: 0,
            iit_receiver: receiver,
            iit_denap: false,
            iit_donor: donor,
            iit_live_donor: false,
        }
    }

    /// True if this task actively donates importance boosts.
    pub const fn is_active_donor(&self) -> bool {
        self.iit_donor || self.iit_live_donor || self.iit_assertcnt > 0
    }

    pub fn apply_boost(&mut self, count: u32) -> bool {
        if !self.iit_receiver {
            return false;
        }
        self.iit_assertcnt = self.iit_assertcnt.saturating_add(count);
        true
    }

    pub fn drop_boost(&mut self, count: u32) -> bool {
        if count > self.iit_assertcnt {
            return false;
        }
        self.iit_assertcnt -= count;
        true
    }
}

/// Cycle-safe transitive importance donation DAG evaluator.
#[derive(Debug, Default)]
pub struct ImportanceDonationDag {
    tasks: BTreeMap<u64, IpcImportanceTask>,
    /// Directed edges: `target -> donors` (inherit elements pointing upstream).
    donors_of: BTreeMap<u64, BTreeSet<u64>>,
}

impl ImportanceDonationDag {
    pub fn new() -> Self { Self::default() }

    pub fn upsert_task(&mut self, task: IpcImportanceTask) {
        self.tasks.insert(task.task_id, task);
    }

    pub fn task(&self, task_id: u64) -> Option<&IpcImportanceTask> {
        self.tasks.get(&task_id)
    }

    pub fn add_donation(&mut self, donor: u64, target: u64) -> bool {
        if donor == target {
            return false;
        }
        // Reject if adding `donor -> target` would create a cycle (`target` already reaches `donor`).
        if self.reaches_upstream(donor, target) {
            return false;
        }
        self.donors_of.entry(target).or_default().insert(donor);
        true
    }

    pub fn remove_donation(&mut self, donor: u64, target: u64) {
        if let Some(set) = self.donors_of.get_mut(&target) {
            set.remove(&donor);
        }
    }

    /// True if `task_id` is boosted directly or transitively by an active donor (cycle-safe DFS).
    pub fn is_boosted(&self, task_id: u64) -> bool {
        let mut visited = BTreeSet::new();
        let mut stack = Vec::new();
        stack.push(task_id);
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            if let Some(t) = self.tasks.get(&cur) {
                if cur == task_id && t.is_active_donor() {
                    return true;
                }
                if cur != task_id && t.is_active_donor() {
                    return true;
                }
            }
            if let Some(donors) = self.donors_of.get(&cur) {
                for &d in donors {
                    stack.push(d);
                }
            }
        }
        false
    }

    fn reaches_upstream(&self, start: u64, needle: u64) -> bool {
        let mut visited = BTreeSet::new();
        let mut stack = Vec::new();
        stack.push(start);
        while let Some(cur) = stack.pop() {
            if cur == needle {
                return true;
            }
            if !visited.insert(cur) {
                continue;
            }
            if let Some(donors) = self.donors_of.get(&cur) {
                for &d in donors {
                    stack.push(d);
                }
            }
        }
        false
    }
}

// 2. Service Port Labels (`osfmk/ipc/ipc_service_port.h`)
pub const XPC_DOMAIN_PORT: u8 = 7;
pub const SERVICE_PORT_MAX_NAME_LEN: usize = 128;
pub const REPORT_CRASH_SERVICE_NAME: &str = "com.apple.ReportCrash";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcServicePortLabel {
    pub launchd_context: u64,
    pub launchd_name: u32,
    pub throttled: bool,
    pub domain: u8,
    pub service_name: String,
}

impl IpcServicePortLabel {
    pub fn new(
        launchd_context: u64,
        launchd_name: u32,
        throttled: bool,
        domain: u8,
        name: &str,
    ) -> Self {
        let mut bounded = String::new();
        for ch in name.chars().take(SERVICE_PORT_MAX_NAME_LEN) {
            bounded.push(ch);
        }
        Self {
            launchd_context,
            launchd_name,
            throttled,
            domain,
            service_name: bounded,
        }
    }

    pub const fn verify_guard_context(&self, expected_ctx: u64) -> bool {
        self.launchd_context == expected_ctx
    }

    pub fn set_launchd_attr(&mut self, name: u32, context: u64) {
        self.launchd_name = name;
        self.launchd_context = context;
    }

    pub fn is_report_crash(&self) -> bool {
        self.service_name == REPORT_CRASH_SERVICE_NAME
            || self.service_name.starts_with("com.apple.ReportCrash.")
    }
}

// 3. IPC Eventlink Pair (`osfmk/ipc/ipc_eventlink.h`)
pub const IPC_EVENTLINK_NONE: u32 = 0;
pub const IPC_EVENTLINK_NO_WAIT: u32 = 0x1;
pub const IPC_EVENTLINK_HANDOFF: u32 = 0x2;
pub const IPC_EVENTLINK_FORCE_WAKEUP: u32 = 0x4;

pub const IPC_EVENTLINK_TYPE_NO_COPYIN: u32 = 0x1;
pub const IPC_EVENTLINK_TYPE_WITH_COPYIN: u32 = 0x2;

pub const THREAD_ASSOCIATE_WILD: u64 = u64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventlinkSide {
    Server = 0,
    Client = 1,
}

impl EventlinkSide {
    pub const fn peer(self) -> Self {
        match self {
            Self::Server => Self::Client,
            Self::Client => Self::Server,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventlinkEndpoint {
    pub associated_thread: u64,
    pub sync_counter: u64,
    pub wait_counter: u64,
    pub waiting: bool,
    pub pending_handoff: bool,
}

impl Default for EventlinkEndpoint {
    fn default() -> Self {
        Self {
            associated_thread: THREAD_ASSOCIATE_WILD,
            sync_counter: 0,
            wait_counter: 0,
            waiting: false,
            pending_handoff: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventlinkOutcome {
    SignaledPeer { woke_peer: bool, handoff: bool },
    ConsumedSignal { sync_counter: u64 },
    WouldBlock,
    Waiting { expected_counter: u64 },
    RejectedNoThread,
}

/// Symmetric 2-side eventlink pair modeling signal/wait counters and thread handoff.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IpcEventlinkPair {
    pub endpoints: [EventlinkEndpoint; 2],
}

impl IpcEventlinkPair {
    pub const fn new() -> Self {
        let ep = EventlinkEndpoint {
            associated_thread: THREAD_ASSOCIATE_WILD,
            sync_counter: 0,
            wait_counter: 0,
            waiting: false,
            pending_handoff: false,
        };
        Self { endpoints: [ep, ep] }
    }

    pub fn associate_thread(&mut self, side: EventlinkSide, thread_id: u64) {
        self.endpoints[side as usize].associated_thread = thread_id;
    }

    pub fn disassociate_thread(&mut self, side: EventlinkSide) {
        let ep = &mut self.endpoints[side as usize];
        ep.associated_thread = THREAD_ASSOCIATE_WILD;
        ep.waiting = false;
        ep.pending_handoff = false;
    }

    pub fn signal(&mut self, side: EventlinkSide, options: u32) -> EventlinkOutcome {
        let peer_idx = side.peer() as usize;
        let peer = &mut self.endpoints[peer_idx];
        peer.sync_counter = peer.sync_counter.wrapping_add(1);
        let handoff = (options & IPC_EVENTLINK_HANDOFF) != 0;
        let force = (options & IPC_EVENTLINK_FORCE_WAKEUP) != 0;
        let woke_peer = peer.waiting || force;
        if peer.waiting {
            peer.waiting = false;
            peer.pending_handoff = handoff;
        }
        EventlinkOutcome::SignaledPeer { woke_peer, handoff }
    }

    pub fn wait(&mut self, side: EventlinkSide, options: u32) -> EventlinkOutcome {
        let ep = &mut self.endpoints[side as usize];
        if ep.associated_thread == THREAD_ASSOCIATE_WILD {
            return EventlinkOutcome::RejectedNoThread;
        }
        if ep.sync_counter != ep.wait_counter {
            ep.wait_counter = ep.wait_counter.wrapping_add(1);
            ep.waiting = false;
            ep.pending_handoff = false;
            return EventlinkOutcome::ConsumedSignal { sync_counter: ep.sync_counter };
        }
        if (options & IPC_EVENTLINK_NO_WAIT) != 0 {
            return EventlinkOutcome::WouldBlock;
        }
        ep.waiting = true;
        EventlinkOutcome::Waiting { expected_counter: ep.wait_counter.wrapping_add(1) }
    }
}

// 4. Message-Queue Accounting & Sync-Link State (`osfmk/ipc/ipc_mqueue.h`, `mach/port.h`)
pub const MACH_PORT_QLIMIT_ZERO: u16 = 0;
pub const MACH_PORT_QLIMIT_BASIC: u16 = 5;
pub const MACH_PORT_QLIMIT_SMALL: u16 = 16;
pub const MACH_PORT_QLIMIT_LARGE: u16 = 1024;
pub const MACH_PORT_QLIMIT_KERNEL: u16 = 65534;
pub const MACH_PORT_QLIMIT_MIN: u16 = MACH_PORT_QLIMIT_ZERO;
pub const MACH_PORT_QLIMIT_DEFAULT: u16 = MACH_PORT_QLIMIT_BASIC;
pub const MACH_PORT_QLIMIT_MAX: u16 = MACH_PORT_QLIMIT_LARGE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortSyncLinkState {
    Any,
    WorkloopKnote,
    WorkloopStash,
    RcvThread,
    SpecialReplyOwner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcMqueueAccounting {
    pub imq_seqno: u32,
    pub imq_msgcount: u16,
    pub imq_qlimit: u16,
    pub sync_link_state: PortSyncLinkState,
}

impl Default for IpcMqueueAccounting {
    fn default() -> Self {
        Self::new(MACH_PORT_QLIMIT_DEFAULT)
    }
}

impl IpcMqueueAccounting {
    pub const fn new(qlimit: u16) -> Self {
        Self {
            imq_seqno: 0,
            imq_msgcount: 0,
            imq_qlimit: if qlimit > MACH_PORT_QLIMIT_MAX { MACH_PORT_QLIMIT_MAX } else { qlimit },
            sync_link_state: PortSyncLinkState::Any,
        }
    }

    pub const fn is_full(&self) -> bool {
        self.imq_msgcount >= self.imq_qlimit
    }

    pub const fn is_full_kernel(&self) -> bool {
        self.imq_msgcount >= MACH_PORT_QLIMIT_KERNEL
    }

    pub fn try_enqueue(&mut self, is_kernel_sender: bool) -> bool {
        if is_kernel_sender {
            if self.is_full_kernel() {
                return false;
            }
        } else if self.is_full() {
            return false;
        }
        self.imq_msgcount = self.imq_msgcount.saturating_add(1);
        true
    }

    /// Dequeues one message and returns its assigned sequence number (`imq_seqno`).
    pub fn try_dequeue(&mut self) -> Option<u32> {
        if self.imq_msgcount == 0 {
            return None;
        }
        self.imq_msgcount -= 1;
        let seq = self.imq_seqno;
        self.imq_seqno = self.imq_seqno.wrapping_add(1);
        Some(seq)
    }

    pub fn set_qlimit(&mut self, qlimit: u16) -> bool {
        if qlimit > MACH_PORT_QLIMIT_MAX {
            return false;
        }
        self.imq_qlimit = qlimit;
        true
    }
}

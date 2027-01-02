#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity: `vm_fault`, `vm_pageout`, `vm_map`,
//! `vm_shared_region`, and `vm_upl`.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;

// 1. VM Fault Classification (`osfmk/vm/vm_fault.h`, `osfmk/vm/vm_fault_xnu.h`)
pub const VM_FAULT_SUCCESS: u32 = 0;
pub const VM_FAULT_RETRY: u32 = 1;
pub const VM_FAULT_INTERRUPTED: u32 = 2;
pub const VM_FAULT_MEMORY_SHORTAGE: u32 = 3;
pub const VM_FAULT_MEMORY_ERROR: u32 = 5;
pub const VM_FAULT_SUCCESS_NO_VM_PAGE: u32 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmFaultKind {
    ZeroFill,
    CopyOnWrite,
    PagerFetch,
    ProtectionViolation,
    NoBackingPage,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VmFaultCounters {
    pub faults: u64,
    pub zero_fills: u64,
    pub cow_faults: u64,
    pub pageins: u64,
    pub retries: u64,
    pub shortages: u64,
}

impl VmFaultCounters {
    /// Classifies a fault resolution and updates counters.
    pub fn resolve(
        &mut self,
        kind: VmFaultKind,
        memory_available: bool,
        interrupted: bool,
    ) -> u32 {
        self.faults = self.faults.saturating_add(1);
        if interrupted {
            self.retries = self.retries.saturating_add(1);
            return VM_FAULT_INTERRUPTED;
        }
        if !memory_available {
            self.shortages = self.shortages.saturating_add(1);
            return VM_FAULT_MEMORY_SHORTAGE;
        }
        match kind {
            VmFaultKind::ZeroFill => {
                self.zero_fills = self.zero_fills.saturating_add(1);
                VM_FAULT_SUCCESS
            }
            VmFaultKind::CopyOnWrite => {
                self.cow_faults = self.cow_faults.saturating_add(1);
                VM_FAULT_SUCCESS
            }
            VmFaultKind::PagerFetch => {
                self.pageins = self.pageins.saturating_add(1);
                VM_FAULT_SUCCESS
            }
            VmFaultKind::ProtectionViolation => VM_FAULT_MEMORY_ERROR,
            VmFaultKind::NoBackingPage => VM_FAULT_SUCCESS_NO_VM_PAGE,
        }
    }
}

// 2. VM Pageout Queues & Laundry FSM (`osfmk/vm/vm_pageout_xnu.h`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageoutQueue {
    Active,
    Inactive,
    Speculative,
    Throttled,
    Compressor,
    Laundry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageoutWatermarks {
    pub free_min: usize,
    pub free_target: usize,
    pub inactive_target: usize,
}

#[derive(Debug, Default)]
pub struct VmPageoutQueues {
    pub active: VecDeque<u64>,
    pub inactive: VecDeque<u64>,
    pub speculative: VecDeque<u64>,
    pub throttled: VecDeque<u64>,
    pub compressor: VecDeque<u64>,
    pub laundry: VecDeque<u64>,
    pub sweeps: u64,
    pub reclaimed_pages: u64,
}

impl VmPageoutQueues {
    pub fn new() -> Self { Self::default() }

    pub fn push(&mut self, queue: PageoutQueue, pfn: u64) {
        self.queue_mut(queue).push_back(pfn);
    }

    pub fn len(&self, queue: PageoutQueue) -> usize {
        self.queue(queue).len()
    }

    /// Ages up to `batch` pages from `Active` -> `Inactive`, or dirty pages to `Laundry`.
    pub fn sweep_active_to_inactive(&mut self, batch: usize, dirty_mask: u64) -> usize {
        let mut moved = 0usize;
        for _ in 0..batch {
            let Some(pfn) = self.active.pop_front() else { break; };
            if (pfn & dirty_mask) != 0 {
                self.laundry.push_back(pfn);
            } else {
                self.inactive.push_back(pfn);
            }
            moved += 1;
        }
        self.sweeps = self.sweeps.saturating_add(1);
        moved
    }

    /// Reclaims up to `batch` clean pages from `Speculative` then `Inactive`.
    pub fn reclaim_clean(&mut self, batch: usize) -> Vec<u64> {
        let mut out = Vec::new();
        while out.len() < batch {
            if let Some(pfn) = self.speculative.pop_front().or_else(|| self.inactive.pop_front()) {
                out.push(pfn);
                self.reclaimed_pages = self.reclaimed_pages.saturating_add(1);
            } else {
                break;
            }
        }
        out
    }

    pub fn needs_pageout(&self, free_pages: usize, wm: &PageoutWatermarks) -> bool {
        free_pages < wm.free_min || self.inactive.len() < wm.inactive_target
    }

    fn queue(&self, q: PageoutQueue) -> &VecDeque<u64> {
        match q {
            PageoutQueue::Active => &self.active,
            PageoutQueue::Inactive => &self.inactive,
            PageoutQueue::Speculative => &self.speculative,
            PageoutQueue::Throttled => &self.throttled,
            PageoutQueue::Compressor => &self.compressor,
            PageoutQueue::Laundry => &self.laundry,
        }
    }

    fn queue_mut(&mut self, q: PageoutQueue) -> &mut VecDeque<u64> {
        match q {
            PageoutQueue::Active => &mut self.active,
            PageoutQueue::Inactive => &mut self.inactive,
            PageoutQueue::Speculative => &mut self.speculative,
            PageoutQueue::Throttled => &mut self.throttled,
            PageoutQueue::Compressor => &mut self.compressor,
            PageoutQueue::Laundry => &mut self.laundry,
        }
    }
}

// 3. VM Map Entry Clipping & Coalescing (`osfmk/vm/vm_map_xnu.h`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmMapEntrySpec {
    pub start: u64,
    pub end: u64,
    pub protection: u8,
    pub max_protection: u8,
    pub inheritance: u8,
    pub wired_count: u16,
    pub vme_permanent: bool,
    pub is_sub_map: bool,
    pub needs_copy: bool,
    pub object_id: u64,
    pub offset: u64,
}

impl VmMapEntrySpec {
    pub const fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    /// Splits `self` at `cut` into `(left, right)` if `start < cut < end`.
    pub fn clip_at(&self, cut: u64) -> Option<(Self, Self)> {
        if cut <= self.start || cut >= self.end {
            return None;
        }
        let delta = cut - self.start;
        let left = Self { end: cut, ..*self };
        let right = Self { start: cut, offset: self.offset.saturating_add(delta), ..*self };
        Some((left, right))
    }

    /// Coalesces `self` and adjacent `next` if attributes and backing offsets match.
    pub fn try_coalesce(&self, next: &Self) -> Option<Self> {
        let same_attrs = self.end == next.start
            && self.protection == next.protection
            && self.max_protection == next.max_protection
            && self.inheritance == next.inheritance
            && self.wired_count == next.wired_count
            && self.vme_permanent == next.vme_permanent
            && self.is_sub_map == next.is_sub_map
            && self.needs_copy == next.needs_copy
            && self.object_id == next.object_id
            && self.offset.saturating_add(self.len()) == next.offset;
        if same_attrs {
            Some(Self { end: next.end, ..*self })
        } else {
            None
        }
    }
}

// 4. Shared Region Slide & Submap Attach (`osfmk/vm/vm_shared_region_xnu.h`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmSharedRegion {
    pub sr_base_address: u64,
    pub sr_size: u64,
    pub sr_slide: u32,
    pub sr_slide_in_progress: bool,
    pub submap_attached: bool,
}

impl VmSharedRegion {
    pub const fn new(base: u64, size: u64) -> Self {
        Self {
            sr_base_address: base,
            sr_size: size,
            sr_slide: 0,
            sr_slide_in_progress: false,
            submap_attached: false,
        }
    }

    pub fn begin_slide(&mut self, slide: u32, align_mask: u64) -> bool {
        if self.sr_slide_in_progress || (slide as u64 & align_mask) != 0 {
            return false;
        }
        if self.sr_base_address.checked_add(self.sr_size).is_none() {
            return false;
        }
        self.sr_slide = slide;
        self.sr_slide_in_progress = true;
        true
    }

    pub fn finish_slide(&mut self) -> bool {
        if !self.sr_slide_in_progress {
            return false;
        }
        self.sr_slide_in_progress = false;
        true
    }

    pub fn attach_submap(&mut self) -> bool {
        if self.sr_slide_in_progress || self.submap_attached {
            return false;
        }
        self.submap_attached = true;
        true
    }
}

// 5. UPL Page-List Lifecycle (`osfmk/vm/vm_upl.h`, `osfmk/mach/memory_object_types.h`)
pub const UPL_COPYOUT_FROM: u64 = 0x0000_0001;
pub const UPL_PRECIOUS: u64 = 0x0000_0002;
pub const UPL_NO_SYNC: u64 = 0x0000_0004;
pub const UPL_CLEAN_IN_PLACE: u64 = 0x0000_0008;
pub const UPL_IOSYNC: u32 = 0x1;

pub const UPL_COMMIT_FREE_ON_EMPTY: u32 = 0x1;
pub const UPL_COMMIT_CLEAR_DIRTY: u32 = 0x2;
pub const UPL_COMMIT_SET_DIRTY: u32 = 0x4;
pub const UPL_COMMIT_INACTIVATE: u32 = 0x8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UplPageInfo {
    pub pfn: u64,
    pub dirty: bool,
    pub free: bool,
    pub precious: bool,
    pub device: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UplState {
    Active,
    Committed,
    Aborted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UplPageList {
    pub flags: u64,
    pub state: UplState,
    pub pages: Vec<UplPageInfo>,
}

impl UplPageList {
    pub fn new(flags: u64, pages: Vec<UplPageInfo>) -> Self {
        Self { flags, state: UplState::Active, pages }
    }

    pub fn commit(&mut self, commit_flags: u32) -> bool {
        if self.state != UplState::Active {
            return false;
        }
        for p in &mut self.pages {
            if (commit_flags & UPL_COMMIT_CLEAR_DIRTY) != 0 {
                p.dirty = false;
            }
            if (commit_flags & UPL_COMMIT_SET_DIRTY) != 0 {
                p.dirty = true;
            }
            if (commit_flags & UPL_COMMIT_FREE_ON_EMPTY) != 0 && !p.dirty && !p.device {
                p.free = true;
            }
        }
        self.state = UplState::Committed;
        true
    }

    pub fn abort(&mut self) -> bool {
        if self.state != UplState::Active {
            return false;
        }
        for p in &mut self.pages {
            if p.precious && !p.device {
                p.dirty = true;
            }
        }
        self.state = UplState::Aborted;
        true
    }
}

#![forbid(unsafe_code)]

//! Mach Semaphores (`xnu/osfmk/kern/sync_sema.c`), Named Memory Entries
//! (`mach_make_memory_entry_64`, `MIG 4817`), and `mk_timer` Kernel Timer Ports
//! (`xnu/osfmk/kern/mk_timer.c`).

use crate::{kmsg, IpcPort, IpcSpace, KernReturn, MachMessage, PortName};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

pub const DESTROYED_SEM_SHARDS: usize = 16;
const DESTROYED_SEM_PER_SHARD: usize = 4;
pub const MK_TIMER_SHADOW_SHARDS: usize = 16;

#[repr(align(64))]
struct DestroyedSemShard(IrqRwLock<([u64; DESTROYED_SEM_PER_SHARD], usize)>);

impl DestroyedSemShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(([0; DESTROYED_SEM_PER_SHARD], 0)))
    }
}

#[repr(align(64))]
struct MkTimerShadowShard(IrqRwLock<BTreeMap<u64, u64>>);

impl MkTimerShadowShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

static NEXT_SEM_KUID: AtomicU64 = AtomicU64::new(1);
static DESTROYED_SEM_COUNT: AtomicUsize = AtomicUsize::new(0);
static DESTROYED_SEM_RING: [DestroyedSemShard; DESTROYED_SEM_SHARDS] = [
    DestroyedSemShard::new(), DestroyedSemShard::new(),
    DestroyedSemShard::new(), DestroyedSemShard::new(),
    DestroyedSemShard::new(), DestroyedSemShard::new(),
    DestroyedSemShard::new(), DestroyedSemShard::new(),
    DestroyedSemShard::new(), DestroyedSemShard::new(),
    DestroyedSemShard::new(), DestroyedSemShard::new(),
    DestroyedSemShard::new(), DestroyedSemShard::new(),
    DestroyedSemShard::new(), DestroyedSemShard::new(),
];

static ARMED_MK_TIMER_COUNT: AtomicUsize = AtomicUsize::new(0);
static MK_TIMER_SHADOW: [MkTimerShadowShard; MK_TIMER_SHADOW_SHARDS] = [
    MkTimerShadowShard::new(), MkTimerShadowShard::new(),
    MkTimerShadowShard::new(), MkTimerShadowShard::new(),
    MkTimerShadowShard::new(), MkTimerShadowShard::new(),
    MkTimerShadowShard::new(), MkTimerShadowShard::new(),
    MkTimerShadowShard::new(), MkTimerShadowShard::new(),
    MkTimerShadowShard::new(), MkTimerShadowShard::new(),
    MkTimerShadowShard::new(), MkTimerShadowShard::new(),
    MkTimerShadowShard::new(), MkTimerShadowShard::new(),
];

#[inline]
fn destroyed_sem_shard_idx(sem_kuid: u64) -> usize {
    let h = sem_kuid.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    ((h ^ (h >> 32)) as usize) & (DESTROYED_SEM_SHARDS - 1)
}

#[inline]
fn mk_timer_shadow_shard_idx(port_kuid: u64) -> usize {
    let h = port_kuid.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    ((h ^ (h >> 32)) as usize) & (MK_TIMER_SHADOW_SHARDS - 1)
}

#[inline]
fn record_mk_timer_shadow(port_kuid: u64, deadline_ns: u64) {
    let idx = mk_timer_shadow_shard_idx(port_kuid);
    let mut g = MK_TIMER_SHADOW[idx].0.write();
    if deadline_ns == 0 {
        if g.remove(&port_kuid).is_some() {
            ARMED_MK_TIMER_COUNT.fetch_sub(1, Ordering::AcqRel);
        }
    } else if g.insert(port_kuid, deadline_ns).is_none() {
        ARMED_MK_TIMER_COUNT.fetch_add(1, Ordering::Release);
    }
}

#[inline]
fn clear_mk_timer_shadow(port_kuid: u64) {
    if ARMED_MK_TIMER_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    let idx = mk_timer_shadow_shard_idx(port_kuid);
    if MK_TIMER_SHADOW[idx].0.read().contains_key(&port_kuid) {
        if MK_TIMER_SHADOW[idx].0.write().remove(&port_kuid).is_some() {
            ARMED_MK_TIMER_COUNT.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

#[inline]
pub fn is_semaphore_destroyed(sem_kuid: u64) -> bool {
    if sem_kuid == 0 || DESTROYED_SEM_COUNT.load(Ordering::Acquire) == 0 {
        return false;
    }
    let idx = destroyed_sem_shard_idx(sem_kuid);
    DESTROYED_SEM_RING[idx].0.read().0.contains(&sem_kuid)
}

#[inline]
pub fn destroyed_sem_count() -> usize {
    DESTROYED_SEM_COUNT.load(Ordering::Acquire)
}

pub fn destroyed_sem_shard_addrs() -> [usize; DESTROYED_SEM_SHARDS] {
    core::array::from_fn(|i| &DESTROYED_SEM_RING[i] as *const DestroyedSemShard as usize)
}

#[inline]
pub fn armed_mk_timer_count() -> usize {
    ARMED_MK_TIMER_COUNT.load(Ordering::Acquire)
}

#[inline]
pub fn has_any_armed_mk_timer() -> bool {
    ARMED_MK_TIMER_COUNT.load(Ordering::Acquire) > 0
}

#[inline]
pub fn mk_timer_shadow_state(port_kuid: u64) -> (bool, u64) {
    if port_kuid == 0 || ARMED_MK_TIMER_COUNT.load(Ordering::Acquire) == 0 {
        return (false, 0);
    }
    let idx = mk_timer_shadow_shard_idx(port_kuid);
    match MK_TIMER_SHADOW[idx].0.read().get(&port_kuid).copied() {
        Some(dl) if dl > 0 => (true, dl),
        _ => (false, 0),
    }
}

pub fn mk_timer_shadow_shard_addrs() -> [usize; MK_TIMER_SHADOW_SHARDS] {
    core::array::from_fn(|i| &MK_TIMER_SHADOW[i] as *const MkTimerShadowShard as usize)
}

/// Cross-thread / cross-task Mach `semaphore_t` (`xnu/osfmk/kern/sync_sema.c`), backing
/// `libdispatch` `dispatch_semaphore_t` / `dispatch_group_t` (`MIG 3418/3419` + traps `#33..#38`).
pub struct MachSemaphore {
    kuid: u64,
    count: AtomicI32,
    active: AtomicBool,
    waiters: AtomicUsize,
}

impl MachSemaphore {
    pub fn new(initial_value: i32) -> Arc<Self> {
        Arc::new(Self {
            kuid: NEXT_SEM_KUID.fetch_add(1, Ordering::Relaxed),
            count: AtomicI32::new(initial_value.max(0)),
            active: AtomicBool::new(true),
            waiters: AtomicUsize::new(0),
        })
    }

    #[inline]
    pub fn kuid(&self) -> u64 {
        self.kuid
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    #[inline]
    pub fn current_count(&self) -> i32 {
        self.count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn waiter_count(&self) -> usize {
        self.waiters.load(Ordering::Acquire)
    }

    #[inline]
    pub fn has_waiters(&self) -> bool {
        self.waiters.load(Ordering::Acquire) > 0
    }

    #[inline]
    pub fn enter_wait(&self) {
        self.waiters.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    pub fn leave_wait(&self) {
        let mut cur = self.waiters.load(Ordering::Acquire);
        while cur > 0 {
            match self.waiters.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(next) => cur = next,
            }
        }
    }

    pub fn destroy(&self) {
        self.active.store(false, Ordering::Release);
        let idx = destroyed_sem_shard_idx(self.kuid);
        let mut g = DESTROYED_SEM_RING[idx].0.write();
        let slot_idx = g.1;
        let prev = g.0[slot_idx];
        g.0[slot_idx] = self.kuid;
        g.1 = (slot_idx + 1) % DESTROYED_SEM_PER_SHARD;
        if prev == 0 && self.kuid != 0 {
            DESTROYED_SEM_COUNT.fetch_add(1, Ordering::Release);
        }
    }

    pub fn increment(&self) -> Result<(), KernReturn> {
        if !self.is_active() {
            return Err(KernReturn::Terminated);
        }
        self.count.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    /// Zero-waiter fast-path: increments count and returns `true` only if a waiter is present.
    #[inline]
    pub fn increment_and_has_waiters(&self) -> Result<bool, KernReturn> {
        self.increment()?;
        Ok(self.has_waiters())
    }

    pub fn try_acquire(&self) -> Result<bool, KernReturn> {
        if !self.is_active() {
            return Err(KernReturn::Terminated);
        }
        let mut cur = self.count.load(Ordering::Acquire);
        while cur > 0 {
            match self.count.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(true),
                Err(next) => cur = next,
            }
            if !self.is_active() {
                return Err(KernReturn::Terminated);
            }
        }
        Ok(false)
    }
}

/// Backing store for a Mach Named Memory Entry (`mach_make_memory_entry_64`, `MIG 4817`).
pub enum NamedEntryBacking {
    CopyBytes(Arc<Vec<u8>>),
    SharedPages {
        phys_addrs: Arc<Vec<u64>>,
        keep_alive_frames: Option<Arc<Vec<Arc<crate::vm::SharedCowFrame>>>>,
        sim_rw_pages: Option<Arc<Vec<Arc<rxnu_hal::sync::IrqSpinLock<[u8; 4096]>>>>>,
    },
}

/// Kernel object representing a `mem_entry_name_port_t` created by `mach_make_memory_entry_64`.
pub struct MachNamedMemoryEntry {
    pub byte_len: usize,
    pub protection: i32,
    pub data_offset: u16,
    pub backing: NamedEntryBacking,
}

impl MachNamedMemoryEntry {
    #[inline]
    pub fn is_shared(&self) -> bool {
        matches!(self.backing, NamedEntryBacking::SharedPages { .. })
    }

    #[inline]
    pub fn is_copy(&self) -> bool {
        matches!(self.backing, NamedEntryBacking::CopyBytes(_))
    }

    pub fn read_copy_slice(&self, offset: usize, req_len: usize) -> Vec<u8> {
        if self.byte_len == 0 || offset >= self.byte_len || req_len == 0 {
            return Vec::new();
        }
        let take = req_len.min(self.byte_len - offset);
        match &self.backing {
            NamedEntryBacking::CopyBytes(bytes) => {
                if offset >= bytes.len() {
                    return alloc::vec![0u8; take];
                }
                let avail = take.min(bytes.len() - offset);
                let mut out = Vec::with_capacity(take);
                out.extend_from_slice(&bytes[offset..offset + avail]);
                if out.len() < take {
                    out.resize(take, 0);
                }
                out
            }
            NamedEntryBacking::SharedPages {
                phys_addrs,
                sim_rw_pages,
                ..
            } => {
                if phys_addrs.is_empty() && sim_rw_pages.is_none() {
                    return alloc::vec![0u8; take];
                }
                let mut out = alloc::vec![0u8; take];
                let mut done = 0usize;
                while done < take {
                    let cur = offset + done;
                    let pidx = cur / 4096;
                    let poff = cur & 0xFFF;
                    let chunk = (4096 - poff).min(take - done);
                    let dst_chunk = &mut out[done..done + chunk];
                    if let Some(sim_vec) = sim_rw_pages {
                        if let Some(sp) = sim_vec.get(pidx) {
                            let g = sp.lock();
                            dst_chunk.copy_from_slice(&g[poff..poff + chunk]);
                        }
                    } else if let Some(&pa) = phys_addrs.get(pidx) {
                        if rxnu_hal::mm::copy_from_phys(pa + (poff as u64), dst_chunk).is_err() {
                            let _ = rxnu_hal::mm::KERNEL_PMAP.copy_from_mapped_vaddr(
                                rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + pa + (poff as u64),
                                dst_chunk,
                            );
                        }
                    }
                    done += chunk;
                }
                out
            }
        }
    }
}

impl IpcPort {
    /// Materializes a 48-byte `mk_timer_expire_msg_t` (`24B mach_msg_header_t + 24B unused[3]`,
    /// `msgh_id = 0`) when an armed XNU `mk_timer` reaches `mk_timer_deadline_ns`
    /// (`xnu/osfmk/kern/mk_timer.c`, `xnu/osfmk/mach/mk_timer.h`).
    #[inline]
    pub fn pump_mk_timer_if_due(&self) {
        if !self.is_mk_timer.load(Ordering::Relaxed) {
            return;
        }
        let dl = self.mk_timer_deadline_ns.load(Ordering::Acquire);
        if dl == 0 || rxnu_hal::time::monotonic_ns() < dl {
            return;
        }
        if self
            .mk_timer_deadline_ns
            .compare_exchange(dl, 0, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            clear_mk_timer_shadow(self.kuid);
            if self.is_active() {
                let pushed = {
                    let mut q = self.mqueue.lock();
                    if q.is_empty() {
                        q.push_back(kmsg::QueuedKmsg {
                            msg: MachMessage {
                                msgh_bits: 17u32 << 8, // MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND)
                                msgh_id: 0,
                                remote_port: PortName::NULL,
                                local_port: PortName::NULL,
                                payload: vec![0u8; 24],
                            },
                            ext: None,
                        });
                        self.msg_count.store(q.len(), Ordering::Release);
                        true
                    } else {
                        false
                    }
                };
                if pushed {
                    crate::bump_pid_ipc_gen(self.receiver_pid.load(Ordering::Acquire));
                }
            }
        }
    }

    fn enqueue_mk_timer_expire_msg(&self) {
        if self.is_active() {
            let pushed = {
                let mut q = self.mqueue.lock();
                if q.is_empty() {
                    q.push_back(kmsg::QueuedKmsg {
                        msg: MachMessage {
                            msgh_bits: 17u32 << 8, // MACH_MSGH_BITS(0, MACH_MSG_TYPE_PORT_SEND)
                            msgh_id: 0,
                            remote_port: PortName::NULL,
                            local_port: PortName::NULL,
                            payload: vec![0u8; 24],
                        },
                        ext: None,
                    });
                    self.msg_count.store(q.len(), Ordering::Release);
                    true
                } else {
                    false
                }
            };
            if pushed {
                crate::bump_pid_ipc_gen(self.receiver_pid.load(Ordering::Acquire));
            }
        }
    }

    pub fn arm_mk_timer(&self, expire_time_ns: u64) -> Result<(), KernReturn> {
        if !self.is_mk_timer.load(Ordering::Acquire) || !self.is_active() {
            return Err(KernReturn::InvalidArgument);
        }
        if expire_time_ns <= rxnu_hal::time::monotonic_ns() {
            self.mk_timer_deadline_ns.store(0, Ordering::Release);
            clear_mk_timer_shadow(self.kuid);
            self.enqueue_mk_timer_expire_msg();
        } else {
            self.mk_timer_deadline_ns
                .store(expire_time_ns, Ordering::Release);
            record_mk_timer_shadow(self.kuid, expire_time_ns);
            self.pump_mk_timer_if_due();
        }
        Ok(())
    }

    pub fn cancel_mk_timer(&self) -> Result<u64, KernReturn> {
        if !self.is_mk_timer.load(Ordering::Acquire) {
            return Err(KernReturn::InvalidArgument);
        }
        let prev = self.mk_timer_deadline_ns.swap(0, Ordering::AcqRel);
        if prev != 0 {
            clear_mk_timer_shadow(self.kuid);
        }
        Ok(prev)
    }
}

impl IpcSpace {
    pub fn allocate_mk_timer_port(&mut self) -> PortName {
        let name = self.allocate_receive_port();
        if let Ok(port) = self.lookup_receive_only(name) {
            port.is_mk_timer.store(true, Ordering::Release);
            self.mk_timer_ports.push(name);
        }
        name
    }

    pub fn destroy_mk_timer_port(&mut self, name: PortName) -> Result<(), KernReturn> {
        let port = self.lookup_receive_only(name)?;
        if !port.is_mk_timer.load(Ordering::Acquire) {
            return Err(KernReturn::InvalidArgument);
        }
        port.mk_timer_deadline_ns.store(0, Ordering::Release);
        clear_mk_timer_shadow(port.kuid);
        self.mk_timer_ports.retain(|&p| p != name);
        self.destruct_port(name, 0)
    }

    #[inline]
    pub fn has_mk_timers(&self) -> bool {
        !self.mk_timer_ports.is_empty()
    }

    pub fn next_mk_timer_deadline_ns(&self) -> Option<u64> {
        if self.mk_timer_ports.is_empty() || ARMED_MK_TIMER_COUNT.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut earliest: Option<u64> = None;
        for &name in &self.mk_timer_ports {
            if let Some(idx) = name.slot_index() {
                if let Some(slot) = self.slots.get(idx) {
                    if slot.generation == name.generation() {
                        if let Some(ref entry) = slot.entry {
                            let dl = entry.port.mk_timer_deadline_ns.load(Ordering::Acquire);
                            if dl > 0 && entry.port.is_active() {
                                earliest = Some(earliest.map_or(dl, |cur| cur.min(dl)));
                            }
                        }
                    }
                }
            }
        }
        earliest
    }
}

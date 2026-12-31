#![forbid(unsafe_code)]

//! Mach Semaphores (`xnu/osfmk/kern/sync_sema.c`), Named Memory Entries
//! (`mach_make_memory_entry_64`, `MIG 4817`), and `mk_timer` Kernel Timer Ports
//! (`xnu/osfmk/kern/mk_timer.c`).

use crate::{kmsg, IpcPort, IpcSpace, KernReturn, MachMessage, PortName};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

static NEXT_SEM_KUID: AtomicU64 = AtomicU64::new(1);
static DESTROYED_SEM_RING: rxnu_hal::sync::IrqSpinLock<([u64; 64], usize)> =
    rxnu_hal::sync::IrqSpinLock::new(([0; 64], 0));

pub fn is_semaphore_destroyed(sem_kuid: u64) -> bool {
    sem_kuid != 0 && DESTROYED_SEM_RING.lock().0.contains(&sem_kuid)
}

/// Cross-thread / cross-task Mach `semaphore_t` (`xnu/osfmk/kern/sync_sema.c`), backing
/// `libdispatch` `dispatch_semaphore_t` / `dispatch_group_t` (`MIG 3418/3419` + traps `#33..#38`).
pub struct MachSemaphore {
    kuid: u64,
    count: AtomicI32,
    active: AtomicBool,
}

impl MachSemaphore {
    pub fn new(initial_value: i32) -> Arc<Self> {
        Arc::new(Self {
            kuid: NEXT_SEM_KUID.fetch_add(1, Ordering::Relaxed),
            count: AtomicI32::new(initial_value.max(0)),
            active: AtomicBool::new(true),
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

    pub fn destroy(&self) {
        self.active.store(false, Ordering::Release);
        let mut g = DESTROYED_SEM_RING.lock();
        let idx = g.1;
        g.0[idx] = self.kuid;
        g.1 = (idx + 1) % 64;
    }

    pub fn increment(&self) -> Result<(), KernReturn> {
        if !self.is_active() {
            return Err(KernReturn::Terminated);
        }
        self.count.fetch_add(1, Ordering::AcqRel);
        Ok(())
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
    pub fn read_copy_slice(&self, offset: usize, req_len: usize) -> Vec<u8> {
        if offset >= self.byte_len || req_len == 0 {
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
            && self.is_active()
        {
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
            self.enqueue_mk_timer_expire_msg();
        } else {
            self.mk_timer_deadline_ns
                .store(expire_time_ns, Ordering::Release);
            self.pump_mk_timer_if_due();
        }
        Ok(())
    }

    pub fn cancel_mk_timer(&self) -> Result<u64, KernReturn> {
        if !self.is_mk_timer.load(Ordering::Acquire) {
            return Err(KernReturn::InvalidArgument);
        }
        Ok(self.mk_timer_deadline_ns.swap(0, Ordering::AcqRel))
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
        self.mk_timer_ports.retain(|&p| p != name);
        self.destruct_port(name, 0)
    }

    #[inline]
    pub fn has_mk_timers(&self) -> bool {
        !self.mk_timer_ports.is_empty()
    }

    pub fn next_mk_timer_deadline_ns(&self) -> Option<u64> {
        if self.mk_timer_ports.is_empty() {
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

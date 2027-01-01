#![forbid(unsafe_code)]

//! Stage M131 (`v25.1.0`, Phase XXVII) — Darwin Mach 64-bit Exception State Delivery
//! (`MIG 3413..3416 task_set/get/swap_exception_ports`, `mach_exc 2405..2409`,
//! `x86_THREAD_STATE64` `168B`) & `EXC_CORPSE_NOTIFY` KCData (`0x59A2_5803`) Forensic Snapshot
//! Engine + `/dev/corpse` Character Device `ioctl` Bridge +
//! `sysctl kern.mach_corpse_kcdata_summary` (`[1, 212]`).

#[path = "mach_corpse_kcdata_p63.rs"]
mod mach_corpse_kcdata_p63;

pub use crate::mach_corpse_kcdata_consts::*;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;

use crate::errno::{BsdResult, Errno};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ExcActionSlot {
    port_name: u32,
    behavior: u32,
    flavor: i32,
}

#[derive(Clone, Debug)]
struct TaskExcTable {
    slots: [Option<ExcActionSlot>; EXC_TYPES_COUNT],
}

impl TaskExcTable {
    const fn empty() -> Self {
        Self {
            slots: [None; EXC_TYPES_COUNT],
        }
    }
}

struct CorpseSnapshotEntry {
    kcdata_blob: Vec<u8>,
}

struct CorpseRegistry {
    exc_ports_by_pid: BTreeMap<u32, TaskExcTable>,
    corpses: BTreeMap<u32, CorpseSnapshotEntry>,
    next_corpse_id: u32,
}

impl CorpseRegistry {
    const fn new() -> Self {
        Self {
            exc_ports_by_pid: BTreeMap::new(),
            corpses: BTreeMap::new(),
            next_corpse_id: 1,
        }
    }

    fn alloc_corpse_id(&mut self) -> BsdResult<u32> {
        let start = self.next_corpse_id.max(1);
        let mut candidate = start;
        loop {
            if !self.corpses.contains_key(&candidate) {
                self.next_corpse_id = if candidate == u32::MAX {
                    1
                } else {
                    candidate + 1
                };
                return Ok(candidate);
            }
            candidate = if candidate == u32::MAX {
                1
            } else {
                candidate + 1
            };
            if candidate == start {
                return Err(Errno::Enomem);
            }
        }
    }
}

#[inline]
fn push_kcdata_item(out: &mut Vec<u8>, type_tag: u32, flags: u64, payload: &[u8]) {
    let hdr = encode_kcdata_item_header(type_tag, payload.len() as u32, flags);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
}

fn build_corpse_kcdata_blob(
    pid: u32,
    proc_name: &str,
    crash_sig: u32,
    rip: u64,
    rsp: u64,
) -> Vec<u8> {
    let mut blob = Vec::with_capacity(288);

    push_kcdata_item(&mut blob, KCDATA_BUFFER_BEGIN_CORPSE, 0, &[]);
    push_kcdata_item(&mut blob, KCDATA_TYPE_PID, 0, &pid.to_le_bytes());

    let mut padded_name = [0u8; KCDATA_PROCNAME_LEN];
    let name_bytes = proc_name.as_bytes();
    let copy_len = name_bytes.len().min(KCDATA_PROCNAME_LEN - 1);
    padded_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
    push_kcdata_item(&mut blob, KCDATA_TYPE_PROCNAME, 0, &padded_name);

    let state64 = X86ThreadState64Wire::from_crash_rip_rsp(rip, rsp);
    push_kcdata_item(
        &mut blob,
        KCDATA_TYPE_THREAD_STATE64,
        X86_THREAD_STATE64_FLAVOR as u64,
        &state64.encode(),
    );

    push_kcdata_item(&mut blob, KCDATA_TYPE_CRASH_SIG, 0, &crash_sig.to_le_bytes());
    push_kcdata_item(&mut blob, KCDATA_TYPE_BUFFER_END, 0, &[]);

    blob
}

/// Kernel-wide Darwin Mach 64-bit Exception State Delivery (`MIG 3413..3435`, `mach_exc 2405..2409`,
/// `x86_THREAD_STATE64` `168B`) & `EXC_CORPSE_NOTIFY` KCData (`0x59A2_5803`) Forensic Snapshot
/// Engine backed by an `IrqRwLock` registry and atomic `sysctl [1, 212]` telemetry counters.
struct CorpseRegistryLock {
    lock: IrqRwLock<CorpseRegistry>,
    active_pid_items: AtomicUsize,
}

impl CorpseRegistryLock {
    const fn new(inner: CorpseRegistry) -> Self {
        Self {
            lock: IrqRwLock::new(inner),
            active_pid_items: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, CorpseRegistry> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> CorpseRegistryWriteGuard<'_> {
        CorpseRegistryWriteGuard {
            guard: Some(self.lock.write()),
            active_pid_items: &self.active_pid_items,
        }
    }
}

struct CorpseRegistryWriteGuard<'a> {
    guard: Option<rxnu_hal::sync::IrqRwWriteGuard<'a, CorpseRegistry>>,
    active_pid_items: &'a AtomicUsize,
}

impl core::ops::Deref for CorpseRegistryWriteGuard<'_> {
    type Target = CorpseRegistry;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard active")
    }
}

impl core::ops::DerefMut for CorpseRegistryWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard active")
    }
}

impl Drop for CorpseRegistryWriteGuard<'_> {
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let inner: &CorpseRegistry = &guard;
            self.active_pid_items
                .store(inner.exc_ports_by_pid.len(), Ordering::Release);
            drop(guard);
        }
    }
}

pub struct MachCorpseKcdataSubsystem {
    registry: CorpseRegistryLock,
    exc_port_sets: AtomicU64,
    exc_deliveries: AtomicU64,
    corpses_generated: AtomicU64,
    corpses_reaped: AtomicU64,
    kcdata_bytes_emitted: AtomicU64,
}

impl Default for MachCorpseKcdataSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl MachCorpseKcdataSubsystem {
    /// Const-constructible `MachCorpseKcdataSubsystem` with zero boot-time heap allocation.
    pub const fn new() -> Self {
        Self {
            registry: CorpseRegistryLock::new(CorpseRegistry::new()),
            exc_port_sets: AtomicU64::new(0),
            exc_deliveries: AtomicU64::new(0),
            corpses_generated: AtomicU64::new(0),
            corpses_reaped: AtomicU64::new(0),
            kcdata_bytes_emitted: AtomicU64::new(0),
        }
    }

    /// Returns `true` when `msgh_id` matches a `task.defs` exception-port or corpse MIG routine.
    #[inline]
    pub const fn is_task_corpse_or_exc_mig(msgh_id: u32) -> bool {
        (msgh_id >= MIG_TASK_SET_EXCEPTION_PORTS && msgh_id <= MIG_TASK_EXCEPTION_BLOCK_END)
            || (msgh_id >= MIG_TASK_GENERATE_CORPSE && msgh_id <= MIG_TASK_MAP_CORPSE_INFO_64)
    }

    /// Returns `true` when `msgh_id` falls within `mach_exc.defs` (`2405..=2409`).
    #[inline]
    pub const fn is_mach_exc_upcall_mig(msgh_id: u32) -> bool {
        msgh_id >= MIG_MACH_EXCEPTION_RAISE
            && msgh_id <= MIG_MACH_EXCEPTION_RAISE_STATE_IDENTITY_PROTECTED
    }

    /// Registers a per-PID Mach exception handler (`MIG 3413 task_set_exception_ports`).
    pub fn set_exception_ports_raw(
        &self,
        pid: u32,
        exc_mask: u32,
        port_name: u32,
        behavior: u32,
        flavor: i32,
    ) -> Result<(), KernReturn> {
        if exc_mask == 0 || (exc_mask & !EXC_MASK_VALID_ALL) != 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let base_behavior = behavior & !MACH_EXCEPTION_CODES;
        if !(EXCEPTION_DEFAULT..=EXCEPTION_STATE_IDENTITY).contains(&base_behavior) {
            return Err(KernReturn::InvalidArgument);
        }
        if flavor != 0 && flavor != X86_THREAD_STATE64_FLAVOR {
            return Err(KernReturn::InvalidArgument);
        }

        let action = ExcActionSlot {
            port_name,
            behavior,
            flavor,
        };
        {
            let mut reg = self.registry.write();
            let entry = reg
                .exc_ports_by_pid
                .entry(pid)
                .or_insert_with(TaskExcTable::empty);
            let mut exc_type = EXC_BAD_ACCESS;
            while exc_type <= EXC_CORPSE_NOTIFY {
                if (exc_mask & (1u32 << exc_type)) != 0 {
                    entry.slots[exc_type as usize] = Some(action);
                }
                exc_type += 1;
            }
        }

        self.exc_port_sets.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Resolves `(port_name, behavior, flavor)` registered on `pid` for `exc_type` (`1..=13`).
    pub fn lookup_exception_port_for_type(
        &self,
        pid: u32,
        exc_type: u32,
    ) -> Option<(u32, u32, i32)> {
        if !(EXC_BAD_ACCESS..=EXC_CORPSE_NOTIFY).contains(&exc_type) {
            return None;
        }
        let matched = {
            let reg = self.registry.read();
            reg.exc_ports_by_pid
                .get(&pid)
                .and_then(|tbl| tbl.slots[exc_type as usize])
                .map(|slot| (slot.port_name, slot.behavior, slot.flavor))
        };
        if matched.is_some() {
            self.exc_deliveries.fetch_add(1, Ordering::Relaxed);
        }
        matched
    }

    /// Generates an `EXC_CORPSE_NOTIFY` forensic KCData (`0x59A2_5803`) snapshot for `pid`.
    pub fn generate_corpse_kcdata_raw(
        &self,
        pid: u32,
        proc_name: &str,
        crash_sig: u32,
        rip: u64,
        rsp: u64,
    ) -> BsdResult<(u32, Vec<u8>)> {
        if pid <= LAUNCHD_PID {
            return Err(Errno::Eperm);
        }

        let blob = build_corpse_kcdata_blob(pid, proc_name, crash_sig, rip, rsp);
        let emitted_bytes = blob.len() as u64;

        let corpse_id = {
            let mut reg = self.registry.write();
            if reg.corpses.len() >= MAX_ACTIVE_CORPSES {
                return Err(Errno::Enomem);
            }
            let cid = reg.alloc_corpse_id()?;
            reg.corpses.insert(
                cid,
                CorpseSnapshotEntry {
                    kcdata_blob: blob.clone(),
                },
            );
            cid
        };

        self.corpses_generated.fetch_add(1, Ordering::Relaxed);
        self.kcdata_bytes_emitted
            .fetch_add(emitted_bytes, Ordering::Relaxed);
        Ok((corpse_id, blob))
    }

    /// Reads back the raw KCData forensic snapshot for `corpse_id` (`Errno::Enoent` if missing).
    pub fn read_corpse_kcdata_raw(&self, corpse_id: u32) -> BsdResult<Vec<u8>> {
        self.registry
            .read()
            .corpses
            .get(&corpse_id)
            .map(|entry| entry.kcdata_blob.clone())
            .ok_or(Errno::Enoent)
    }

    /// Reaps `corpse_id`, releasing its kernel KCData slot (`Errno::Enoent` if missing).
    pub fn reap_corpse_raw(&self, corpse_id: u32) -> BsdResult<()> {
        let existed = self.registry.write().corpses.remove(&corpse_id).is_some();
        if !existed {
            return Err(Errno::Enoent);
        }
        self.corpses_reaped.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

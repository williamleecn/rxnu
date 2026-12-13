#![forbid(unsafe_code)]

//! Stage M131 (`v25.1.0`, Phase XXVII) — Darwin Mach 64-bit Exception State Delivery
//! (`MIG 3413..3416 task_set/get/swap_exception_ports`, `mach_exc 2405..2409`,
//! `x86_THREAD_STATE64` `168B`) & `EXC_CORPSE_NOTIFY` KCData (`0x59A2_5803`) Forensic Snapshot
//! Engine + `/dev/corpse` Character Device `ioctl` Bridge +
//! `sysctl kern.mach_corpse_kcdata_summary` (`[1, 212]`).

pub use crate::mach_corpse_kcdata_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;

use crate::errno::{BsdResult, Errno};
use crate::proc::{BsdProcess, DEFAULT_PIE_SLIDE};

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
    // 16 (BEGIN) + 20 (PID) + 32 (PROCNAME) + 184 (X86_THREAD_STATE64) + 20 (CRASH_SIG) + 16 (END) = 288B
    let mut blob = Vec::with_capacity(288);

    // 1. 16-byte `KCDATA_BUFFER_BEGIN_CORPSE` (`0x59A2_5803`) root header.
    push_kcdata_item(&mut blob, KCDATA_BUFFER_BEGIN_CORPSE, 0, &[]);

    // 2. `KCDATA_TYPE_PID` (`0x0000_07D1`, 4B little-endian `pid`).
    push_kcdata_item(&mut blob, KCDATA_TYPE_PID, 0, &pid.to_le_bytes());

    // 3. `KCDATA_TYPE_PROCNAME` (`0x0000_07D4`, 16B NUL-padded `proc_name`).
    let mut padded_name = [0u8; KCDATA_PROCNAME_LEN];
    let name_bytes = proc_name.as_bytes();
    let copy_len = name_bytes.len().min(KCDATA_PROCNAME_LEN - 1);
    padded_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
    push_kcdata_item(&mut blob, KCDATA_TYPE_PROCNAME, 0, &padded_name);

    // 4. 168-byte `X86ThreadState64Wire` (`rip`, `rsp` in `gprs[7]`, `cs = 0x2B`, `rflags = 0x202`).
    let state64 = X86ThreadState64Wire::from_crash_rip_rsp(rip, rsp);
    push_kcdata_item(
        &mut blob,
        KCDATA_TYPE_THREAD_STATE64,
        X86_THREAD_STATE64_FLAVOR as u64,
        &state64.encode(),
    );

    // 5. `KCDATA_TYPE_CRASH_SIG` (`0x0000_07E4`, 4B little-endian `crash_sig`).
    push_kcdata_item(&mut blob, KCDATA_TYPE_CRASH_SIG, 0, &crash_sig.to_le_bytes());

    // 6. 16-byte `KCDATA_TYPE_BUFFER_END` (`0xF191_58ED`) trailer.
    push_kcdata_item(&mut blob, KCDATA_TYPE_BUFFER_END, 0, &[]);

    blob
}

fn resolve_proc_name_for_corpse(proc: &BsdProcess, target_pid: u32) -> String {
    if target_pid == proc.pid {
        let own = proc.comm.lock().clone();
        if !own.is_empty() {
            return own;
        }
    } else {
        let remote_comm = proc
            .vfs
            .proc_signals
            .lock()
            .get(&target_pid)
            .map(|meta| Arc::clone(&meta.comm));
        if let Some(comm_arc) = remote_comm {
            let name = comm_arc.lock().clone();
            if !name.is_empty() {
                return name;
            }
        }
    }
    let fallback = proc.comm.lock().clone();
    if fallback.is_empty() {
        String::from("corpse_task")
    } else {
        fallback
    }
}

/// Kernel-wide Darwin Mach 64-bit Exception State Delivery (`MIG 3413..3435`, `mach_exc 2405..2409`,
/// `x86_THREAD_STATE64` `168B`) & `EXC_CORPSE_NOTIFY` KCData (`0x59A2_5803`) Forensic Snapshot
/// Engine backed by an `IrqRwLock` registry and atomic `sysctl [1, 212]` telemetry counters.
pub struct MachCorpseKcdataSubsystem {
    registry: IrqRwLock<CorpseRegistry>,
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
            registry: IrqRwLock::new(CorpseRegistry::new()),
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

    /// Registers a per-PID Mach exception handler (`MIG 3413 task_set_exception_ports`),
    /// validating `exc_mask != 0 && (exc_mask & !EXC_MASK_VALID_ALL) == 0`,
    /// `(behavior & !MACH_EXCEPTION_CODES)` in `1..=3`, and
    /// `(flavor == 0 || flavor == X86_THREAD_STATE64_FLAVOR)`.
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

    /// Resolves `(port_name, behavior, flavor)` registered on `pid` for `exc_type` (`1..=13`),
    /// incrementing `exc_deliveries` when matched.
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

    /// Generates an `EXC_CORPSE_NOTIFY` forensic KCData (`0x59A2_5803`) snapshot for `pid`
    /// (`MIG 3432 task_generate_corpse` / `MIG 3435 task_map_corpse_info_64`), rejecting
    /// `PID 1` (`/sbin/launchd`, `Errno::Eperm`) and enforcing `MAX_ACTIVE_CORPSES` (`8`,
    /// `Errno::Enomem`).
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

    /// Reaps `corpse_id`, releasing its kernel KCData slot (`Errno::Enoent` if missing) and
    /// incrementing `corpses_reaped`.
    pub fn reap_corpse_raw(&self, corpse_id: u32) -> BsdResult<()> {
        let existed = self.registry.write().corpses.remove(&corpse_id).is_some();
        if !existed {
            return Err(Errno::Enoent);
        }
        self.corpses_reaped.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Character device `ioctl` entry point for `/dev/corpse`:
    /// - `CORPSE_IOC_SET_EXC_PORT` (`0x8010_4301`, `16B` `CorpseExcPortWire`)
    /// - `CORPSE_IOC_GEN_CORPSE` (`0xC010_4302`, `16B` `CorpseGenWire`)
    /// - `CORPSE_IOC_READ_KCDATA` (`0xC010_4303`, `16B` `CorpseReadWire`)
    /// - `CORPSE_IOC_REAP` (`0x8004_4304`, `4B` `corpse_id: u32`)
    pub fn ioctl_dev_corpse(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            CORPSE_IOC_SET_EXC_PORT => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, CORPSE_EXC_PORT_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let wire = CorpseExcPortWire::decode(&raw).ok_or(Errno::Einval)?;
                self.set_exception_ports_raw(
                    proc.pid,
                    wire.exc_mask,
                    wire.port_name,
                    wire.behavior,
                    wire.flavor,
                )
                .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            CORPSE_IOC_GEN_CORPSE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, CORPSE_GEN_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut wire = CorpseGenWire::decode(&raw).ok_or(Errno::Einval)?;
                let target_pid = if wire.target_pid == 0 {
                    proc.pid
                } else {
                    wire.target_pid
                };
                let proc_name = resolve_proc_name_for_corpse(proc, target_pid);
                let rsp = proc.user_stack_top.load(Ordering::Relaxed);
                let rip = DEFAULT_PIE_SLIDE;
                let (corpse_id, blob) = self.generate_corpse_kcdata_raw(
                    target_pid,
                    &proc_name,
                    wire.crash_sig,
                    rip,
                    rsp,
                )?;
                if self
                    .lookup_exception_port_for_type(target_pid, EXC_CORPSE_NOTIFY)
                    .is_none()
                    && target_pid != proc.pid
                {
                    let _ = self.lookup_exception_port_for_type(proc.pid, EXC_CORPSE_NOTIFY);
                }
                wire.out_corpse_id = corpse_id;
                wire.out_kcdata_bytes = blob.len() as u32;
                let out = wire.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            CORPSE_IOC_READ_KCDATA => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, CORPSE_READ_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let wire = CorpseReadWire::decode(&raw).ok_or(Errno::Einval)?;
                if wire.user_buf_va == 0 {
                    return Err(Errno::Efault);
                }
                if wire.max_bytes == 0 {
                    return Err(Errno::Einval);
                }
                let blob = self.read_corpse_kcdata_raw(wire.corpse_id)?;
                let copy_len = blob.len().min(wire.max_bytes as usize);
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(wire.user_buf_va, &blob[..copy_len])
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            CORPSE_IOC_REAP => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, CORPSE_REAP_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let corpse_id = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                self.reap_corpse_raw(corpse_id)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Releases per-PID Mach exception handler registrations when `pid` exits while preserving
    /// any active post-mortem KCData corpse snapshots until explicitly reaped.
    pub fn on_process_exit(&self, pid: u32) {
        self.registry.write().exc_ports_by_pid.remove(&pid);
    }

    #[inline]
    pub fn active_corpses_count(&self) -> usize {
        self.registry.read().corpses.len()
    }

    #[inline]
    pub fn exc_port_sets_count(&self) -> u64 {
        self.exc_port_sets.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn exc_deliveries_count(&self) -> u64 {
        self.exc_deliveries.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn corpses_generated_count(&self) -> u64 {
        self.corpses_generated.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn corpses_reaped_count(&self) -> u64 {
        self.corpses_reaped.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn kcdata_bytes_total(&self) -> u64 {
        self.kcdata_bytes_emitted.load(Ordering::Relaxed)
    }

    /// Formats the `sysctl kern.mach_corpse_kcdata_summary` (`[1, 212]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_corpses={} exc_port_sets={} exc_deliveries={} corpses_gen={} corpses_reaped={} kcdata_bytes={}",
            self.active_corpses_count(),
            self.exc_port_sets_count(),
            self.exc_deliveries_count(),
            self.corpses_generated_count(),
            self.corpses_reaped_count(),
            self.kcdata_bytes_total(),
        )
    }

    /// Alias for `format_summary()` matching RXNU `Phase20Hub..Phase27Hub` conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}

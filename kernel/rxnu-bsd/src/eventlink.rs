#![forbid(unsafe_code)]

//! Stage M86 (`v16.1.0`) / Wave 8 — Darwin `#496 mach_eventlink_signal`, `#497 mach_eventlink_wait_until`,
//! `#498 mach_eventlink_signal_wait_until` (`xnu/osfmk/mach/mach_eventlink_types.h`) &
//! `/dev/eventlink` Paired Mach Eventlink Real-Time Thread Handoff IPC +
//! `sysctl kern.mach_eventlink_summary` (`[1, 167]`) Subsystem backed by 16 64B-aligned `IrqRwLock` shards.

#[path = "eventlink_p64.rs"]
mod eventlink_p64;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::{IpcPort, KernelObject, PortName};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::syscall::consts::{FIOCLEX, FIONBIO, FIONCLEX};

pub use crate::eventlink_consts::*;

#[inline]
const fn el_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
const fn el_shard_index(key: u64) -> usize {
    (el_splitmix64(key) as usize) & (EVENTLINK_SHARDS - 1)
}

#[inline]
const fn el_endpoint_key(pid: u32, port_raw: u32) -> u64 {
    ((pid as u64) << 32) | (port_raw as u64)
}

#[repr(align(64))]
pub(super) struct AlignedElShard<T>(pub(super) IrqRwLock<T>);

impl<K, V> AlignedElShard<BTreeMap<K, V>> {
    const fn new_map() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

macro_rules! el_shard_array {
    () => {
        [
            AlignedElShard::new_map(),
            AlignedElShard::new_map(),
            AlignedElShard::new_map(),
            AlignedElShard::new_map(),
            AlignedElShard::new_map(),
            AlignedElShard::new_map(),
            AlignedElShard::new_map(),
            AlignedElShard::new_map(),
            AlignedElShard::new_map(),
            AlignedElShard::new_map(),
            AlignedElShard::new_map(),
            AlignedElShard::new_map(),
            AlignedElShard::new_map(),
            AlignedElShard::new_map(),
            AlignedElShard::new_map(),
            AlignedElShard::new_map(),
        ]
    };
}

/// Returns the cache-line alignment (in bytes) of a single `MachEventlinkSubsystem` shard.
pub const fn eventlink_shard_align() -> usize {
    core::mem::align_of::<AlignedElShard<BTreeMap<u64, EventlinkPairRecord>>>()
}

/// Returns the number of `IrqRwLock` shards per map in `MachEventlinkSubsystem`.
pub const fn eventlink_shard_count() -> usize {
    EVENTLINK_SHARDS
}

/// Paired Mach Eventlink kernel record tracking directional signal counters between `side_a_port` and `side_b_port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventlinkPairRecord {
    pub pair_id: u64,
    pub pid: u32,
    pub option: u32,
    pub side_a_port: u32,
    pub side_b_port: u32,
    pub a_to_b_count: u64,
    pub b_to_a_count: u64,
    pub destroyed: bool,
}

/// Kernel-wide Darwin Paired Mach Eventlink (`#496`/`#497`/`#498` & `/dev/eventlink`) Real-Time
/// Thread Handoff IPC Subsystem backed by 16 64B-aligned `IrqRwLock` shards and lock-free atomic counters.
pub struct MachEventlinkSubsystem {
    next_pair_id: AtomicU64,
    by_endpoint: [AlignedElShard<BTreeMap<(u32, u32), u64>>; EVENTLINK_SHARDS],
    pairs: [AlignedElShard<BTreeMap<u64, EventlinkPairRecord>>; EVENTLINK_SHARDS],
    active_pair_count: AtomicU64,
    created_pairs: AtomicU64,
    destroyed_pairs: AtomicU64,
    signal_ops: AtomicU64,
    wait_ops: AtomicU64,
    handoff_ops: AtomicU64,
    timeout_ops: AtomicU64,
}

impl Default for MachEventlinkSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl MachEventlinkSubsystem {
    /// Const-constructible `MachEventlinkSubsystem` with zero boot heap allocation.
    pub const fn new() -> Self {
        Self {
            next_pair_id: AtomicU64::new(1),
            by_endpoint: el_shard_array!(),
            pairs: el_shard_array!(),
            active_pair_count: AtomicU64::new(0),
            created_pairs: AtomicU64::new(0),
            destroyed_pairs: AtomicU64::new(0),
            signal_ops: AtomicU64::new(0),
            wait_ops: AtomicU64::new(0),
            handoff_ops: AtomicU64::new(0),
            timeout_ops: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(super) fn endpoint_shard(&self, pid: u32, port_raw: u32) -> &IrqRwLock<BTreeMap<(u32, u32), u64>> {
        &self.by_endpoint[el_shard_index(el_endpoint_key(pid, port_raw))].0
    }

    #[inline]
    pub(super) fn pair_shard(&self, pair_id: u64) -> &IrqRwLock<BTreeMap<u64, EventlinkPairRecord>> {
        &self.pairs[el_shard_index(pair_id)].0
    }

    #[inline]
    pub fn active_pairs(&self) -> usize {
        self.active_pair_count.load(Ordering::Acquire) as usize
    }

    #[inline]
    pub fn created_pairs(&self) -> u64 {
        self.created_pairs.load(Ordering::Acquire)
    }

    #[inline]
    pub fn destroyed_pairs(&self) -> u64 {
        self.destroyed_pairs.load(Ordering::Acquire)
    }

    #[inline]
    pub fn signal_ops(&self) -> u64 {
        self.signal_ops.load(Ordering::Acquire)
    }

    #[inline]
    pub fn wait_ops(&self) -> u64 {
        self.wait_ops.load(Ordering::Acquire)
    }

    #[inline]
    pub fn handoff_ops(&self) -> u64 {
        self.handoff_ops.load(Ordering::Acquire)
    }

    #[inline]
    pub fn timeout_ops(&self) -> u64 {
        self.timeout_ops.load(Ordering::Acquire)
    }

    /// Snapshots the `EventlinkPairRecord` bound to `(pid, port_raw)`, if active.
    pub fn inspect_pair_for_port(&self, pid: u32, port_raw: u32) -> Option<EventlinkPairRecord> {
        let pair_id = *self.endpoint_shard(pid, port_raw).read().get(&(pid, port_raw))?;
        self.pair_shard(pair_id).read().get(&pair_id).cloned()
    }

    /// Reclaims any remaining eventlink pair entries owned by `pid` on process teardown.
    pub fn cleanup_for_pid(&self, pid: u32) -> usize {
        let mut victims: Vec<(u32, u32)> = Vec::new();
        for shard in &self.pairs {
            let mut g = shard.0.write();
            let ids: Vec<u64> = g
                .iter()
                .filter_map(|(&id, rec)| if rec.pid == pid { Some(id) } else { None })
                .collect();
            for pair_id in ids {
                if let Some(mut rec) = g.remove(&pair_id) {
                    rec.destroyed = true;
                    victims.push((rec.side_a_port, rec.side_b_port));
                }
            }
        }
        let count = victims.len();
        for (pa, pb) in victims {
            let _ = self.endpoint_shard(pid, pa).write().remove(&(pid, pa));
            let _ = self.endpoint_shard(pid, pb).write().remove(&(pid, pb));
        }
        if count > 0 {
            self.active_pair_count
                .fetch_sub(count as u64, Ordering::Relaxed);
            self.destroyed_pairs
                .fetch_add(count as u64, Ordering::Relaxed);
        }
        count
    }

    /// Reserves one pair slot atomically under `EVENTLINK_MAX_PAIRS`.
    fn try_reserve_pair_slot(&self) -> bool {
        let mut cur = self.active_pair_count.load(Ordering::Acquire);
        loop {
            if cur >= EVENTLINK_MAX_PAIRS as u64 {
                return false;
            }
            match self.active_pair_count.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Allocates a paired Mach Eventlink (`port_a`, `port_b`) in `proc`'s Mach `IpcSpace`
    /// and registers `(proc.pid, port_a)` and `(proc.pid, port_b)` as opposite sides.
    pub fn create_pair_for_proc(&self, proc: &BsdProcess, option: u32) -> BsdResult<(u32, u32)> {
        if (option & !MELC_VALID_OPTIONS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if !self.try_reserve_pair_slot() {
            return Err(Errno::Enomem);
        }

        let caller_euid = proc.euid.load(Ordering::Acquire);
        let (port_a, port_b) = {
            let mut ipc = proc.task.ipc.lock();
            let pa = match ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: proc.pid,
                uid: caller_euid,
            })) {
                Ok(p) => p,
                Err(kr) => {
                    drop(ipc);
                    self.active_pair_count.fetch_sub(1, Ordering::Relaxed);
                    return Err(Errno::from_kern_return(kr));
                }
            };
            let pb = match ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: proc.pid,
                uid: caller_euid,
            })) {
                Ok(p) => p,
                Err(kr) => {
                    let _ = ipc.deallocate_port(pa);
                    drop(ipc);
                    self.active_pair_count.fetch_sub(1, Ordering::Relaxed);
                    return Err(Errno::from_kern_return(kr));
                }
            };
            (pa, pb)
        };

        let pair_id = self.next_pair_id.fetch_add(1, Ordering::Relaxed);
        let rec = EventlinkPairRecord {
            pair_id,
            pid: proc.pid,
            option,
            side_a_port: port_a.raw(),
            side_b_port: port_b.raw(),
            a_to_b_count: 0,
            b_to_a_count: 0,
            destroyed: false,
        };
        self.pair_shard(pair_id).write().insert(pair_id, rec);
        self.endpoint_shard(proc.pid, port_a.raw())
            .write()
            .insert((proc.pid, port_a.raw()), pair_id);
        self.endpoint_shard(proc.pid, port_b.raw())
            .write()
            .insert((proc.pid, port_b.raw()), pair_id);

        self.created_pairs.fetch_add(1, Ordering::Relaxed);
        Ok((port_a.raw(), port_b.raw()))
    }

    /// Destroys the Mach Eventlink pair identified by `port_raw` in `proc`, removing both sides
    /// from the sharded `IrqRwLock` tables and deallocating both Mach send rights.
    pub fn destroy_port_for_proc(&self, proc: &BsdProcess, port_raw: u32) -> BsdResult<()> {
        if port_raw == 0 {
            return Err(Errno::Ebadf);
        }

        let pair_id = self
            .endpoint_shard(proc.pid, port_raw)
            .write()
            .remove(&(proc.pid, port_raw))
            .ok_or(Errno::Ebadf)?;
        let Some(mut rec) = self.pair_shard(pair_id).write().remove(&pair_id) else {
            return Err(Errno::Ebadf);
        };
        rec.destroyed = true;
        let other_port = if port_raw == rec.side_a_port {
            rec.side_b_port
        } else {
            rec.side_a_port
        };
        if other_port != port_raw {
            let _ = self
                .endpoint_shard(proc.pid, other_port)
                .write()
                .remove(&(proc.pid, other_port));
        }

        {
            let mut ipc = proc.task.ipc.lock();
            let _ = ipc.deallocate_port(PortName(rec.side_a_port));
            let _ = ipc.deallocate_port(PortName(rec.side_b_port));
        }

        self.active_pair_count.fetch_sub(1, Ordering::Relaxed);
        self.destroyed_pairs.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Handles `/dev/eventlink` Darwin `SYS_IOCTL` (`#54`) commands
    /// (`EVENTLINK_IOC_CREATE_PAIR` and `EVENTLINK_IOC_DESTROY`).
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            EVENTLINK_IOC_CREATE_PAIR => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, EVENTLINK_CREATE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut wire = EventlinkCreateWire::decode(&raw).ok_or(Errno::Einval)?;
                let (port_a, port_b) = self.create_pair_for_proc(proc, wire.option)?;
                wire.out_port_a = port_a;
                wire.out_port_b = port_b;
                if let Err(kr) = proc
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &wire.encode())
                {
                    let _ = self.destroy_port_for_proc(proc, port_a);
                    return Err(Errno::from_kern_return(kr));
                }
                Ok(0)
            }
            EVENTLINK_IOC_DESTROY => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, EVENTLINK_DESTROY_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let port_raw = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                self.destroy_port_for_proc(proc, port_raw)?;
                Ok(0)
            }
            FIOCLEX | FIONCLEX | FIONBIO => Ok(0),
            _ => Err(Errno::Enotty),
        }
    }

    /// Alternate argument order helper matching `ioctl_dev_*(&self, cmd, arg_va, proc)` conventions.
    #[inline]
    pub fn ioctl_dev_eventlink(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }
}

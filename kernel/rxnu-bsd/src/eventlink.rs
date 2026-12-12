#![forbid(unsafe_code)]

//! Stage M86 (`v16.1.0`) — Darwin `#496 mach_eventlink_signal`, `#497 mach_eventlink_wait_until`,
//! `#498 mach_eventlink_signal_wait_until` (`xnu/osfmk/mach/mach_eventlink_types.h`) &
//! `/dev/eventlink` Paired Mach Eventlink Real-Time Thread Handoff IPC +
//! `sysctl kern.mach_eventlink_summary` (`[1, 167]`) Subsystem.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::{IpcPort, KernelObject, PortName};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::syscall::consts::{FIOCLEX, FIONBIO, FIONCLEX};

pub use crate::eventlink_consts::*;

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

struct EventlinkTable {
    by_endpoint: BTreeMap<(u32, u32), u64>,
    pairs: BTreeMap<u64, EventlinkPairRecord>,
}

impl EventlinkTable {
    const fn new() -> Self {
        Self {
            by_endpoint: BTreeMap::new(),
            pairs: BTreeMap::new(),
        }
    }
}

/// Kernel-wide Darwin Paired Mach Eventlink (`#496`/`#497`/`#498` & `/dev/eventlink`) Real-Time
/// Thread Handoff IPC Subsystem backed by an `IrqRwLock` endpoint table and lock-free telemetry counters.
pub struct MachEventlinkSubsystem {
    next_pair_id: AtomicU64,
    table: IrqRwLock<EventlinkTable>,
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
            table: IrqRwLock::new(EventlinkTable::new()),
            created_pairs: AtomicU64::new(0),
            destroyed_pairs: AtomicU64::new(0),
            signal_ops: AtomicU64::new(0),
            wait_ops: AtomicU64::new(0),
            handoff_ops: AtomicU64::new(0),
            timeout_ops: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn active_pairs(&self) -> usize {
        self.table.read().pairs.len()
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
        let tbl = self.table.read();
        let &pair_id = tbl.by_endpoint.get(&(pid, port_raw))?;
        tbl.pairs.get(&pair_id).cloned()
    }

    /// Reclaims any remaining eventlink pair entries owned by `pid` on process teardown.
    pub fn cleanup_for_pid(&self, pid: u32) -> usize {
        let mut tbl = self.table.write();
        let victim_ids: Vec<u64> = tbl
            .pairs
            .iter()
            .filter_map(|(&id, rec)| if rec.pid == pid { Some(id) } else { None })
            .collect();
        let mut count = 0usize;
        for pair_id in victim_ids {
            if let Some(mut rec) = tbl.pairs.remove(&pair_id) {
                rec.destroyed = true;
                let _ = tbl.by_endpoint.remove(&(rec.pid, rec.side_a_port));
                let _ = tbl.by_endpoint.remove(&(rec.pid, rec.side_b_port));
                count += 1;
            }
        }
        drop(tbl);
        if count > 0 {
            self.destroyed_pairs
                .fetch_add(count as u64, Ordering::Relaxed);
        }
        count
    }

    /// Allocates a paired Mach Eventlink (`port_a`, `port_b`) in `proc`'s Mach `IpcSpace`
    /// and registers `(proc.pid, port_a)` and `(proc.pid, port_b)` as opposite sides.
    pub fn create_pair_for_proc(&self, proc: &BsdProcess, option: u32) -> BsdResult<(u32, u32)> {
        if (option & !MELC_VALID_OPTIONS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if self.table.read().pairs.len() >= EVENTLINK_MAX_PAIRS {
            return Err(Errno::Enomem);
        }

        let caller_euid = proc.euid.load(Ordering::Acquire);
        let (port_a, port_b) = {
            let mut ipc = proc.task.ipc.lock();
            let pa = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                    pid: proc.pid,
                    uid: caller_euid,
                }))
                .map_err(Errno::from_kern_return)?;
            let pb = match ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: proc.pid,
                uid: caller_euid,
            })) {
                Ok(p) => p,
                Err(kr) => {
                    let _ = ipc.deallocate_port(pa);
                    return Err(Errno::from_kern_return(kr));
                }
            };
            (pa, pb)
        };

        {
            let mut tbl = self.table.write();
            if tbl.pairs.len() >= EVENTLINK_MAX_PAIRS {
                drop(tbl);
                let mut ipc = proc.task.ipc.lock();
                let _ = ipc.deallocate_port(port_a);
                let _ = ipc.deallocate_port(port_b);
                return Err(Errno::Enomem);
            }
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
            tbl.by_endpoint.insert((proc.pid, port_a.raw()), pair_id);
            tbl.by_endpoint.insert((proc.pid, port_b.raw()), pair_id);
            tbl.pairs.insert(pair_id, rec);
        }

        self.created_pairs.fetch_add(1, Ordering::Relaxed);
        Ok((port_a.raw(), port_b.raw()))
    }

    /// Destroys the Mach Eventlink pair identified by `port_raw` in `proc`, removing both sides
    /// from the `IrqRwLock` table and deallocating both Mach send rights.
    pub fn destroy_port_for_proc(&self, proc: &BsdProcess, port_raw: u32) -> BsdResult<()> {
        if port_raw == 0 {
            return Err(Errno::Ebadf);
        }

        let (side_a, side_b) = {
            let mut tbl = self.table.write();
            let pair_id = tbl
                .by_endpoint
                .remove(&(proc.pid, port_raw))
                .ok_or(Errno::Ebadf)?;
            let Some(mut rec) = tbl.pairs.remove(&pair_id) else {
                return Err(Errno::Ebadf);
            };
            rec.destroyed = true;
            let _ = tbl.by_endpoint.remove(&(proc.pid, rec.side_a_port));
            let _ = tbl.by_endpoint.remove(&(proc.pid, rec.side_b_port));
            (rec.side_a_port, rec.side_b_port)
        };

        {
            let mut ipc = proc.task.ipc.lock();
            let _ = ipc.deallocate_port(PortName(side_a));
            let _ = ipc.deallocate_port(PortName(side_b));
        }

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

    /// Handles Darwin `#496 mach_eventlink_signal(eventlink_port, _signal_count)`.
    pub fn handle_sys_mach_eventlink_signal(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let port_raw = frame.arg0_rdi as u32;
        let _signal_count = frame.arg1_rsi;
        if port_raw == 0 {
            return Err(Errno::Ebadf);
        }

        let new_count = {
            let mut tbl = self.table.write();
            let &pair_id = tbl
                .by_endpoint
                .get(&(proc.pid, port_raw))
                .ok_or(Errno::Ebadf)?;
            let rec = tbl.pairs.get_mut(&pair_id).ok_or(Errno::Ebadf)?;
            if rec.destroyed {
                return Ok(encode_eventlink_retval(0, EVENTLINK_ERR_DESTROYED) as i64);
            }
            if port_raw == rec.side_a_port {
                rec.a_to_b_count = rec.a_to_b_count.wrapping_add(1) & EVENTLINK_SIGNAL_COUNT_MASK;
                rec.a_to_b_count
            } else if port_raw == rec.side_b_port {
                rec.b_to_a_count = rec.b_to_a_count.wrapping_add(1) & EVENTLINK_SIGNAL_COUNT_MASK;
                rec.b_to_a_count
            } else {
                return Err(Errno::Ebadf);
            }
        };

        self.signal_ops.fetch_add(1, Ordering::Relaxed);
        Ok(encode_eventlink_retval(new_count, EVENTLINK_ERR_NONE) as i64)
    }

    /// Handles Darwin `#497 mach_eventlink_wait_until(port, wait_count, deadline, clock_id, option)`.
    pub fn handle_sys_mach_eventlink_wait_until(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let port_raw = frame.arg0_rdi as u32;
        let wait_count = frame.arg1_rsi;
        let _deadline = frame.arg2_rdx;
        let clock_id = frame.arg3_r10 as u32;
        let option = frame.arg4_r8 as u32;

        if clock_id != KERN_CLOCK_MACH_ABSOLUTE_TIME || (option & !MELSW_VALID_OPTIONS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if port_raw == 0 {
            return Err(Errno::Ebadf);
        }

        let inbound_count = {
            let tbl = self.table.read();
            let &pair_id = tbl
                .by_endpoint
                .get(&(proc.pid, port_raw))
                .ok_or(Errno::Ebadf)?;
            let rec = tbl.pairs.get(&pair_id).ok_or(Errno::Ebadf)?;
            if rec.destroyed {
                return Ok(encode_eventlink_retval(0, EVENTLINK_ERR_DESTROYED) as i64);
            }
            if port_raw == rec.side_a_port {
                rec.b_to_a_count
            } else if port_raw == rec.side_b_port {
                rec.a_to_b_count
            } else {
                return Err(Errno::Ebadf);
            }
        };

        self.wait_ops.fetch_add(1, Ordering::Relaxed);
        if inbound_count > (wait_count & EVENTLINK_SIGNAL_COUNT_MASK) {
            Ok(encode_eventlink_retval(inbound_count, EVENTLINK_ERR_NONE) as i64)
        } else {
            self.timeout_ops.fetch_add(1, Ordering::Relaxed);
            Ok(encode_eventlink_retval(inbound_count, EVENTLINK_ERR_TIMED_OUT) as i64)
        }
    }

    /// Handles Darwin `#498 mach_eventlink_signal_wait_until(port, wait_count, signal_count, deadline, clock_id, option)`.
    pub fn handle_sys_mach_eventlink_signal_wait_until(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let port_raw = frame.arg0_rdi as u32;
        let wait_count = frame.arg1_rsi;
        let _signal_count = frame.arg2_rdx;
        let _deadline = frame.arg3_r10;
        let clock_id = frame.arg4_r8 as u32;
        let option = frame.arg5_r9 as u32;

        if clock_id != KERN_CLOCK_MACH_ABSOLUTE_TIME || (option & !MELSW_VALID_OPTIONS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if port_raw == 0 {
            return Err(Errno::Ebadf);
        }

        let inbound_count = {
            let mut tbl = self.table.write();
            let &pair_id = tbl
                .by_endpoint
                .get(&(proc.pid, port_raw))
                .ok_or(Errno::Ebadf)?;
            let rec = tbl.pairs.get_mut(&pair_id).ok_or(Errno::Ebadf)?;
            if rec.destroyed {
                return Ok(encode_eventlink_retval(0, EVENTLINK_ERR_DESTROYED) as i64);
            }
            if port_raw == rec.side_a_port {
                rec.a_to_b_count = rec.a_to_b_count.wrapping_add(1) & EVENTLINK_SIGNAL_COUNT_MASK;
                rec.b_to_a_count
            } else if port_raw == rec.side_b_port {
                rec.b_to_a_count = rec.b_to_a_count.wrapping_add(1) & EVENTLINK_SIGNAL_COUNT_MASK;
                rec.a_to_b_count
            } else {
                return Err(Errno::Ebadf);
            }
        };

        self.handoff_ops.fetch_add(1, Ordering::Relaxed);
        self.signal_ops.fetch_add(1, Ordering::Relaxed);
        self.wait_ops.fetch_add(1, Ordering::Relaxed);

        if inbound_count > (wait_count & EVENTLINK_SIGNAL_COUNT_MASK) {
            Ok(encode_eventlink_retval(inbound_count, EVENTLINK_ERR_NONE) as i64)
        } else {
            self.timeout_ops.fetch_add(1, Ordering::Relaxed);
            Ok(encode_eventlink_retval(inbound_count, EVENTLINK_ERR_TIMED_OUT) as i64)
        }
    }

    /// Formats `sysctl kern.mach_eventlink_summary` (`[1, 167]`).
    pub fn telemetry_summary(&self) -> String {
        let active = self.table.read().pairs.len();
        format!(
            "active_pairs={} created_pairs={} destroyed={} signals={} waits={} handoffs={} timeouts={}",
            active,
            self.created_pairs.load(Ordering::Acquire),
            self.destroyed_pairs.load(Ordering::Acquire),
            self.signal_ops.load(Ordering::Acquire),
            self.wait_ops.load(Ordering::Acquire),
            self.handoff_ops.load(Ordering::Acquire),
            self.timeout_ops.load(Ordering::Acquire),
        )
    }
}

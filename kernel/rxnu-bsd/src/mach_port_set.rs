//! Stage M171 (`v33.1.0`, Phase XXXV) — Darwin Mach `IKOT_PORT_SET` (`3`) Starvation-Free
//! Round-Robin Multiplexer (`MIG 3201..3203`) & `MACH_RCV_SYNC_WAIT` (`0x0000_4000`) Turnstile
//! Receive-Side QoS Inheritance Handoff Engine (`/dev/machportset`, `sysctl [1, 252]`
//! `kern.mach_port_set_summary`):
//! - Bounded `MPSET_MAX_SETS` (`32`) `IKOT_PORT_SET` table (`>= 0xB101`) with up to
//!   `MPSET_MAX_MEMBERS` (`32`) member receive ports (`>= 0xC101`) per port set and bounded
//!   `MPSET_PORT_QUEUE_CAP` (`32`) FIFO message tag queues per port
//! - Atomic `MIG 3203` (`mach_port_move_member`) migration across port sets (plus
//!   `MACH_PORT_NULL` detachment) and `MIG 3202` (`mach_port_extract_member`) removal with
//!   strict task-owner (`owner_pid == caller_pid`) `Eperm` enforcement & `perm_denials` telemetry
//! - Starvation-free round-robin `rr_cursor` advancement (`(picked_idx + 1) % member_len`)
//!   ensuring flooded member ports never starve sibling member ports
//! - `MACH_RCV_SYNC_WAIT` Turnstile receive-side QoS boost (`receiver_qos.max(sender_qos)` in
//!   `1..=63`) and completion handoff restoring `sender_qos`, plus `on_process_exit` cleanup.

#[path = "mach_port_set_ext.rs"]
mod mach_port_set_ext;

pub use crate::mach_port_set_consts::*;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/machportset` Darwin Mach `IKOT_PORT_SET` Round-Robin Multiplexer &
/// `MACH_RCV_SYNC_WAIT` Turnstile QoS Inheritance Handoff Engine subsystem instance.
pub static GLOBAL_MACH_PORT_SET: MachPortSetSubsystem = MachPortSetSubsystem::new();

#[derive(Clone, Copy)]
struct SyncWaitHandoff {
    sender_qos: u32,
    boosted_qos: u32,
}

#[derive(Clone)]
struct ManagedPortSet {
    owner_pid: u32,
    members: Vec<u32>,
    rr_cursor: usize,
}

#[derive(Clone)]
struct ManagedMemberPort {
    owner_pid: u32,
    member_of: Option<u32>,
    queue: VecDeque<u32>,
    sync_wait: Option<SyncWaitHandoff>,
}

struct MachPortSetState {
    next_pset_name: u32,
    next_port_name: u32,
    psets: BTreeMap<u32, ManagedPortSet>,
    ports: BTreeMap<u32, ManagedMemberPort>,
    member_moves: u64,
    rr_dequeues: u64,
    sync_wait_boosts: u64,
    perm_denials: u64,
}

impl MachPortSetState {
    const fn new() -> Self {
        Self {
            next_pset_name: MPSET_NAME_BASE,
            next_port_name: MPSET_PORT_BASE,
            psets: BTreeMap::new(),
            ports: BTreeMap::new(),
            member_moves: 0,
            rr_dequeues: 0,
            sync_wait_boosts: 0,
            perm_denials: 0,
        }
    }

    fn alloc_pset_name(&mut self) -> u32 {
        let mut candidate = if self.next_pset_name < MPSET_NAME_BASE {
            MPSET_NAME_BASE
        } else {
            self.next_pset_name
        };
        while self.psets.contains_key(&candidate) {
            candidate = candidate.wrapping_add(1);
            if candidate < MPSET_NAME_BASE {
                candidate = MPSET_NAME_BASE;
            }
        }
        let next = candidate.wrapping_add(1);
        self.next_pset_name = if next < MPSET_NAME_BASE {
            MPSET_NAME_BASE
        } else {
            next
        };
        candidate
    }

    fn alloc_port_name(&mut self) -> u32 {
        let mut candidate = if self.next_port_name < MPSET_PORT_BASE {
            MPSET_PORT_BASE
        } else {
            self.next_port_name
        };
        while self.ports.contains_key(&candidate) {
            candidate = candidate.wrapping_add(1);
            if candidate < MPSET_PORT_BASE {
                candidate = MPSET_PORT_BASE;
            }
        }
        let next = candidate.wrapping_add(1);
        self.next_port_name = if next < MPSET_PORT_BASE {
            MPSET_PORT_BASE
        } else {
            next
        };
        candidate
    }

    /// Removes `port_name` from `pset_name` if present, preserving `rr_cursor` fairness relative
    /// to surviving members. Returns `true` if `port_name` was found and removed.
    fn detach_from_pset(&mut self, pset_name: u32, port_name: u32) -> bool {
        let Some(pset) = self.psets.get_mut(&pset_name) else {
            return false;
        };
        let Some(pos) = pset.members.iter().position(|&m| m == port_name) else {
            return false;
        };
        pset.members.remove(pos);
        let new_len = pset.members.len();
        if new_len == 0 {
            pset.rr_cursor = 0;
        } else if pos < pset.rr_cursor {
            pset.rr_cursor -= 1;
        } else if pset.rr_cursor >= new_len {
            pset.rr_cursor = 0;
        }
        true
    }

    /// Sums all queued messages across every member port currently attached to `pset_name`.
    fn total_queued_in_pset(&self, pset_name: u32) -> u32 {
        let Some(pset) = self.psets.get(&pset_name) else {
            return 0;
        };
        let mut sum: u32 = 0;
        for &member_port in &pset.members {
            if let Some(port) = self.ports.get(&member_port) {
                sum = sum.saturating_add(port.queue.len() as u32);
            }
        }
        sum
    }
}

/// Kernel-wide Stage M171 (`v33.1.0`) Darwin Mach `IKOT_PORT_SET` Starvation-Free Round-Robin
/// Multiplexer & `MACH_RCV_SYNC_WAIT` Turnstile QoS Inheritance Handoff Engine (`/dev/machportset`).

struct ActiveTrackedRwLock<T> {
    inner: IrqRwLock<T>,
    active_pid_items: AtomicUsize,
    count_fn: fn(&T) -> usize,
}

struct ActiveTrackedWriteGuard<'a, T> {
    guard: Option<IrqRwWriteGuard<'a, T>>,
    active: &'a AtomicUsize,
    count_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for ActiveTrackedWriteGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard dropped")
    }
}

impl<T> core::ops::DerefMut for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard dropped")
    }
}

impl<T> Drop for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let count = (self.count_fn)(&*guard);
            self.active.store(count, Ordering::Release);
            drop(guard);
        }
    }
}

impl<T> ActiveTrackedRwLock<T> {
    #[inline]
    const fn new(data: T, count_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(data),
            active_pid_items: AtomicUsize::new(0),
            count_fn,
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> ActiveTrackedWriteGuard<'_, T> {
        ActiveTrackedWriteGuard {
            guard: Some(self.inner.write()),
            active: &self.active_pid_items,
            count_fn: self.count_fn,
        }
    }
}

pub struct MachPortSetSubsystem {
    state: ActiveTrackedRwLock<MachPortSetState>,
}

impl Default for MachPortSetSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MachPortSetSubsystem {
    /// Const-constructible `MachPortSetSubsystem` initialized with empty `IKOT_PORT_SET` and
    /// receive-port tables (`0xB101` / `0xC101`) and zeroed telemetry counters.
    pub const fn new() -> Self {
        Self {
            state: ActiveTrackedRwLock::new(MachPortSetState::new(), |st| st.ports.len() + st.psets.len()),
        }
    }

    /// Executes `/dev/machportset` buffer-slice `ioctl` commands:
    /// - `MPSET_IOC_MEMBER_OP` (`0xC020_5301`, `32` bytes): port-set allocation (`op = 1`),
    ///   receive-port allocation (`op = 2`), atomic `MIG 3203` member move (`op = 3`),
    ///   `MIG 3202` member extract (`op = 4`), and message tag enqueue (`op = 5`).
    /// - `MPSET_IOC_MUX_SYNC_RCV` (`0xC020_5302`, `32` bytes): starvation-free round-robin
    ///   dequeue (`op = 1`), `MACH_RCV_SYNC_WAIT` Turnstile QoS boost arm (`op = 2`), and
    ///   sync-wait completion handoff (`op = 3`).
    pub fn ioctl(
        &self,
        caller_pid: u32,
        _caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            MPSET_IOC_MEMBER_OP => self.handle_ioc_member_op(caller_pid, arg_buf),
            MPSET_IOC_MUX_SYNC_RCV => self.handle_ioc_mux_sync_rcv(caller_pid, arg_buf),
            _ => Err(Errno::Enotty),
        }
    }

    fn handle_ioc_member_op(&self, caller_pid: u32, arg_buf: &mut [u8]) -> BsdResult<usize> {
        let mut req = MachPortSetMemberWire::decode(arg_buf).ok_or(Errno::Einval)?;
        match req.op {
            MPSET_OP_ALLOC_SET => {
                if caller_pid == 0 {
                    return Err(Errno::Einval);
                }
                let mut st = self.state.write();
                if st.psets.len() >= MPSET_MAX_SETS {
                    return Err(Errno::Enomem);
                }
                let pset_name = st.alloc_pset_name();
                st.psets.insert(
                    pset_name,
                    ManagedPortSet {
                        owner_pid: caller_pid,
                        members: Vec::new(),
                        rr_cursor: 0,
                    },
                );
                drop(st);

                req.pset_name = pset_name;
                req.out_member_count = 0;
                req.out_port_queued = 0;
                req.out_total_queued = 0;
                arg_buf[..MACH_PSET_MEMBER_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_PSET_MEMBER_WIRE_LEN)
            }
            MPSET_OP_ALLOC_PORT => {
                if caller_pid == 0 {
                    return Err(Errno::Einval);
                }
                let mut st = self.state.write();
                if st.ports.len() >= MPSET_MAX_PORTS {
                    return Err(Errno::Enomem);
                }
                let port_name = st.alloc_port_name();
                st.ports.insert(
                    port_name,
                    ManagedMemberPort {
                        owner_pid: caller_pid,
                        member_of: None,
                        queue: VecDeque::new(),
                        sync_wait: None,
                    },
                );
                drop(st);

                req.port_name = port_name;
                req.out_member_count = 0;
                req.out_port_queued = 0;
                req.out_total_queued = 0;
                arg_buf[..MACH_PSET_MEMBER_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_PSET_MEMBER_WIRE_LEN)
            }
            MPSET_OP_MOVE_MEMBER => {
                let mut st = self.state.write();
                let (port_owner, prev_pset, port_queued) = {
                    let port = st.ports.get(&req.port_name).ok_or(Errno::Enoent)?;
                    (port.owner_pid, port.member_of, port.queue.len() as u32)
                };

                if req.pset_name != MPSET_PORT_NULL {
                    let target_owner = st
                        .psets
                        .get(&req.pset_name)
                        .ok_or(Errno::Enoent)?
                        .owner_pid;
                    if port_owner != caller_pid || target_owner != caller_pid {
                        st.perm_denials = st.perm_denials.saturating_add(1);
                        return Err(Errno::Eperm);
                    }
                    let target = &st.psets[&req.pset_name];
                    let already_in_target = prev_pset == Some(req.pset_name);
                    if !already_in_target && target.members.len() >= MPSET_MAX_MEMBERS {
                        return Err(Errno::Enomem);
                    }
                } else if port_owner != caller_pid {
                    st.perm_denials = st.perm_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }

                if let Some(old_pset) = prev_pset {
                    st.detach_from_pset(old_pset, req.port_name);
                }

                let (out_member_count, out_total_queued) = if req.pset_name != MPSET_PORT_NULL {
                    let pset = st.psets.get_mut(&req.pset_name).ok_or(Errno::Enoent)?;
                    pset.members.push(req.port_name);
                    let member_count = pset.members.len() as u32;
                    if let Some(port) = st.ports.get_mut(&req.port_name) {
                        port.member_of = Some(req.pset_name);
                    }
                    let total_q = st.total_queued_in_pset(req.pset_name);
                    (member_count, total_q)
                } else {
                    if let Some(port) = st.ports.get_mut(&req.port_name) {
                        port.member_of = None;
                    }
                    (0, 0)
                };

                st.member_moves = st.member_moves.saturating_add(1);
                drop(st);

                req.out_member_count = out_member_count;
                req.out_port_queued = port_queued;
                req.out_total_queued = out_total_queued;
                arg_buf[..MACH_PSET_MEMBER_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_PSET_MEMBER_WIRE_LEN)
            }
            MPSET_OP_EXTRACT_MEMBER => {
                let mut st = self.state.write();
                let (port_owner, port_queued) = {
                    let port = st.ports.get(&req.port_name).ok_or(Errno::Enoent)?;
                    (port.owner_pid, port.queue.len() as u32)
                };
                let pset_owner = st
                    .psets
                    .get(&req.pset_name)
                    .ok_or(Errno::Enoent)?
                    .owner_pid;

                if port_owner != caller_pid || pset_owner != caller_pid {
                    st.perm_denials = st.perm_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }

                if !st.detach_from_pset(req.pset_name, req.port_name) {
                    return Err(Errno::Enoent);
                }
                if let Some(port) = st.ports.get_mut(&req.port_name) {
                    if port.member_of == Some(req.pset_name) {
                        port.member_of = None;
                    }
                }
                let out_member_count = st.psets[&req.pset_name].members.len() as u32;
                let out_total_queued = st.total_queued_in_pset(req.pset_name);
                drop(st);

                req.out_member_count = out_member_count;
                req.out_port_queued = port_queued;
                req.out_total_queued = out_total_queued;
                arg_buf[..MACH_PSET_MEMBER_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_PSET_MEMBER_WIRE_LEN)
            }
            MPSET_OP_ENQUEUE_MSG => {
                if req.msg_tag == 0 {
                    return Err(Errno::Einval);
                }
                let mut st = self.state.write();
                let (queue_full, port_queued, attached_pset) = {
                    let port = st.ports.get_mut(&req.port_name).ok_or(Errno::Enoent)?;
                    if port.queue.len() >= MPSET_PORT_QUEUE_CAP {
                        (true, port.queue.len() as u32, port.member_of)
                    } else {
                        port.queue.push_back(req.msg_tag);
                        (false, port.queue.len() as u32, port.member_of)
                    }
                };

                let (out_member_count, out_total_queued) = if let Some(pset_id) = attached_pset {
                    let mcount = st
                        .psets
                        .get(&pset_id)
                        .map(|ps| ps.members.len() as u32)
                        .unwrap_or(0);
                    (mcount, st.total_queued_in_pset(pset_id))
                } else {
                    (0, 0)
                };
                drop(st);

                req.out_member_count = out_member_count;
                req.out_port_queued = port_queued;
                req.out_total_queued = out_total_queued;
                arg_buf[..MACH_PSET_MEMBER_WIRE_LEN].copy_from_slice(&req.encode());
                if queue_full {
                    Err(Errno::Eagain)
                } else {
                    Ok(MACH_PSET_MEMBER_WIRE_LEN)
                }
            }
            _ => Err(Errno::Einval),
        }
    }
}

#![forbid(unsafe_code)]

//! Stage M166 (`v32.1.0`, Phase XXXIV) — Darwin Mach Port Lifecycle Asynchronous
//! Notifications (`MIG 3206 mach_port_request_notification`) & Receive-Queue `mpl_qlimit`
//! Backpressure Engine (`/dev/machnotify`, `sysctl [1, 247]` `kern.mach_port_notify_summary`):
//! - Bounded `MNOTIFY_MAX_PORTS` (`64`) managed Mach port table allocating receive ports
//!   `>= 0xA101` with send-right (`srights`), make-send (`mscount`), and receive-queue
//!   (`mpl_qlimit`, `queued_msgs`) lifecycle tracking
//! - `MACH_NOTIFY_NO_SENDERS` (`70`) synchronous immediate-vs-deferred one-shot firing gated
//!   by `mscount <= sync`
//! - `MACH_NOTIFY_PORT_DESTROYED` (`69`) backup receive-right registration with circular
//!   self-target & backup-chain cycle rejection (`EINVAL`)
//! - `MACH_NOTIFY_DEAD_NAME` (`72`) multi-subscriber death broadcast & `on_process_exit` cleanup
//! - Receive-queue `mpl_qlimit` (`0..=16384`) `EAGAIN` backpressure with wire telemetry writeback.

#[path = "mach_port_notify_ext.rs"]
mod mach_port_notify_ext;

pub use crate::mach_port_notify_consts::*;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/machnotify` Darwin Mach Port Lifecycle Notification & `mpl_qlimit`
/// Backpressure Engine subsystem instance.
pub static GLOBAL_MACH_PORT_NOTIFY: MachPortNotifySubsystem = MachPortNotifySubsystem::new();

#[derive(Clone)]
struct ManagedMachPort {
    owner_pid: u32,
    srights: u32,
    mscount: u32,
    mpl_qlimit: u32,
    queued_msgs: u32,
    backpressures: u32,
    /// One-shot `(notify_port, armed_sync)` registration for `MACH_NOTIFY_NO_SENDERS` (`70`).
    no_senders_reg: Option<(u32, u32)>,
    /// One-shot backup `notify_port` registration for `MACH_NOTIFY_PORT_DESTROYED` (`69`).
    port_destroyed_reg: Option<u32>,
    /// Multi-subscriber `(subscriber_pid, notify_port)` list for `MACH_NOTIFY_DEAD_NAME` (`72`).
    dead_name_subs: Vec<(u32, u32)>,
}

struct MachPortNotifyState {
    next_port_name: u32,
    ports: BTreeMap<u32, ManagedMachPort>,
    reg_requests: u64,
    no_senders_fired: u64,
    port_destroyed_fired: u64,
    dead_name_fired: u64,
    qlimit_backpressures: u64,
    user_msgs_enqueued: u64,
}

impl MachPortNotifyState {
    const fn new() -> Self {
        Self {
            next_port_name: MNOTIFY_PORT_BASE,
            ports: BTreeMap::new(),
            reg_requests: 0,
            no_senders_fired: 0,
            port_destroyed_fired: 0,
            dead_name_fired: 0,
            qlimit_backpressures: 0,
            user_msgs_enqueued: 0,
        }
    }

    fn alloc_port_name(&mut self) -> u32 {
        let mut candidate = if self.next_port_name < MNOTIFY_PORT_BASE {
            MNOTIFY_PORT_BASE
        } else {
            self.next_port_name
        };
        while self.ports.contains_key(&candidate) {
            candidate = candidate.wrapping_add(1);
            if candidate < MNOTIFY_PORT_BASE {
                candidate = MNOTIFY_PORT_BASE;
            }
        }
        let next = candidate.wrapping_add(1);
        self.next_port_name = if next < MNOTIFY_PORT_BASE {
            MNOTIFY_PORT_BASE
        } else {
            next
        };
        candidate
    }

    /// Detects self-target (`notify_port == port_name`) or transitive `PORT_DESTROYED` backup
    /// receive-right cycles (`port_name -> notify_port -> ... -> port_name`), mirroring XNU
    /// `ipc_port_check_circularity`.
    fn would_create_port_destroyed_cycle(&self, port_name: u32, notify_port: u32) -> bool {
        if notify_port == port_name {
            return true;
        }
        let mut cursor = notify_port;
        let mut hops = 0usize;
        let max_hops = self.ports.len();
        while hops <= max_hops {
            let Some(slot) = self.ports.get(&cursor) else {
                return false;
            };
            let Some(next_backup) = slot.port_destroyed_reg else {
                return false;
            };
            if next_backup == port_name {
                return true;
            }
            cursor = next_backup;
            hops += 1;
        }
        true
    }
}

/// Kernel-wide Stage M166 (`v32.1.0`) Darwin Mach Port Lifecycle Asynchronous Notifications &
/// Receive-Queue `mpl_qlimit` Backpressure Engine (`/dev/machnotify`).
pub struct MachPortNotifySubsystem {
    state: IrqRwLock<MachPortNotifyState>,
}

impl Default for MachPortNotifySubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MachPortNotifySubsystem {
    /// Const-constructible `MachPortNotifySubsystem` initialized with an empty 64-port managed
    /// table starting at `MNOTIFY_PORT_BASE` (`0xA101`) and zeroed telemetry counters.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(MachPortNotifyState::new()),
        }
    }

    /// Executes `/dev/machnotify` buffer-slice `ioctl` commands:
    /// - `MNOTIFY_IOC_REQUEST` (`0xC020_4D01`, `32` bytes): port allocation (`op = 1`),
    ///   `MIG 3206` notification registration (`op = 2`), send-right drop (`op = 3`), and
    ///   receive-right destruction (`op = 4`).
    /// - `MNOTIFY_IOC_QUEUE_OP` (`0xC018_4D02`, `24` bytes): `mpl_qlimit` configuration
    ///   (`op = 1`), user message enqueue with `EAGAIN` backpressure (`op = 2`), and owner
    ///   message dequeue (`op = 3`).
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            MNOTIFY_IOC_REQUEST => self.handle_ioc_request(caller_pid, caller_euid, arg_buf),
            MNOTIFY_IOC_QUEUE_OP => self.handle_ioc_queue_op(caller_pid, arg_buf),
            _ => Err(Errno::Enotty),
        }
    }

    fn handle_ioc_request(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        let mut req = MachNotifyRegWire::decode(arg_buf).ok_or(Errno::Einval)?;
        match req.op {
            MNOTIFY_OP_ALLOC_PORT => {
                if caller_pid == 0 {
                    return Err(Errno::Einval);
                }
                let init_rights = req.sync_or_srights.max(1);
                let mut st = self.state.write();
                if st.ports.len() >= MNOTIFY_MAX_PORTS {
                    return Err(Errno::Enomem);
                }
                let port_name = st.alloc_port_name();
                st.ports.insert(
                    port_name,
                    ManagedMachPort {
                        owner_pid: caller_pid,
                        srights: init_rights,
                        mscount: init_rights,
                        mpl_qlimit: MACH_PORT_QLIMIT_DEFAULT,
                        queued_msgs: 0,
                        backpressures: 0,
                        no_senders_reg: None,
                        port_destroyed_reg: None,
                        dead_name_subs: Vec::new(),
                    },
                );
                drop(st);

                req.port_name = port_name;
                req.out_mscount = init_rights;
                req.out_delivered_msgid = 0;
                req.out_srights_rem = init_rights;
                arg_buf[..MACH_NOTIFY_REG_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_NOTIFY_REG_WIRE_LEN)
            }
            MNOTIFY_OP_REQ_NOTIFICATION => {
                if caller_pid == 0 || req.notify_port == 0 {
                    return Err(Errno::Einval);
                }
                if !matches!(
                    req.notify_msgid,
                    MACH_NOTIFY_PORT_DESTROYED | MACH_NOTIFY_NO_SENDERS | MACH_NOTIFY_DEAD_NAME
                ) {
                    return Err(Errno::Einval);
                }

                let mut st = self.state.write();
                if !st.ports.contains_key(&req.port_name) {
                    return Err(Errno::Enoent);
                }

                if req.notify_msgid == MACH_NOTIFY_PORT_DESTROYED {
                    let owner_pid = st.ports[&req.port_name].owner_pid;
                    if owner_pid != caller_pid {
                        return Err(Errno::Eperm);
                    }
                    if st.would_create_port_destroyed_cycle(req.port_name, req.notify_port) {
                        return Err(Errno::Einval);
                    }
                }

                let mut fired_no_senders = false;
                let (mscount, srights, delivered_msgid) = {
                    let port = st.ports.get_mut(&req.port_name).ok_or(Errno::Enoent)?;
                    match req.notify_msgid {
                        MACH_NOTIFY_NO_SENDERS => {
                            if port.owner_pid != caller_pid {
                                return Err(Errno::Eperm);
                            }
                            let sync = req.sync_or_srights;
                            if port.srights == 0 && port.mscount <= sync {
                                port.no_senders_reg = None;
                                fired_no_senders = true;
                                (port.mscount, port.srights, MACH_NOTIFY_NO_SENDERS)
                            } else {
                                port.no_senders_reg = Some((req.notify_port, sync));
                                (port.mscount, port.srights, 0)
                            }
                        }
                        MACH_NOTIFY_PORT_DESTROYED => {
                            port.port_destroyed_reg = Some(req.notify_port);
                            (port.mscount, port.srights, 0)
                        }
                        MACH_NOTIFY_DEAD_NAME => {
                            let sub = (caller_pid, req.notify_port);
                            if !port.dead_name_subs.contains(&sub) {
                                port.dead_name_subs.push(sub);
                            }
                            (port.mscount, port.srights, 0)
                        }
                        _ => return Err(Errno::Einval),
                    }
                };

                st.reg_requests = st.reg_requests.saturating_add(1);
                if fired_no_senders {
                    st.no_senders_fired = st.no_senders_fired.saturating_add(1);
                }
                drop(st);

                req.out_mscount = mscount;
                req.out_delivered_msgid = delivered_msgid;
                req.out_srights_rem = srights;
                arg_buf[..MACH_NOTIFY_REG_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_NOTIFY_REG_WIRE_LEN)
            }
            MNOTIFY_OP_DROP_SEND_RIGHT => {
                let mut st = self.state.write();
                let mut fired_no_senders = false;
                let (mscount, srights_rem, delivered_msgid) = {
                    let port = st.ports.get_mut(&req.port_name).ok_or(Errno::Enoent)?;
                    if port.srights == 0 {
                        return Err(Errno::Einval);
                    }
                    port.srights -= 1;
                    let mut delivered = 0u32;
                    if port.srights == 0 {
                        if let Some((_notify_port, armed_sync)) = port.no_senders_reg {
                            if port.mscount <= armed_sync {
                                port.no_senders_reg = None;
                                delivered = MACH_NOTIFY_NO_SENDERS;
                                fired_no_senders = true;
                            }
                        }
                    }
                    (port.mscount, port.srights, delivered)
                };

                if fired_no_senders {
                    st.no_senders_fired = st.no_senders_fired.saturating_add(1);
                }
                drop(st);

                req.out_mscount = mscount;
                req.out_delivered_msgid = delivered_msgid;
                req.out_srights_rem = srights_rem;
                arg_buf[..MACH_NOTIFY_REG_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_NOTIFY_REG_WIRE_LEN)
            }
            MNOTIFY_OP_DESTROY_RECEIVE => {
                let mut st = self.state.write();
                let Some(existing) = st.ports.get(&req.port_name) else {
                    return Err(Errno::Enoent);
                };
                if existing.owner_pid != caller_pid && caller_euid != 0 {
                    return Err(Errno::Eperm);
                }
                let removed = st.ports.remove(&req.port_name).ok_or(Errno::Enoent)?;
                let delivered_msgid = if removed.port_destroyed_reg.is_some() {
                    st.port_destroyed_fired = st.port_destroyed_fired.saturating_add(1);
                    MACH_NOTIFY_PORT_DESTROYED
                } else if !removed.dead_name_subs.is_empty() {
                    st.dead_name_fired = st
                        .dead_name_fired
                        .saturating_add(removed.dead_name_subs.len() as u64);
                    MACH_NOTIFY_DEAD_NAME
                } else {
                    0
                };
                drop(st);

                req.out_mscount = removed.mscount;
                req.out_delivered_msgid = delivered_msgid;
                req.out_srights_rem = if delivered_msgid == MACH_NOTIFY_PORT_DESTROYED {
                    removed.srights
                } else {
                    0
                };
                arg_buf[..MACH_NOTIFY_REG_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_NOTIFY_REG_WIRE_LEN)
            }
            _ => Err(Errno::Einval),
        }
    }

    fn handle_ioc_queue_op(&self, caller_pid: u32, arg_buf: &mut [u8]) -> BsdResult<usize> {
        let mut req = MachPortQlimitWire::decode(arg_buf).ok_or(Errno::Einval)?;
        match req.op {
            MQUEUE_OP_SET_QLIMIT => {
                let mut st = self.state.write();
                let port = st.ports.get_mut(&req.port_name).ok_or(Errno::Enoent)?;
                if port.owner_pid != caller_pid {
                    return Err(Errno::Eperm);
                }
                if req.qlimit_in > MACH_PORT_QLIMIT_MAX {
                    return Err(Errno::Einval);
                }
                port.mpl_qlimit = req.qlimit_in;
                req.out_qlimit = port.mpl_qlimit;
                req.out_queued_msgs = port.queued_msgs;
                req.out_backpressures = port.backpressures;
                drop(st);

                arg_buf[..MACH_PORT_QLIMIT_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_PORT_QLIMIT_WIRE_LEN)
            }
            MQUEUE_OP_ENQUEUE_USER_MSG => {
                let mut st = self.state.write();
                let hit_backpressure = {
                    let port = st.ports.get_mut(&req.port_name).ok_or(Errno::Enoent)?;
                    if port.queued_msgs >= port.mpl_qlimit {
                        port.backpressures = port.backpressures.saturating_add(1);
                        req.out_qlimit = port.mpl_qlimit;
                        req.out_queued_msgs = port.queued_msgs;
                        req.out_backpressures = port.backpressures;
                        true
                    } else {
                        port.queued_msgs = port.queued_msgs.saturating_add(1);
                        req.out_qlimit = port.mpl_qlimit;
                        req.out_queued_msgs = port.queued_msgs;
                        req.out_backpressures = port.backpressures;
                        false
                    }
                };

                if hit_backpressure {
                    st.qlimit_backpressures = st.qlimit_backpressures.saturating_add(1);
                    drop(st);
                    arg_buf[12..16].copy_from_slice(&req.out_qlimit.to_le_bytes());
                    arg_buf[16..20].copy_from_slice(&req.out_queued_msgs.to_le_bytes());
                    arg_buf[20..24].copy_from_slice(&req.out_backpressures.to_le_bytes());
                    Err(Errno::Eagain)
                } else {
                    st.user_msgs_enqueued = st.user_msgs_enqueued.saturating_add(1);
                    drop(st);
                    arg_buf[..MACH_PORT_QLIMIT_WIRE_LEN].copy_from_slice(&req.encode());
                    Ok(MACH_PORT_QLIMIT_WIRE_LEN)
                }
            }
            MQUEUE_OP_DEQUEUE_MSG => {
                let mut st = self.state.write();
                let port = st.ports.get_mut(&req.port_name).ok_or(Errno::Enoent)?;
                if port.owner_pid != caller_pid {
                    return Err(Errno::Eperm);
                }
                if port.queued_msgs == 0 {
                    req.out_qlimit = port.mpl_qlimit;
                    req.out_queued_msgs = 0;
                    req.out_backpressures = port.backpressures;
                    drop(st);
                    arg_buf[12..16].copy_from_slice(&req.out_qlimit.to_le_bytes());
                    arg_buf[16..20].copy_from_slice(&req.out_queued_msgs.to_le_bytes());
                    arg_buf[20..24].copy_from_slice(&req.out_backpressures.to_le_bytes());
                    return Err(Errno::Eagain);
                }
                port.queued_msgs -= 1;
                req.out_qlimit = port.mpl_qlimit;
                req.out_queued_msgs = port.queued_msgs;
                req.out_backpressures = port.backpressures;
                drop(st);

                arg_buf[..MACH_PORT_QLIMIT_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_PORT_QLIMIT_WIRE_LEN)
            }
            _ => Err(Errno::Einval),
        }
    }
}

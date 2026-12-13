#![forbid(unsafe_code)]

//! Stage M130 (`v25.0.0` Quarter-Bicentennial Milestone GA — 130th Milestone &
//! 26 Intel VT-d IOMMU Domains!) — Darwin `kqueue` Grand Central Dispatch (`GCD`)
//! Completeness (`EVFILT_MACHPORT = -8` Inline Receive & Port-Set Wakeup,
//! `EVFILT_USER = -10` `NOTE_TRIGGER` / `NOTE_FF*` Bitwise Algebra,
//! `EVFILT_SOCK = -13` Socket State Notifications, `#375 kevent_id` Dynamic Workloop Table)
//! & `sysctl [1, 211]` (`kern.kqueue_gcd_v25_summary`).

pub use crate::kqueue_gcd_v25_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

#[derive(Clone, Debug)]
struct GcdWorkloopKnote {
    ident: u64,
    filter: i16,
    flags: u16,
    qos: i32,
    udata: u64,
    watch_fflags: u32,
    user_fflags: u32,
    sock_fflags: u32,
    xflags: u32,
    data: i64,
    ext: [u64; 4],
    inline_msg: Vec<u8>,
    enabled: bool,
    ready: bool,
}

#[derive(Clone, Debug, Default)]
struct WorkloopKqueueState {
    knotes: BTreeMap<(i16, u64), GcdWorkloopKnote>,
}

/// Kernel-wide Stage M130 (`v25.0.0` GA) Darwin `kqueue` Grand Central Dispatch (`GCD`)
/// workloop subsystem managing per-`(pid, kq_id)` `#375 kevent_id` workloop kqueues across
/// `EVFILT_MACHPORT (-8)`, `EVFILT_USER (-10)`, and `EVFILT_SOCK (-13)`.
pub struct KqueueGcdV25Subsystem {
    workloops: IrqRwLock<BTreeMap<(u32, u64), WorkloopKqueueState>>,
    kevent_id_calls: AtomicU64,
    user_triggers: AtomicU64,
    machport_wakeups: AtomicU64,
    sock_events: AtomicU64,
}

impl Default for KqueueGcdV25Subsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl KqueueGcdV25Subsystem {
    /// Constructs a new `KqueueGcdV25Subsystem` with an empty workloop table and zeroed counters.
    pub const fn new() -> Self {
        Self {
            workloops: IrqRwLock::new(BTreeMap::new()),
            kevent_id_calls: AtomicU64::new(0),
            user_triggers: AtomicU64::new(0),
            machport_wakeups: AtomicU64::new(0),
            sock_events: AtomicU64::new(0),
        }
    }

    #[inline]
    const fn is_supported_filter(filter: i16) -> bool {
        matches!(
            filter,
            EVFILT_MACHPORT_DARWIN | EVFILT_USER_DARWIN | EVFILT_SOCK_DARWIN
        )
    }

    fn process_kevent_id_batch_internal(
        &self,
        pid: u32,
        kq_id: u64,
        changelist: &[KeventIdQosWire],
        max_events: usize,
    ) -> BsdResult<(Vec<KeventIdQosWire>, Vec<Vec<u8>>)> {
        if kq_id == 0 {
            return Err(Errno::Einval);
        }
        for ch in changelist {
            if !Self::is_supported_filter(ch.filter) {
                return Err(Errno::Einval);
            }
            if (ch.flags & (EV_ADD_FLAG | EV_DELETE_FLAG)) == (EV_ADD_FLAG | EV_DELETE_FLAG) {
                return Err(Errno::Einval);
            }
        }

        let mut map = self.workloops.write();
        let mut wl = map.get(&(pid, kq_id)).cloned().unwrap_or_default();
        let mut batch_user_triggers = 0u64;

        for ch in changelist {
            let key = (ch.filter, ch.ident);
            if (ch.flags & EV_ADD_FLAG) != 0 {
                if let Some(kn) = wl.knotes.get_mut(&key) {
                    kn.flags = ch.flags;
                    kn.qos = ch.qos;
                    kn.udata = ch.udata;
                    kn.xflags = ch.xflags;
                    kn.ext = ch.ext;
                    kn.enabled = (ch.flags & EV_DISABLE_FLAG) == 0;
                    if ch.filter == EVFILT_USER_DARWIN {
                        kn.user_fflags = apply_evfilt_user_fflags(kn.user_fflags, ch.fflags);
                        if (ch.fflags & NOTE_TRIGGER) != 0 {
                            kn.ready = true;
                            batch_user_triggers += 1;
                        }
                    } else {
                        kn.watch_fflags = ch.fflags;
                    }
                } else {
                    let triggered =
                        ch.filter == EVFILT_USER_DARWIN && (ch.fflags & NOTE_TRIGGER) != 0;
                    if triggered {
                        batch_user_triggers += 1;
                    }
                    let user_ff = if ch.filter == EVFILT_USER_DARWIN {
                        apply_evfilt_user_fflags(0, ch.fflags)
                    } else {
                        0
                    };
                    wl.knotes.insert(
                        key,
                        GcdWorkloopKnote {
                            ident: ch.ident,
                            filter: ch.filter,
                            flags: ch.flags,
                            qos: ch.qos,
                            udata: ch.udata,
                            watch_fflags: if ch.filter == EVFILT_USER_DARWIN {
                                0
                            } else {
                                ch.fflags
                            },
                            user_fflags: user_ff,
                            sock_fflags: 0,
                            xflags: ch.xflags,
                            data: ch.data,
                            ext: ch.ext,
                            inline_msg: Vec::new(),
                            enabled: (ch.flags & EV_DISABLE_FLAG) == 0,
                            ready: triggered,
                        },
                    );
                }
            } else if (ch.flags & EV_DELETE_FLAG) != 0 {
                if wl.knotes.remove(&key).is_none() {
                    return Err(Errno::Enoent);
                }
            } else {
                let Some(kn) = wl.knotes.get_mut(&key) else {
                    return Err(Errno::Enoent);
                };
                if (ch.flags & EV_CLEAR_FLAG) != 0 {
                    kn.flags |= EV_CLEAR_FLAG;
                    if !(ch.filter == EVFILT_USER_DARWIN && (ch.fflags & NOTE_TRIGGER) != 0) {
                        kn.ready = false;
                        kn.user_fflags = 0;
                        kn.sock_fflags = 0;
                        kn.data = 0;
                        kn.inline_msg.clear();
                    }
                }
                if (ch.flags & EV_ONESHOT_FLAG) != 0 {
                    kn.flags |= EV_ONESHOT_FLAG;
                }
                if (ch.flags & EV_DISPATCH_FLAG) != 0 {
                    kn.flags |= EV_DISPATCH_FLAG;
                }
                if (ch.flags & EV_DISABLE_FLAG) != 0 {
                    kn.enabled = false;
                } else if (ch.flags & EV_ENABLE_FLAG) != 0 {
                    kn.enabled = true;
                }
                if ch.qos != 0 {
                    kn.qos = ch.qos;
                }
                if ch.filter == EVFILT_USER_DARWIN {
                    kn.user_fflags = apply_evfilt_user_fflags(kn.user_fflags, ch.fflags);
                    if (ch.fflags & NOTE_TRIGGER) != 0 {
                        kn.ready = true;
                        batch_user_triggers += 1;
                    }
                }
            }
        }

        let mut ready = Vec::new();
        let mut inline_payloads = Vec::new();

        if max_events > 0 {
            let keys: Vec<(i16, u64)> = wl.knotes.keys().copied().collect();
            for key in keys {
                if ready.len() >= max_events {
                    break;
                }
                let remove_oneshot = {
                    let Some(kn) = wl.knotes.get_mut(&key) else {
                        continue;
                    };
                    if !kn.enabled || !kn.ready {
                        continue;
                    }
                    let out_fflags = match kn.filter {
                        EVFILT_USER_DARWIN => kn.user_fflags & NOTE_FFLAGSMASK,
                        EVFILT_SOCK_DARWIN => kn.sock_fflags,
                        EVFILT_MACHPORT_DARWIN => kn.watch_fflags,
                        _ => 0,
                    };
                    ready.push(KeventIdQosWire {
                        ident: kn.ident,
                        filter: kn.filter,
                        flags: kn.flags,
                        qos: kn.qos,
                        udata: kn.udata,
                        fflags: out_fflags,
                        xflags: kn.xflags,
                        data: kn.data,
                        ext: kn.ext,
                    });
                    inline_payloads.push(if kn.filter == EVFILT_MACHPORT_DARWIN {
                        kn.inline_msg.clone()
                    } else {
                        Vec::new()
                    });

                    let is_oneshot = (kn.flags & EV_ONESHOT_FLAG) != 0;
                    if !is_oneshot {
                        if (kn.flags & EV_CLEAR_FLAG) != 0 {
                            kn.ready = false;
                            kn.user_fflags = 0;
                            kn.sock_fflags = 0;
                            kn.data = 0;
                            kn.inline_msg.clear();
                        }
                        if (kn.flags & EV_DISPATCH_FLAG) != 0 {
                            kn.enabled = false;
                            kn.ready = false;
                        }
                    }
                    is_oneshot
                };
                if remove_oneshot {
                    wl.knotes.remove(&key);
                }
            }
        }

        map.insert((pid, kq_id), wl);
        drop(map);

        self.kevent_id_calls.fetch_add(1, Ordering::Relaxed);
        if batch_user_triggers > 0 {
            self.user_triggers
                .fetch_add(batch_user_triggers, Ordering::Relaxed);
        }
        Ok((ready, inline_payloads))
    }

    /// Processes a `#375 kevent_id` changelist and drains up to `max_events` ready workloop events
    /// for `(pid, kq_id)` across `EVFILT_MACHPORT (-8)`, `EVFILT_USER (-10)`, and `EVFILT_SOCK (-13)`.
    pub fn process_kevent_id_batch_raw(
        &self,
        pid: u32,
        kq_id: u64,
        changelist: &[KeventIdQosWire],
        max_events: usize,
    ) -> BsdResult<Vec<KeventIdQosWire>> {
        self.process_kevent_id_batch_internal(pid, kq_id, changelist, max_events)
            .map(|(ready, _)| ready)
    }

    /// Marks a registered `EVFILT_MACHPORT (-8)` knote on `(pid, kq_id)` ready with
    /// `data = inline_msg.len() as i64`, a bounded `<= 256B` inline message payload preview,
    /// and `ext[0]` preview length, incrementing `machport_wakeups`.
    pub fn notify_machport_message_raw(
        &self,
        pid: u32,
        kq_id: u64,
        port_or_pset: u64,
        inline_msg: &[u8],
    ) -> BsdResult<bool> {
        if kq_id == 0 || port_or_pset == 0 {
            return Err(Errno::Einval);
        }
        let mut map = self.workloops.write();
        let Some(wl) = map.get_mut(&(pid, kq_id)) else {
            return Ok(false);
        };
        let Some(kn) = wl.knotes.get_mut(&(EVFILT_MACHPORT_DARWIN, port_or_pset)) else {
            return Ok(false);
        };
        let preview_len = inline_msg.len().min(MAX_MACHPORT_INLINE_PREVIEW_LEN);
        kn.inline_msg.clear();
        kn.inline_msg.extend_from_slice(&inline_msg[..preview_len]);
        kn.data = inline_msg.len() as i64;
        kn.ext[0] = preview_len as u64;
        kn.ready = true;
        drop(map);

        self.machport_wakeups.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    /// Marks a registered `EVFILT_SOCK (-13)` knote on `(pid, kq_id)` ready (`fflags |= note_mask`),
    /// incrementing `sock_events`.
    pub fn notify_socket_event_raw(
        &self,
        pid: u32,
        kq_id: u64,
        sock_ident: u64,
        note_mask: u32,
    ) -> BsdResult<bool> {
        if kq_id == 0 || note_mask == 0 {
            return Err(Errno::Einval);
        }
        let mut map = self.workloops.write();
        let Some(wl) = map.get_mut(&(pid, kq_id)) else {
            return Ok(false);
        };
        let Some(kn) = wl.knotes.get_mut(&(EVFILT_SOCK_DARWIN, sock_ident)) else {
            return Ok(false);
        };
        kn.sock_fflags |= note_mask;
        kn.ready = true;
        drop(map);

        self.sock_events.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    /// Handles XNU BSD `#375 kevent_id(id, changelist, nchanges, eventlist, nevents, data_out, data_available, flags)`.
    pub fn handle_sys_kevent_id(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let id = frame.arg0_rdi;
        let changelist_va = frame.arg1_rsi;
        let nchanges = frame.arg2_rdx as i32;
        let eventlist_va = frame.arg3_r10;
        let nevents = frame.arg4_r8 as i32;
        let data_out_va = frame.arg5_r9;

        if id == 0 || nchanges < 0 || (nchanges as usize) > MAX_KEVENT_ID_CHANGES || nevents < 0 {
            return Err(Errno::Einval);
        }

        let nch = nchanges as usize;
        let max_ev = nevents.max(0) as usize;

        let mut changes = Vec::with_capacity(nch);
        if nch > 0 {
            if changelist_va == 0 {
                return Err(Errno::Efault);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(changelist_va, nch * KEVENT_ID_WIRE_LEN)
                .map_err(Errno::from_kern_return)?;
            for chunk in raw.chunks_exact(KEVENT_ID_WIRE_LEN) {
                let decoded = KeventIdQosWire::decode(chunk).ok_or(Errno::Einval)?;
                changes.push(decoded);
            }
        }

        if max_ev > 0 && eventlist_va == 0 {
            return Err(Errno::Efault);
        }

        let (da_ptr, da_opt_cap) = {
            let mut vm = proc.task.vm.lock();
            let ptr_val = vm
                .read_user_bytes(frame.user_rsp.wrapping_add(8), 8)
                .ok()
                .and_then(|b| {
                    if b.len() == 8 {
                        Some(u64::from_le_bytes([
                            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                        ]))
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let cap_val = if ptr_val != 0 {
                vm.read_user_bytes(ptr_val, 8).ok().and_then(|b| {
                    if b.len() == 8 {
                        Some(u64::from_le_bytes([
                            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                        ]) as usize)
                    } else {
                        None
                    }
                })
            } else {
                None
            };
            let _flags_stack = vm
                .read_user_bytes(frame.user_rsp.wrapping_add(16), 4)
                .ok()
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                .unwrap_or(0);
            (ptr_val, cap_val)
        };

        let (ready, inline_payloads) =
            self.process_kevent_id_batch_internal(proc.pid, id, &changes, max_ev)?;

        if !ready.is_empty() && eventlist_va != 0 {
            let mut out_bytes = Vec::with_capacity(ready.len() * KEVENT_ID_WIRE_LEN);
            for ev in &ready {
                out_bytes.extend_from_slice(&ev.encode());
            }
            proc.task
                .vm
                .lock()
                .write_user_bytes(eventlist_va, &out_bytes)
                .map_err(Errno::from_kern_return)?;
        }

        if data_out_va != 0 {
            let mut cursor = data_out_va;
            let mut rem_cap = da_opt_cap;
            for payload in &inline_payloads {
                if payload.is_empty() {
                    continue;
                }
                let copy_len = match rem_cap {
                    Some(rem) => payload.len().min(rem),
                    None => payload.len(),
                };
                if copy_len > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(cursor, &payload[..copy_len])
                        .map_err(Errno::from_kern_return)?;
                    cursor = cursor.saturating_add(copy_len as u64);
                    if let Some(rem) = rem_cap.as_mut() {
                        *rem = rem.saturating_sub(copy_len);
                    }
                }
            }
            if da_ptr != 0 {
                if let Some(rem) = rem_cap {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(da_ptr, &(rem as u64).to_le_bytes());
                }
            }
        }

        Ok(ready.len() as i64)
    }

    /// Reclaims all dynamic workloop kqueue instances owned by `pid` on process exit.
    pub fn on_process_exit(&self, pid: u32) {
        self.workloops
            .write()
            .retain(|&(owner_pid, _), _| owner_pid != pid);
    }

    #[inline]
    pub fn has_workloop(&self, pid: u32, kq_id: u64) -> bool {
        self.workloops.read().contains_key(&(pid, kq_id))
    }

    pub fn active_workloops_count(&self) -> usize {
        self.workloops.read().len()
    }

    #[inline]
    pub fn kevent_id_calls_count(&self) -> u64 {
        self.kevent_id_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn user_triggers_count(&self) -> u64 {
        self.user_triggers.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn machport_wakeups_count(&self) -> u64 {
        self.machport_wakeups.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn sock_events_count(&self) -> u64 {
        self.sock_events.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.kqueue_gcd_v25_summary` (`[1, 211]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_workloops={} kevent_id_calls={} user_triggers={} machport_wakeups={} sock_events={}",
            RXNU_V25_RELEASE_TAG,
            RXNU_V25_MILESTONE_COUNT,
            RXNU_V25_VTD_DOMAINS,
            RXNU_V25_BSD_SYSCALL_PARITY,
            RXNU_V25_BSD_SYSCALL_PARITY,
            self.active_workloops_count(),
            self.kevent_id_calls_count(),
            self.user_triggers_count(),
            self.machport_wakeups_count(),
            self.sock_events_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase26Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}

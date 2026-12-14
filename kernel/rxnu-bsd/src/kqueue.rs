//! Exact XNU `kqueue` (`#362`), `kevent` (`#363`), `kevent64` (`#369`), and `kevent_qos` (`#374`)
//! subsystem supporting `libdispatch` (`Grand Central Dispatch`), PID 1 `/sbin/launchd`, and Stage M52 `EVFILT_VNODE`:
//! - `EVFILT_READ` (`-1`), `EVFILT_WRITE` (`-2`), `EVFILT_VNODE` (`-4`: `NOTE_DELETE`/`NOTE_WRITE`/`NOTE_EXTEND`/`NOTE_ATTRIB`/`NOTE_LINK`/`NOTE_RENAME`/`NOTE_REVOKE`/`NOTE_FUNLOCK`),
//!   `EVFILT_PROC` (`-5`: `NOTE_EXIT`/`NOTE_FORK`/`NOTE_EXEC`/`NOTE_EXITSTATUS`),
//!   `EVFILT_SIGNAL` (`-6`), `EVFILT_TIMER` (`-7`: real `monotonic_ns()` deadline tracking with `NOTE_SECONDS`/`NOTE_USECONDS`/`NOTE_NSECONDS`/`NOTE_MACHTIME`),
//!   `EVFILT_MACHPORT` (`-8`), `EVFILT_USER` (`-10`), and `EVFILT_WORKLOOP` (`-17`).

use crate::errno::{BsdResult, Errno};
pub use crate::vfs::fsevents_consts::{
    NOTE_ATTRIB, NOTE_DELETE, NOTE_EXTEND, NOTE_FUNLOCK, NOTE_LINK, NOTE_NONE, NOTE_RENAME,
    NOTE_REVOKE, NOTE_VNODE_ALL_MASK, NOTE_WRITE,
};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::{IpcSpace, PortName};

pub const EVFILT_READ: i16 = -1;
pub const EVFILT_WRITE: i16 = -2;
pub const EVFILT_VNODE: i16 = -4;
pub const EVFILT_PROC: i16 = -5;
pub const EVFILT_SIGNAL: i16 = -6;
pub const EVFILT_TIMER: i16 = -7;
pub const EVFILT_MACHPORT: i16 = -8;
pub const EVFILT_USER: i16 = -10;
pub const EVFILT_WORKLOOP: i16 = -17;

pub const NOTE_WL_THREAD_REQUEST: u32 = 0x0000_0001;
pub const NOTE_WL_SYNC_WAIT: u32 = 0x0000_0004;
pub const NOTE_WL_SYNC_WAKE: u32 = 0x0000_0008;
pub const NOTE_WL_UPDATE_QOS: u32 = 0x0000_0010;
pub const NOTE_WL_END_OWNERSHIP: u32 = 0x0000_0020;
pub const NOTE_WL_DISCOVER_OWNER: u32 = 0x0000_0080;
pub const NOTE_WL_IGNORE_ESTALE: u32 = 0x0000_0100;
pub const NOTE_WL_SYNC_IPC: u32 = 0x8000_0000;
pub const EV_EXTIDX_WL_ADDR: usize = 1;
pub const EV_EXTIDX_WL_MASK: usize = 2;
pub const EV_EXTIDX_WL_VALUE: usize = 3;
pub const KEVENT_FLAG_ERROR_EVENTS: u32 = 0x0000_0002;
pub const ESTALE_ERRNO: i64 = 70;
pub const MACH_RCV_MSG_FFLAG: u32 = 0x0000_0002;

pub const EV_ADD: u16 = 0x0001;
pub const EV_DELETE: u16 = 0x0002;
pub const EV_ENABLE: u16 = 0x0004;
pub const EV_DISABLE: u16 = 0x0008;
pub const EV_ONESHOT: u16 = 0x0010;
pub const EV_CLEAR: u16 = 0x0020;
pub const EV_RECEIPT: u16 = 0x0040;
pub const EV_DISPATCH: u16 = 0x0080;
pub const EV_VANISHED: u16 = 0x0200;
pub const EV_ERROR: u16 = 0x4000;

pub const NOTE_TRIGGER: u32 = 0x0100_0000;

// `EVFILT_PROC` fflags (`xnu/bsd/sys/event.h`)
pub const NOTE_EXIT: u32 = 0x8000_0000;
pub const NOTE_FORK: u32 = 0x4000_0000;
pub const NOTE_EXEC: u32 = 0x2000_0000;
pub const NOTE_SIGNAL: u32 = 0x0800_0000;
pub const NOTE_EXITSTATUS: u32 = 0x0400_0000;

// `EVFILT_TIMER` unit & mode fflags (`xnu/bsd/sys/event.h`)
pub const NOTE_SECONDS: u32 = 0x0000_0001;
pub const NOTE_USECONDS: u32 = 0x0000_0002;
pub const NOTE_NSECONDS: u32 = 0x0000_0004;
pub const NOTE_ABSOLUTE: u32 = 0x0000_0008;
pub const NOTE_MACHTIME: u32 = 0x0000_0010;

/// Converts Darwin `EVFILT_TIMER` `(data, fflags)` into `(period_ns, initial_deadline_ns)`.
fn compute_timer_schedule_ns(data: i64, fflags: u32, now_ns: u64) -> (u64, u64) {
    let raw = data.max(0) as u64;
    let unit_ns = if (fflags & NOTE_SECONDS) != 0 {
        raw.saturating_mul(1_000_000_000)
    } else if (fflags & NOTE_USECONDS) != 0 {
        raw.saturating_mul(1_000)
    } else if (fflags & (NOTE_NSECONDS | NOTE_MACHTIME)) != 0 {
        raw
    } else {
        raw.saturating_mul(1_000_000)
    };
    if (fflags & NOTE_ABSOLUTE) != 0 {
        (0, unit_ns)
    } else {
        (unit_ns, now_ns.saturating_add(unit_ns))
    }
}

/// 32-byte Darwin x86_64 `struct kevent` (`#363 kevent`, `#pragma pack(4)`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeventWire {
    pub ident: u64,
    pub filter: i16,
    pub flags: u16,
    pub fflags: u32,
    pub data: i64,
    pub udata: u64,
}

impl KeventWire {
    pub const SIZE: usize = 32;

    pub fn decode(b: &[u8]) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Efault);
        }
        Ok(Self {
            ident: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            filter: i16::from_le_bytes([b[8], b[9]]),
            flags: u16::from_le_bytes([b[10], b[11]]),
            fflags: u32::from_le_bytes(b[12..16].try_into().unwrap()),
            data: i64::from_le_bytes(b[16..24].try_into().unwrap()),
            udata: u64::from_le_bytes(b[24..32].try_into().unwrap()),
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ident.to_le_bytes());
        out.extend_from_slice(&self.filter.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.fflags.to_le_bytes());
        out.extend_from_slice(&self.data.to_le_bytes());
        out.extend_from_slice(&self.udata.to_le_bytes());
    }
}

/// 48-byte `struct kevent64_s` (`bsd/sys/event.h`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Kevent64Wire {
    pub ident: u64,
    pub filter: i16,
    pub flags: u16,
    pub fflags: u32,
    pub data: i64,
    pub udata: u64,
    pub ext: [u64; 2],
}

impl Kevent64Wire {
    pub const SIZE: usize = 48;

    pub fn decode(b: &[u8]) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Efault);
        }
        Ok(Self {
            ident: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            filter: i16::from_le_bytes([b[8], b[9]]),
            flags: u16::from_le_bytes([b[10], b[11]]),
            fflags: u32::from_le_bytes(b[12..16].try_into().unwrap()),
            data: i64::from_le_bytes(b[16..24].try_into().unwrap()),
            udata: u64::from_le_bytes(b[24..32].try_into().unwrap()),
            ext: [
                u64::from_le_bytes(b[32..40].try_into().unwrap()),
                u64::from_le_bytes(b[40..48].try_into().unwrap()),
            ],
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ident.to_le_bytes());
        out.extend_from_slice(&self.filter.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.fflags.to_le_bytes());
        out.extend_from_slice(&self.data.to_le_bytes());
        out.extend_from_slice(&self.udata.to_le_bytes());
        out.extend_from_slice(&self.ext[0].to_le_bytes());
        out.extend_from_slice(&self.ext[1].to_le_bytes());
    }
}

/// 72-byte `struct kevent_qos_s` (`bsd/sys/event_private.h`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeventQosWire {
    pub ident: u64,
    pub filter: i16,
    pub flags: u16,
    pub qos: i32,
    pub udata: u64,
    pub fflags: u32,
    pub xflags: u32,
    pub data: i64,
    pub ext: [u64; 4],
}

impl KeventQosWire {
    pub const SIZE: usize = 72;

    pub fn decode(b: &[u8]) -> BsdResult<Self> {
        if b.len() < Self::SIZE {
            return Err(Errno::Efault);
        }
        Ok(Self {
            ident: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            filter: i16::from_le_bytes([b[8], b[9]]),
            flags: u16::from_le_bytes([b[10], b[11]]),
            qos: i32::from_le_bytes(b[12..16].try_into().unwrap()),
            udata: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            fflags: u32::from_le_bytes(b[24..28].try_into().unwrap()),
            xflags: u32::from_le_bytes(b[28..32].try_into().unwrap()),
            data: i64::from_le_bytes(b[32..40].try_into().unwrap()),
            ext: [
                u64::from_le_bytes(b[40..48].try_into().unwrap()),
                u64::from_le_bytes(b[48..56].try_into().unwrap()),
                u64::from_le_bytes(b[56..64].try_into().unwrap()),
                u64::from_le_bytes(b[64..72].try_into().unwrap()),
            ],
        })
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ident.to_le_bytes());
        out.extend_from_slice(&self.filter.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.qos.to_le_bytes());
        out.extend_from_slice(&self.udata.to_le_bytes());
        out.extend_from_slice(&self.fflags.to_le_bytes());
        out.extend_from_slice(&self.xflags.to_le_bytes());
        out.extend_from_slice(&self.data.to_le_bytes());
        for &e in &self.ext {
            out.extend_from_slice(&e.to_le_bytes());
        }
    }
}

#[derive(Debug, Clone)]
struct Knote {
    ident: u64,
    filter: i16,
    flags: u16,
    qos: i32,
    udata: u64,
    watch_fflags: u32,
    pending_fflags: u32,
    data: i64,
    ext: [u64; 4],
    vnode_path: Option<String>,
    timer_period_ns: u64,
    timer_deadline_ns: u64,
    triggered: bool,
    enabled: bool,
}

/// Kernel `kqueue` instance supporting `kevent` (`#363`), `kevent64` (`#369`) & `kevent_qos` (`#374`).
pub struct KqueueInstance {
    notes: IrqSpinLock<BTreeMap<(i16, u64), Knote>>,
}

impl KqueueInstance {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            notes: IrqSpinLock::new(BTreeMap::new()),
        })
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.notes.lock().is_empty()
    }

    pub fn has_active_workloop_sync_owner(
        &self,
        wlh_id: u64,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
    ) -> bool {
        let Some(read_fn) = vm_read_u64 else {
            return false;
        };
        let g = self.notes.lock();
        for (&(filt, ident), kn) in g.iter() {
            if filt == EVFILT_WORKLOOP
                && ident != wlh_id
                && (kn.watch_fflags & NOTE_WL_SYNC_WAKE) != 0
            {
                return true;
            }
        }
        if let Some(kn) = g.get(&(EVFILT_WORKLOOP, wlh_id)) {
            let wl_addr = kn.ext[EV_EXTIDX_WL_ADDR];
            if wl_addr >= 0x1000 {
                if let Some(dq_state) = read_fn(wl_addr) {
                    if (dq_state >> 32) != 0
                        && (dq_state & crate::psynch_consts::DISPATCH_QUEUE_DRAIN_OWNER_MASK) != 0
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub fn is_workloop_sync_wait_pending(&self, waiter_ident: u64) -> bool {
        let g = self.notes.lock();
        g.get(&(EVFILT_WORKLOOP, waiter_ident)).map_or(false, |kn| {
            (kn.watch_fflags & NOTE_WL_SYNC_WAIT) != 0
                && (kn.watch_fflags & NOTE_WL_SYNC_WAKE) == 0
        })
    }

    /// Delivers an `EVFILT_PROC` lifecycle notification (`NOTE_EXIT`, `NOTE_FORK`, `NOTE_EXEC`, `NOTE_SIGNAL`).
    pub fn notify_proc_event(&self, pid: u32, event_fflag: u32, status_or_child_data: i64) {
        let mut g = self.notes.lock();
        if let Some(kn) = g.get_mut(&(EVFILT_PROC, pid as u64)) {
            let mask = if kn.watch_fflags == 0 {
                NOTE_EXIT
            } else {
                kn.watch_fflags
            };
            if (mask & event_fflag) != 0
                || (event_fflag == NOTE_EXIT && (mask & NOTE_EXITSTATUS) != 0)
            {
                kn.pending_fflags |= event_fflag | (mask & NOTE_EXITSTATUS);
                kn.data = status_or_child_data;
                kn.triggered = true;
            }
        }
    }

    pub fn notify_proc_exit(&self, pid: u32, exit_status: i32) {
        self.notify_proc_event(pid, NOTE_EXIT, exit_status as i64);
    }

    /// Delivers an `EVFILT_SIGNAL` knote notification when `signo` is posted to the process.
    pub fn notify_signal(&self, signo: u32) {
        let mut g = self.notes.lock();
        if let Some(kn) = g.get_mut(&(EVFILT_SIGNAL, signo as u64)) {
            kn.data = kn.data.saturating_add(1).max(1);
            kn.triggered = true;
        }
    }

    /// Delivers an `EVFILT_VNODE` notification (`NOTE_DELETE`/`NOTE_WRITE`/`NOTE_EXTEND`/`NOTE_ATTRIB`/
    /// `NOTE_LINK`/`NOTE_RENAME`/`NOTE_REVOKE`/`NOTE_FUNLOCK`) to all knotes watching `canonical_path`.
    pub fn notify_vnode_event(&self, canonical_path: &str, vnode_fflags: u32) {
        let mut g = self.notes.lock();
        for (&(filt, _), kn) in g.iter_mut() {
            if filt == EVFILT_VNODE && kn.vnode_path.as_deref() == Some(canonical_path) {
                let matched = kn.watch_fflags & vnode_fflags;
                if matched != 0 {
                    kn.pending_fflags |= matched;
                    kn.triggered = true;
                }
            }
        }
    }

    /// Fires `NOTE_RENAME` on all `EVFILT_VNODE` knotes attached to `old_canonical` and updates
    /// their bound vnode path to `new_canonical` so subsequent writes/unlinks continue tracking the open vnode!
    pub fn notify_vnode_rename(&self, old_canonical: &str, new_canonical: &str) {
        let mut g = self.notes.lock();
        for (&(filt, _), kn) in g.iter_mut() {
            if filt == EVFILT_VNODE && kn.vnode_path.as_deref() == Some(old_canonical) {
                kn.vnode_path = Some(String::from(new_canonical));
                if (kn.watch_fflags & NOTE_RENAME) != 0 {
                    kn.pending_fflags |= NOTE_RENAME;
                    kn.triggered = true;
                }
            }
        }
    }

    /// Returns the earliest `monotonic_ns()` deadline among enabled `EVFILT_TIMER` knotes, if any.
    pub fn earliest_timer_deadline_ns(&self) -> Option<u64> {
        let g = self.notes.lock();
        g.values()
            .filter(|kn| kn.enabled && kn.filter == EVFILT_TIMER)
            .map(|kn| kn.timer_deadline_ns)
            .min()
    }

    pub fn process_qos_changes_and_poll(
        &self,
        ipc: &IpcSpace,
        changes: &[KeventQosWire],
        max_events: usize,
    ) -> Vec<KeventQosWire> {
        self.process_qos_with_fd_poll(ipc, None, changes, max_events)
    }

    pub fn set_knote_enabled(&self, filter: i16, ident: u64, enabled: bool) {
        if let Some(kn) = self.notes.lock().get_mut(&(filter, ident)) {
            kn.enabled = enabled;
        }
    }

    pub fn process_qos_with_fd_poll(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        changes: &[KeventQosWire],
        max_events: usize,
    ) -> Vec<KeventQosWire> {
        self.process_qos_full(ipc, fd_poll, None, changes, max_events, false)
    }

    pub fn process_workq_qos_bucket(&self, ipc: &IpcSpace, fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>, event_mgr_bucket: bool, max_events: usize) -> Vec<KeventQosWire> {
        self.process_qos_inner(ipc, fd_poll, None, None, &[], max_events, false, Some(event_mgr_bucket))
    }

    pub fn process_qos_full(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        changes: &[KeventQosWire],
        max_events: usize,
        error_events_only: bool,
    ) -> Vec<KeventQosWire> {
        self.process_qos_inner(ipc, fd_poll, None, vm_read_u64, changes, max_events, error_events_only, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn process_qos_with_vnode(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        changes: &[KeventQosWire],
        max_events: usize,
        error_events_only: bool,
    ) -> Vec<KeventQosWire> {
        self.process_qos_inner(ipc, fd_poll, fd_vnode_path, vm_read_u64, changes, max_events, error_events_only, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn process_qos_inner(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        vm_read_u64: Option<&dyn Fn(u64) -> Option<u64>>,
        changes: &[KeventQosWire],
        max_events: usize,
        error_events_only: bool,
        event_mgr_filter: Option<bool>,
    ) -> Vec<KeventQosWire> {
        let mut g = self.notes.lock();
        let mut ready = Vec::new();
        let now_ns = monotonic_ns();

        for raw_ch in changes {
            let mut ch = *raw_ch;
            let key = (ch.filter, ch.ident);

            if ch.filter == EVFILT_WORKLOOP && ch.ext[EV_EXTIDX_WL_ADDR] >= 0x1000 {
                if let Some(read_u64) = vm_read_u64 {
                    if let Some(actual) = read_u64(ch.ext[EV_EXTIDX_WL_ADDR]) {
                        let expected = ch.ext[EV_EXTIDX_WL_VALUE];
                        let mask = ch.ext[EV_EXTIDX_WL_MASK];
                        ch.ext[EV_EXTIDX_WL_VALUE] = actual;
                        if mask != 0 && (actual & mask) != (expected & mask) {
                            if (ch.fflags & NOTE_WL_IGNORE_ESTALE) == 0 {
                                if max_events > 0 && ready.len() < max_events {
                                    ready.push(KeventQosWire {
                                        ident: ch.ident,
                                        filter: ch.filter,
                                        flags: ch.flags | EV_ERROR,
                                        qos: ch.qos,
                                        udata: ch.udata,
                                        fflags: ch.fflags,
                                        xflags: 0,
                                        data: ESTALE_ERRNO,
                                        ext: ch.ext,
                                    });
                                }
                            } else if !error_events_only
                                && max_events > 0
                                && ready.len() < max_events
                                && (ch.flags & EV_RECEIPT) != 0
                            {
                                ready.push(KeventQosWire {
                                    ident: ch.ident,
                                    filter: ch.filter,
                                    flags: EV_ERROR,
                                    qos: ch.qos,
                                    udata: ch.udata,
                                    fflags: 0,
                                    xflags: 0,
                                    data: 0,
                                    ext: [0; 4],
                                });
                            }
                            continue;
                        }
                    }
                }
            }

            if (ch.flags & EV_DELETE) != 0 {
                let removed = g.remove(&key);
                if removed.is_none()
                    && matches!(ch.filter, EVFILT_WORKLOOP | EVFILT_VNODE)
                    && (ch.flags & EV_ADD) == 0
                {
                    if max_events > 0 && ready.len() < max_events {
                        ready.push(KeventQosWire {
                            ident: ch.ident,
                            filter: ch.filter,
                            flags: ch.flags | EV_ERROR,
                            qos: ch.qos,
                            udata: ch.udata,
                            fflags: ch.fflags,
                            xflags: 0,
                            data: Errno::Enoent.code() as i64,
                            ext: ch.ext,
                        });
                    }
                    continue;
                }
                if !error_events_only && max_events > 0 && ready.len() < max_events && (ch.flags & EV_RECEIPT) != 0 {
                    ready.push(KeventQosWire {
                        ident: ch.ident,
                        filter: ch.filter,
                        flags: EV_ERROR,
                        qos: ch.qos,
                        udata: ch.udata,
                        fflags: 0,
                        xflags: 0,
                        data: 0,
                        ext: [0; 4],
                    });
                }
                continue;
            }
            if (ch.flags & EV_ADD) != 0 {
                let resolved_vnode = if ch.filter == EVFILT_VNODE {
                    if let Some(vpath_fn) = fd_vnode_path {
                        match vpath_fn(ch.ident as i32) {
                            Some(p) => Some(p),
                            None => {
                                if max_events > 0 && ready.len() < max_events {
                                    ready.push(KeventQosWire {
                                        ident: ch.ident,
                                        filter: ch.filter,
                                        flags: ch.flags | EV_ERROR,
                                        qos: ch.qos,
                                        udata: ch.udata,
                                        fflags: ch.fflags,
                                        xflags: 0,
                                        data: Errno::Ebadf.code() as i64,
                                        ext: ch.ext,
                                    });
                                }
                                continue;
                            }
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                let (period_ns, deadline_ns) = if ch.filter == EVFILT_TIMER {
                    compute_timer_schedule_ns(ch.data, ch.fflags, now_ns)
                } else {
                    (0, 0)
                };
                let timer_immediate = ch.filter == EVFILT_TIMER && now_ns >= deadline_ns;
                let entry = g.entry(key).or_insert(Knote {
                    ident: ch.ident,
                    filter: ch.filter,
                    flags: ch.flags,
                    qos: ch.qos,
                    udata: ch.udata,
                    watch_fflags: ch.fflags & !NOTE_TRIGGER,
                    pending_fflags: 0,
                    data: if ch.filter == EVFILT_SIGNAL { 0 } else { ch.data },
                    ext: ch.ext,
                    vnode_path: resolved_vnode.clone(),
                    timer_period_ns: period_ns,
                    timer_deadline_ns: deadline_ns,
                    triggered: timer_immediate,
                    enabled: (ch.flags & EV_DISABLE) == 0,
                });
                let prev_wl_sync = if ch.filter == EVFILT_WORKLOOP
                    && (ch.fflags & NOTE_WL_END_OWNERSHIP) == 0
                {
                    entry.watch_fflags & (NOTE_WL_SYNC_WAIT | NOTE_WL_SYNC_WAKE)
                } else {
                    0
                };
                entry.flags = ch.flags;
                entry.qos = ch.qos;
                entry.udata = ch.udata;
                entry.watch_fflags = (ch.fflags & !NOTE_TRIGGER) | prev_wl_sync;
                entry.ext = ch.ext;
                if resolved_vnode.is_some() {
                    entry.vnode_path = resolved_vnode;
                }
                if ch.filter == EVFILT_TIMER {
                    entry.timer_period_ns = period_ns;
                    entry.timer_deadline_ns = deadline_ns;
                    entry.triggered = timer_immediate;
                }
                if ch.filter == EVFILT_VNODE && (ch.flags & EV_CLEAR) != 0 {
                    entry.pending_fflags = 0;
                    entry.triggered = false;
                }
                if ch.filter == EVFILT_USER {
                    entry.pending_fflags = crate::macos_cli_go_py_consts::apply_evfilt_user_fflags(
                        entry.pending_fflags,
                        ch.fflags,
                    );
                    if (ch.fflags & NOTE_TRIGGER) != 0 {
                        entry.triggered = true;
                    }
                }
                if (ch.flags & EV_DISABLE) != 0 {
                    entry.enabled = false;
                } else if (ch.flags & EV_ENABLE) != 0 || (ch.flags & EV_ADD) != 0 {
                    entry.enabled = true;
                }
            } else if (ch.flags & EV_DISABLE) != 0 {
                if let Some(kn) = g.get_mut(&key) {
                    kn.enabled = false;
                }
            } else if (ch.flags & EV_ENABLE) != 0 {
                if let Some(kn) = g.get_mut(&key) {
                    kn.enabled = true;
                    if ch.qos != 0 {
                        kn.qos = ch.qos;
                    }
                    if ch.udata != 0 {
                        kn.udata = ch.udata;
                    }
                    if ch.fflags != 0 {
                        kn.watch_fflags = ch.fflags & !NOTE_TRIGGER;
                    }
                    if ch.ext != [0; 4] {
                        kn.ext = ch.ext;
                    }
                    if ch.filter == EVFILT_TIMER && ch.data != 0 {
                        let (p_ns, d_ns) = compute_timer_schedule_ns(ch.data, ch.fflags, now_ns);
                        kn.timer_period_ns = p_ns;
                        kn.timer_deadline_ns = d_ns;
                        kn.triggered = now_ns >= d_ns;
                    }
                }
            }

            if ch.filter == EVFILT_WORKLOOP {
                if (ch.fflags & NOTE_WL_END_OWNERSHIP) != 0 {
                    for (&(filt, _), okn) in g.iter_mut() {
                        if filt == EVFILT_WORKLOOP {
                            okn.watch_fflags &= !NOTE_WL_SYNC_WAKE;
                        }
                    }
                }
                if let Some(kn) = g.get_mut(&key) {
                    if (ch.fflags & NOTE_WL_SYNC_WAKE) != 0 {
                        kn.watch_fflags |= NOTE_WL_SYNC_WAKE;
                    }
                    if (ch.fflags & NOTE_WL_THREAD_REQUEST) != 0 && (ch.flags & EV_DISABLE) == 0 {
                        kn.triggered = true;
                        kn.pending_fflags = ch.fflags;
                    } else if (ch.fflags & NOTE_WL_END_OWNERSHIP) != 0
                        && (ch.fflags & NOTE_WL_THREAD_REQUEST) != 0
                    {
                        kn.triggered = false;
                    }
                }
            }
            if ch.filter == EVFILT_USER && (ch.flags & (EV_ADD | EV_DELETE)) == 0 {
                if let Some(kn) = g.get_mut(&key) {
                    kn.pending_fflags = crate::macos_cli_go_py_consts::apply_evfilt_user_fflags(
                        kn.pending_fflags,
                        ch.fflags,
                    );
                    if (ch.fflags & NOTE_TRIGGER) != 0 {
                        kn.triggered = true;
                    }
                } else {
                    if max_events > 0 && ready.len() < max_events {
                        ready.push(KeventQosWire {
                            ident: ch.ident,
                            filter: ch.filter,
                            flags: EV_ERROR,
                            qos: ch.qos,
                            udata: ch.udata,
                            fflags: 0,
                            xflags: 0,
                            data: Errno::Enoent.code() as i64,
                            ext: ch.ext,
                        });
                    }
                    continue;
                }
            }
            if !error_events_only && max_events > 0 && ready.len() < max_events && (ch.flags & EV_RECEIPT) != 0 {
                ready.push(KeventQosWire {
                    ident: ch.ident,
                    filter: ch.filter,
                    flags: EV_ERROR,
                    qos: ch.qos,
                    udata: ch.udata,
                    fflags: 0,
                    xflags: 0,
                    data: 0,
                    ext: [0; 4],
                });
            }
        }

        if max_events == 0 || error_events_only {
            return ready;
        }
        let poll_now_ns = monotonic_ns();
        let keys: Vec<(i16, u64)> = g.keys().copied().collect();
        for key in keys {
            if ready.len() >= max_events {
                break;
            }
            let remove_oneshot = {
                let Some(kn) = g.get_mut(&key) else {
                    continue;
                };
                if !kn.enabled {
                    continue;
                }
                if let Some(want_mgr) = event_mgr_filter {
                    let is_mgr = ((kn.qos as u32) & crate::psynch_consts::PTHREAD_PRIORITY_EVENT_MANAGER_FLAG) != 0;
                    if is_mgr != want_mgr {
                        continue;
                    }
                }

                if let Some(poll_fn) = fd_poll {
                    if kn.filter == EVFILT_READ {
                        let (readable, _) = poll_fn(kn.ident as i32);
                        if readable > 0 {
                            kn.data = readable as i64;
                            kn.triggered = true;
                        } else {
                            kn.triggered = false;
                        }
                    } else if kn.filter == EVFILT_WRITE {
                        let (_, writable) = poll_fn(kn.ident as i32);
                        if writable {
                            kn.data = 4096;
                            kn.triggered = true;
                        } else {
                            kn.triggered = false;
                        }
                    }
                }

                if kn.filter == EVFILT_MACHPORT {
                    let pname = PortName(kn.ident as u32);
                    let pending = ipc
                        .pending_messages_on_port_or_pset(pname)
                        .or_else(|_| {
                            ipc.lookup_receive_or_send(pname)
                                .map(|p| p.pending_messages())
                        })
                        .unwrap_or(0);
                    if pending > 0 {
                        if (kn.watch_fflags & MACH_RCV_MSG_FFLAG) == 0 {
                            let member_pn = ipc
                                .first_ready_member_on_port_or_pset(pname)
                                .unwrap_or(pname);
                            kn.data = member_pn.raw() as i64;
                        } else {
                            kn.data = pending as i64;
                        }
                        kn.triggered = true;
                    } else {
                        kn.triggered = false;
                    }
                }

                if kn.filter == EVFILT_TIMER {
                    if poll_now_ns >= kn.timer_deadline_ns {
                        let elapsed = poll_now_ns.saturating_sub(kn.timer_deadline_ns);
                        let expirations = if kn.timer_period_ns > 0 {
                            (elapsed / kn.timer_period_ns).saturating_add(1)
                        } else {
                            1
                        };
                        kn.data = expirations as i64;
                        kn.triggered = true;
                        if kn.timer_period_ns > 0 {
                            kn.timer_deadline_ns = poll_now_ns.saturating_add(kn.timer_period_ns);
                        } else {
                            kn.timer_deadline_ns = u64::MAX;
                        }
                    } else {
                        kn.triggered = false;
                    }
                }

                if !kn.triggered {
                    continue;
                }

                if kn.filter == EVFILT_WORKLOOP
                    && (kn.watch_fflags & NOTE_WL_THREAD_REQUEST) != 0
                    && kn.ext[EV_EXTIDX_WL_ADDR] >= 0x1000
                {
                    if let Some(read_fn) = vm_read_u64 {
                        if let Some(dq_state) = read_fn(kn.ext[EV_EXTIDX_WL_ADDR]) {
                            if (dq_state >> 32) != 0 {
                                if (dq_state
                                    & crate::psynch_consts::DISPATCH_QUEUE_DRAIN_OWNER_MASK)
                                    != 0
                                {
                                    continue;
                                }
                                let is_base_wlh = (dq_state
                                    & crate::psynch_consts::DISPATCH_QUEUE_ROLE_MASK)
                                    == crate::psynch_consts::DISPATCH_QUEUE_ROLE_BASE_WLH;
                                let is_enqueued = (dq_state
                                    & crate::psynch_consts::DISPATCH_QUEUE_ENQUEUED)
                                    != 0;
                                let on_mgr = (dq_state
                                    & crate::psynch_consts::DISPATCH_QUEUE_ENQUEUED_ON_MGR)
                                    != 0;
                                if !is_base_wlh || !is_enqueued || on_mgr {
                                    kn.triggered = false;
                                    kn.pending_fflags = 0;
                                    continue;
                                }
                            }
                        }
                    }
                }

                let out_fflags = if kn.filter == EVFILT_MACHPORT
                    && (kn.watch_fflags & MACH_RCV_MSG_FFLAG) == 0
                {
                    0
                } else if kn.filter == EVFILT_USER {
                    kn.pending_fflags & 0x00FF_FFFF
                } else if kn.pending_fflags != 0 {
                    kn.pending_fflags
                } else {
                    kn.watch_fflags
                };

                let proc_exit_flag = if kn.filter == EVFILT_PROC && (out_fflags & NOTE_EXIT) != 0 {
                    EV_ONESHOT
                } else {
                    0
                };
                ready.push(KeventQosWire {
                    ident: kn.ident,
                    filter: kn.filter,
                    flags: (kn.flags & !EV_VANISHED) | proc_exit_flag,
                    qos: kn.qos,
                    udata: kn.udata,
                    fflags: out_fflags,
                    xflags: 0,
                    data: kn.data,
                    ext: kn.ext,
                });

                if kn.filter == EVFILT_USER {
                    kn.triggered = false;
                    if (kn.flags & EV_CLEAR) != 0 {
                        kn.pending_fflags = 0;
                    }
                } else if (kn.flags & EV_CLEAR) != 0
                    || matches!(
                        kn.filter,
                        EVFILT_MACHPORT
                            | EVFILT_WORKLOOP
                            | EVFILT_TIMER
                            | EVFILT_SIGNAL
                            | EVFILT_PROC
                    )
                {
                    kn.triggered = false;
                    kn.pending_fflags = 0;
                    if kn.filter == EVFILT_SIGNAL {
                        kn.data = 0;
                    }
                }
                if (kn.flags & EV_DISPATCH) != 0 {
                    kn.enabled = false;
                }
                (kn.flags & EV_ONESHOT) != 0
                    || (kn.filter == EVFILT_PROC && (out_fflags & NOTE_EXIT) != 0)
            };
            if remove_oneshot {
                g.remove(&key);
            }
        }
        ready
    }

    pub fn process_kevent64_changes_and_poll(
        &self,
        ipc: &IpcSpace,
        changes: &[Kevent64Wire],
        max_events: usize,
    ) -> Vec<Kevent64Wire> {
        self.process_kevent64_with_fd_poll(ipc, None, changes, max_events)
    }

    pub fn process_kevent64_with_fd_poll(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        changes: &[Kevent64Wire],
        max_events: usize,
    ) -> Vec<Kevent64Wire> {
        self.process_kevent64_with_vnode(ipc, fd_poll, None, changes, max_events)
    }

    pub fn process_kevent64_with_vnode(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        changes: &[Kevent64Wire],
        max_events: usize,
    ) -> Vec<Kevent64Wire> {
        let qos_changes: Vec<KeventQosWire> = changes
            .iter()
            .map(|c| KeventQosWire {
                ident: c.ident,
                filter: c.filter,
                flags: c.flags,
                qos: 0,
                udata: c.udata,
                fflags: c.fflags,
                xflags: 0,
                data: c.data,
                ext: [c.ext[0], c.ext[1], 0, 0],
            })
            .collect();
        self.process_qos_with_vnode(ipc, fd_poll, fd_vnode_path, None, &qos_changes, max_events, false)
        .into_iter()
        .map(|q| Kevent64Wire {
            ident: q.ident,
            filter: q.filter,
            flags: q.flags,
            fflags: q.fflags,
            data: q.data,
            udata: q.udata,
            ext: [q.ext[0], q.ext[1]],
        })
        .collect()
    }

    pub fn process_kevent_with_fd_poll(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        changes: &[KeventWire],
        max_events: usize,
    ) -> Vec<KeventWire> {
        self.process_kevent_with_vnode(ipc, fd_poll, None, changes, max_events)
    }

    pub fn process_kevent_with_vnode(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        changes: &[KeventWire],
        max_events: usize,
    ) -> Vec<KeventWire> {
        let qos_changes: Vec<KeventQosWire> = changes
            .iter()
            .map(|c| KeventQosWire {
                ident: c.ident,
                filter: c.filter,
                flags: c.flags,
                qos: 0,
                udata: c.udata,
                fflags: c.fflags,
                xflags: 0,
                data: c.data,
                ext: [0; 4],
            })
            .collect();
        self.process_qos_with_vnode(ipc, fd_poll, fd_vnode_path, None, &qos_changes, max_events, false)
        .into_iter()
        .map(|q| KeventWire {
            ident: q.ident,
            filter: q.filter,
            flags: q.flags,
            fflags: q.fflags,
            data: q.data,
            udata: q.udata,
        })
        .collect()
    }
}

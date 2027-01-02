//! Darwin XNU `kqueue` (`#362`), `kevent` (`#363`), `kevent64` (`#369`), and `kevent_qos` (`#374`)
//! filter identifiers (`EVFILT_*`), event flags (`EV_*`), filter flags (`NOTE_*`, `KEVENT_FLAG_*`),
//! and binary wire codecs (`KeventWire`, `Kevent64Wire`, `KeventQosWire`).

use crate::errno::{BsdResult, Errno};
pub use crate::vfs::fsevents_consts::{
    NOTE_ATTRIB, NOTE_DELETE, NOTE_EXTEND, NOTE_FUNLOCK, NOTE_LEASE_DOWNGRADE, NOTE_LEASE_RELEASE,
    NOTE_LINK, NOTE_NONE, NOTE_RENAME, NOTE_REVOKE, NOTE_VNODE_ALL_MASK, NOTE_WRITE,
};
use alloc::vec::Vec;

pub const EVFILT_READ: i16 = -1;
pub const EVFILT_WRITE: i16 = -2;
pub const EVFILT_AIO: i16 = -3;
pub const EVFILT_VNODE: i16 = -4;
pub const EVFILT_PROC: i16 = -5;
pub const EVFILT_SIGNAL: i16 = -6;
pub const EVFILT_TIMER: i16 = -7;
pub const EVFILT_MACHPORT: i16 = -8;
pub const EVFILT_FS: i16 = -9;
pub const EVFILT_USER: i16 = -10;
pub const EVFILT_VM: i16 = -12;
pub const EVFILT_SOCK: i16 = -13;
pub const EVFILT_MEMORYSTATUS: i16 = -14;
pub const EVFILT_EXCEPT: i16 = -15;
pub const EVFILT_NW_CHANNEL: i16 = -16;
pub const EVFILT_WORKLOOP: i16 = -17;
pub const EVFILT_EXCLAVES_NOTIFICATION: i16 = -18;
pub const EVFILT_SYSCOUNT: i16 = 18;
pub const EVFILT_THREADMARKER: i16 = EVFILT_SYSCOUNT;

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
pub const KEVENT_FLAG_NONE: u32 = 0x0000_0000;
pub const KEVENT_FLAG_IMMEDIATE: u32 = 0x0000_0001;
pub const KEVENT_FLAG_ERROR_EVENTS: u32 = 0x0000_0002;
pub const KEVENT_FLAG_STACK_EVENTS: u32 = 0x0000_0004;
pub const KEVENT_FLAG_STACK_DATA: u32 = 0x0000_0008;
pub const KEVENT_FLAG_WORKQ: u32 = 0x0000_0020;
pub const KEVENT_FLAG_LEGACY32: u32 = 0x0000_0040;
pub const KEVENT_FLAG_WORKQ_MANAGER: u32 = 0x0000_0200;
pub const KEVENT_FLAG_WORKLOOP: u32 = 0x0000_0400;
pub const KEVENT_FLAG_WORKLOOP_SERVICER_ATTACH: u32 = 0x0000_8000;
pub const KEVENT_FLAG_WORKLOOP_SERVICER_DETACH: u32 = 0x0001_0000;
pub const KEVENT_FLAG_PARKING: u32 = 0x0000_0800;
pub const KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST: u32 = 0x0002_0000;
pub const KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST: u32 = 0x0004_0000;
pub const WQ_FLAG_THREAD_COOPERATIVE: u32 = 0x0100_0000;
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
pub const EV_UDATA_SPECIFIC: u16 = 0x0100;
pub const EV_DISPATCH2: u16 = EV_DISPATCH | EV_UDATA_SPECIFIC;
pub const EV_VANISHED: u16 = 0x0200;
pub const EV_SYSFLAGS: u16 = 0xF000;
pub const EV_FLAG0: u16 = 0x1000;
pub const EV_FLAG1: u16 = 0x2000;
pub const EV_POLL: u16 = EV_FLAG0;
pub const EV_OOBAND: u16 = EV_FLAG1;
pub const EV_ERROR: u16 = 0x4000;
pub const EV_EOF: u16 = 0x8000;

// `EVFILT_USER` (`-10`) trigger & fflags control masks (`xnu-12377.121.6/bsd/sys/event.h:212-226`)
pub const NOTE_TRIGGER: u32 = 0x0100_0000;
pub const NOTE_FFNOP: u32 = 0x0000_0000;
pub const NOTE_FFAND: u32 = 0x4000_0000;
pub const NOTE_FFOR: u32 = 0x8000_0000;
pub const NOTE_FFCOPY: u32 = 0xC000_0000;
pub const NOTE_FFCTRLMASK: u32 = 0xC000_0000;
pub const NOTE_FFLAGSMASK: u32 = 0x00FF_FFFF;

// `EVFILT_READ` / `EVFILT_WRITE` & `EVFILT_EXCEPT` fflags (`xnu/bsd/sys/event.h:234-237`)
pub const NOTE_LOWAT: u32 = 0x0000_0001;
pub const NOTE_OOB: u32 = 0x0000_0002;

// `EVFILT_PROC` fflags (`xnu/bsd/sys/event.h`)
pub const NOTE_EXIT: u32 = 0x8000_0000;
pub const NOTE_FORK: u32 = 0x4000_0000;
pub const NOTE_EXEC: u32 = 0x2000_0000;
pub const NOTE_REAP: u32 = 0x1000_0000;
pub const NOTE_SIGNAL: u32 = 0x0800_0000;
pub const NOTE_EXITSTATUS: u32 = 0x0400_0000;
pub const NOTE_EXIT_DETAIL: u32 = 0x0200_0000;
pub const NOTE_PDATAMASK: u32 = 0x000F_FFFF;
pub const NOTE_PCTRLMASK: u32 = !NOTE_PDATAMASK;
pub const NOTE_EXIT_DETAIL_MASK: u32 = 0x0007_0000;
pub const NOTE_EXIT_DECRYPTFAIL: u32 = 0x0001_0000;
pub const NOTE_EXIT_MEMORY: u32 = 0x0002_0000;
pub const NOTE_EXIT_CSERROR: u32 = 0x0004_0000;
pub const NOTE_EXIT_REPARENTED: u32 = 0x0008_0000;
pub const NOTE_TRACK: u32 = 0x0000_0001;
pub const NOTE_TRACKERR: u32 = 0x0000_0002;
pub const NOTE_CHILD: u32 = 0x0000_0004;

// `EVFILT_VM` (`-12`) fflags (`xnu/bsd/sys/event.h:298-301`)
pub const NOTE_VM_PRESSURE: u32 = 0x8000_0000;
pub const NOTE_VM_PRESSURE_TERMINATE: u32 = 0x4000_0000;
pub const NOTE_VM_PRESSURE_SUDDEN_TERMINATE: u32 = 0x2000_0000;
pub const NOTE_VM_ERROR: u32 = 0x1000_0000;
pub const NOTE_VM_ALL_MASK: u32 =
    NOTE_VM_PRESSURE | NOTE_VM_PRESSURE_TERMINATE | NOTE_VM_PRESSURE_SUDDEN_TERMINATE | NOTE_VM_ERROR;

// `EVFILT_TIMER` unit & mode fflags (`xnu/bsd/sys/event.h:310-326`)
pub const NOTE_SECONDS: u32 = 0x0000_0001;
pub const NOTE_USECONDS: u32 = 0x0000_0002;
pub const NOTE_NSECONDS: u32 = 0x0000_0004;
pub const NOTE_ABSOLUTE: u32 = 0x0000_0008;
pub const NOTE_LEEWAY: u32 = 0x0000_0010;
pub const NOTE_CRITICAL: u32 = 0x0000_0020;
pub const NOTE_BACKGROUND: u32 = 0x0000_0040;
pub const NOTE_MACH_CONTINUOUS_TIME: u32 = 0x0000_0080;
pub const NOTE_MACHTIME: u32 = 0x0000_0100;

// `EVFILT_SOCK` (`-13`) fflags (`xnu/bsd/sys/event_private.h:346-371`)
pub const NOTE_CONNRESET: u32 = 0x0000_0001;
pub const NOTE_READCLOSED: u32 = 0x0000_0002;
pub const NOTE_WRITECLOSED: u32 = 0x0000_0004;
pub const NOTE_TIMEOUT: u32 = 0x0000_0008;
pub const NOTE_NOSRCADDR: u32 = 0x0000_0010;
pub const NOTE_IFDENIED: u32 = 0x0000_0020;
pub const NOTE_SUSPEND: u32 = 0x0000_0040;
pub const NOTE_RESUME: u32 = 0x0000_0080;
pub const NOTE_KEEPALIVE: u32 = 0x0000_0100;
pub const NOTE_ADAPTIVE_WTIMO: u32 = 0x0000_0200;
pub const NOTE_ADAPTIVE_RTIMO: u32 = 0x0000_0400;
pub const NOTE_CONNECTED: u32 = 0x0000_0800;
pub const NOTE_DISCONNECTED: u32 = 0x0000_1000;
pub const NOTE_CONNINFO_UPDATED: u32 = 0x0000_2000;
pub const NOTE_NOTIFY_ACK: u32 = 0x0000_4000;
pub const NOTE_WAKE_PKT: u32 = 0x0000_8000;
pub const EVFILT_SOCK_LEVEL_TRIGGER_MASK: u32 = NOTE_READCLOSED
    | NOTE_WRITECLOSED
    | NOTE_SUSPEND
    | NOTE_RESUME
    | NOTE_CONNECTED
    | NOTE_DISCONNECTED;
pub const EVFILT_SOCK_ALL_MASK: u32 = 0x0000_FFFF;
pub const SOCKEV_CONNECTED: u32 = 0x0000_0001;
pub const SOCKEV_DISCONNECTED: u32 = 0x0000_0002;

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

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

pub(crate) const VM_NOTE_BITS: [u32; 4] = [
    NOTE_VM_PRESSURE,
    NOTE_VM_PRESSURE_TERMINATE,
    NOTE_VM_PRESSURE_SUDDEN_TERMINATE,
    NOTE_VM_ERROR,
];
static ACTIVE_VM_KNOTES: AtomicUsize = AtomicUsize::new(0);
static VM_PRESSURE_SEQ: [AtomicU64; 4] = [
    AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0),
];

#[inline]
pub fn active_vm_knote_count() -> usize { ACTIVE_VM_KNOTES.load(Ordering::Acquire) }

#[inline]
pub(crate) fn snap_vm_seq() -> [u64; 4] {
    [
        VM_PRESSURE_SEQ[0].load(Ordering::Acquire),
        VM_PRESSURE_SEQ[1].load(Ordering::Acquire),
        VM_PRESSURE_SEQ[2].load(Ordering::Acquire),
        VM_PRESSURE_SEQ[3].load(Ordering::Acquire),
    ]
}

/// Lock-free global VM pressure / sudden-termination / error notifier (`EVFILT_VM`).
/// Performs zero lock acquisitions when `ACTIVE_VM_KNOTES == 0`.
pub fn trigger_vm_pressure_event(vm_fflags: u32) {
    let masked = vm_fflags & NOTE_VM_ALL_MASK;
    if masked == 0 || ACTIVE_VM_KNOTES.load(Ordering::Acquire) == 0 {
        return;
    }
    for (i, &bit) in VM_NOTE_BITS.iter().enumerate() {
        if (masked & bit) != 0 {
            VM_PRESSURE_SEQ[i].fetch_add(1, Ordering::Release);
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct LowatRule {
    pub ident: u64, pub filter: i16, pub flags: u16, pub qos: i32, pub udata: u64,
    pub watch_fflags: u32, pub lowat: i64, pub enabled: bool, pub vnode_path: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct VmKnote {
    pub ident: u64, pub flags: u16, pub qos: i32, pub udata: u64,
    pub watch_fflags: u32, pub pending_fflags: u32, pub enabled: bool, pub last_seen_seq: [u64; 4],
}

pub(crate) struct LowatVmState {
    pub lowat_rules: IrqRwLock<BTreeMap<(i16, u64, u64), LowatRule>>,
    pub lowat_count: AtomicUsize,
    pub vm_knotes: IrqRwLock<BTreeMap<(u64, u64), VmKnote>>,
    pub vm_count: AtomicUsize,
}

impl Drop for LowatVmState {
    fn drop(&mut self) {
        let prev = self.vm_count.swap(0, Ordering::AcqRel);
        if prev != 0 { ACTIVE_VM_KNOTES.fetch_sub(prev, Ordering::AcqRel); }
    }
}

impl LowatVmState {
    pub(crate) const fn new() -> Self {
        Self {
            lowat_rules: IrqRwLock::new(BTreeMap::new()),
            lowat_count: AtomicUsize::new(0),
            vm_knotes: IrqRwLock::new(BTreeMap::new()),
            vm_count: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(crate) fn lowat_threshold(&self, filter: i16, ident: u64, udata: u64) -> Option<i64> {
        if self.lowat_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.lowat_rules.read().get(&(filter, ident, udata)).map(|r| r.lowat)
    }

    #[inline]
    pub(crate) fn satisfies_lowat(&self, filter: i16, ident: u64, udata: u64, avail: i64) -> bool {
        match self.lowat_threshold(filter, ident, udata) {
            Some(th) => avail >= th,
            None => avail > 0,
        }
    }

    #[inline]
    pub(crate) fn vm_knote_watch_fflags(&self, ident: u64, udata: u64) -> Option<u32> {
        if self.vm_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.vm_knotes.read().get(&(ident, udata)).map(|kn| kn.watch_fflags)
    }

    #[inline]
    pub(crate) fn set_vm_count(&self, new_len: usize) {
        let old = self.vm_count.swap(new_len, Ordering::AcqRel);
        if new_len > old { ACTIVE_VM_KNOTES.fetch_add(new_len - old, Ordering::AcqRel); }
        else if old > new_len { ACTIVE_VM_KNOTES.fetch_sub(old - new_len, Ordering::AcqRel); }
    }

    pub(crate) fn remove_fd(&self, target_ident: u64) {
        if self.lowat_count.load(Ordering::Acquire) != 0 {
            let mut lr = self.lowat_rules.write();
            lr.retain(|&(_, ident, _), _| ident != target_ident);
            self.lowat_count.store(lr.len(), Ordering::Release);
        }
    }

    pub(crate) fn notify_vm_pressure(&self, vm_fflags: u32) -> bool {
        let masked = vm_fflags & NOTE_VM_ALL_MASK;
        if masked == 0 || self.vm_count.load(Ordering::Acquire) == 0 { return false; }
        let mut g = self.vm_knotes.write();
        let mut hit = false;
        for kn in g.values_mut() {
            let matched = kn.watch_fflags & masked;
            if kn.enabled && matched != 0 { kn.pending_fflags |= matched; hit = true; }
        }
        hit
    }

    #[inline]
    fn key_for(ch: &KeventQosWire) -> (i16, u64, u64) {
        (ch.filter, ch.ident, if (ch.flags & EV_UDATA_SPECIFIC) != 0 { ch.udata } else { 0 })
    }

    #[inline]
    fn push_receipt(ready: &mut Vec<KeventQosWire>, ch: &KeventQosWire, max_ev: usize, err_only: bool) {
        if !err_only && max_ev > 0 && ready.len() < max_ev && (ch.flags & EV_RECEIPT) != 0 {
            ready.push(KeventQosWire {
                ident: ch.ident, filter: ch.filter, flags: EV_ERROR, qos: ch.qos,
                udata: ch.udata, fflags: 0, xflags: 0, data: 0, ext: [0; 4],
            });
        }
    }

    #[inline]
    fn push_err(ready: &mut Vec<KeventQosWire>, ch: &KeventQosWire, code: Errno, max_ev: usize) {
        if max_ev > 0 && ready.len() < max_ev {
            ready.push(KeventQosWire {
                ident: ch.ident, filter: ch.filter, flags: ch.flags | EV_ERROR, qos: ch.qos,
                udata: ch.udata, fflags: ch.fflags, xflags: 0, data: code.code() as i64, ext: ch.ext,
            });
        }
    }

    pub(crate) fn apply_changes(
        &self,
        changes: &[KeventQosWire],
        fd_vnode_path: Option<&dyn Fn(i32) -> Option<String>>,
        max_events: usize,
        error_events_only: bool,
        ready: &mut Vec<KeventQosWire>,
    ) -> Vec<KeventQosWire> {
        let mut forwarded = Vec::with_capacity(changes.len());
        let has_lowat = self.lowat_count.load(Ordering::Acquire) != 0;
        let has_vm = self.vm_count.load(Ordering::Acquire) != 0;
        for ch in changes {
            if ch.filter == EVFILT_VM {
                let uk = if (ch.flags & EV_UDATA_SPECIFIC) != 0 { ch.udata } else { 0 };
                let mut g = self.vm_knotes.write();
                if (ch.flags & EV_DELETE) != 0 {
                    if g.remove(&(ch.ident, uk)).is_none() {
                        Self::push_err(ready, ch, Errno::Enoent, max_events);
                    } else {
                        Self::push_receipt(ready, ch, max_events, error_events_only);
                    }
                } else if (ch.flags & EV_ADD) != 0 {
                    let valid = ch.fflags & NOTE_VM_ALL_MASK;
                    if valid == 0 {
                        Self::push_err(ready, ch, Errno::Einval, max_events);
                    } else {
                        let seq = snap_vm_seq();
                        let en = (ch.flags & EV_DISABLE) == 0;
                        let kn = g.entry((ch.ident, uk)).or_insert(VmKnote {
                            ident: ch.ident, flags: ch.flags, qos: ch.qos, udata: ch.udata,
                            watch_fflags: valid, pending_fflags: 0, enabled: en, last_seen_seq: seq,
                        });
                        kn.flags = ch.flags; kn.qos = ch.qos; kn.udata = ch.udata;
                        kn.watch_fflags = valid; kn.last_seen_seq = seq; kn.enabled = en;
                        if (ch.flags & EV_CLEAR) != 0 { kn.pending_fflags = 0; }
                        Self::push_receipt(ready, ch, max_events, error_events_only);
                    }
                } else if let Some(kn) = g.get_mut(&(ch.ident, uk)) {
                    if (ch.flags & EV_DISABLE) != 0 { kn.enabled = false; }
                    else if (ch.flags & EV_ENABLE) != 0 { kn.enabled = true; }
                    if (ch.flags & EV_CLEAR) != 0 { kn.pending_fflags = 0; }
                    Self::push_receipt(ready, ch, max_events, error_events_only);
                } else {
                    Self::push_err(ready, ch, Errno::Enoent, max_events);
                }
                self.set_vm_count(g.len());
                continue;
            }
            if matches!(ch.filter, EVFILT_READ | EVFILT_WRITE) {
                let key = Self::key_for(ch);
                if (ch.flags & EV_DELETE) != 0 {
                    if has_lowat {
                        let mut lr = self.lowat_rules.write();
                        if lr.remove(&key).is_some() {
                            self.lowat_count.store(lr.len(), Ordering::Release);
                            Self::push_receipt(ready, ch, max_events, error_events_only);
                            continue;
                        }
                    }
                } else if (ch.flags & EV_ADD) != 0 && (ch.fflags & NOTE_LOWAT) != 0 {
                    let vp = if ch.filter == EVFILT_READ { fd_vnode_path.and_then(|f| f(ch.ident as i32)) } else { None };
                    let mut lr = self.lowat_rules.write();
                    lr.insert(key, LowatRule {
                        ident: ch.ident, filter: ch.filter, flags: ch.flags, qos: ch.qos, udata: ch.udata,
                        watch_fflags: ch.fflags, lowat: ch.data.max(1), enabled: (ch.flags & EV_DISABLE) == 0, vnode_path: vp,
                    });
                    self.lowat_count.store(lr.len(), Ordering::Release);
                    let mut del = *ch;
                    del.flags = EV_DELETE | (ch.flags & EV_UDATA_SPECIFIC);
                    forwarded.push(del);
                    Self::push_receipt(ready, ch, max_events, error_events_only);
                    continue;
                } else if (ch.flags & EV_ADD) != 0 && has_lowat {
                    let mut lr = self.lowat_rules.write();
                    lr.remove(&key);
                    self.lowat_count.store(lr.len(), Ordering::Release);
                } else if (ch.flags & (EV_ENABLE | EV_DISABLE)) != 0 && has_lowat {
                    let mut lr = self.lowat_rules.write();
                    if let Some(rule) = lr.get_mut(&key) {
                        if (ch.flags & EV_DISABLE) != 0 { rule.enabled = false; }
                        else if (ch.flags & EV_ENABLE) != 0 { rule.enabled = true; }
                        if (ch.fflags & NOTE_LOWAT) != 0 && ch.data > 0 { rule.lowat = ch.data; rule.watch_fflags = ch.fflags; }
                        Self::push_receipt(ready, ch, max_events, error_events_only);
                        continue;
                    }
                }
            }
            if !has_vm || ch.filter != EVFILT_VM { forwarded.push(*ch); }
        }
        forwarded
    }

    pub(crate) fn poll_ready(
        &self,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        fd_sock_poll: Option<&dyn Fn(i32) -> Option<rxnu_net::SockEventState>>,
        max_events: usize,
        ready: &mut Vec<KeventQosWire>,
    ) {
        if ready.len() < max_events && self.lowat_count.load(Ordering::Acquire) != 0 {
            if let Some(pfn) = fd_poll {
                let mut lr = self.lowat_rules.write();
                let mut drop_keys = Vec::new();
                for (&key, r) in lr.iter_mut() {
                    if !r.enabled || ready.len() >= max_events { continue; }
                    let (rd, wr) = pfn(r.ident as i32);
                    let sock = fd_sock_poll.and_then(|f| f(r.ident as i32));
                    let (avail, eof, ffl) = if r.filter == EVFILT_READ {
                        let pty = r.vnode_path.as_deref().and_then(crate::ipc_tty::poll_pty_evfilt_read);
                        let (bytes, peof) = pty.map(|(b, e)| (b as i64, e)).unwrap_or((rd as i64, false));
                        let seof = sock.map(|s| s.read_closed || s.disconnected || s.conn_reset || s.last_error != 0).unwrap_or(false);
                        let ffl = if (r.watch_fflags & NOTE_OOB) != 0 && bytes > 0 { NOTE_OOB } else { 0 };
                        (bytes, peof || seof, ffl)
                    } else {
                        let seof = sock.map(|s| s.write_closed || s.disconnected || s.conn_reset || s.last_error != 0).unwrap_or(false);
                        (if wr { 4096i64 } else { 0i64 }, seof, 0u32)
                    };
                    if avail >= r.lowat || eof {
                        let extra = if eof { EV_EOF } else { 0 };
                        ready.push(KeventQosWire {
                            ident: r.ident, filter: r.filter,
                            flags: (r.flags & !(EV_ADD | EV_ENABLE | EV_DISABLE | EV_RECEIPT | EV_VANISHED)) | extra,
                            qos: r.qos, udata: r.udata, fflags: ffl, xflags: 0, data: avail, ext: [0; 4],
                        });
                        if (r.flags & EV_DISPATCH) != 0 { r.enabled = false; }
                        if (r.flags & EV_ONESHOT) != 0 { drop_keys.push(key); }
                    }
                }
                for k in drop_keys { lr.remove(&k); }
                self.lowat_count.store(lr.len(), Ordering::Release);
            }
        }
        if ready.len() < max_events && self.vm_count.load(Ordering::Acquire) != 0 {
            let cur_seq = snap_vm_seq();
            let mut g = self.vm_knotes.write();
            let mut drop_keys = Vec::new();
            for (&key, kn) in g.iter_mut() {
                if !kn.enabled || ready.len() >= max_events { continue; }
                for (i, &bit) in VM_NOTE_BITS.iter().enumerate() {
                    if cur_seq[i] > kn.last_seen_seq[i] {
                        if (kn.watch_fflags & bit) != 0 { kn.pending_fflags |= bit; }
                        kn.last_seen_seq[i] = cur_seq[i];
                    }
                }
                if kn.pending_fflags != 0 {
                    ready.push(KeventQosWire {
                        ident: kn.ident, filter: EVFILT_VM,
                        flags: kn.flags & !(EV_ADD | EV_ENABLE | EV_DISABLE | EV_RECEIPT | EV_VANISHED),
                        qos: kn.qos, udata: kn.udata, fflags: kn.pending_fflags, xflags: 0, data: 0, ext: [0; 4],
                    });
                    kn.pending_fflags = 0;
                    if (kn.flags & EV_DISPATCH) != 0 { kn.enabled = false; }
                    if (kn.flags & EV_ONESHOT) != 0 { drop_keys.push(key); }
                }
            }
            for k in drop_keys { g.remove(&k); }
            self.set_vm_count(g.len());
        }
    }
}

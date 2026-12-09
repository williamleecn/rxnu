//! Exact XNU `kqueue` (`#362`), `kevent64` (`#369`), and `kevent_qos` (`#374`) subsystem
//! supporting `libdispatch` (`Grand Central Dispatch`) and PID 1 `launchd`.
//!
//! Verified against `xnu/bsd/sys/event.h` & `xnu/bsd/sys/event_private.h`:
//! - `struct kevent64_s` (48 bytes)
//! - `struct kevent_qos_s` (72 bytes)

use crate::errno::{BsdResult, Errno};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::{IpcSpace, PortName};

pub const EVFILT_READ: i16 = -1;
pub const EVFILT_WRITE: i16 = -2;
pub const EVFILT_PROC: i16 = -5;
pub const EVFILT_TIMER: i16 = -7;
pub const EVFILT_MACHPORT: i16 = -8;
pub const EVFILT_USER: i16 = -10;
pub const EVFILT_WORKLOOP: i16 = -17;

pub const NOTE_WL_THREAD_REQUEST: u32 = 0x0000_0001;
pub const NOTE_WL_SYNC_WAIT: u32 = 0x0000_0004;
pub const NOTE_WL_SYNC_WAKE: u32 = 0x0000_0008;
pub const NOTE_WL_END_OWNERSHIP: u32 = 0x0000_0010;
pub const MACH_RCV_MSG_FFLAG: u32 = 0x0000_0002;

pub const EV_ADD: u16 = 0x0001;
pub const EV_DELETE: u16 = 0x0002;
pub const EV_ENABLE: u16 = 0x0004;
pub const EV_ONESHOT: u16 = 0x0010;
pub const EV_CLEAR: u16 = 0x0020;
pub const EV_RECEIPT: u16 = 0x0040;
pub const EV_DISPATCH: u16 = 0x0080;
pub const EV_ERROR: u16 = 0x4000;

pub const NOTE_TRIGGER: u32 = 0x0100_0000;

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
pub const NOTE_EXIT: u32 = 0x8000_0000;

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
    fflags: u32,
    data: i64,
    ext: [u64; 4],
    triggered: bool,
    enabled: bool,
}

/// Kernel `kqueue` instance supporting `kevent64` (`#369`) & `kevent_qos` (`#374`).
pub struct KqueueInstance {
    notes: IrqSpinLock<BTreeMap<(i16, u64), Knote>>,
}

impl KqueueInstance {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            notes: IrqSpinLock::new(BTreeMap::new()),
        })
    }

    /// Notifies any registered `EVFILT_PROC` knote when child `pid` exits with `exit_status`.
    pub fn notify_proc_exit(&self, pid: u32, exit_status: i32) {
        let mut g = self.notes.lock();
        if let Some(kn) = g.get_mut(&(EVFILT_PROC, pid as u64)) {
            kn.fflags |= NOTE_EXIT;
            kn.data = exit_status as i64;
            kn.triggered = true;
        }
    }

    pub fn process_qos_changes_and_poll(
        &self,
        ipc: &IpcSpace,
        changes: &[KeventQosWire],
        max_events: usize,
    ) -> Vec<KeventQosWire> {
        self.process_qos_with_fd_poll(ipc, None, changes, max_events)
    }

    pub fn process_qos_with_fd_poll(
        &self,
        ipc: &IpcSpace,
        fd_poll: Option<&dyn Fn(i32) -> (usize, bool)>,
        changes: &[KeventQosWire],
        max_events: usize,
    ) -> Vec<KeventQosWire> {
        let mut g = self.notes.lock();
        let mut ready = Vec::new();

        for ch in changes {
            let key = (ch.filter, ch.ident);

            if (ch.flags & EV_DELETE) != 0 {
                g.remove(&key);
                if max_events > 0 && ready.len() < max_events && (ch.flags & EV_RECEIPT) != 0 {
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
                let is_timer = ch.filter == EVFILT_TIMER;
                let entry = g.entry(key).or_insert(Knote {
                    ident: ch.ident,
                    filter: ch.filter,
                    flags: ch.flags,
                    qos: ch.qos,
                    udata: ch.udata,
                    fflags: ch.fflags & !NOTE_TRIGGER,
                    data: ch.data,
                    ext: ch.ext,
                    triggered: is_timer,
                    enabled: true,
                });
                entry.flags = ch.flags;
                entry.qos = ch.qos;
                entry.udata = ch.udata;
                entry.fflags = ch.fflags & !NOTE_TRIGGER;
                entry.ext = ch.ext;
                if (ch.flags & EV_ENABLE) != 0 {
                    entry.enabled = true;
                }
            }
            if ch.filter == EVFILT_WORKLOOP {
                if let Some(kn) = g.get_mut(&key) {
                    if (ch.fflags & (NOTE_WL_THREAD_REQUEST | NOTE_WL_SYNC_WAKE)) != 0 {
                        kn.triggered = true;
                        kn.fflags = ch.fflags;
                    }
                    if (ch.fflags & NOTE_WL_END_OWNERSHIP) != 0 {
                        kn.triggered = false;
                    }
                }
            }
            if ch.filter == EVFILT_USER && (ch.fflags & NOTE_TRIGGER) != 0 {
                if let Some(kn) = g.get_mut(&key) {
                    kn.triggered = true;
                    kn.fflags |= ch.fflags & 0x00FF_FFFF;
                }
            }
            if max_events > 0 && ready.len() < max_events && (ch.flags & EV_RECEIPT) != 0 {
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

        if max_events == 0 {
            return Vec::new();
        }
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

                // Dynamically check `EVFILT_READ` / `EVFILT_WRITE` on sockets, pipes & `/dev/hid0`!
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

                // Dynamically check `EVFILT_MACHPORT` pending queue depth in `IpcSpace`!
                if kn.filter == EVFILT_MACHPORT {
                    let pname = PortName(kn.ident as u32);
                    let pending = ipc
                        .pending_messages_on_port_or_pset(pname)
                        .or_else(|_| ipc.lookup_receive_or_send(pname).map(|p| p.pending_messages()))
                        .unwrap_or(0);
                    if pending > 0 {
                        kn.data = pending as i64;
                        kn.triggered = true;
                    } else {
                        kn.triggered = false;
                    }
                }

                if !kn.triggered {
                    continue;
                }

                ready.push(KeventQosWire {
                    ident: kn.ident,
                    filter: kn.filter,
                    flags: kn.flags,
                    qos: kn.qos,
                    udata: kn.udata,
                    fflags: kn.fflags,
                    xflags: 0,
                    data: kn.data,
                    ext: kn.ext,
                });

                if (kn.flags & EV_CLEAR) != 0 || kn.filter == EVFILT_MACHPORT || kn.filter == EVFILT_USER || kn.filter == EVFILT_WORKLOOP {
                    kn.triggered = false;
                }
                if (kn.flags & EV_DISPATCH) != 0 {
                    kn.enabled = false;
                }
                (kn.flags & EV_ONESHOT) != 0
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
        self.process_qos_with_fd_poll(ipc, fd_poll, &qos_changes, max_events)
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
        self.process_qos_with_fd_poll(ipc, fd_poll, &qos_changes, max_events)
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

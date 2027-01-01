#![forbid(unsafe_code)]

//! Stage M130 (`v25.0.0` Quarter-Bicentennial Milestone GA — 130th Milestone &
//! 26 Intel VT-d IOMMU Domains!) — Darwin `kqueue` Grand Central Dispatch (`GCD`)
//! Completeness (`EVFILT_MACHPORT = -8` Inline Receive & Port-Set Wakeup,
//! `EVFILT_USER = -10` `NOTE_TRIGGER` / `NOTE_FF*` Bitwise Algebra,
//! `EVFILT_SOCK = -13` Socket State Notifications, `#375 kevent_id` Dynamic Workloop Table)
//! & `sysctl [1, 211]` (`kern.kqueue_gcd_v25_summary`).

#[path = "kqueue_gcd_v25_p63.rs"]
mod kqueue_gcd_v25_p63;

pub use crate::kqueue_gcd_v25_consts::*;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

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
struct CountedWriteGuard<'a, T> {
    guard: rxnu_hal::sync::IrqRwWriteGuard<'a, T>,
    active: &'a AtomicUsize,
    len_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for CountedWriteGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &*self.guard
    }
}

impl<T> core::ops::DerefMut for CountedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut *self.guard
    }
}

impl<T> Drop for CountedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.active.store((self.len_fn)(&*self.guard), Ordering::Release);
    }
}

struct CountedRwLock<T> {
    inner: IrqRwLock<T>,
    active: AtomicUsize,
    len_fn: fn(&T) -> usize,
}

impl<T> CountedRwLock<T> {
    const fn new(val: T, len_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(val),
            active: AtomicUsize::new(0),
            len_fn,
        }
    }

    #[inline]
    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> CountedWriteGuard<'_, T> {
        CountedWriteGuard {
            guard: self.inner.write(),
            active: &self.active,
            len_fn: self.len_fn,
        }
    }
}

fn workloops_len(m: &BTreeMap<(u32, u64), WorkloopKqueueState>) -> usize { m.len() }

pub struct KqueueGcdV25Subsystem {
    workloops: CountedRwLock<BTreeMap<(u32, u64), WorkloopKqueueState>>,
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
            workloops: CountedRwLock::new(BTreeMap::new(), workloops_len),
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

    /// Marks a registered `EVFILT_MACHPORT (-8)` knote on `(pid, kq_id)` ready.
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
        if self.workloops.active() == 0 {
            return Ok(false);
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

    /// Marks a registered `EVFILT_SOCK (-13)` knote on `(pid, kq_id)` ready (`fflags |= note_mask`).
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
        if self.workloops.active() == 0 {
            return Ok(false);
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
}

#![forbid(unsafe_code)]

//! Stage M52 (`v9.2.0`) — Darwin Real-Time File System Events Subsystem (`/dev/fsevents` +
//! `FSEVENTS_CLONE` + `kfs_event` Binary Wire Stream + Unified `EVFILT_VNODE` Broadcast).

use super::fsevents_consts::*;
use super::*;
use alloc::collections::VecDeque;

#[derive(Debug, Clone)]
pub struct FsEventRecord {
    pub event_id: u64,
    pub event_type: i32,
    pub pid: u32,
    pub primary_path: String,
    pub secondary_path: Option<String>,
    pub dev: i32,
    pub ino: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

impl FsEventRecord {
    /// Encodes an Apple XNU `/dev/fsevents` binary `kfs_event` packet (`vfs_fsevents.c`):
    /// - `type: i32` (4B LE), `pid: i32` (4B LE), optional `event_id: u64` (8B LE when `extended_info`)
    /// - `kfs_event_arg` TLVs (`u16 tag`, `u16 payload_len`, `payload[payload_len]`)
    /// - Terminated by `FSE_ARG_DONE` (`0xB33F` `u16` LE, 2B).
    pub fn encode_wire(&self, compact: bool, extended_info: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 + self.primary_path.len());
        out.extend_from_slice(&self.event_type.to_le_bytes());
        out.extend_from_slice(&(self.pid as i32).to_le_bytes());
        if extended_info {
            out.extend_from_slice(&self.event_id.to_le_bytes());
        }
        if self.event_type == FSE_EVENTS_DROPPED {
            out.extend_from_slice(&FSE_ARG_DONE.to_le_bytes());
            return out;
        }
        Self::push_string_tlv(&mut out, &self.primary_path);
        if let Some(ref second) = self.secondary_path {
            Self::push_string_tlv(&mut out, second);
        }
        Self::push_u32_tlv(&mut out, FSE_ARG_DEV, self.dev as u32);
        Self::push_u64_tlv(&mut out, FSE_ARG_INO, self.ino);
        Self::push_u32_tlv(&mut out, FSE_ARG_MODE, self.mode);
        if !compact {
            Self::push_u32_tlv(&mut out, FSE_ARG_UID, self.uid);
            Self::push_u32_tlv(&mut out, FSE_ARG_GID, self.gid);
        }
        out.extend_from_slice(&FSE_ARG_DONE.to_le_bytes());
        out
    }

    #[inline]
    fn push_string_tlv(out: &mut Vec<u8>, s: &str) {
        let pb = s.as_bytes();
        let copy_len = pb.len().min(1022);
        let tlv_len = (copy_len + 1) as u16;
        out.extend_from_slice(&FSE_ARG_STRING.to_le_bytes());
        out.extend_from_slice(&tlv_len.to_le_bytes());
        out.extend_from_slice(&pb[..copy_len]);
        out.push(0);
    }

    #[inline]
    fn push_u32_tlv(out: &mut Vec<u8>, tag: u16, val: u32) {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&val.to_le_bytes());
    }

    #[inline]
    fn push_u64_tlv(out: &mut Vec<u8>, tag: u16, val: u64) {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&val.to_le_bytes());
    }
}

struct WatcherMutableState {
    event_mask: [i8; FSE_MAX_EVENTS],
    queue_depth: usize,
    compact_events: bool,
    extended_info: bool,
    device_filter: Vec<i32>,
    packets: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    overflow_pending: bool,
    last_event_id: u64,
    delivered_events: u64,
    dropped_events: u64,
}

struct SyncedWatcherState {
    inner: IrqRwLock<WatcherMutableState>,
    queued_bytes_atomic: core::sync::atomic::AtomicUsize,
    overflow_pending: core::sync::atomic::AtomicBool,
    last_event_id_atomic: AtomicU64,
    report_mask_bits: AtomicU32,
}

#[inline]
fn compute_report_mask_bits(mask: &[i8; FSE_MAX_EVENTS]) -> u32 {
    let mut bits = 0u32;
    let mut i = 0usize;
    while i < FSE_MAX_EVENTS {
        if mask[i] == FSE_REPORT {
            bits |= 1u32 << i;
        }
        i += 1;
    }
    bits
}

struct SyncedWatcherStateWriteGuard<'a> {
    guard: rxnu_hal::sync::IrqRwWriteGuard<'a, WatcherMutableState>,
    parent: &'a SyncedWatcherState,
}

impl core::ops::Deref for SyncedWatcherStateWriteGuard<'_> {
    type Target = WatcherMutableState;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for SyncedWatcherStateWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for SyncedWatcherStateWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.parent
            .queued_bytes_atomic
            .store(self.guard.queued_bytes, Ordering::Release);
        self.parent
            .overflow_pending
            .store(self.guard.overflow_pending, Ordering::Release);
        self.parent
            .last_event_id_atomic
            .store(self.guard.last_event_id, Ordering::Release);
        self.parent
            .report_mask_bits
            .store(compute_report_mask_bits(&self.guard.event_mask), Ordering::Release);
    }
}

impl SyncedWatcherState {
    fn new(state: WatcherMutableState) -> Self {
        let queued_bytes = state.queued_bytes;
        let overflow_pending = state.overflow_pending;
        let last_event_id = state.last_event_id;
        let report_mask_bits = compute_report_mask_bits(&state.event_mask);
        Self {
            inner: IrqRwLock::new(state),
            queued_bytes_atomic: core::sync::atomic::AtomicUsize::new(queued_bytes),
            overflow_pending: core::sync::atomic::AtomicBool::new(overflow_pending),
            last_event_id_atomic: AtomicU64::new(last_event_id),
            report_mask_bits: AtomicU32::new(report_mask_bits),
        }
    }

    #[inline]
    fn write(&self) -> SyncedWatcherStateWriteGuard<'_> {
        SyncedWatcherStateWriteGuard {
            guard: self.inner.write(),
            parent: self,
        }
    }

    #[inline]
    fn queued_bytes(&self) -> usize {
        self.queued_bytes_atomic.load(Ordering::Acquire)
    }

    #[inline]
    fn overflow_pending(&self) -> bool {
        self.overflow_pending.load(Ordering::Acquire)
    }

    #[inline]
    fn last_event_id(&self) -> u64 {
        self.last_event_id_atomic.load(Ordering::Acquire)
    }

    #[inline]
    fn report_mask_bits(&self) -> u32 {
        self.report_mask_bits.load(Ordering::Acquire)
    }
}

/// Subscribed cloned `/dev/fsevents` stream created via `ioctl(fd, FSEVENTS_CLONE, &args)`.
pub struct FsEventsWatcher {
    state: SyncedWatcherState,
}

impl FsEventsWatcher {
    pub fn new(mask: &[i8], requested_depth: usize) -> Arc<Self> {
        let mut event_mask = [FSE_IGNORE; FSE_MAX_EVENTS];
        for (idx, &disp) in mask.iter().take(FSE_MAX_EVENTS).enumerate() {
            event_mask[idx] = if disp == FSE_REPORT {
                FSE_REPORT
            } else {
                FSE_IGNORE
            };
        }
        let queue_depth = if requested_depth == 0 {
            DEFAULT_FSEVENT_QUEUE_DEPTH
        } else {
            requested_depth.clamp(MIN_FSEVENT_QUEUE_DEPTH, MAX_FSEVENT_QUEUE_DEPTH)
        };
        Arc::new(Self {
            state: SyncedWatcherState::new(WatcherMutableState {
                event_mask,
                queue_depth,
                compact_events: false,
                extended_info: false,
                device_filter: Vec::new(),
                packets: VecDeque::new(),
                queued_bytes: 0,
                overflow_pending: false,
                last_event_id: 0,
                delivered_events: 0,
                dropped_events: 0,
            }),
        })
    }

    pub fn set_compact_events(&self, enabled: bool) {
        self.state.write().compact_events = enabled;
    }

    pub fn set_extended_info(&self, enabled: bool) {
        self.state.write().extended_info = enabled;
    }

    pub fn set_device_filter(&self, devices: Vec<i32>) {
        self.state.write().device_filter = devices;
    }

    #[inline]
    pub fn last_event_id(&self) -> u64 {
        self.state.last_event_id()
    }

    #[inline]
    pub fn poll_readable_bytes(&self) -> usize {
        self.state.queued_bytes()
    }

    pub fn enqueue_record(&self, rec: &FsEventRecord) -> bool {
        let base_type = rec.event_type & FSE_TYPE_MASK;
        if !(0..(FSE_MAX_EVENTS as i32)).contains(&base_type) {
            return false;
        }
        if (self.state.report_mask_bits() & (1u32 << base_type)) == 0 {
            return false;
        }
        let mut g = self.state.write();
        if g.event_mask[base_type as usize] != FSE_REPORT {
            return false;
        }
        if !g.device_filter.is_empty() && !g.device_filter.contains(&rec.dev) {
            return false;
        }
        g.last_event_id = rec.event_id;
        if g.packets.len() >= g.queue_depth {
            g.dropped_events = g.dropped_events.saturating_add(1);
            if !g.overflow_pending {
                let drop_rec = FsEventRecord {
                    event_id: rec.event_id,
                    event_type: FSE_EVENTS_DROPPED,
                    pid: 0,
                    primary_path: String::new(),
                    secondary_path: None,
                    dev: 0,
                    ino: 0,
                    mode: 0,
                    uid: 0,
                    gid: 0,
                };
                let wire = drop_rec.encode_wire(g.compact_events, g.extended_info);
                g.queued_bytes = g.queued_bytes.saturating_add(wire.len());
                g.packets.push_back(wire);
                g.overflow_pending = true;
            }
            return false;
        }
        g.overflow_pending = false;
        let wire = rec.encode_wire(g.compact_events, g.extended_info);
        g.queued_bytes = g.queued_bytes.saturating_add(wire.len());
        g.packets.push_back(wire);
        true
    }

    /// Reads 1 or more complete `kfs_event` binary packets into `dst` without tearing records.
    pub fn read_wire_packets(&self, dst: &mut [u8]) -> BsdResult<(usize, u64)> {
        if dst.is_empty() {
            return Ok((0, 0));
        }
        if self.state.queued_bytes() == 0 && !self.state.overflow_pending() {
            return Err(Errno::Eagain);
        }
        let mut g = self.state.write();
        let Some(first) = g.packets.front() else {
            return Err(Errno::Eagain);
        };
        if dst.len() < first.len() {
            return Err(Errno::Einval);
        }
        let mut written = 0usize;
        let mut popped_count = 0u64;
        while let Some(front) = g.packets.front() {
            if written + front.len() > dst.len() {
                break;
            }
            let pkt = g.packets.pop_front().unwrap();
            g.queued_bytes = g.queued_bytes.saturating_sub(pkt.len());
            dst[written..written + pkt.len()].copy_from_slice(&pkt);
            written += pkt.len();
            popped_count += 1;
        }
        g.delivered_events = g.delivered_events.saturating_add(popped_count);
        Ok((written, popped_count))
    }
}

pub struct FsEventsSubsystem {
    pub(self) next_event_id: AtomicU64,
    pub(self) actor_pid_hint: AtomicU32,
    pub(self) vnode_notifications: AtomicU64,
    pub(self) fsevents_generated: AtomicU64,
    pub(self) fsevents_delivered: AtomicU64,
    pub(self) clones_created: AtomicU64,
    pub(self) active_watcher_hint: core::sync::atomic::AtomicUsize,
    pub(self) watchers: IrqRwLock<Vec<Weak<FsEventsWatcher>>>,
}

impl Default for FsEventsSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl FsEventsSubsystem {
    pub fn new() -> Self {
        Self {
            next_event_id: AtomicU64::new(1),
            actor_pid_hint: AtomicU32::new(1),
            vnode_notifications: AtomicU64::new(0),
            fsevents_generated: AtomicU64::new(0),
            fsevents_delivered: AtomicU64::new(0),
            clones_created: AtomicU64::new(0),
            active_watcher_hint: core::sync::atomic::AtomicUsize::new(0),
            watchers: IrqRwLock::new(Vec::new()),
        }
    }

    #[inline]
    pub fn set_actor_pid_hint(&self, pid: u32) {
        if pid != 0 {
            self.actor_pid_hint.store(pid, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn actor_pid(&self) -> u32 {
        self.actor_pid_hint.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn current_event_id(&self) -> u64 {
        self.next_event_id.load(Ordering::Acquire).saturating_sub(1)
    }

    #[inline]
    pub fn has_active_watchers(&self) -> bool {
        self.active_watcher_hint.load(Ordering::Acquire) != 0
    }

    #[inline]
    pub(crate) fn record_unwatched_event(&self) -> u64 {
        let eid = self.next_event_id.fetch_add(1, Ordering::AcqRel);
        self.fsevents_generated.fetch_add(1, Ordering::Relaxed);
        eid
    }

    #[inline]
    pub fn record_vnode_notification(&self) {
        self.vnode_notifications.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_delivered_packets(&self, count: u64) {
        if count > 0 {
            self.fsevents_delivered.fetch_add(count, Ordering::Relaxed);
        }
    }

    pub fn active_watcher_count(&self) -> usize {
        if self.active_watcher_hint.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let (live_count, saw_dead) = {
            let g = self.watchers.read();
            let mut live = 0usize;
            let mut dead = false;
            for w in g.iter() {
                if w.strong_count() > 0 {
                    live += 1;
                } else {
                    dead = true;
                }
            }
            (live, dead)
        };
        if !saw_dead {
            return live_count;
        }
        let mut g = self.watchers.write();
        g.retain(|w| w.strong_count() > 0);
        let len = g.len();
        self.active_watcher_hint.store(len, Ordering::Release);
        len
    }

    pub fn create_clone_watcher(&self, mask: &[i8], queue_depth: usize) -> Arc<FsEventsWatcher> {
        let watcher = FsEventsWatcher::new(mask, queue_depth);
        let mut g = self.watchers.write();
        g.retain(|w| w.strong_count() > 0);
        g.push(Arc::downgrade(&watcher));
        self.active_watcher_hint.store(g.len(), Ordering::Release);
        self.clones_created.fetch_add(1, Ordering::Relaxed);
        watcher
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish_event(
        &self,
        event_type: i32,
        pid: u32,
        primary_path: String,
        secondary_path: Option<String>,
        dev: i32,
        ino: u64,
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> u64 {
        let eid = self.next_event_id.fetch_add(1, Ordering::AcqRel);
        self.fsevents_generated.fetch_add(1, Ordering::Relaxed);
        if self.active_watcher_hint.load(Ordering::Acquire) == 0 {
            return eid;
        }
        let (live, saw_dead): (Vec<Arc<FsEventsWatcher>>, bool) = {
            let g = self.watchers.read();
            if g.is_empty() {
                return eid;
            }
            let mut out = Vec::with_capacity(g.len());
            let mut dead = false;
            for w in g.iter() {
                if let Some(arc) = w.upgrade() {
                    out.push(arc);
                } else {
                    dead = true;
                }
            }
            (out, dead)
        };
        if saw_dead {
            let mut g = self.watchers.write();
            g.retain(|w| w.strong_count() > 0);
            self.active_watcher_hint.store(g.len(), Ordering::Release);
        }
        if live.is_empty() {
            return eid;
        }
        let rec = FsEventRecord {
            event_id: eid,
            event_type,
            pid,
            primary_path,
            secondary_path,
            dev,
            ino,
            mode,
            uid,
            gid,
        };
        for w in live {
            let _ = w.enqueue_record(&rec);
        }
        eid
    }
}

#[path = "fsevents_ext.rs"]
mod fsevents_ext;
pub(crate) use fsevents_ext::vfs_vnode_wake_gen;
#[path = "fsevents_p64.rs"]
mod fsevents_p64;

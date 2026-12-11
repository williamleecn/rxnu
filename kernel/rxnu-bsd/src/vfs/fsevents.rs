//! Stage M52 (`v9.2.0`) — Darwin Real-Time File System Events Subsystem (`/dev/fsevents` +
//! `FSEVENTS_CLONE` + `kfs_event` Binary Wire Stream + Unified `EVFILT_VNODE` Broadcast).

use super::fsevents_consts::*;
use super::*;
use crate::proc::BsdProcess;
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

/// Subscribed cloned `/dev/fsevents` stream created via `ioctl(fd, FSEVENTS_CLONE, &args)`.
pub struct FsEventsWatcher {
    state: IrqSpinLock<WatcherMutableState>,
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
            state: IrqSpinLock::new(WatcherMutableState {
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
        self.state.lock().compact_events = enabled;
    }

    pub fn set_extended_info(&self, enabled: bool) {
        self.state.lock().extended_info = enabled;
    }

    pub fn set_device_filter(&self, devices: Vec<i32>) {
        self.state.lock().device_filter = devices;
    }

    pub fn last_event_id(&self) -> u64 {
        self.state.lock().last_event_id
    }

    pub fn poll_readable_bytes(&self) -> usize {
        self.state.lock().queued_bytes
    }

    pub fn enqueue_record(&self, rec: &FsEventRecord) -> bool {
        let base_type = rec.event_type & FSE_TYPE_MASK;
        if !(0..(FSE_MAX_EVENTS as i32)).contains(&base_type) {
            return false;
        }
        let mut g = self.state.lock();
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
        let mut g = self.state.lock();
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
    next_event_id: AtomicU64,
    actor_pid_hint: AtomicU32,
    vnode_notifications: AtomicU64,
    fsevents_generated: AtomicU64,
    fsevents_delivered: AtomicU64,
    clones_created: AtomicU64,
    watchers: IrqSpinLock<Vec<Weak<FsEventsWatcher>>>,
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
            watchers: IrqSpinLock::new(Vec::new()),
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
        let mut g = self.watchers.lock();
        g.retain(|w| w.strong_count() > 0);
        g.len()
    }

    pub fn create_clone_watcher(&self, mask: &[i8], queue_depth: usize) -> Arc<FsEventsWatcher> {
        let watcher = FsEventsWatcher::new(mask, queue_depth);
        let mut g = self.watchers.lock();
        g.retain(|w| w.strong_count() > 0);
        g.push(Arc::downgrade(&watcher));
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
        let live: Vec<Arc<FsEventsWatcher>> = {
            let mut g = self.watchers.lock();
            g.retain(|w| w.strong_count() > 0);
            if g.is_empty() {
                return eid;
            }
            g.iter().filter_map(|w| w.upgrade()).collect()
        };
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

    pub fn handle_control_ioctl(
        &self,
        proc: &BsdProcess,
        cmd: u64,
        arg_uptr: u64,
    ) -> BsdResult<i64> {
        if cmd != FSEVENTS_CLONE {
            return Err(Errno::Einval);
        }
        if arg_uptr == 0 {
            return Err(Errno::Efault);
        }
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(arg_uptr, FSEVENT_CLONE_ARGS_WIRE_SIZE)
            .map_err(Errno::from_kern_return)?;
        let event_list_va = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let num_events_i32 = i32::from_le_bytes(raw[8..12].try_into().unwrap());
        let queue_depth_i32 = i32::from_le_bytes(raw[12..16].try_into().unwrap());
        let out_fd_va = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        if num_events_i32 < 0 || out_fd_va == 0 {
            return Err(Errno::Einval);
        }
        let take_events = (num_events_i32 as usize).min(64);
        let mut mask_i8 = Vec::with_capacity(take_events);
        if take_events > 0 && event_list_va != 0 {
            let bytes = proc
                .task
                .vm
                .lock()
                .read_user_bytes(event_list_va, take_events)
                .map_err(Errno::from_kern_return)?;
            for b in bytes {
                mask_i8.push(b as i8);
            }
        }
        let depth = queue_depth_i32.max(0) as usize;
        let watcher = self.create_clone_watcher(&mask_i8, depth);
        let clone_file = OpenFile::new(
            VfsEntry::FsEventsClone(watcher),
            O_RDONLY,
            0,
            &proc.vfs,
        );
        let clone_fd = proc.fds.lock().install_open_file(clone_file, true)?;
        proc.task
            .vm
            .lock()
            .write_user_bytes(out_fd_va, &clone_fd.to_le_bytes())
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }

    pub fn handle_clone_ioctl(
        &self,
        proc: &BsdProcess,
        watcher: &Arc<FsEventsWatcher>,
        cmd: u64,
        arg_uptr: u64,
    ) -> BsdResult<i64> {
        match cmd {
            FSEVENTS_WANT_COMPACT_EVENTS => {
                watcher.set_compact_events(true);
                Ok(0)
            }
            FSEVENTS_WANT_EXTENDED_INFO => {
                watcher.set_extended_info(true);
                Ok(0)
            }
            FSEVENTS_GET_CURRENT_ID => {
                if arg_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let id = watcher.last_event_id().max(self.current_event_id());
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &id.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            FSEVENTS_DEVICE_FILTER_PACKED | FSEVENTS_DEVICE_FILTER_LP64 => {
                if arg_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let hdr_len = if cmd == FSEVENTS_DEVICE_FILTER_PACKED {
                    12
                } else {
                    16
                };
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_uptr, hdr_len)
                    .map_err(Errno::from_kern_return)?;
                let num_devs = (u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize).min(64);
                let ptr_off = if cmd == FSEVENTS_DEVICE_FILTER_PACKED {
                    4
                } else {
                    8
                };
                let devs_va = u64::from_le_bytes(raw[ptr_off..ptr_off + 8].try_into().unwrap());
                let mut devs = Vec::with_capacity(num_devs);
                if num_devs > 0 && devs_va != 0 {
                    let db = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(devs_va, num_devs * 4)
                        .map_err(Errno::from_kern_return)?;
                    for ch in db.chunks_exact(4) {
                        devs.push(i32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]));
                    }
                }
                watcher.set_device_filter(devs);
                Ok(0)
            }
            FSEVENTS_UNMOUNT_PENDING_ACK => Ok(0),
            _ => Err(Errno::Einval),
        }
    }

    pub fn format_summary(&self) -> String {
        let active = self.active_watcher_count();
        format!(
            "current_id={} vnode_events={} fsevents_generated={} fsevents_delivered={} clones_created={} active_watchers={}",
            self.current_event_id(),
            self.vnode_notifications.load(Ordering::Relaxed),
            self.fsevents_generated.load(Ordering::Relaxed),
            self.fsevents_delivered.load(Ordering::Relaxed),
            self.clones_created.load(Ordering::Relaxed),
            active,
        )
    }
}

pub(super) fn vfs_parent_directory(norm_path: &str) -> Option<String> {
    if norm_path.is_empty() || norm_path == "/" {
        return None;
    }
    match norm_path.rfind('/') {
        Some(0) => Some(String::from("/")),
        Some(idx) => Some(String::from(&norm_path[..idx])),
        None => None,
    }
}

impl RamFs {
    ///Canonicalizes a VFS path (folding `/System/Volumes/Data/<firmlink>` to canonical root view)
    /// so `EVFILT_VNODE` watchers on `/tmp/foo` and `/private/tmp/foo` match identically.
    pub fn canonical_vnode_watch_path(&self, raw_path: &str) -> String {
        let resolved = self
            .resolve_path_with_symlinks(raw_path, false)
            .unwrap_or_else(|_| normalize_vfs_path(raw_path).unwrap_or_else(|_| String::from(raw_path)));
        self.fold_firmlink_path(&resolved)
    }

    fn collect_live_kqueues(&self) -> Vec<Arc<KqueueInstance>> {
        let mut g = self.proc_kqueues.lock();
        g.retain(|(_, w)| w.strong_count() > 0);
        g.iter().filter_map(|(_, w)| w.upgrade()).collect()
    }

    /// Emits an `EVFILT_VNODE` notification on `raw_path` (plus optional parent-directory
    /// `NOTE_WRITE` / `NOTE_LINK`) and publishes a matching XNU `/dev/fsevents` event!
    pub fn emit_vfs_mutation_event(
        &self,
        raw_path: &str,
        vnode_notes: u32,
        parent_notes: u32,
        fse_type: Option<i32>,
    ) {
        if raw_path.starts_with("/dev/") || raw_path == "/dev" {
            return;
        }
        let canonical = self.canonical_vnode_watch_path(raw_path);
        let watchers = self.collect_live_kqueues();
        if vnode_notes != 0 {
            self.fsevents.record_vnode_notification();
            for kq in &watchers {
                kq.notify_vnode_event(&canonical, vnode_notes);
            }
        }
        if parent_notes != 0 {
            if let Some(parent) = vfs_parent_directory(&canonical) {
                self.fsevents.record_vnode_notification();
                for kq in &watchers {
                    kq.notify_vnode_event(&parent, parent_notes);
                }
            }
        }
        if let Some(ft) = fse_type {
            let dev = self.fast_fsid0_for_path(&canonical);
            let (ino, mode) = match self.stat_path_ex(&canonical, false) {
                Ok(st) => (st.ino, st.mode as u32),
                Err(_) => (
                    fnv1a_ino(&canonical),
                    if ft == FSE_CREATE_DIR {
                        0o040755
                    } else {
                        0o100644
                    },
                ),
            };
            let fse_mode = if (mode & 0o170000) == 0o040000 {
                mode | FSE_REMOTE_DIR_EVENT
            } else {
                mode
            };
            let nofirmlink = self.getpath_nofirmlink(&canonical);
            let _ = self.fsevents.publish_event(
                ft,
                self.fsevents.actor_pid(),
                nofirmlink,
                None,
                dev,
                ino,
                fse_mode,
                0,
                0,
            );
        }
    }

    /// Emits `EVFILT_VNODE` `NOTE_RENAME` (updating open vnode knote paths from `old` -> `new`,
    /// firing `NOTE_DELETE` if `new` previously existed, and notifying parent directories)
    /// plus a two-path XNU `FSE_RENAME` `/dev/fsevents` record!
    pub fn emit_vfs_rename_event(
        &self,
        old_raw: &str,
        new_raw: &str,
        overwrote_target: bool,
    ) {
        let old_canon = self.canonical_vnode_watch_path(old_raw);
        let new_canon = self.canonical_vnode_watch_path(new_raw);
        let watchers = self.collect_live_kqueues();
        self.fsevents.record_vnode_notification();
        for kq in &watchers {
            if overwrote_target {
                kq.notify_vnode_event(&new_canon, NOTE_DELETE);
            }
            kq.notify_vnode_rename(&old_canon, &new_canon);
            if let Some(p_old) = vfs_parent_directory(&old_canon) {
                kq.notify_vnode_event(&p_old, NOTE_WRITE);
            }
            if let Some(p_new) = vfs_parent_directory(&new_canon) {
                if vfs_parent_directory(&old_canon).as_deref() != Some(p_new.as_str()) {
                    kq.notify_vnode_event(&p_new, NOTE_WRITE);
                }
            }
        }
        let dev = self.fast_fsid0_for_path(&new_canon);
        let (ino, mode) = self
            .stat_path_ex(&new_canon, false)
            .map(|st| (st.ino, st.mode as u32))
            .unwrap_or_else(|_| (fnv1a_ino(&new_canon), 0o100644));
        let _ = self.fsevents.publish_event(
            FSE_RENAME,
            self.fsevents.actor_pid(),
            self.getpath_nofirmlink(&old_canon),
            Some(self.getpath_nofirmlink(&new_canon)),
            dev,
            ino,
            mode,
            0,
            0,
        );
    }
}

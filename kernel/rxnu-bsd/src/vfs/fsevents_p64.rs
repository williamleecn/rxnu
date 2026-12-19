#![forbid(unsafe_code)]

//! `/dev/fsevents` Control & Clone `ioctl` Handlers (`FSEVENTS_CLONE`, `FSEVENTS_WANT_*`,
//! `FSEVENTS_GET_CURRENT_ID`, `FSEVENTS_DEVICE_FILTER_*`) & `sysctl` Telemetry Summary.

use super::super::fsevents_consts::*;
use super::super::*;
use super::{FsEventsSubsystem, FsEventsWatcher};
use crate::proc::BsdProcess;

impl FsEventsSubsystem {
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

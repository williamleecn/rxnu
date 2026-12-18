#![forbid(unsafe_code)]

//! `RamFs` `EVFILT_VNODE` & `/dev/fsevents` Mutation / Rename Broadcast Helpers (`Stage M52`).

use super::super::fsevents_consts::*;
use super::super::*;

fn vfs_parent_directory(norm_path: &str) -> Option<String> {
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
    /// Canonicalizes a VFS path (folding `/System/Volumes/Data/<firmlink>` to canonical root view)
    /// so `EVFILT_VNODE` watchers on `/tmp/foo` and `/private/tmp/foo` match identically.
    pub fn canonical_vnode_watch_path(&self, raw_path: &str) -> String {
        let resolved = self
            .resolve_path_with_symlinks(raw_path, false)
            .unwrap_or_else(|_| {
                normalize_vfs_path(raw_path).unwrap_or_else(|_| String::from(raw_path))
            });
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
                    if ft == FSE_CREATE_DIR { 0o040755 } else { 0o100644 },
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
    pub fn emit_vfs_rename_event(&self, old_raw: &str, new_raw: &str, overwrote_target: bool) {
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

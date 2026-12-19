#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — RamFs getattrlist helpers.

use super::*;

impl RamFs {
    pub(super) fn effective_vnode_mode(&self, full_path: &str, raw_mode: u16) -> u16 {
        if (raw_mode & 0o170000) == 0o040000 {
            if matches!(full_path, "/private/var/db/mds" | "/var/db/mds") {
                0o040755
            } else if let Some(dir_perm) = self.get_dir_mode_override(full_path, false) {
                0o040000 | (dir_perm & 0o7777)
            } else {
                raw_mode
            }
        } else {
            raw_mode
        }
    }

    pub(super) fn birthtime_for_vnode(&self, full_path: &str, st: &VfsStatInfo) -> (i64, i64) {
        let folded = self.fold_firmlink_path(full_path);
        let key = (attrlist_vfs_key(self), folded);
        let mut g = VNODE_BIRTHTIME_MAP.lock();
        *g.entry(key)
            .or_insert((st.mtime_sec, st.mtime_nsec.clamp(0, 999_999_999)))
    }

    pub(super) fn set_birthtime_for_vnode(&self, full_path: &str, sec: i64, nsec: i64) {
        let folded = self.fold_firmlink_path(full_path);
        let key = (attrlist_vfs_key(self), folded);
        VNODE_BIRTHTIME_MAP
            .lock()
            .insert(key, (sec, nsec.clamp(0, 999_999_999)));
    }

    pub(crate) fn cred_for_pid(&self, pid: u32) -> Option<(u32, u32)> {
        if pid == 0 {
            return None;
        }
        let g = self.proc_signals.lock();
        let meta = g.get(&pid).filter(|m| m.sigs.strong_count() > 0)?;
        let euid = meta.uid.load(Ordering::Acquire);
        let egid = meta.effective_gid();
        Some((euid, egid))
    }

    pub(crate) fn active_caller_cred(&self) -> (u32, u32) {
        let sched_cred = crate::sched::with_global_preempt_sched(|opt| {
            opt.as_ref().and_then(|s| {
                s.router.current_active_process().map(|p| {
                    (
                        p.euid.load(Ordering::Acquire),
                        p.egid.load(Ordering::Acquire),
                    )
                })
            })
        });
        if let Some(c) = sched_cred {
            return c;
        }
        self.cred_for_pid(self.fsevents.actor_pid()).unwrap_or((0, 0))
    }

    /// Evaluates Darwin `getattrlist` / `fgetattrlist` / `getattrlistat` on `norm_path`.
    pub fn pack_getattrlist_for_path(
        &self,
        norm_path: &str,
        alp: &AttrListReq,
        user_cap: usize,
        options: u64,
    ) -> BsdResult<Vec<u8>> {
        let (caller_euid, caller_egid) = self.active_caller_cred();
        self.pack_getattrlist_for_path_with_cred(
            norm_path,
            alp,
            user_cap,
            options,
            caller_euid,
            caller_egid,
        )
    }

    /// Evaluates Darwin `getattrlist` on `norm_path` using explicit `(caller_euid, caller_egid)`.
    pub fn pack_getattrlist_for_path_with_cred(
        &self,
        norm_path: &str,
        alp: &AttrListReq,
        user_cap: usize,
        options: u64,
        caller_euid: u32,
        caller_egid: u32,
    ) -> BsdResult<Vec<u8>> {
        if user_cap == 0 {
            return Err(Errno::Einval);
        }
        if user_cap < 4 {
            return Err(Errno::Erange);
        }
        let use_ext = (options & FSOPT_ATTR_CMN_EXTENDED) != 0;
        let return_valid = (alp.commonattr & ATTR_CMN_RETURNED_ATTRS) != 0;
        let pack_invalid = (options & FSOPT_PACK_INVAL_ATTRS) != 0;
        if pack_invalid && (!return_valid || (alp.forkattr != 0 && !use_ext)) {
            return Err(Errno::Einval);
        }
        if !return_valid && (alp.commonattr & ATTR_CMN_ERROR) != 0 {
            return Err(Errno::Einval);
        }
        let follow = (options & (FSOPT_NOFOLLOW | FSOPT_NOFOLLOW_ANY)) == 0;
        let resolved_path = self.resolve_path_with_symlinks(norm_path, follow)?;
        if (options & FSOPT_NOFOLLOW_ANY) != 0 && resolved_path != norm_path {
            return Err(Errno::Eloop);
        }
        let st = self.stat_path_ex(&resolved_path, follow)?;
        let mnt = self.statfs_for_path(&resolved_path);
        if alp.volattr != 0 {
            if alp.fileattr != 0 || alp.dirattr != 0 || (alp.forkattr != 0 && !use_ext) {
                return Err(Errno::Einval);
            }
            return Ok(self.pack_volume_attrlist(
                &resolved_path,
                &mnt,
                &st,
                alp,
                user_cap,
                options,
                (caller_euid, caller_egid),
            ));
        }
        const UNSUPPORTED_OBJ_CMN: u32 =
            ATTR_CMN_EXTENDED_SECURITY | ATTR_CMN_UUID | ATTR_CMN_GRPUUID;
        if !return_valid && (alp.commonattr & UNSUPPORTED_OBJ_CMN) != 0 {
            return Err(Errno::Einval);
        }
        Ok(self.pack_object_attrlist(
            &resolved_path,
            None,
            &mnt,
            &st,
            alp,
            user_cap,
            options,
            false,
            (caller_euid, caller_egid),
        ))
    }
}

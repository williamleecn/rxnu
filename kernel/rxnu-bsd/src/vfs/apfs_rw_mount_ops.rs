//! CoW Write-Through Mutation & Extended-Attribute Persistence Operations for Mounted Read-Write
//! APFS Volumes (`MountedRwApfsDataVolume` over Legacy `ApfsVolume` and Native `NativeApfsVolume`).

use super::{map_apfs_err, RwApfsBackend};
use crate::errno::{BsdResult, Errno};
use crate::vfs::RamFs;
use alloc::sync::Arc;

impl RamFs {
    pub(in crate::vfs) fn persist_apfs_rw_file_if_mounted(
        &self,
        norm_path: &str,
        mode: u16,
        data: &[u8],
    ) -> BsdResult<()> {
        self.check_dynamic_hfs_writable(norm_path)?;
        if let Some((mnt, rel)) = self.match_apfs_rw_mount(norm_path) {
            if rel == "/" {
                return Ok(());
            }
            if mnt.is_read_only() {
                return Err(Errno::Erofs);
            }
            match &mnt.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    vol.write()
                        .commit_write_file_with_mode_cow(
                            &rel,
                            mode & 0o7777,
                            data.to_vec(),
                            dev.as_deref(),
                        )
                        .map_err(map_apfs_err)?;
                }
                RwApfsBackend::Native(vol) => {
                    let mut v = vol.lock();
                    v.ensure_parent_dirs_cow(&rel).map_err(map_apfs_err)?;
                    v.write_file_cow(&rel, data, mode & 0o7777)
                        .map_err(map_apfs_err)?;
                }
            }
        }
        Ok(())
    }

    pub(in crate::vfs) fn persist_apfs_rw_mkdir_if_mounted(
        &self,
        norm_path: &str,
    ) -> BsdResult<()> {
        self.check_dynamic_hfs_writable(norm_path)?;
        if let Some((mnt, rel)) = self.match_apfs_rw_mount(norm_path) {
            if rel == "/" {
                return Ok(());
            }
            if mnt.is_read_only() {
                return Err(Errno::Erofs);
            }
            match &mnt.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    vol.write()
                        .commit_mkdir_cow(&rel, 0o755, dev.as_deref())
                        .map_err(map_apfs_err)?;
                }
                RwApfsBackend::Native(vol) => {
                    vol.lock()
                        .mkdir_all_cow(&rel, 0o755)
                        .map_err(map_apfs_err)?;
                }
            }
        }
        Ok(())
    }

    pub(in crate::vfs) fn persist_apfs_rw_symlink_if_mounted(
        &self,
        norm_path: &str,
        target: &str,
    ) -> BsdResult<()> {
        self.check_dynamic_hfs_writable(norm_path)?;
        if let Some((mnt, rel)) = self.match_apfs_rw_mount(norm_path) {
            if rel == "/" {
                return Ok(());
            }
            if mnt.is_read_only() {
                return Err(Errno::Erofs);
            }
            match &mnt.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    vol.write()
                        .commit_symlink_cow(&rel, target, dev.as_deref())
                        .map_err(map_apfs_err)?;
                }
                RwApfsBackend::Native(vol) => {
                    let mut v = vol.lock();
                    v.ensure_parent_dirs_cow(&rel).map_err(map_apfs_err)?;
                    let _ = v.unlink_cow(&rel);
                    v.symlink_cow(&rel, target).map_err(map_apfs_err)?;
                }
            }
        }
        Ok(())
    }

    pub(in crate::vfs) fn persist_apfs_rw_hardlink_if_mounted(
        &self,
        src_norm: &str,
        dst_norm: &str,
        mode: u16,
        fallback_data: &[u8],
    ) -> BsdResult<()> {
        match (
            self.match_apfs_rw_mount(src_norm),
            self.match_apfs_rw_mount(dst_norm),
        ) {
            (Some((m1, r1)), Some((m2, r2))) if Arc::ptr_eq(&m1, &m2) => {
                if r2 == "/" {
                    return Ok(());
                }
                if m1.is_read_only() {
                    return Err(Errno::Erofs);
                }
                match &m1.backend {
                    RwApfsBackend::Native(vol) => {
                        let mut v = vol.lock();
                        v.ensure_parent_dirs_cow(&r2).map_err(map_apfs_err)?;
                        if v.lstat_path(&r1).is_ok() {
                            v.link_cow(&r1, &r2).map_err(map_apfs_err)?;
                        } else {
                            v.write_file_cow(&r2, fallback_data, mode & 0o7777)
                                .map_err(map_apfs_err)?;
                        }
                        Ok(())
                    }
                    RwApfsBackend::Legacy { .. } => {
                        self.persist_apfs_rw_file_if_mounted(dst_norm, mode, fallback_data)
                    }
                }
            }
            (_, Some(_)) => self.persist_apfs_rw_file_if_mounted(dst_norm, mode, fallback_data),
            _ => Ok(()),
        }
    }

    pub(in crate::vfs) fn persist_apfs_rw_unlink_if_mounted(
        &self,
        norm_path: &str,
    ) -> BsdResult<()> {
        self.check_dynamic_hfs_writable(norm_path)?;
        if let Some((mnt, rel)) = self.match_apfs_rw_mount(norm_path) {
            if rel == "/" {
                return Err(Errno::Ebusy);
            }
            if mnt.is_read_only() {
                return Err(Errno::Erofs);
            }
            match &mnt.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    let _ = vol.write().commit_unlink_any_cow(&rel, dev.as_deref());
                }
                RwApfsBackend::Native(vol) => {
                    let _ = vol.lock().unlink_cow(&rel);
                }
            }
            let folded = self.fold_firmlink_path(norm_path);
            self.xattr_overlay.lock().remove(&folded);
        }
        Ok(())
    }

    pub(in crate::vfs) fn persist_apfs_rw_rmdir_if_mounted(
        &self,
        norm_path: &str,
    ) -> BsdResult<()> {
        self.check_dynamic_hfs_writable(norm_path)?;
        if let Some((mnt, rel)) = self.match_apfs_rw_mount(norm_path) {
            if rel == "/" {
                return Err(Errno::Ebusy);
            }
            if mnt.is_read_only() {
                return Err(Errno::Erofs);
            }
            match &mnt.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    let mut v = vol.write();
                    if v.stat_path(&rel).is_ok() {
                        v.commit_rmdir_cow(&rel, dev.as_deref())
                            .map_err(map_apfs_err)?;
                    }
                }
                RwApfsBackend::Native(vol) => {
                    let mut v = vol.lock();
                    if v.lstat_path(&rel).is_ok() {
                        v.rmdir_cow(&rel).map_err(map_apfs_err)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(in crate::vfs) fn persist_apfs_rw_rename_if_mounted(
        &self,
        old_norm: &str,
        new_norm: &str,
        new_file_payload: Option<(u16, &[u8])>,
        new_symlink_target: Option<&str>,
    ) -> BsdResult<()> {
        self.check_dynamic_hfs_writable(old_norm)?;
        self.check_dynamic_hfs_writable(new_norm)?;
        if old_norm != new_norm {
            let (old_f, new_f) = (
                self.fold_firmlink_path(old_norm),
                self.fold_firmlink_path(new_norm),
            );
            let mut xo = self.xattr_overlay.lock();
            if xo.contains_key(&old_f) && !xo.contains_key(&new_f) {
                if let Some(moved) = xo.remove(&old_f) {
                    xo.insert(new_f, moved);
                }
            }
        }
        match (
            self.match_apfs_rw_mount(old_norm),
            self.match_apfs_rw_mount(new_norm),
        ) {
            (Some((m1, r1)), Some((m2, r2))) if Arc::ptr_eq(&m1, &m2) => {
                if r1 == "/" || r2 == "/" {
                    return Err(Errno::Ebusy);
                }
                if m1.is_read_only() {
                    return Err(Errno::Erofs);
                }
                match &m1.backend {
                    RwApfsBackend::Legacy { vol, dev } => {
                        let mut v = vol.write();
                        if v.stat_path(&r1).is_ok() {
                            v.commit_rename_cow(&r1, &r2, dev.as_deref())
                                .map_err(map_apfs_err)?;
                        } else if let Some((mode, b)) = new_file_payload {
                            v.commit_write_file_with_mode_cow(
                                &r2,
                                mode & 0o7777,
                                b.to_vec(),
                                dev.as_deref(),
                            )
                            .map_err(map_apfs_err)?;
                        } else if let Some(t) = new_symlink_target {
                            v.commit_symlink_cow(&r2, t, dev.as_deref())
                                .map_err(map_apfs_err)?;
                        }
                    }
                    RwApfsBackend::Native(vol) => {
                        let mut v = vol.lock();
                        v.ensure_parent_dirs_cow(&r2).map_err(map_apfs_err)?;
                        if v.lstat_path(&r1).is_ok() {
                            v.rename_cow(&r1, &r2).map_err(map_apfs_err)?;
                        } else if let Some((mode, b)) = new_file_payload {
                            v.write_file_cow(&r2, b, mode & 0o7777)
                                .map_err(map_apfs_err)?;
                        } else if let Some(t) = new_symlink_target {
                            let _ = v.unlink_cow(&r2);
                            v.symlink_cow(&r2, t).map_err(map_apfs_err)?;
                        }
                    }
                }
            }
            (Some((m1, r1)), dst_opt) => {
                if m1.is_read_only() {
                    return Err(Errno::Erofs);
                }
                if let Some((ref m2, _)) = dst_opt {
                    if m2.is_read_only() {
                        return Err(Errno::Erofs);
                    }
                }
                if let Some((mode, b)) = new_file_payload {
                    self.persist_apfs_rw_file_if_mounted(new_norm, mode, b)?;
                } else if let Some(t) = new_symlink_target {
                    self.persist_apfs_rw_symlink_if_mounted(new_norm, t)?;
                }
                if r1 != "/" {
                    match &m1.backend {
                        RwApfsBackend::Legacy { vol, dev } => {
                            let _ = vol.write().commit_unlink_any_cow(&r1, dev.as_deref());
                        }
                        RwApfsBackend::Native(vol) => {
                            let _ = vol.lock().unlink_cow(&r1);
                        }
                    }
                }
            }
            (None, Some((m2, r2))) => {
                if r2 == "/" {
                    return Ok(());
                }
                if m2.is_read_only() {
                    return Err(Errno::Erofs);
                }
                if let Some((mode, b)) = new_file_payload {
                    self.persist_apfs_rw_file_if_mounted(new_norm, mode, b)?;
                } else if let Some(t) = new_symlink_target {
                    self.persist_apfs_rw_symlink_if_mounted(new_norm, t)?;
                }
            }
            (None, None) => {}
        }
        Ok(())
    }

    pub(in crate::vfs) fn persist_apfs_rw_set_xattr_if_mounted(
        &self,
        folded_path: &str,
        attr_name: &str,
        value: &[u8],
    ) -> BsdResult<()> {
        if let Some((mnt, rel)) = self.match_apfs_rw_mount(folded_path) {
            if mnt.is_read_only() {
                return Err(Errno::Erofs);
            }
            match &mnt.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    let mut v = vol.write();
                    if v.stat_path(&rel).is_ok() {
                        v.commit_set_xattr_cow(&rel, attr_name, value.to_vec(), dev.as_deref())
                            .map_err(map_apfs_err)?;
                    }
                }
                RwApfsBackend::Native(vol) => {
                    let mut v = vol.lock();
                    if v.lstat_path(&rel).is_ok() {
                        v.set_xattr_cow(&rel, attr_name, value)
                            .map_err(map_apfs_err)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(in crate::vfs) fn persist_apfs_rw_remove_xattr_if_mounted(
        &self,
        folded_path: &str,
        attr_name: &str,
    ) -> BsdResult<()> {
        if let Some((mnt, rel)) = self.match_apfs_rw_mount(folded_path) {
            if mnt.is_read_only() {
                return Err(Errno::Erofs);
            }
            match &mnt.backend {
                RwApfsBackend::Legacy { vol, dev } => {
                    let _ = vol
                        .write()
                        .commit_remove_xattr_cow(&rel, attr_name, dev.as_deref());
                }
                RwApfsBackend::Native(vol) => {
                    let _ = vol.lock().remove_xattr_cow(&rel, attr_name);
                }
            }
        }
        Ok(())
    }

    pub(in crate::vfs) fn flush_apfs_rw_if_mounted(&self) -> BsdResult<()> {
        let data_mnt = if self.apfs_data_rw.has_any_lockfree() {
            self.apfs_data_rw.read().clone()
        } else {
            None
        };
        if let Some(mnt) = data_mnt {
            mnt.flush_backend()?;
        }
        self.flush_dynamic_apfs_rw_mounts()?;
        Ok(())
    }
}

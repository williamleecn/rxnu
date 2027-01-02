#![forbid(unsafe_code)]

//! Phase LXII (`M306`, `v61.0.0` GA) — Darwin 25 `<sys/xattr.h>` Extended Attribute Option
//! Constants (`XATTR_NOFOLLOW`, `XATTR_CREATE`, `XATTR_REPLACE`, `XATTR_NOSECURITY`,
//! `XATTR_NODEFAULT`, `XATTR_SHOWCOMPRESSION`), Strict Option Validators, Symlink-vs-Target
//! Extended Attribute Engine, & Extracted `RamFs` PTY / Kqueue / Writeback Helpers
//! for macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`).

use super::*;

/// Do not follow symbolic links (`<sys/xattr.h>`).
pub const XATTR_NOFOLLOW: i32 = 0x0001;
/// Set the value, fail with `EEXIST` (`17`) if attribute already exists.
pub const XATTR_CREATE: i32 = 0x0002;
/// Set the value, fail with `ENOATTR` (`93`) if attribute does not exist.
pub const XATTR_REPLACE: i32 = 0x0004;
/// Bypass authorization checking (`XATTR_NOSECURITY`).
pub const XATTR_NOSECURITY: i32 = 0x0008;
/// Bypass default extended attribute file (`._` AppleDouble) lookup (`XATTR_NODEFAULT`).
pub const XATTR_NODEFAULT: i32 = 0x0010;
/// Expose HFS+/APFS transparent compression xattrs (`com.apple.decmpfs` / `com.apple.ResourceFork`).
pub const XATTR_SHOWCOMPRESSION: i32 = 0x0020;
/// Do not follow any symbolic link component during path resolution (`XATTR_NOFOLLOW_ANY = 0x0040`).
pub const XATTR_NOFOLLOW_ANY: i32 = 0x0040;
/// Resolve path strictly beneath directory root (`XATTR_RESOLVE_BENEATH = 0x0080`).
pub const XATTR_RESOLVE_BENEATH: i32 = 0x0080;

/// Maximum UTF-8 byte length of a Darwin extended attribute name (`XATTR_MAXNAMELEN = 127`).
pub const XATTR_MAXNAMELEN: usize = 127;

/// Bitmask of all defined Darwin 25 `<sys/xattr.h>` user option flags (`0x00FF`).
pub const XATTR_ALL_VALID_OPTIONS: i32 = XATTR_NOFOLLOW
    | XATTR_CREATE
    | XATTR_REPLACE
    | XATTR_NOSECURITY
    | XATTR_NODEFAULT
    | XATTR_SHOWCOMPRESSION
    | XATTR_NOFOLLOW_ANY
    | XATTR_RESOLVE_BENEATH;

impl RamFs {
    /// Validates `options` for Darwin 25 `setxattr(2)` (`xnu/bsd/vfs/vfs_xattr.c`):
    /// - Rejects unknown option bits outside `XATTR_ALL_VALID_OPTIONS` with `Errno::Einval` (`22`).
    /// - Rejects simultaneous `XATTR_CREATE | XATTR_REPLACE` (`(options & 0x6) == 0x6`) with `Errno::Einval`.
    pub fn validate_xattr_set_options(options: i32) -> BsdResult<()> {
        if (options & !XATTR_ALL_VALID_OPTIONS) != 0 {
            return Err(Errno::Einval);
        }
        if (options & (XATTR_CREATE | XATTR_REPLACE)) == (XATTR_CREATE | XATTR_REPLACE) {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Validates `options` for Darwin 25 `getxattr(2)`, `removexattr(2)`, and `listxattr(2)`:
    /// - Rejects unknown option bits outside `XATTR_ALL_VALID_OPTIONS` with `Errno::Einval`.
    /// - Rejects `XATTR_CREATE` or `XATTR_REPLACE` on non-set operations with `Errno::Einval`.
    pub fn validate_xattr_query_options(options: i32) -> BsdResult<()> {
        if (options & !XATTR_ALL_VALID_OPTIONS) != 0 {
            return Err(Errno::Einval);
        }
        if (options & (XATTR_CREATE | XATTR_REPLACE)) != 0 {
            return Err(Errno::Einval);
        }
        Ok(())
    }

    /// Validates an extended attribute name against Darwin 25 `XATTR_MAXNAMELEN` (`1..=128`, non-NUL).
    pub fn validate_xattr_name(attr_name: &str) -> BsdResult<()> {
        if attr_name.is_empty() || attr_name.as_bytes().contains(&0) {
            return Err(Errno::Einval);
        }
        if attr_name.len() > XATTR_MAXNAMELEN {
            return Err(Errno::Enametoolong);
        }
        Ok(())
    }

    /// Darwin 25 strict `setxattr`: enforces `(options & 0x6) == 0x6 -> EINVAL`, verifies target
    /// node existence (`XATTR_NOFOLLOW` inspects symlink vnode itself; unset follows symlink target),
    /// enforces `XATTR_CREATE -> EEXIST` and `XATTR_REPLACE -> ENOATTR` (`93`), persists to writable
    /// APFS if mounted, and emits `FSE_XATTR_MODIFIED`.
    pub fn set_xattr_checked(
        &self,
        raw_path: &str,
        attr_name: &str,
        value: Vec<u8>,
        options: i32,
    ) -> BsdResult<()> {
        Self::validate_xattr_set_options(options)?;
        Self::validate_xattr_name(attr_name)?;
        let follow = (options & XATTR_NOFOLLOW) == 0;
        let resolved = self.resolve_path_with_symlinks(raw_path, follow)?;
        let folded = self.fold_firmlink_path(&resolved);
        let _ = self.stat_path_ex(&folded, false)?;

        let probe_opts = (options & XATTR_NOFOLLOW) | (options & XATTR_SHOWCOMPRESSION);
        let exists = self.get_xattr(raw_path, attr_name, probe_opts).is_ok();
        if (options & XATTR_CREATE) != 0 && exists {
            return Err(Errno::Eexist);
        }
        if (options & XATTR_REPLACE) != 0 && !exists {
            return Err(Errno::Enoattr);
        }
        self.set_xattr(raw_path, attr_name, value, options)
    }

    /// Darwin 25 strict `getxattr`: validates `options`, honors `XATTR_NOFOLLOW` on symlink nodes
    /// vs target nodes, and returns `Errno::Enoattr` (`93`) when absent.
    pub fn get_xattr_checked(
        &self,
        raw_path: &str,
        attr_name: &str,
        options: i32,
    ) -> BsdResult<Vec<u8>> {
        Self::validate_xattr_query_options(options)?;
        Self::validate_xattr_name(attr_name)?;
        self.get_xattr(raw_path, attr_name, options)
    }

    /// Darwin 25 strict `removexattr`: validates `options`, honors `XATTR_NOFOLLOW` on symlink nodes
    /// vs target nodes, and returns `Errno::Enoattr` (`93`) when absent.
    pub fn remove_xattr_checked(
        &self,
        raw_path: &str,
        attr_name: &str,
        options: i32,
    ) -> BsdResult<()> {
        Self::validate_xattr_query_options(options)?;
        Self::validate_xattr_name(attr_name)?;
        self.remove_xattr(raw_path, attr_name, options)
    }

    /// Darwin 25 strict `listxattr`: validates `options`, honors `XATTR_NOFOLLOW` and
    /// `XATTR_SHOWCOMPRESSION`, and returns NUL-delimited attribute names.
    pub fn list_xattrs_checked(&self, raw_path: &str, options: i32) -> BsdResult<Vec<u8>> {
        Self::validate_xattr_query_options(options)?;
        self.list_xattrs_nul_blob(raw_path, options)
    }

    fn resolve_fd_xattr_target(fds: &FdTable, fd: i32, options: i32) -> BsdResult<(String, i32)> {
        if (options & XATTR_NOFOLLOW) != 0 {
            return Err(Errno::Einval);
        }
        let path = fds.get_fd_path(fd)?;
        Ok((path, options | XATTR_NOFOLLOW))
    }

    /// Darwin 25 strict `fsetxattr(fd, ...)` (`XATTR_NOFOLLOW` rejected with `EINVAL`, `O_SYMLINK`
    /// descriptors operate directly on the open symlink vnode).
    pub fn fset_xattr_checked(
        &self,
        fds: &FdTable,
        fd: i32,
        attr_name: &str,
        value: Vec<u8>,
        options: i32,
    ) -> BsdResult<()> {
        Self::validate_xattr_set_options(options)?;
        let (path, eff_opts) = Self::resolve_fd_xattr_target(fds, fd, options)?;
        self.set_xattr_checked(&path, attr_name, value, eff_opts)
    }

    /// Darwin 25 strict `fgetxattr(fd, ...)`.
    pub fn fget_xattr_checked(
        &self,
        fds: &FdTable,
        fd: i32,
        attr_name: &str,
        options: i32,
    ) -> BsdResult<Vec<u8>> {
        Self::validate_xattr_query_options(options)?;
        let (path, eff_opts) = Self::resolve_fd_xattr_target(fds, fd, options)?;
        self.get_xattr_checked(&path, attr_name, eff_opts)
    }

    /// Darwin 25 strict `fremovexattr(fd, ...)`.
    pub fn fremove_xattr_checked(
        &self,
        fds: &FdTable,
        fd: i32,
        attr_name: &str,
        options: i32,
    ) -> BsdResult<()> {
        Self::validate_xattr_query_options(options)?;
        let (path, eff_opts) = Self::resolve_fd_xattr_target(fds, fd, options)?;
        self.remove_xattr_checked(&path, attr_name, eff_opts)
    }

    /// Darwin 25 strict `flistxattr(fd, ...)`.
    pub fn flist_xattrs_checked(
        &self,
        fds: &FdTable,
        fd: i32,
        options: i32,
    ) -> BsdResult<Vec<u8>> {
        Self::validate_xattr_query_options(options)?;
        let (path, eff_opts) = Self::resolve_fd_xattr_target(fds, fd, options)?;
        self.list_xattrs_checked(&path, eff_opts)
    }

    pub fn allocate_ptmx_master(&self) -> BsdResult<VfsEntry> {
        let idx = self.next_pty_index.fetch_add(1, Ordering::AcqRel);
        if idx == 0 {
            return Ok(VfsEntry::PtyMaster(Arc::clone(&self.default_pty)));
        }
        if idx < 64 {
            let pair = PtyPair::new_with_index(idx);
            let slave_path = pair.slave_dev_path();
            self.pty_slots.write().insert(idx, Arc::clone(&pair));
            self.files
                .write()
                .insert(slave_path, VfsEntry::PtySlave(Arc::clone(&pair)));
            return Ok(VfsEntry::PtyMaster(pair));
        }
        let recycled = {
            let mut pool = self.pty_slots.write();
            let mut found = None;
            for slot in 1..64u32 {
                if let Some(existing) = pool.get(&slot) {
                    if existing.is_unused() {
                        existing.reset_for_reuse();
                        found = Some(Arc::clone(existing));
                        break;
                    }
                } else {
                    let created = PtyPair::new_with_index(slot);
                    pool.insert(slot, Arc::clone(&created));
                    found = Some(created);
                    break;
                }
            }
            found
        };
        if let Some(pair) = recycled {
            let slave_path = pair.slave_dev_path();
            self.files
                .write()
                .insert(slave_path, VfsEntry::PtySlave(Arc::clone(&pair)));
            return Ok(VfsEntry::PtyMaster(pair));
        }
        if self.default_pty.is_unused() {
            self.default_pty.reset_for_reuse();
            self.files.write().insert(
                String::from("/dev/ttys000"),
                VfsEntry::PtySlave(Arc::clone(&self.default_pty)),
            );
            return Ok(VfsEntry::PtyMaster(Arc::clone(&self.default_pty)));
        }
        Err(Errno::Enospc)
    }

    pub fn register_kqueue_watcher(&self, kq: &Arc<KqueueInstance>) {
        self.register_kqueue_watcher_for_pid(0, kq);
    }

    pub fn register_kqueue_watcher_for_pid(&self, owner_pid: u32, kq: &Arc<KqueueInstance>) {
        kq.set_owner_pid(owner_pid);
        let mut g = self.proc_kqueues.write();
        g.retain(|(_, w)| w.strong_count() > 0);
        g.push((owner_pid, Arc::downgrade(kq)));
    }

    pub fn broadcast_proc_kevent(&self, pid: u32, event_fflag: u32, status_or_child_data: i64) {
        if !self.proc_kqueues.has_watchers() {
            return;
        }
        let (watchers, need_prune): (Vec<Arc<KqueueInstance>>, bool) = {
            let g = self.proc_kqueues.read();
            let dead = g.iter().any(|(_, w)| w.strong_count() == 0);
            let list = g.iter().filter_map(|(_, w)| w.upgrade()).collect();
            (list, dead)
        };
        if need_prune {
            self.proc_kqueues.write().retain(|(_, w)| w.strong_count() > 0);
        }
        for kq in watchers {
            if kq.active_proc_knote_count() != 0 {
                kq.notify_proc_event(pid, event_fflag, status_or_child_data);
            }
        }
    }

    pub(crate) fn commit_shared_mmap_writeback(
        &self,
        path: &str,
        mode: u16,
        cache_id: &AtomicU64,
        buf: &super::types::SyncedFileBuf,
    ) {
        fd_table::rotate_regular_file_cache_id(cache_id);
        self.ubc.invalidate_file(path);
        let need_fat = self.match_fat32_mount(path).is_some();
        let need_apfs = self.has_apfs_rw_target(path);
        if need_fat || need_apfs {
            let snap = buf.read().clone();
            if need_fat {
                let _ = self.persist_fat32_file_if_mounted(path, &snap);
            }
            if need_apfs {
                let _ = self.persist_apfs_rw_file_if_mounted(path, mode, &snap);
            }
        }
    }
}

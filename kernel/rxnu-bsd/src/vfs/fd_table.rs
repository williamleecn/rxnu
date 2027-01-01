#![forbid(unsafe_code)]

//! Per-Process `FdTable` (`fileproc -> Arc<OpenFile>`), POSIX `fdalloc` Lowest-Unused FD Allocator,
//! Shared File Offsets, `FD_CLOEXEC`, Guarded FDs (`launchd`), Write-Through Storage Hooks & Stage M52 `EVFILT_VNODE` / `/dev/fsevents`.

use super::fsevents_consts::{
    FSE_CONTENT_MODIFIED, NOTE_ATTRIB, NOTE_EXTEND, NOTE_WRITE,
};
use super::*;

const O_SHLOCK_DARWIN: i32 = 0x0010;
const O_EXLOCK_DARWIN: i32 = 0x0020;

pub(super) fn rotate_regular_file_cache_id(cache_id: &AtomicU64) {
    let prev = cache_id.swap(alloc_file_page_cache_id(), Ordering::AcqRel);
    invalidate_global_page_cache_file(prev);
}

pub struct FdTable {
    pub(super) vfs: Arc<RamFs>,
    pub(super) owner_pid: u32,
    pub(super) table: BTreeMap<i32, FdEntry>,
}

impl FdTable {
    #[inline]
    pub(super) fn record_entry_holder_pid(entry: &VfsEntry, pid: u32) {
        if pid == 0 {
            return;
        }
        match entry {
            VfsEntry::PipeRead(p) => p.record_reader_pid(pid),
            VfsEntry::PipeWrite(p) => p.record_writer_pid(pid),
            VfsEntry::PtyMaster(p) => p.record_master_pid(pid),
            VfsEntry::PtySlave(p) | VfsEntry::VtConsole(p) => p.record_slave_pid(pid),
            _ => {}
        }
    }

    /// Resolves peer PIDs to wake on `write` (`is_close = false`) or `close` (`is_close = true`):
    /// - `Some([0; 4])` for local-only endpoints (`RegularFile`, `CharNull`, `CharRandom`, `CharZero`, `OsLog`, `DiskDevice`, or unheld peer);
    /// - `Some(peer_pids)` for `PipeRead`/`PipeWrite`/`PtyMaster`/`PtySlave` when `!pid_overflow`;
    /// - `None` for sockets or overflowed/unrecorded endpoints to preserve full broadcast wakeup semantics.
    pub fn resolve_fd_peer_wake_pids(&self, fd: i32, is_close: bool) -> Option<[u32; 4]> {
        let Some(entry) = self.table.get(&fd) else {
            return Some([0; 4]);
        };
        match &entry.file.entry {
            VfsEntry::RegularFile { .. }
            | VfsEntry::StreamingApfsFile { .. }
            | VfsEntry::Directory(_)
            | VfsEntry::Symlink { .. }
            | VfsEntry::CharNull
            | VfsEntry::CharRandom
            | VfsEntry::CharZero
            | VfsEntry::OsLog { .. }
            | VfsEntry::DiskDevice(_)
            | VfsEntry::Kqueue(_)
            | VfsEntry::PosixShm(_)
            | VfsEntry::CharConsole => Some([0; 4]),
            VfsEntry::PipeWrite(p) => p.peer_reader_wake_pids(),
            VfsEntry::PipeRead(p) => {
                if is_close {
                    p.peer_writer_wake_pids()
                } else {
                    Some([0; 4])
                }
            }
            VfsEntry::PtyMaster(p) => p.peer_slave_wake_pids(is_close),
            VfsEntry::PtySlave(p) => p.peer_master_wake_pids(),
            _ => None,
        }
    }

    pub fn new_with_stdio(vfs: Arc<RamFs>) -> Self {
        let mut table = BTreeMap::new();
        table.insert(
            0,
            FdEntry::new(
                OpenFile::new(VfsEntry::CharConsole, O_RDONLY, 0, &vfs),
                false,
            ),
        );
        table.insert(
            1,
            FdEntry::new(
                OpenFile::new(VfsEntry::CharConsole, O_WRONLY, 0, &vfs),
                false,
            ),
        );
        table.insert(
            2,
            FdEntry::new(
                OpenFile::new(VfsEntry::CharConsole, O_WRONLY, 0, &vfs),
                false,
            ),
        );
        Self { vfs, owner_pid: 0, table }
    }

    pub fn set_owner_pid(&mut self, pid: u32) {
        let prev_pid = self.owner_pid;
        self.owner_pid = pid;
        if pid != 0 {
            for entry in self.table.values() {
                if prev_pid != 0 && prev_pid != pid {
                    Self::record_entry_holder_pid(&entry.file.entry, prev_pid);
                }
                Self::record_entry_holder_pid(&entry.file.entry, pid);
            }
        }
    }

    pub fn clone_for_fork(&self) -> Self {
        let table = self
            .table
            .iter()
            .filter(|(_, e)| crate::guarded_fd::GuardedFdSubsystem::should_inherit_on_fork(e))
            .map(|(&k, v)| {
                Self::record_entry_holder_pid(&v.file.entry, self.owner_pid);
                (k, v.clone())
            })
            .collect();
        Self { vfs: Arc::clone(&self.vfs), owner_pid: self.owner_pid, table }
    }

    /// Allocates the lowest unused file descriptor (`0..RLIMIT_NOFILE`) per POSIX.1 & XNU `fdalloc`.
    /// Uses an `O(log N)` dense-table fast path and single-pass `BTreeMap::range` gap scan instead of
    /// `O(N log N)` repeated `contains_key` probes while remaining 100% compatible with external callers.
    pub(super) fn alloc_free_fd_from(&self, min_fd: i32) -> BsdResult<i32> {
        if min_fd < 0 {
            return Err(Errno::Einval);
        }
        let limit = self.vfs.rlimit_ledger.effective_nofile_limit(self.owner_pid);
        let len = self.table.len();
        if (min_fd as usize) >= limit || len >= limit {
            self.vfs.rlimit_ledger.record_denial();
            return Err(Errno::Emfile);
        }
        if min_fd == 0 && self.table.last_key_value().is_some_and(|(&last_k, _)| last_k == (len as i32) - 1) {
            return Ok(len as i32);
        }
        let mut cand = min_fd;
        for (&k, _) in self.table.range(min_fd..) {
            if (cand as usize) >= limit {
                self.vfs.rlimit_ledger.record_denial();
                return Err(Errno::Emfile);
            }
            if k != cand {
                return Ok(cand);
            }
            cand = cand.saturating_add(1);
        }
        if (cand as usize) < limit {
            return Ok(cand);
        }
        self.vfs.rlimit_ledger.record_denial();
        Err(Errno::Emfile)
    }

    pub fn alloc_posix_shm_fd(&mut self, shm: Arc<PosixShmObject>, flags: i32) -> BsdResult<i32> {
        let fd = self.alloc_free_fd_from(0)?;
        let cloexec = true;
        let file = OpenFile::new(VfsEntry::PosixShm(shm), flags, 0, &self.vfs);
        self.table.insert(fd, FdEntry::new(file, cloexec));
        Ok(fd)
    }

    pub fn get_posix_shm(&self, fd: i32) -> Option<(Arc<PosixShmObject>, i32)> {
        let entry = self.table.get(&fd)?;
        match &entry.file.entry {
            VfsEntry::PosixShm(shm) => Some((Arc::clone(shm), entry.file.flags())),
            _ => None,
        }
    }

    #[allow(clippy::type_complexity)]
    pub fn get_regular_file_backing(
        &self,
        fd: i32,
    ) -> Option<(
        i32,
        String,
        Arc<IrqSpinLock<Vec<u8>>>,
        Arc<core::sync::atomic::AtomicU64>,
        u16,
    )> {
        let entry = self.table.get(&fd)?;
        match &entry.file.entry {
            VfsEntry::RegularFile {
                path,
                buf,
                cache_id,
                mode,
            } => Some((
                entry.file.flags(),
                path.clone(),
                Arc::clone(buf),
                Arc::clone(cache_id),
                *mode,
            )),
            _ => None,
        }
    }

    pub fn alloc_socket_fd(&mut self, sid: u32) -> BsdResult<i32> {
        let fd = self.alloc_free_fd_from(0)?;
        let file = OpenFile::new(VfsEntry::Socket(sid), O_RDWR, 0, &self.vfs);
        self.table.insert(fd, FdEntry::new(file, false));
        Ok(fd)
    }

    pub fn get_socket_id(&self, fd: i32) -> BsdResult<u32> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match entry.file.entry {
            VfsEntry::Socket(sid) => Ok(sid),
            _ => Err(Errno::Enotsock),
        }
    }

    pub fn get_fd_flags(&self, fd: i32) -> BsdResult<i32> {
        Ok(self.table.get(&fd).ok_or(Errno::Ebadf)?.file.flags())
    }

    pub fn set_fd_flags(&mut self, fd: i32, flags: i32) -> BsdResult<()> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        entry.file.set_status_flags(flags);
        Ok(())
    }

    pub fn get_cloexec_flags(&self, fd: i32) -> BsdResult<u32> {
        Ok(self.table.get(&fd).ok_or(Errno::Ebadf)?.fd_flags)
    }

    pub fn set_cloexec_flags(&mut self, fd: i32, fd_flags: u32) -> BsdResult<()> {
        let pid = self.owner_pid;
        let vfs = Arc::clone(&self.vfs);
        let entry = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        vfs.guarded_fd.check_fcntl_setfd(pid, fd, entry, fd_flags)?;
        entry.fd_flags = fd_flags & FD_CLOEXEC;
        Ok(())
    }

    pub fn close_cloexec_on_exec(&mut self) {
        self.table.retain(|_, entry| !entry.is_cloexec());
    }

    pub fn close_cloexec_not_in(&mut self, keep: &alloc::collections::BTreeSet<i32>) {
        self.table
            .retain(|fd, entry| keep.contains(fd) || !entry.is_cloexec());
    }

    pub fn open(&mut self, path: &str, flags: i32) -> BsdResult<i32> {
        self.open_guarded_with_mode(path, flags, 0o644, 0, 0, 0)
    }

    pub fn open_with_mode(
        &mut self,
        path: &str,
        flags: i32,
        create_mode: u16,
        umask_bits: u16,
    ) -> BsdResult<i32> {
        self.open_guarded_with_mode(path, flags, create_mode, umask_bits, 0, 0)
    }

    pub fn open_guarded(
        &mut self,
        path: &str,
        flags: i32,
        guard_id: u64,
        guard_flags: u32,
    ) -> BsdResult<i32> {
        self.open_guarded_with_mode(path, flags, 0o644, 0, guard_id, guard_flags)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_guarded_with_mode(
        &mut self,
        path: &str,
        flags: i32,
        create_mode: u16,
        umask_bits: u16,
        guard_id: u64,
        guard_flags: u32,
    ) -> BsdResult<i32> {
        self.vfs.guarded_fd.validate_new_guard(guard_id, guard_flags)?;
        if (flags & crate::vfs::consts::O_NOFOLLOW_ANY) != 0 {
            self.vfs.check_nofollow_any_path(path)?;
        }
        if (flags & O_CREAT) != 0 && path.ends_with('/') && !path.bytes().all(|b| b == b'/') {
            return Err(Errno::Eisdir);
        }
        let is_creat_excl = (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL);
        let follow_leaf = !is_creat_excl && (flags & (O_NOFOLLOW | O_SYMLINK)) == 0;
        let resolved = self.vfs.resolve_path_with_symlinks(path, follow_leaf)?;
        if let Some(target_fd) = super::parse_dev_fd_path(&resolved) {
            let src = self.table.get(&target_fd).ok_or(Errno::Ebadf)?;
            self.vfs.guarded_fd.check_dup_source(self.owner_pid, target_fd, src)?;
            let file = Arc::clone(&src.file);
            let fd = self.alloc_free_fd_from(0)?;
            let cloexec = (flags & O_CLOEXEC) != 0 || guard_id != 0;
            self.table.insert(
                fd,
                FdEntry::new_guarded(file, cloexec, guard_id, guard_flags),
            );
            return Ok(fd);
        }

        let mut freshly_created = false;
        let mut entry = match self.vfs.lookup_ex(&resolved, false) {
            Ok(_) if is_creat_excl => {
                return Err(Errno::Eexist);
            }
            Ok(VfsEntry::Symlink { .. }) if (flags & O_NOFOLLOW) != 0 => {
                return Err(Errno::Eloop);
            }
            Ok(if_existing) => if_existing,
            Err(Errno::Enoent) if (flags & O_CREAT) != 0 => {
                freshly_created = true;
                let eff_perm = (create_mode & 0o7777) & !(umask_bits & 0o0777);
                self.vfs
                    .insert_file_with_mode(&resolved, 0o100000 | eff_perm, Vec::new())?;
                self.vfs.lookup_ex(&resolved, false)?
            }
            Err(e) => return Err(e),
        };

        if (flags & O_DIRECTORY) != 0 && !matches!(entry, VfsEntry::Directory(_)) {
            return Err(Errno::Enotdir);
        }
        if matches!(entry, VfsEntry::Directory(_)) && ((flags & 0x3) != O_RDONLY || (flags & O_TRUNC) != 0) {
            return Err(Errno::Eisdir);
        }
        if let VfsEntry::DiskDevice(ref disk) = entry {
            if !disk.writable && matches!(flags & 0x3, O_WRONLY | O_RDWR) {
                return Err(Errno::Erofs);
            }
        }

        if matches!(entry, VfsEntry::PtmxMux) {
            entry = self.vfs.allocate_ptmx_master()?;
        }
        if let VfsEntry::BpfDev(slot) = entry {
            self.vfs.phase26.bpf_filter.open_slot_for_pid_raw(0, self.owner_pid, slot as usize)?;
        }

        if (flags & 0x3) != O_RDONLY || (flags & O_TRUNC) != 0 {
            self.vfs.check_dynamic_hfs_writable(&resolved)?;
        }
        if !freshly_created && ((flags & 0x3) != O_RDONLY || (flags & O_TRUNC) != 0) {
            let bflags = self.vfs.get_path_bsd_flags(&resolved, false);
            if (bflags & (UF_IMMUTABLE_DARWIN | SF_IMMUTABLE_DARWIN)) != 0 {
                return Err(Errno::Eperm);
            }
            if (bflags & (UF_APPEND_DARWIN | SF_APPEND_DARWIN)) != 0
                && ((flags & O_TRUNC) != 0 || (flags & O_APPEND) == 0)
            {
                return Err(Errno::Eperm);
            }
        }
        if (flags & 0x3) != O_RDONLY {
            if let VfsEntry::StreamingApfsFile { ref path, .. } = entry {
                let p = path.clone();
                entry = self.vfs.copy_up_streaming_file_for_write(&p)?;
            }
        }

        let mut init_offset = 0usize;
        if let VfsEntry::RegularFile {
            ref path,
            ref buf,
            ref cache_id,
            ref mode,
        } = entry
        {
            if (flags & O_TRUNC) != 0 && (flags & 0x3) != O_RDONLY {
                buf.lock().clear();
                rotate_regular_file_cache_id(cache_id);
                self.vfs.ubc.invalidate_file(path);
                self.vfs.touch_mtime_now(path);
                let _ = self.vfs.persist_fat32_file_if_mounted(path, &[]);
                let _ = self.vfs.persist_apfs_rw_file_if_mounted(path, *mode, &[]);
                if !freshly_created {
                    self.vfs.emit_vfs_mutation_event(
                        path,
                        NOTE_WRITE | NOTE_ATTRIB,
                        0,
                        Some(FSE_CONTENT_MODIFIED),
                    );
                }
            } else if (flags & O_APPEND) != 0 {
                init_offset = buf.lock().len();
            }
        }

        if crate::sched::boot_audit::is_enabled() {
            let mut acc = crate::sched::boot_audit::ACC_OPEN;
            if (flags & 0x3) != O_RDONLY {
                acc |= crate::sched::boot_audit::ACC_WRITE;
            }
            let (vol_hint, sz) = match &entry {
                VfsEntry::RegularFile { buf, .. } => (
                    crate::sched::boot_audit::VOL_BIT_OVL,
                    buf.lock().len() as u64,
                ),
                VfsEntry::StreamingApfsFile { source, .. } => (0, source.file_len()),
                VfsEntry::Directory(_) => {
                    acc |= crate::sched::boot_audit::ACC_READDIR;
                    (0, 0)
                }
                VfsEntry::Symlink { .. } => {
                    acc |= crate::sched::boot_audit::ACC_SYMLINK;
                    (0, 0)
                }
                _ => (0, 0),
            };
            crate::sched::boot_audit::record_file_access(&resolved, vol_hint, acc, sz);
            if let Ok(raw_norm) = normalize_vfs_path(path) {
                if raw_norm != resolved {
                    crate::sched::boot_audit::record_file_access(
                        &raw_norm,
                        0,
                        crate::sched::boot_audit::ACC_OPEN
                            | crate::sched::boot_audit::ACC_SYMLINK,
                        0,
                    );
                }
            }
        }

        let fd = self.alloc_free_fd_from(0)?;
        let cloexec = (flags & O_CLOEXEC) != 0 || guard_id != 0;
        let status_flags =
            flags & !(O_CREAT | O_TRUNC | O_EXCL | O_SHLOCK_DARWIN | O_EXLOCK_DARWIN);
        let open_file = OpenFile::new(entry, status_flags, init_offset, &self.vfs);
        if (flags & (O_SHLOCK_DARWIN | O_EXLOCK_DARWIN)) != 0 {
            let _ = open_file.set_flocked(true);
        }
        Self::record_entry_holder_pid(&open_file.entry, self.owner_pid);
        self.table.insert(
            fd,
            FdEntry::new_guarded(open_file, cloexec, guard_id, guard_flags),
        );
        Ok(fd)
    }
}

#[path = "fd_table_close_p65.rs"]
mod fd_table_close_p65;
#[path = "fd_table_rw.rs"]
mod fd_table_rw;

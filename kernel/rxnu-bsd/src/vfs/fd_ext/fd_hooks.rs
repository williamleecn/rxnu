#![forbid(unsafe_code)]

//! `FdTable` Extended Descriptor Operations (`stat_fd_ex`, `poll_fd_revents`, `apply_flock_on_fd`).

use super::*;

impl FdTable {
    pub fn clone_open_file(&self, fd: i32) -> BsdResult<Arc<OpenFile>> {
        Ok(Arc::clone(&self.table.get(&fd).ok_or(Errno::Ebadf)?.file))
    }

    pub fn install_open_file(&mut self, file: Arc<OpenFile>, cloexec: bool) -> BsdResult<i32> {
        for cand in 0..4096i32 {
            if !self.table.contains_key(&cand) {
                Self::record_entry_holder_pid(&file.entry, self.owner_pid);
                self.table.insert(cand, FdEntry::new(file, cloexec));
                return Ok(cand);
            }
        }
        Err(Errno::Emfile)
    }

    pub fn get_disk_device(&self, fd: i32) -> Option<Arc<crate::vfs::disk_dev::VirtualDiskDevice>> {
        match &self.table.get(&fd)?.file.entry {
            VfsEntry::DiskDevice(d) => Some(Arc::clone(d)),
            _ => None,
        }
    }

    pub fn get_oslog_kind(&self, fd: i32) -> Option<bool> {
        match self.table.get(&fd)?.file.entry {
            VfsEntry::OsLog { stream } => Some(stream),
            _ => None,
        }
    }

    pub fn is_audio_dsp_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::AudioDsp))
            .unwrap_or(false)
    }

    pub fn is_display_control_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::DisplayControl))
            .unwrap_or(false)
    }

    pub fn is_pf_device_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::PacketFilter))
            .unwrap_or(false)
    }

    pub fn is_fsevents_control_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::FsEventsControl))
            .unwrap_or(false)
    }

    pub fn get_fsevents_clone(&self, fd: i32) -> Option<Arc<crate::vfs::fsevents::FsEventsWatcher>> {
        match &self.table.get(&fd)?.file.entry {
            VfsEntry::FsEventsClone(w) => Some(Arc::clone(w)),
            _ => None,
        }
    }

    /// Resolves an open `fd` to its canonical folded VFS path for `EVFILT_VNODE` attachment
    /// or its unique PTY endpoint tag (`__pty_m:<id>` / `__pty_s:<id>`) for `EVFILT_READ` EOF tracking.
    pub fn canonical_vnode_path_for_fd(&self, fd: i32) -> Option<String> {
        let entry = self.table.get(&fd)?;
        match &entry.file.entry {
            VfsEntry::RegularFile { path, .. }
            | VfsEntry::StreamingApfsFile { path, .. }
            | VfsEntry::Symlink { path, .. }
            | VfsEntry::Directory(path) => Some(self.vfs.canonical_vnode_watch_path(path)),
            VfsEntry::PtyMaster(pty) => Some(format!("__pty_m:{}", pty.pty_handle_id())),
            VfsEntry::PtySlave(pty) => Some(format!("__pty_s:{}", pty.pty_handle_id())),
            _ => None,
        }
    }

    /// Returns exact unread byte count for `ioctl(fd, FIONREAD, &n)` (`0` at socket/PTY/pipe EOF, never `1`).
    pub fn fionread_bytes(&self, fd: i32) -> BsdResult<usize> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &entry.file.entry {
            VfsEntry::PtyMaster(pty) => Ok(pty.readable_master_bytes()),
            VfsEntry::PtySlave(pty) => Ok(pty.readable_slave_bytes()),
            VfsEntry::PipeRead(p) => Ok(p.readable_bytes()),
            VfsEntry::Socket(sid) => Ok(self.vfs.net_stack.readable_bytes(*sid)),
            _ => Ok(self.poll_fd_readiness(fd).0),
        }
    }

    /// Queries `(eof, last_error)` when `fd` refers to a network socket (`None` for non-socket descriptors).
    pub fn socket_eof_and_error(&self, fd: i32) -> Option<(bool, i32)> {
        let entry = self.table.get(&fd)?;
        match &entry.file.entry {
            VfsEntry::Socket(sid) => Some(self.vfs.net_stack.socket_eof_and_error(*sid)),
            _ => None,
        }
    }

    /// Returns Darwin `<sys/conf.h>` device classification for `ioctl(fd, FIODTYPE, &dtype)`.
    pub fn fiodtype_code(&self, fd: i32) -> BsdResult<i32> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &entry.file.entry {
            VfsEntry::PtyMaster(_)
            | VfsEntry::PtySlave(_)
            | VfsEntry::VtConsole(_)
            | VfsEntry::CharConsole
            | VfsEntry::VirtioConsole => Ok(crate::tty_consts::D_TTY),
            VfsEntry::DiskDevice(_) => Ok(crate::tty_consts::D_DISK),
            _ => Err(Errno::Enotty),
        }
    }

    /// Applies `flock(2)` (`LOCK_SH`, `LOCK_EX`, `LOCK_UN`) and fires `NOTE_FUNLOCK` when unlocked.
    pub fn apply_flock_on_fd(&self, fd: i32, operation: i32) -> BsdResult<()> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        let op = operation & !crate::vfs::fsevents_consts::LOCK_NB_DARWIN;
        if op == crate::vfs::fsevents_consts::LOCK_UN_DARWIN {
            if entry.file.set_flocked(false) {
                if let Some(vpath) = self.canonical_vnode_path_for_fd(fd) {
                    if !vpath.starts_with("__pty_") {
                        self.vfs.emit_vfs_mutation_event(
                            &vpath,
                            crate::vfs::fsevents_consts::NOTE_FUNLOCK,
                            0,
                            None,
                        );
                    }
                }
            }
            Ok(())
        } else if (op & (crate::vfs::fsevents_consts::LOCK_SH_DARWIN | crate::vfs::fsevents_consts::LOCK_EX_DARWIN))
            != 0
        {
            let _ = entry.file.set_flocked(true);
            Ok(())
        } else {
            Err(Errno::Einval)
        }
    }

    pub fn stat_fd_ex(&self, fd: i32) -> BsdResult<VfsStatInfo> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        let default_mtime = 1_733_529_600;
        let info = match &entry.file.entry {
            VfsEntry::Directory(p) => {
                if let Some(hi) = self.vfs.stat_hfs_fallback(p) {
                    hi
                } else {
                    let (mtime_sec, mtime_nsec) = self.vfs.effective_mtime_ns(p, default_mtime, 0);
                    VfsStatInfo {
                        mode: 0o040755,
                        ino: fnv1a_ino(p),
                        size: 0,
                        mtime_sec,
                        mtime_nsec,
                    }
                }
            }
            VfsEntry::RegularFile { path, buf, mode, .. } => {
                let sz = buf.read().len() as u64;
                let (mtime_sec, mtime_nsec) = self.vfs.effective_mtime_ns(path, default_mtime, 0);
                VfsStatInfo {
                    mode: *mode,
                    ino: fnv1a_ino(path),
                    size: sz,
                    mtime_sec,
                    mtime_nsec,
                }
            }
            VfsEntry::StreamingApfsFile { path, source, mode, .. } => {
                if let Some(hi) = self.vfs.stat_hfs_fallback(path) {
                    hi
                } else {
                    let (mtime_sec, mtime_nsec) =
                        self.vfs.effective_mtime_ns(path, default_mtime, 0);
                    VfsStatInfo {
                        mode: *mode,
                        ino: fnv1a_ino(path),
                        size: source.file_len(),
                        mtime_sec,
                        mtime_nsec,
                    }
                }
            }
            VfsEntry::Symlink { path, target } => {
                let in_ramfs = self.vfs.files.read().contains_key(path);
                if !in_ramfs {
                    if let Some(hi) = self.vfs.stat_hfs_fallback(path) {
                        return Ok(hi);
                    }
                }
                let (mtime_sec, mtime_nsec) = self.vfs.effective_mtime_ns(path, default_mtime, 0);
                VfsStatInfo {
                    mode: 0o120777,
                    ino: fnv1a_ino(path),
                    size: target.len() as u64,
                    mtime_sec,
                    mtime_nsec,
                }
            }
            VfsEntry::CharConsole => VfsStatInfo {
                mode: 0o020666,
                ino: (0xD150u64 << 32)
                    | (crate::macos_cli_top_ps_consts::DARWIN_DEV_CONSOLE as u64),
                size: 0,
                mtime_sec: default_mtime,
                mtime_nsec: 0,
            },
            VfsEntry::PtySlave(pty) | VfsEntry::VtConsole(pty) => VfsStatInfo {
                mode: 0o020620,
                ino: (0xD150u64 << 32)
                    | (crate::macos_cli_top_ps_consts::darwin_pts_dev_t(pty.tty_index()) as u64),
                size: 0,
                mtime_sec: default_mtime,
                mtime_nsec: 0,
            },
            VfsEntry::PtyMaster(pty) => VfsStatInfo {
                mode: 0o020666,
                ino: (0xD150u64 << 32) | (((15u32 << 24) | (pty.tty_index() & 0x00FF_FFFF)) as u64),
                size: 0,
                mtime_sec: default_mtime,
                mtime_nsec: 0,
            },
            VfsEntry::DiskDevice(disk) => VfsStatInfo {
                mode: disk.stat_mode(),
                ino: (0xD150u64 << 32) | (disk.rdev() as u64),
                size: 0,
                mtime_sec: default_mtime,
                mtime_nsec: 0,
            },
            VfsEntry::AudioDsp => VfsStatInfo {
                mode: 0o020666,
                ino: (0xD150u64 << 32) | 0x0E00_0003,
                size: 0,
                mtime_sec: default_mtime,
                mtime_nsec: 0,
            },
            VfsEntry::DisplayControl => VfsStatInfo {
                mode: 0o020666,
                ino: (0xD150u64 << 32) | 0x0F00_0000,
                size: 0,
                mtime_sec: default_mtime,
                mtime_nsec: 0,
            },
            VfsEntry::PosixShm(shm) => VfsStatInfo {
                mode: shm.mode(),
                ino: shm.ino(),
                size: shm.size_bytes(),
                mtime_sec: default_mtime,
                mtime_nsec: 0,
            },
            VfsEntry::PipeRead(p) | VfsEntry::PipeWrite(p) => VfsStatInfo {
                mode: 0o010600,
                ino: (Arc::as_ptr(p) as usize as u64) | 0x2000,
                size: p.readable_bytes() as u64,
                mtime_sec: default_mtime,
                mtime_nsec: 0,
            },
            _ => VfsStatInfo {
                mode: 0o020666,
                ino: 0x1000 + (fd as u64),
                size: 0,
                mtime_sec: default_mtime,
                mtime_nsec: 0,
            },
        };
        Ok(info)
    }

    #[inline]
    pub fn poll_one_fd(&self, fd: i32, events: i16) -> i16 {
        self.poll_fd_revents(fd, events)
    }

    /// Computes `<sys/poll.h>` `revents` for `fd` (delivering `POLLHUP` on closed-writer `PipeRead`
    /// and PTY peer hangup, `POLLERR` on broken-reader `PipeWrite`, and POSIX EOF readability on regular files).
    pub fn poll_fd_revents(&self, fd: i32, events: i16) -> i16 {
        const P_IN: i16 = 0x0001;
        const P_OUT: i16 = 0x0004;
        const P_ERR: i16 = 0x0008;
        const P_HUP: i16 = 0x0010;
        const P_NVAL: i16 = 0x0020;
        const P_RDNORM: i16 = 0x0040;

        let Some(entry) = self.table.get(&fd) else {
            return P_NVAL;
        };
        let mut revents = 0i16;
        match &entry.file.entry {
            VfsEntry::PipeRead(p) => {
                if p.readable_bytes() > 0 && (events & (P_IN | P_RDNORM)) != 0 {
                    revents |= events & (P_IN | P_RDNORM);
                }
                if !p.has_open_writers() {
                    revents |= P_HUP;
                }
            }
            VfsEntry::PipeWrite(p) => {
                if !p.has_open_readers() {
                    revents |= P_ERR;
                } else if p.readable_bytes() < PipeBuffer::MAX_PIPE_BUFFER_BYTES
                    && (events & P_OUT) != 0
                {
                    revents |= P_OUT;
                }
            }
            VfsEntry::PtyMaster(pty) => {
                let hung_up = pty.is_slave_closed_eof();
                if (pty.readable_master_bytes() > 0 || hung_up) && (events & (P_IN | P_RDNORM)) != 0 {
                    revents |= events & (P_IN | P_RDNORM);
                }
                if hung_up {
                    revents |= P_HUP;
                } else if (events & P_OUT) != 0 {
                    revents |= P_OUT;
                }
            }
            VfsEntry::PtySlave(pty) => {
                let hung_up = pty.is_master_closed_eof();
                if (pty.readable_slave_bytes() > 0 || hung_up) && (events & (P_IN | P_RDNORM)) != 0 {
                    revents |= events & (P_IN | P_RDNORM);
                }
                if hung_up {
                    revents |= P_HUP;
                } else if (events & P_OUT) != 0 {
                    revents |= P_OUT;
                }
            }
            _ => {
                let (rd_ok, wr_ok) = self.poll_select_readiness(fd);
                if (events & (P_IN | P_RDNORM)) != 0 && rd_ok {
                    revents |= events & (P_IN | P_RDNORM);
                }
                if (events & P_OUT) != 0 && wr_ok {
                    revents |= P_OUT;
                }
            }
        }
        revents
    }

    pub fn stat_fd(&self, fd: i32) -> BsdResult<(bool, u64)> {
        let info = self.stat_fd_ex(fd)?;
        Ok(((info.mode & 0o170000) == 0o040000, info.size))
    }

    /// Validates `fd` and extracts its backing `VirtualDiskDevice` (if any) so callers can
    /// release `proc.fds.lock()` before running potentially blocking storage flush I/O.
    pub fn fsync_target(
        &self,
        fd: i32,
    ) -> BsdResult<Option<Arc<crate::vfs::disk_dev::VirtualDiskDevice>>> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &entry.file.entry {
            VfsEntry::DiskDevice(disk) => Ok(Some(Arc::clone(disk))),
            _ => Ok(None),
        }
    }

    /// Flushes a specific file descriptor (`DiskDevice::flush_backing` for raw/block storage nodes,
    /// or `flush_mounted_volumes` for mounted filesystem descriptors).
    pub fn fsync_fd(&self, fd: i32) -> BsdResult<()> {
        match self.fsync_target(fd)? {
            Some(disk) => disk.flush_backing(),
            None => self.vfs.flush_mounted_volumes(),
        }
    }
}

#[path = "fd_hooks_p63.rs"]
mod fd_hooks_p63;
pub use self::fd_hooks_p63::*;

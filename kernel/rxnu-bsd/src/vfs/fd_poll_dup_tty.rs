//! `FdTable` Readiness Polling, `kqueue`/`pipe` Allocation, `dup`/`dup2`, and PTY/TTY `ioctl` Helpers.

use super::*;

impl FdTable {
    pub fn poll_fd_readiness(&self, fd: i32) -> (usize, bool) {
        let Some(entry) = self.table.get(&fd) else {
            return (0, false);
        };
        let off = entry.file.offset();
        match &entry.file.entry {
            VfsEntry::Socket(sid) => self.vfs.net_stack.poll_readiness(*sid),
            VfsEntry::Vsock(vid) => self.vfs.vsock.poll_readiness(*vid),
            VfsEntry::VirtioConsole => self.vfs.vconsole.poll_readiness(),
            VfsEntry::PipeRead(p) => {
                let rd = p.readable_bytes();
                if rd > 0 || !p.has_open_writers() {
                    (rd.max(1), false)
                } else {
                    (0, false)
                }
            }
            VfsEntry::PipeWrite(p) => {
                let wr = !p.has_open_readers()
                    || p.readable_bytes() < PipeBuffer::MAX_PIPE_BUFFER_BYTES;
                (0, wr)
            }
            VfsEntry::HidDevice(h) => (h.readable_bytes(), false),
            VfsEntry::RegularFile { buf, .. } => (buf.lock().len().saturating_sub(off), true),
            VfsEntry::StreamingApfsFile { source, .. } => {
                ((source.file_len() as usize).saturating_sub(off), true)
            }
            VfsEntry::PtyMaster(pty) => {
                let rd = pty.readable_master_bytes();
                (if rd > 0 || pty.is_slave_closed_eof() { rd.max(1) } else { 0 }, true)
            }
            VfsEntry::PtySlave(pty) => {
                let rd = pty.readable_slave_bytes();
                (if rd > 0 || pty.is_master_closed_eof() { rd.max(1) } else { 0 }, true)
            }
            VfsEntry::DiskDevice(disk) => {
                ((disk.total_bytes() as usize).saturating_sub(off), disk.writable)
            }
            VfsEntry::VtConsole(pty) => {
                let _ = self.vfs.pump_hid_into_vt0_console();
                (pty.readable_slave_bytes(), true)
            }
            VfsEntry::CharConsole => {
                let _ = self.vfs.poll_console_serial_rx();
                (self.vfs.console_rx_available(), true)
            }
            VfsEntry::CharNull => (0, true),
            VfsEntry::CharZero | VfsEntry::CharRandom => (4096, true),
            VfsEntry::PosixShm(s) => ((s.size_bytes() as usize).saturating_sub(off), true),
            VfsEntry::OsLog { stream } => (self.vfs.oslog.poll_stream_readable(*stream), false),
            VfsEntry::FsEventsClone(watcher) => (watcher.poll_readable_bytes(), false),
            _ => (0, false),
        }
    }

    /// Returns XNU `EVFILT_SOCK (-13)` socket lifecycle state for `fd`, or `None` if `fd` is not a socket.
    pub fn poll_fd_sock_state(&self, fd: i32) -> Option<rxnu_net::SockEventState> {
        let entry = self.table.get(&fd)?;
        match &entry.file.entry {
            VfsEntry::Socket(sid) => self.vfs.net_stack.poll_sock_event_state(*sid),
            VfsEntry::Vsock(vid) => Some(rxnu_net::SockEventState {
                connected: self.vfs.vsock.getpeername(*vid).is_ok(),
                ..Default::default()
            }),
            _ => None,
        }
    }

    /// POSIX `<sys/select.h>` & `<poll.h>` readiness for `fd`: regular files (`RegularFile` and
    /// `StreamingApfsFile`) always report `(true, true)` even when `off >= len` so `read(2)` can
    /// immediately return `0` EOF, while `poll_fd_readiness` preserves `(len - off, true)` for `kqueue`.
    pub fn poll_select_readiness(&self, fd: i32) -> (bool, bool) {
        let Some(entry) = self.table.get(&fd) else {
            return (false, false);
        };
        match &entry.file.entry {
            VfsEntry::RegularFile { .. } | VfsEntry::StreamingApfsFile { .. } => (true, true),
            _ => {
                let (r, w) = self.poll_fd_readiness(fd);
                (r > 0, w)
            }
        }
    }

    pub fn alloc_kqueue(&mut self) -> BsdResult<i32> {
        self.alloc_guarded_kqueue(0, 0, false)
    }

    pub fn alloc_guarded_kqueue(
        &mut self,
        guard_id: u64,
        guard_flags: u32,
        cloexec: bool,
    ) -> BsdResult<i32> {
        self.vfs.guarded_fd.validate_new_guard(guard_id, guard_flags)?;
        let fd = self.alloc_free_fd_from(0)?;
        let kq = KqueueInstance::new();
        self.vfs.register_kqueue_watcher_for_pid(self.owner_pid, &kq);
        let file = OpenFile::new(VfsEntry::Kqueue(kq), O_RDWR, 0, &self.vfs);
        self.table.insert(
            fd,
            FdEntry::new_guarded(file, cloexec, guard_id, guard_flags),
        );
        Ok(fd)
    }

    pub fn alloc_pipe_pair(&mut self) -> BsdResult<(i32, i32)> {
        let pipe = PipeBuffer::new_unbound();
        let r_file = OpenFile::new(VfsEntry::PipeRead(Arc::clone(&pipe)), O_RDONLY, 0, &self.vfs);
        let rfd = self.alloc_free_fd_from(0)?;
        self.table.insert(rfd, FdEntry::new(r_file, false));
        let w_file = OpenFile::new(VfsEntry::PipeWrite(pipe), O_WRONLY, 0, &self.vfs);
        let wfd = self.alloc_free_fd_from(0)?;
        self.table.insert(wfd, FdEntry::new(w_file, false));
        Ok((rfd, wfd))
    }

    pub fn is_fd_nonblocking(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| (e.file.flags() & O_NONBLOCK) != 0)
            .unwrap_or(false)
    }

    pub fn is_char_console_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::CharConsole))
            .unwrap_or(false)
    }

    pub fn is_blocking_stream_fd(&self, fd: i32) -> bool {
        let Some(entry) = self.table.get(&fd) else {
            return false;
        };
        if (entry.file.flags() & O_NONBLOCK) != 0 {
            return false;
        }
        matches!(
            entry.file.entry,
            VfsEntry::PipeRead(_)
                | VfsEntry::PipeWrite(_)
                | VfsEntry::PtyMaster(_)
                | VfsEntry::PtySlave(_)
                | VfsEntry::Socket(_)
                | VfsEntry::Vsock(_)
                | VfsEntry::CharConsole
                | VfsEntry::VirtioConsole
                | VfsEntry::VtConsole(_)
                | VfsEntry::OsLog { .. }
                | VfsEntry::FsEventsClone(_)
        )
    }

    pub fn dup(&mut self, old_fd: i32) -> BsdResult<i32> {
        self.dup_from_ex(old_fd, 0, false)
    }

    pub fn dup_from(&mut self, old_fd: i32, min_fd: i32) -> BsdResult<i32> {
        self.dup_from_ex(old_fd, min_fd, false)
    }

    pub fn dup_from_ex(&mut self, old_fd: i32, min_fd: i32, cloexec: bool) -> BsdResult<i32> {
        let src = self.table.get(&old_fd).ok_or(Errno::Ebadf)?;
        self.vfs.guarded_fd.check_dup_source(self.owner_pid, old_fd, src)?;
        let file = Arc::clone(&src.file);
        let cand = self.alloc_free_fd_from(min_fd)?;
        self.table.insert(cand, FdEntry::new(file, cloexec));
        Ok(cand)
    }

    pub fn dup2(&mut self, old_fd: i32, new_fd: i32) -> BsdResult<i32> {
        let limit = self.vfs.rlimit_ledger.effective_nofile_limit(self.owner_pid);
        if new_fd < 0 || (new_fd as usize) >= limit {
            return Err(Errno::Ebadf);
        }
        let src = self.table.get(&old_fd).ok_or(Errno::Ebadf)?;
        self.vfs.guarded_fd.check_dup_source(self.owner_pid, old_fd, src)?;
        if old_fd == new_fd {
            return Ok(new_fd);
        }
        if let Some(existing) = self.table.get(&new_fd) {
            self.vfs.guarded_fd.check_dup2_target(self.owner_pid, new_fd, existing)?;
        }
        let file = Arc::clone(&src.file);
        if self.table.contains_key(&new_fd) {
            self.purge_fd_knotes_in_table(new_fd);
        }
        self.table.insert(new_fd, FdEntry::new(file, false));
        Ok(new_fd)
    }

    pub fn ioctl(&self, fd: i32, cmd: u64) -> BsdResult<[u8; 8]> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match (&entry.file.entry, cmd) {
            (VfsEntry::PtyMaster(pty) | VfsEntry::PtySlave(pty), TIOCGWINSZ) => {
                Ok(pty.winsize_bytes())
            }
            (VfsEntry::CharConsole, TIOCGWINSZ) => Ok([25, 0, 80, 0, 0, 0, 0, 0]),
            (
                VfsEntry::PtyMaster(_) | VfsEntry::PtySlave(_) | VfsEntry::CharConsole,
                TIOCPTYGRANT | TIOCPTYUNLK | TIOCSCTTY,
            ) => Ok([0u8; 8]),
            _ => Err(Errno::Enotty),
        }
    }

    pub fn ioctl_pty_slave_name_128(&self, fd: i32) -> BsdResult<[u8; 128]> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &entry.file.entry {
            VfsEntry::PtyMaster(pty) | VfsEntry::PtySlave(pty) => Ok(pty.slave_dev_name_128()),
            _ => Err(Errno::Enotty),
        }
    }

    pub fn get_tty_pty(&self, fd: i32) -> BsdResult<Option<Arc<PtyPair>>> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &entry.file.entry {
            VfsEntry::PtyMaster(pty) | VfsEntry::PtySlave(pty) | VfsEntry::VtConsole(pty) => {
                Ok(Some(Arc::clone(pty)))
            }
            VfsEntry::CharConsole => Ok(Some(Arc::clone(&self.vfs.console_pty))),
            _ => Err(Errno::Enotty),
        }
    }

    pub fn get_kqueue(&self, fd: i32) -> BsdResult<Arc<KqueueInstance>> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &entry.file.entry {
            VfsEntry::Kqueue(kq) => Ok(Arc::clone(kq)),
            _ => Err(Errno::Einval),
        }
    }

    pub fn notify_kqueues_proc_exit(&self, pid: u32, status: i32) {
        for entry in self.table.values() {
            if let VfsEntry::Kqueue(ref kq) = entry.file.entry {
                kq.notify_proc_exit(pid, status);
            }
        }
    }
}

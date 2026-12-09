//! Per-Process `FdTable`, POSIX `fdalloc` Lowest-Unused FD Allocator & Hardware NIC Bridge Hooks.

use super::*;

pub(super) fn rotate_regular_file_cache_id(cache_id: &AtomicU64) {
    let prev = cache_id.swap(alloc_file_page_cache_id(), Ordering::AcqRel);
    invalidate_global_page_cache_file(prev);
}

#[derive(Clone)]
pub struct OpenFileDesc {
    pub entry: VfsEntry,
    pub flags: i32,
    pub offset: usize,
}

pub struct FdTable {
    vfs: Arc<RamFs>,
    next_fd: i32,
    table: BTreeMap<i32, OpenFileDesc>,
}

impl FdTable {
    pub fn new_with_stdio(vfs: Arc<RamFs>) -> Self {
        let mut table = BTreeMap::new();
        table.insert(
            0,
            OpenFileDesc {
                entry: VfsEntry::CharConsole,
                flags: O_RDONLY,
                offset: 0,
            },
        );
        table.insert(
            1,
            OpenFileDesc {
                entry: VfsEntry::CharConsole,
                flags: O_WRONLY,
                offset: 0,
            },
        );
        table.insert(
            2,
            OpenFileDesc {
                entry: VfsEntry::CharConsole,
                flags: O_WRONLY,
                offset: 0,
            },
        );
        Self {
            vfs,
            next_fd: 3,
            table,
        }
    }

    pub fn clone_for_fork(&self) -> Self {
        let mut cloned = BTreeMap::new();
        for (&fd, desc) in &self.table {
            if let VfsEntry::PipeWrite(ref p) = desc.entry {
                p.add_writer();
            }
            cloned.insert(fd, desc.clone());
        }
        Self {
            vfs: Arc::clone(&self.vfs),
            next_fd: self.next_fd,
            table: cloned,
        }
    }

    /// Allocates the lowest unused file descriptor (`0..1024`) per POSIX.1 & XNU `bsd/kern/kern_descrip.c` (`fdalloc`).
    fn alloc_free_fd(&mut self) -> BsdResult<i32> {
        let _ = self.next_fd;
        let mut cand = 0i32;
        while cand < 1024 {
            if !self.table.contains_key(&cand) {
                return Ok(cand);
            }
            cand += 1;
        }
        Err(Errno::Emfile)
    }

    pub fn alloc_socket_fd(&mut self, sid: u32) -> BsdResult<i32> {
        let fd = self.alloc_free_fd()?;
        self.table.insert(
            fd,
            OpenFileDesc {
                entry: VfsEntry::Socket(sid),
                flags: O_RDWR,
                offset: 0,
            },
        );
        Ok(fd)
    }

    pub fn get_socket_id(&self, fd: i32) -> BsdResult<u32> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match desc.entry {
            VfsEntry::Socket(sid) => Ok(sid),
            _ => Err(Errno::Enotsock),
        }
    }

    pub fn get_fd_flags(&self, fd: i32) -> BsdResult<i32> {
        Ok(self.table.get(&fd).ok_or(Errno::Ebadf)?.flags)
    }

    pub fn set_fd_flags(&mut self, fd: i32, flags: i32) -> BsdResult<()> {
        let desc = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        desc.flags = (desc.flags & 0x3) | (flags & !0x3);
        Ok(())
    }

    pub fn poll_fd_readiness(&self, fd: i32) -> (usize, bool) {
        let Some(desc) = self.table.get(&fd) else {
            return (0, false);
        };
        match &desc.entry {
            VfsEntry::Socket(sid) => self.vfs.net_stack.poll_readiness(*sid),
            VfsEntry::PipeRead(p) => {
                let rd = p.readable_bytes();
                if rd > 0 || !p.has_open_writers() {
                    (rd.max(1), false)
                } else {
                    (0, false)
                }
            }
            VfsEntry::PipeWrite(_) => (0, true),
            VfsEntry::HidDevice(h) => (h.readable_bytes(), false),
            VfsEntry::RegularFile { buf, .. } => {
                (buf.lock().len().saturating_sub(desc.offset), true)
            }
            VfsEntry::StreamingApfsFile { source, .. } => {
                ((source.file_len() as usize).saturating_sub(desc.offset), true)
            }
            VfsEntry::PtyMaster(pty) => (pty.readable_master_bytes(), true),
            VfsEntry::PtySlave(pty) => (pty.readable_slave_bytes(), true),
            VfsEntry::CharConsole => {
                let rd = if self.vfs.is_interactive_serial_input()
                    && rxnu_hal::console::has_serial_rx_byte()
                {
                    1
                } else {
                    0
                };
                (rd, true)
            }
            VfsEntry::CharNull => (0, true),
            VfsEntry::CharZero | VfsEntry::CharRandom => (4096, true),
            _ => (0, false),
        }
    }

    pub fn alloc_kqueue(&mut self) -> BsdResult<i32> {
        let fd = self.alloc_free_fd()?;
        self.table.insert(
            fd,
            OpenFileDesc {
                entry: VfsEntry::Kqueue(KqueueInstance::new()),
                flags: O_RDWR,
                offset: 0,
            },
        );
        Ok(fd)
    }

    pub fn alloc_pipe_pair(&mut self) -> BsdResult<(i32, i32)> {
        let pipe = PipeBuffer::new();
        let rfd = self.alloc_free_fd()?;
        self.table.insert(
            rfd,
            OpenFileDesc {
                entry: VfsEntry::PipeRead(Arc::clone(&pipe)),
                flags: O_RDONLY,
                offset: 0,
            },
        );
        let wfd = self.alloc_free_fd()?;
        self.table.insert(
            wfd,
            OpenFileDesc {
                entry: VfsEntry::PipeWrite(pipe),
                flags: O_WRONLY,
                offset: 0,
            },
        );
        Ok((rfd, wfd))
    }

    pub fn is_fd_nonblocking(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|d| (d.flags & O_NONBLOCK) != 0)
            .unwrap_or(false)
    }

    pub fn is_blocking_stream_fd(&self, fd: i32) -> bool {
        let Some(desc) = self.table.get(&fd) else {
            return false;
        };
        if (desc.flags & O_NONBLOCK) != 0 {
            return false;
        }
        matches!(
            desc.entry,
            VfsEntry::PipeRead(_)
                | VfsEntry::PtyMaster(_)
                | VfsEntry::PtySlave(_)
                | VfsEntry::Socket(_)
                | VfsEntry::CharConsole
        )
    }

    /// Duplicates `old_fd` into the lowest unused descriptor `>= min_fd` (`#41 dup` & `fcntl F_DUPFD`/`F_DUPFD_CLOEXEC`).
    pub fn dup_from(&mut self, old_fd: i32, min_fd: i32) -> BsdResult<i32> {
        if !(0..1024).contains(&min_fd) {
            return Err(Errno::Einval);
        }
        let desc = self.table.get(&old_fd).ok_or(Errno::Ebadf)?.clone();
        let mut cand = min_fd;
        while cand < 1024 && self.table.contains_key(&cand) {
            cand += 1;
        }
        if cand >= 1024 {
            return Err(Errno::Emfile);
        }
        if let VfsEntry::PipeWrite(ref p) = desc.entry {
            p.add_writer();
        }
        self.table.insert(cand, desc);
        Ok(cand)
    }

    pub fn dup2(&mut self, old_fd: i32, new_fd: i32) -> BsdResult<i32> {
        if !(0..1024).contains(&new_fd) {
            return Err(Errno::Ebadf);
        }
        let desc = self.table.get(&old_fd).ok_or(Errno::Ebadf)?.clone();
        if old_fd == new_fd {
            return Ok(new_fd);
        }
        if let Some(prev) = self.table.remove(&new_fd) {
            if let VfsEntry::PipeWrite(ref p) = prev.entry {
                p.remove_writer();
            }
        }
        if let VfsEntry::PipeWrite(ref p) = desc.entry {
            p.add_writer();
        }
        self.table.insert(new_fd, desc);
        Ok(new_fd)
    }

    pub fn ioctl(&self, fd: i32, cmd: u64) -> BsdResult<[u8; 8]> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match (&desc.entry, cmd) {
            (VfsEntry::PtyMaster(pty) | VfsEntry::PtySlave(pty), TIOCGWINSZ) => {
                Ok(pty.winsize_bytes())
            }
            (VfsEntry::CharConsole, TIOCGWINSZ) => Ok([25, 0, 80, 0, 0, 0, 0, 0]),
            _ => Err(Errno::Enotty),
        }
    }

    pub fn get_tty_pty(&self, fd: i32) -> BsdResult<Option<Arc<PtyPair>>> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &desc.entry {
            VfsEntry::PtyMaster(pty) | VfsEntry::PtySlave(pty) => Ok(Some(Arc::clone(pty))),
            VfsEntry::CharConsole => Ok(None),
            _ => Err(Errno::Enotty),
        }
    }

    pub fn get_kqueue(&self, fd: i32) -> BsdResult<Arc<KqueueInstance>> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &desc.entry {
            VfsEntry::Kqueue(kq) => Ok(Arc::clone(kq)),
            _ => Err(Errno::Einval),
        }
    }

    pub fn notify_kqueues_proc_exit(&self, pid: u32, status: i32) {
        for desc in self.table.values() {
            if let VfsEntry::Kqueue(ref kq) = desc.entry {
                kq.notify_proc_exit(pid, status);
            }
        }
    }

    pub fn open(&mut self, path: &str, flags: i32) -> BsdResult<i32> {
        let follow_leaf = (flags & (O_NOFOLLOW | O_SYMLINK)) == 0;
        let resolved = self.vfs.resolve_path_with_symlinks(path, follow_leaf)?;

        let mut entry = match self.vfs.lookup_ex(&resolved, false) {
            Ok(VfsEntry::Symlink { .. }) if (flags & O_NOFOLLOW) != 0 => {
                return Err(Errno::Eloop);
            }
            Ok(e) => e,
            Err(Errno::Enoent) if (flags & O_CREAT) != 0 => {
                self.vfs
                    .insert_file_with_mode(&resolved, 0o100644, Vec::new())?;
                self.vfs.lookup_ex(&resolved, false)?
            }
            Err(e) => return Err(e),
        };

        // Writable overlay copy-up if opening a read-only `StreamingApfsFile` for writing!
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
            ..
        } = entry
        {
            if (flags & O_TRUNC) != 0 && (flags & 0x3) != O_RDONLY {
                buf.lock().clear();
                rotate_regular_file_cache_id(cache_id);
                self.vfs.ubc.invalidate_file(path);
                let _ = self.vfs.persist_fat32_file_if_mounted(path, &[]);
            } else if (flags & O_APPEND) != 0 {
                init_offset = buf.lock().len();
            }
        }

        let fd = self.alloc_free_fd()?;
        self.table.insert(
            fd,
            OpenFileDesc {
                entry,
                flags,
                offset: init_offset,
            },
        );
        Ok(fd)
    }

    pub fn clone_fd_entry(&self, fd: i32) -> BsdResult<OpenFileDesc> {
        self.table.get(&fd).cloned().ok_or(Errno::Ebadf)
    }

    pub fn install_inherited_fd(&mut self, dst_fd: i32, desc: OpenFileDesc) -> BsdResult<()> {
        if !(0..256).contains(&dst_fd) {
            return Err(Errno::Ebadf);
        }
        if let Some(prev) = self.table.remove(&dst_fd) {
            if let VfsEntry::PipeWrite(ref p) = prev.entry {
                p.remove_writer();
            }
        }
        if let VfsEntry::PipeWrite(ref p) = desc.entry {
            p.add_writer();
        }
        self.table.insert(dst_fd, desc);
        Ok(())
    }


    pub fn close_unlisted_fds(&mut self, keep: &alloc::collections::BTreeSet<i32>) {
        let all_fds: Vec<i32> = self.table.keys().copied().collect();
        for fd in all_fds {
            if !keep.contains(&fd) {
                let _ = self.close(fd);
            }
        }
    }

    pub fn close_all(&mut self) {
        let keys: Vec<i32> = self.table.keys().copied().collect();
        for fd in keys {
            let _ = self.close(fd);
        }
    }

    pub fn close(&mut self, fd: i32) -> BsdResult<()> {
        let removed = self.table.remove(&fd).ok_or(Errno::Ebadf)?;
        match removed.entry {
            VfsEntry::PipeWrite(ref p) => p.remove_writer(),
            VfsEntry::Socket(sid) => {
                let still_ref = self
                    .table
                    .values()
                    .any(|d| matches!(d.entry, VfsEntry::Socket(other) if other == sid));
                if !still_ref {
                    let _ = self.vfs.net_stack.shutdown_or_close(sid, true);
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn read(&mut self, fd: i32, dst: &mut [u8]) -> BsdResult<usize> {
        let desc = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        if (desc.flags & 0x3) == O_WRONLY {
            return Err(Errno::Ebadf);
        }
        match &desc.entry {
            VfsEntry::RegularFile { path, buf, .. } => {
                let g = buf.lock();
                let avail = self.vfs.ubc.cached_read(path, &g, desc.offset, dst);
                desc.offset += avail;
                Ok(avail)
            }
            VfsEntry::StreamingApfsFile { source, .. } => {
                let n = source
                    .read_at(desc.offset as u64, dst)
                    .map_err(Errno::from_kern_return)?;
                desc.offset += n;
                Ok(n)
            }
            VfsEntry::PipeRead(pipe) => pipe.read(dst),
            VfsEntry::PtyMaster(pty) => pty.read_master(dst),
            VfsEntry::PtySlave(pty) => pty.read_slave(dst),
            VfsEntry::Socket(sid) => self
                .vfs
                .net_stack
                .recvfrom(*sid, dst)
                .map(|(n, _)| n)
                .map_err(Errno::from_net_error),
            VfsEntry::HidDevice(hid) => Ok(hid.read_wire_bytes(dst)),
            VfsEntry::CharConsole => {
                if !self.vfs.is_interactive_serial_input() || dst.is_empty() {
                    return Ok(0);
                }
                if (desc.flags & O_NONBLOCK) != 0 {
                    match rxnu_hal::console::try_read_serial_byte() {
                        Some(b) => {
                            dst[0] = b;
                            Ok(1)
                        }
                        None => Err(Errno::Eagain),
                    }
                } else {
                    loop {
                        if let Some(b) = rxnu_hal::console::try_read_serial_byte() {
                            if b == 0x04 {
                                return Ok(0);
                            }
                            dst[0] = b;
                            return Ok(1);
                        }
                        core::hint::spin_loop();
                    }
                }
            }
            VfsEntry::CharNull => Ok(0),
            VfsEntry::CharZero => {
                dst.fill(0);
                Ok(dst.len())
            }
            VfsEntry::CharRandom => {
                self.vfs.fill_random_bytes(dst);
                Ok(dst.len())
            }
            VfsEntry::Directory(_)
            | VfsEntry::Symlink { .. }
            | VfsEntry::Kqueue(_)
            | VfsEntry::PipeWrite(_) => Err(Errno::Einval),
        }
    }

    pub fn write(&mut self, fd: i32, src: &[u8]) -> BsdResult<usize> {
        let desc = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        if (desc.flags & 0x3) == O_RDONLY {
            return Err(Errno::Ebadf);
        }
        match &desc.entry {
            VfsEntry::RegularFile {
                path,
                buf,
                cache_id,
                ..
            } => {
                let mut g = buf.lock();
                if (desc.flags & O_APPEND) != 0 {
                    desc.offset = g.len();
                }
                let end = desc.offset.saturating_add(src.len());
                if end > g.len() {
                    g.resize(end, 0);
                }
                g[desc.offset..end].copy_from_slice(src);
                desc.offset = end;
                let snap = if self.vfs.match_fat32_mount(path).is_some() { Some(g.clone()) } else { None };
                drop(g);
                rotate_regular_file_cache_id(cache_id);
                self.vfs.ubc.invalidate_file(path);
                if let Some(ref b) = snap {
                    self.vfs.persist_fat32_file_if_mounted(path, b)?;
                }
                Ok(src.len())
            }
            VfsEntry::CharConsole => {
                self.vfs.write_console(src);
                Ok(src.len())
            }
            VfsEntry::CharNull | VfsEntry::CharZero | VfsEntry::CharRandom => Ok(src.len()),
            VfsEntry::PipeWrite(pipe) => pipe.write(src),
            VfsEntry::PtyMaster(pty) => {
                let (n, sigs) = pty.write_master_with_signals(src)?;
                for (pgid, signo) in sigs {
                    let _ = self.vfs.signal_process_group(pgid, signo);
                }
                Ok(n)
            }
            VfsEntry::PtySlave(pty) => pty.write_slave(src),
            VfsEntry::Socket(sid) => self
                .vfs
                .net_stack
                .sendto(*sid, src, None)
                .map_err(Errno::from_net_error),
            VfsEntry::StreamingApfsFile { .. } => Err(Errno::Erofs),
            VfsEntry::Directory(_)
            | VfsEntry::Symlink { .. }
            | VfsEntry::Kqueue(_)
            | VfsEntry::PipeRead(_)
            | VfsEntry::HidDevice(_) => Err(Errno::Eacces),
        }
    }

    pub fn ftruncate(&mut self, fd: i32, new_len: usize) -> BsdResult<()> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (desc.flags & 0x3) == O_RDONLY {
            return Err(Errno::Einval);
        }
        match &desc.entry {
            VfsEntry::RegularFile {
                path,
                buf,
                cache_id,
                ..
            } => {
                let snap = {
                    let mut g = buf.lock();
                    g.resize(new_len, 0);
                    if self.vfs.match_fat32_mount(path).is_some() { Some(g.clone()) } else { None }
                };
                rotate_regular_file_cache_id(cache_id);
                self.vfs.ubc.invalidate_file(path);
                if let Some(ref b) = snap {
                    self.vfs.persist_fat32_file_if_mounted(path, b)?;
                }
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    pub fn pread(&self, fd: i32, dst: &mut [u8], offset: usize) -> BsdResult<usize> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (desc.flags & 0x3) == O_WRONLY {
            return Err(Errno::Ebadf);
        }
        match &desc.entry {
            VfsEntry::RegularFile { path, buf, .. } => {
                let g = buf.lock();
                Ok(self.vfs.ubc.cached_read(path, &g, offset, dst))
            }
            VfsEntry::StreamingApfsFile { source, .. } => source
                .read_at(offset as u64, dst)
                .map_err(Errno::from_kern_return),
            _ => Err(Errno::Espipe),
        }
    }

    pub fn pwrite(&self, fd: i32, src: &[u8], offset: usize) -> BsdResult<usize> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (desc.flags & 0x3) == O_RDONLY {
            return Err(Errno::Ebadf);
        }
        match &desc.entry {
            VfsEntry::RegularFile {
                path,
                buf,
                cache_id,
                ..
            } => {
                let mut g = buf.lock();
                let end = offset.saturating_add(src.len());
                if end > g.len() {
                    g.resize(end, 0);
                }
                g[offset..end].copy_from_slice(src);
                let snap = if self.vfs.match_fat32_mount(path).is_some() { Some(g.clone()) } else { None };
                drop(g);
                rotate_regular_file_cache_id(cache_id);
                self.vfs.ubc.invalidate_file(path);
                if let Some(ref b) = snap {
                    self.vfs.persist_fat32_file_if_mounted(path, b)?;
                }
                Ok(src.len())
            }
            _ => Err(Errno::Espipe),
        }
    }

    pub fn lseek(&mut self, fd: i32, offset: i64, whence: i32) -> BsdResult<u64> {
        let desc = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        let len: i64 = match &desc.entry {
            VfsEntry::RegularFile { buf, .. } => buf.lock().len() as i64,
            VfsEntry::StreamingApfsFile { source, .. } => source.file_len() as i64,
            _ => return Err(Errno::Espipe),
        };
        let base: i64 = match whence {
            SEEK_SET => 0,
            SEEK_CUR => desc.offset as i64,
            SEEK_END => len,
            _ => return Err(Errno::Einval),
        };
        let new_pos = base.checked_add(offset).ok_or(Errno::Einval)?;
        if new_pos < 0 {
            return Err(Errno::Einval);
        }
        desc.offset = new_pos as usize;
        Ok(new_pos as u64)
    }

    /// Returns a lazy `FilePageSource` for `fd` without copying or reading any file data blocks!
    pub fn get_file_page_source(&self, fd: i32) -> BsdResult<Arc<dyn FilePageSource>> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (desc.flags & 0x3) == O_WRONLY {
            return Err(Errno::Eacces);
        }
        match &desc.entry {
            VfsEntry::RegularFile { buf, cache_id, .. } => Ok(Arc::new(RamFsPageSource {
                cache_id: Arc::clone(cache_id),
                buf: Arc::clone(buf),
            })),
            VfsEntry::StreamingApfsFile { source, .. } => {
                Ok(Arc::clone(source) as Arc<dyn FilePageSource>)
            }
            _ => Err(Errno::Einval),
        }
    }

    pub fn get_regular_file_bytes(&self, fd: i32) -> BsdResult<Arc<Vec<u8>>> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &desc.entry {
            VfsEntry::RegularFile { buf, .. } => Ok(Arc::new(buf.lock().clone())),
            VfsEntry::StreamingApfsFile { source, .. } => {
                let len = source.file_len() as usize;
                let mut out = vec![0u8; len];
                if len > 0 {
                    let _ = source
                        .read_at(0, &mut out)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(Arc::new(out))
            }
            _ => Err(Errno::Einval),
        }
    }

    pub fn get_fd_path(&self, fd: i32) -> BsdResult<String> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &desc.entry {
            VfsEntry::RegularFile { path, .. }
            | VfsEntry::StreamingApfsFile { path, .. }
            | VfsEntry::Symlink { path, .. }
            | VfsEntry::Directory(path) => Ok(path.clone()),
            VfsEntry::CharConsole => Ok(String::from("/dev/console")),
            VfsEntry::CharNull => Ok(String::from("/dev/null")),
            VfsEntry::CharZero => Ok(String::from("/dev/zero")),
            VfsEntry::CharRandom => Ok(String::from("/dev/urandom")),
            VfsEntry::PtyMaster(_) => Ok(String::from("/dev/ptmx")),
            VfsEntry::PtySlave(_) => Ok(String::from("/dev/ttys000")),
            _ => Err(Errno::Einval),
        }
    }

    pub fn read_direntries64(&mut self, fd: i32, max_bytes: usize) -> BsdResult<(Vec<u8>, u64)> {
        let (dir_path, cur_idx) = {
            let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
            match &desc.entry {
                VfsEntry::Directory(p) => (p.clone(), desc.offset),
                _ => return Err(Errno::Einval),
            }
        };
        let entries = self.vfs.list_dir_entries_typed(&dir_path)?;
        let base_off = cur_idx as u64;
        if cur_idx >= entries.len() {
            return Ok((Vec::new(), base_off));
        }

        let mut out = Vec::new();
        let mut idx = cur_idx;
        while idx < entries.len() {
            let (ref name, dtype, _) = entries[idx];
            let namlen = name.len().min(255);
            let reclen = (21 + namlen + 1 + 7) & !7usize;
            if out.len() + reclen > max_bytes {
                break;
            }
            let ino = fnv1a_ino(name);
            let seekoff = (idx + 1) as u64;
            let start = out.len();
            out.resize(start + reclen, 0);
            out[start..start + 8].copy_from_slice(&ino.to_le_bytes());
            out[start + 8..start + 16].copy_from_slice(&seekoff.to_le_bytes());
            out[start + 16..start + 18].copy_from_slice(&(reclen as u16).to_le_bytes());
            out[start + 18..start + 20].copy_from_slice(&(namlen as u16).to_le_bytes());
            out[start + 20] = dtype;
            out[start + 21..start + 21 + namlen].copy_from_slice(&name.as_bytes()[..namlen]);
            idx += 1;
        }
        if let Some(desc) = self.table.get_mut(&fd) {
            desc.offset = idx;
        }
        Ok((out, base_off))
    }

    pub fn stat_fd_ex(&self, fd: i32) -> BsdResult<VfsStatInfo> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        let info = match &desc.entry {
            VfsEntry::Directory(p) => VfsStatInfo {
                mode: 0o040755,
                ino: fnv1a_ino(p),
                size: 0,
            },
            VfsEntry::RegularFile {
                path, buf, mode, ..
            } => VfsStatInfo {
                mode: *mode,
                ino: fnv1a_ino(path),
                size: buf.lock().len() as u64,
            },
            VfsEntry::StreamingApfsFile {
                path, source, mode, ..
            } => VfsStatInfo {
                mode: *mode,
                ino: fnv1a_ino(path),
                size: source.file_len(),
            },
            VfsEntry::Symlink { path, target } => VfsStatInfo {
                mode: 0o120777,
                ino: fnv1a_ino(path),
                size: target.len() as u64,
            },
            _ => VfsStatInfo {
                mode: 0o020666,
                ino: 0x1000 + (fd as u64),
                size: 0,
            },
        };
        Ok(info)
    }

    pub fn stat_fd(&self, fd: i32) -> BsdResult<(bool, u64)> {
        let info = self.stat_fd_ex(fd)?;
        Ok(((info.mode & 0o170000) == 0o040000, info.size))
    }
}

pub type HwIfconfigFn = fn() -> String;
pub type HwPingFn = fn([u8; 4], u16) -> Option<u64>;
pub type HwNetPumpFn = fn();

static GLOBAL_HW_IFCONFIG_HOOK: IrqSpinLock<Option<HwIfconfigFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_PING_HOOK: IrqSpinLock<Option<HwPingFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_NET_PUMP_HOOK: IrqSpinLock<Option<HwNetPumpFn>> = IrqSpinLock::new(None);

pub fn register_hw_network_hooks(ifcfg: Option<HwIfconfigFn>, ping: Option<HwPingFn>) {
    *GLOBAL_HW_IFCONFIG_HOOK.lock() = ifcfg;
    *GLOBAL_HW_PING_HOOK.lock() = ping;
}

pub fn register_hw_net_pump_hook(pump: Option<HwNetPumpFn>) {
    *GLOBAL_HW_NET_PUMP_HOOK.lock() = pump;
}

#[inline]
pub fn pump_hw_network_io() {
    let cb_opt = *GLOBAL_HW_NET_PUMP_HOOK.lock();
    if let Some(cb) = cb_opt {
        cb();
    }
}

pub fn query_hw_ifconfig() -> Vec<u8> {
    if let Some(cb) = *GLOBAL_HW_IFCONFIG_HOOK.lock() {
        return cb().into_bytes();
    }
    String::from(
        "lo0: flags=8049<UP,LOOPBACK,RUNNING> mtu 65536 inet 127.0.0.1\n\
         en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500 inet 10.0.2.15\n",
    )
    .into_bytes()
}

pub fn execute_hw_ping(target_ip: [u8; 4], seq: u16) -> (u64, u64) {
    if target_ip == [127, 0, 0, 1] {
        return (1, 8);
    }
    if let Some(cb) = *GLOBAL_HW_PING_HOOK.lock() {
        if let Some(rtt_us) = cb(target_ip, seq) {
            return (1, rtt_us);
        }
    }
    (0, 0)
}

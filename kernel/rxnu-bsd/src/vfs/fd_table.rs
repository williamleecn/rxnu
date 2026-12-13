//! Per-Process `FdTable` (`fileproc -> Arc<OpenFile>`), POSIX `fdalloc` Lowest-Unused FD Allocator,
//! Shared File Offsets, `FD_CLOEXEC`, Guarded FDs (`launchd`), Write-Through Storage Hooks & Stage M52 `EVFILT_VNODE` / `/dev/fsevents`.

use super::fsevents_consts::{
    FSE_CONTENT_MODIFIED, NOTE_ATTRIB, NOTE_EXTEND, NOTE_WRITE,
};
use super::*;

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
        self.owner_pid = pid;
    }

    pub fn clone_for_fork(&self) -> Self {
        let table = self
            .table
            .iter()
            .filter(|(_, e)| crate::guarded_fd::GuardedFdSubsystem::should_inherit_on_fork(e))
            .map(|(&k, v)| (k, v.clone()))
            .collect();
        Self { vfs: Arc::clone(&self.vfs), owner_pid: self.owner_pid, table }
    }

    /// Allocates the lowest unused file descriptor (`0..RLIMIT_NOFILE`) per POSIX.1 & XNU `fdalloc`.
    pub(super) fn alloc_free_fd_from(&self, min_fd: i32) -> BsdResult<i32> {
        if !(0..1024).contains(&min_fd) {
            return Err(Errno::Einval);
        }
        let limit = self.vfs.rlimit_ledger.effective_nofile_limit(self.owner_pid);
        if (min_fd as usize) >= limit || self.table.len() >= limit {
            self.vfs.rlimit_ledger.record_denial();
            return Err(Errno::Emfile);
        }
        let mut cand = min_fd;
        while (cand as usize) < limit {
            if !self.table.contains_key(&cand) {
                return Ok(cand);
            }
            cand += 1;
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
            VfsEntry::PtyMaster(pty) => (pty.readable_master_bytes(), true),
            VfsEntry::PtySlave(pty) => (pty.readable_slave_bytes(), true),
            VfsEntry::DiskDevice(disk) => ((disk.total_bytes() as usize).saturating_sub(off), disk.writable),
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
                | VfsEntry::Socket(_) | VfsEntry::Vsock(_)
                | VfsEntry::CharConsole | VfsEntry::VirtioConsole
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

    pub fn open(&mut self, path: &str, flags: i32) -> BsdResult<i32> {
        self.open_guarded(path, flags, 0, 0)
    }

    pub fn open_guarded(
        &mut self,
        path: &str,
        flags: i32,
        guard_id: u64,
        guard_flags: u32,
    ) -> BsdResult<i32> {
        self.vfs.guarded_fd.validate_new_guard(guard_id, guard_flags)?;
        let follow_leaf = (flags & (O_NOFOLLOW | O_SYMLINK)) == 0;
        let resolved = self.vfs.resolve_path_with_symlinks(path, follow_leaf)?;

        let mut freshly_created = false;
        let mut entry = match self.vfs.lookup_ex(&resolved, false) {
            Ok(VfsEntry::Symlink { .. }) if (flags & O_NOFOLLOW) != 0 => {
                return Err(Errno::Eloop);
            }
            Ok(if_existing) => {
                if (flags & O_CREAT) != 0 && (flags & O_EXCL) != 0 {
                    return Err(Errno::Eexist);
                }
                if_existing
            }
            Err(Errno::Enoent) if (flags & O_CREAT) != 0 => {
                freshly_created = true;
                self.vfs
                    .insert_file_with_mode(&resolved, 0o100644, Vec::new())?;
                self.vfs.lookup_ex(&resolved, false)?
            }
            Err(e) => return Err(e),
        };

        if (flags & O_DIRECTORY) != 0 && !matches!(entry, VfsEntry::Directory(_)) {
            return Err(Errno::Enotdir);
        }

        if matches!(entry, VfsEntry::PtmxMux) {
            entry = self.vfs.allocate_ptmx_master()?;
        }
        if let VfsEntry::BpfDev(slot) = entry {
            self.vfs.phase26.bpf_filter.open_slot_for_pid_raw(0, self.owner_pid, slot as usize)?;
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

        let fd = self.alloc_free_fd_from(0)?;
        let cloexec = (flags & O_CLOEXEC) != 0 || guard_id != 0;
        let open_file = OpenFile::new(entry, flags, init_offset, &self.vfs);
        self.table.insert(
            fd,
            FdEntry::new_guarded(open_file, cloexec, guard_id, guard_flags),
        );
        Ok(fd)
    }

    pub fn clone_fd_entry(&self, fd: i32) -> BsdResult<OpenFileDesc> {
        self.table.get(&fd).cloned().ok_or(Errno::Ebadf)
    }

    pub fn install_any_free_fd(&mut self, mut desc: OpenFileDesc) -> BsdResult<i32> {
        let fd = self.alloc_free_fd_from(0)?;
        desc.fd_flags &= !FD_CLOEXEC;
        desc.guard_id = 0;
        desc.guard_flags = 0;
        self.table.insert(fd, desc);
        Ok(fd)
    }

    pub fn install_inherited_fd(&mut self, dst_fd: i32, mut desc: OpenFileDesc) -> BsdResult<()> {
        if !(0..1024).contains(&dst_fd) {
            return Err(Errno::Ebadf);
        }
        desc.fd_flags &= !FD_CLOEXEC;
        desc.guard_id = 0;
        desc.guard_flags = 0;
        self.table.insert(dst_fd, desc);
        Ok(())
    }

    pub fn close_unlisted_fds(&mut self, keep: &alloc::collections::BTreeSet<i32>) {
        self.table.retain(|fd, _| keep.contains(fd));
    }

    pub fn close_all(&mut self) {
        self.table.clear();
    }

    pub fn close(&mut self, fd: i32) -> BsdResult<()> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        self.vfs.guarded_fd.check_unguarded_close(self.owner_pid, fd, entry)?;
        if let Some(rem) = self.table.remove(&fd) {
            match rem.file.entry {
                VfsEntry::Socket(sid) => {
                    let _ = self.vfs.phase25.kctl_utun.disconnect_session_by_key(self.owner_pid, sid as u64);
                }
                VfsEntry::BpfDev(slot) => self.vfs.phase26.bpf_filter.close_slot_raw(slot as usize),
                _ => {}
            }
        }
        Ok(())
    }

    pub fn guarded_close(&mut self, fd: i32, guard_id: u64) -> BsdResult<()> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        self.vfs.guarded_fd.check_guarded_close(self.owner_pid, fd, entry, guard_id)?;
        let _ = self.table.remove(&fd);
        Ok(())
    }

    pub fn change_fdguard(
        &mut self,
        fd: i32,
        old_guard: u64,
        new_guard: u64,
        new_guard_flags: u32,
    ) -> BsdResult<u32> {
        let entry = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        if entry.guard_id != old_guard {
            return Err(Errno::Eperm);
        }
        let prev_flags = entry.guard_flags;
        entry.guard_id = new_guard;
        entry.guard_flags = new_guard_flags;
        Ok(prev_flags)
    }

    pub fn read(&mut self, fd: i32, dst: &mut [u8]) -> BsdResult<usize> {
        let file = Arc::clone(&self.table.get(&fd).ok_or(Errno::Ebadf)?.file);
        if (file.flags() & 0x3) == O_WRONLY {
            return Err(Errno::Ebadf);
        }
        match &file.entry {
            VfsEntry::RegularFile { path, buf, .. } => {
                let g = buf.lock();
                let off = file.offset();
                let avail = self.vfs.ubc.cached_read(path, &g, off, dst);
                file.advance_offset(avail);
                Ok(avail)
            }
            VfsEntry::StreamingApfsFile { source, .. } => {
                let off = file.offset();
                let n = crate::dylib_cache::cached_streaming_read_at(source, off as u64, dst)
                    .map_err(Errno::from_kern_return)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::PipeRead(pipe) => pipe.read(dst),
            VfsEntry::PtyMaster(pty) => pty.read_master(dst),
            VfsEntry::PtySlave(pty) => pty.read_slave(dst),
            VfsEntry::Socket(sid) => {
                if self.vfs.phase25.kctl_utun.has_utun_session(self.owner_pid, *sid as u64) {
                    return self.vfs.phase25.kctl_utun.dequeue_utun_packet_raw(self.owner_pid, *sid as u64, dst);
                }
                self.vfs.net_stack.recvfrom(*sid, dst).map(|(n, _)| n).map_err(Errno::from_net_error)
            }
            VfsEntry::Vsock(vid) => self.vfs.vsock.recv_stream(*vid, dst),
            VfsEntry::VirtioConsole => self.vfs.vconsole.read_bytes(dst, (file.flags() & O_NONBLOCK) != 0),
            VfsEntry::PvPanicDev => self.vfs.phase21.pvpanic.read_bytes(dst),
            VfsEntry::IvshmemDev => {
                let off = file.offset();
                let n = self.vfs.phase22.ivshmem.read_at(off, dst)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::SdhciMmcDev => { let n = self.vfs.phase23.sdhci_mmc.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::PciEduDev => { let n = self.vfs.phase24.pci_edu.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::PciOhciDev => { let n = self.vfs.phase25.pci_ohci.read_topology_bytes(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::PciEhciDev => { let n = self.vfs.phase26.pci_ehci.read_topology_bytes(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::PciVmxnet3Dev => { let n = self.vfs.phase27.pci_vmxnet3.read_status_bytes(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::HypervisorHvDev => { let n = self.vfs.phase27.hypervisor_hv.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::PciRtl8139Dev => { let n = self.vfs.phase28.pci_rtl8139.read_status_bytes(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::DriverKitDextDev => { let n = self.vfs.phase28.driverkit_dext.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::SmcDev => { let n = self.vfs.phase29.iopm_smc.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::PciTulipDev => { let n = self.vfs.phase29.pci_tulip.read_status_bytes(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::ContentFilterDev => { let n = self.vfs.phase29.content_filter_cfil.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::IohidDev => { let n = self.vfs.phase30.iohid_event_sys.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::KperfDev => { let n = self.vfs.phase30.kperf_x86_state.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::PciEhci2Dev => { let n = self.vfs.phase30.pci_ehci2.read_topology_bytes(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::TrustCacheDev => { let n = self.vfs.phase30.trustcache_execpol.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::MachBootDev => { let n = self.vfs.phase31.mach_audit_ool.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::IoAccelDev => { let n = self.vfs.phase31.ioaccel_vblank.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::PciMegasasDev => { let n = self.vfs.phase31.pci_megasas.read_status_bytes(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::TccDev => { let n = self.vfs.phase31.tcc_lwcr_v30.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::MachReplyDev => { let n = self.vfs.phase32.mach_reply_sync.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::PktapDev => { let n = self.vfs.phase32.pktap_mcast.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::VmCompDev => { let n = self.vfs.phase32.vm_compressor_wkdm.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::PciLsi53cDev => { let n = self.vfs.phase32.pci_lsi53c895a.read_status_bytes(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::LaunchConsDev => { let n = self.vfs.phase32.launch_constraints_v31.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::MachLabelDev => { let n = self.vfs.phase33.mach_service_label.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::L4sKevDev => { let n = self.vfs.phase33.l4s_kev_net.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::VmReclaimDev => { let n = self.vfs.phase33.vm_deferred_reclaim.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::PciRockerDev => { let n = self.vfs.phase33.pci_rocker.read_status_bytes(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::RunningBoardDev => { let n = self.vfs.phase33.runningboard_v32.read_at(file.offset(), dst)?; file.advance_offset(n); Ok(n) }
            VfsEntry::BpfDev(slot) => self.vfs.phase26.bpf_filter.read_captured_bytes(*slot as usize, dst),
            VfsEntry::HidDevice(hid) => Ok(hid.read_wire_bytes(dst)),
            VfsEntry::VtConsole(pty) => {
                let _ = self.vfs.pump_hid_into_vt0_console();
                let n = pty.read_slave(dst)?;
                if n == 0 && (file.flags() & O_NONBLOCK) == 0 {
                    return Err(Errno::Eagain);
                }
                Ok(n)
            }
            VfsEntry::CharConsole => {
                if !self.vfs.is_interactive_serial_input() || dst.is_empty() {
                    return Ok(0);
                }
                let _ = self.vfs.poll_console_serial_rx();
                let popped = self.vfs.console_rx_fifo.lock().pop_front();
                match popped {
                    Some(0x04) if (file.flags() & O_NONBLOCK) == 0 => Ok(0),
                    Some(b) => {
                        dst[0] = b;
                        Ok(1)
                    }
                    None => Err(Errno::Eagain),
                }
            }
            VfsEntry::CharNull => Ok(0),
            VfsEntry::OsLog { stream } => self.vfs.oslog.read_stream(*stream, dst),
            VfsEntry::FsEventsClone(watcher) => {
                let (bytes, pkts) = watcher.read_wire_packets(dst)?;
                self.vfs.fsevents.record_delivered_packets(pkts);
                Ok(bytes)
            }
            VfsEntry::AudioDsp => self.vfs.audio_dsp.read_duplex_silence(dst),
            VfsEntry::DisplayControl => {
                let off = file.offset();
                let n = self.vfs.display_ctl.read_edid_at(off, dst)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::CharZero => {
                dst.fill(0);
                Ok(dst.len())
            }
            VfsEntry::CharRandom => {
                self.vfs.fill_random_bytes(dst);
                Ok(dst.len())
            }
            VfsEntry::DiskDevice(disk) => {
                let off = file.offset();
                let n = disk.read_bytes_at(off as u64, dst)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::PosixShm(shm) => {
                let off = file.offset();
                let use_hw = self.vfs.shared_region_vm.lock().uses_hardware_pmap();
                let n = shm.read_bytes_at(off, dst, use_hw)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::Directory(_)
            | VfsEntry::Symlink { .. }
            | VfsEntry::Kqueue(_)
            | VfsEntry::PipeWrite(_)
            | VfsEntry::PtmxMux
            | VfsEntry::FsEventsControl | VfsEntry::PacketFilter | VfsEntry::NecpHandle(_) | VfsEntry::SkywalkCtl(_) | VfsEntry::SkywalkChannel(_) | VfsEntry::VsockDev | VfsEntry::VirtioBalloon | VfsEntry::EndpointSec | VfsEntry::EventlinkDev | VfsEntry::VirtioScsi | VfsEntry::VirtioCrypto | VfsEntry::IoSurfaceDev | VfsEntry::CorpseDev | VfsEntry::DlilDev | VfsEntry::NstatDev | VfsEntry::IpsecDev | VfsEntry::PfRouteDev | VfsEntry::DummynetDev | VfsEntry::WatchdogDev => Err(Errno::Einval),
        }
    }

    pub fn write(&mut self, fd: i32, src: &[u8]) -> BsdResult<usize> {
        let file = Arc::clone(&self.table.get(&fd).ok_or(Errno::Ebadf)?.file);
        if (file.flags() & 0x3) == O_RDONLY {
            return Err(Errno::Ebadf);
        }
        match &file.entry {
            VfsEntry::RegularFile {
                path,
                buf,
                cache_id,
                mode,
            } => {
                let mut g = buf.lock();
                let prev_len = g.len();
                let start_off = if (file.flags() & O_APPEND) != 0 {
                    prev_len
                } else {
                    file.offset()
                };
                let end = start_off.saturating_add(src.len());
                if end > MAX_RAMFS_FILE_BYTES {
                    return Err(Errno::Efbig);
                }
                self.vfs.rlimit_ledger.check_fsize_and_record_write(
                    &self.vfs,
                    self.owner_pid,
                    end,
                    src.len(),
                )?;
                let extended = end > prev_len;
                if extended {
                    g.resize(end, 0);
                }
                g[start_off..end].copy_from_slice(src);
                file.set_offset(end);
                let need_fat = self.vfs.match_fat32_mount(path).is_some();
                let need_apfs = self.vfs.has_apfs_rw_target(path);
                let snap = if need_fat || need_apfs {
                    Some(g.clone())
                } else {
                    None
                };
                drop(g);
                rotate_regular_file_cache_id(cache_id);
                self.vfs.ubc.invalidate_file(path);
                if let Some(ref b) = snap {
                    if need_fat {
                        self.vfs.persist_fat32_file_if_mounted(path, b)?;
                    }
                    if need_apfs {
                        self.vfs.persist_apfs_rw_file_if_mounted(path, *mode, b)?;
                    }
                }
                let notes = if extended {
                    NOTE_WRITE | NOTE_EXTEND
                } else {
                    NOTE_WRITE
                };
                self.vfs
                    .emit_vfs_mutation_event(path, notes, 0, Some(FSE_CONTENT_MODIFIED));
                Ok(src.len())
            }
            VfsEntry::CharConsole => {
                self.vfs.write_console(src);
                Ok(src.len())
            }
            VfsEntry::VtConsole(_) => self.vfs.write_vt0_console(src),
            VfsEntry::AudioDsp => self.vfs.audio_dsp.write_pcm(src),
            VfsEntry::CharNull | VfsEntry::CharZero | VfsEntry::CharRandom | VfsEntry::OsLog { .. } => Ok(src.len()),
            VfsEntry::PipeWrite(pipe) => pipe.write(src),
            VfsEntry::PtyMaster(pty) => {
                let (n, sigs) = pty.write_master_with_signals(src)?;
                for (pgid, signo) in sigs {
                    let _ = self.vfs.signal_process_group(pgid, signo);
                }
                Ok(n)
            }
            VfsEntry::PtySlave(pty) => pty.write_slave(src),
            VfsEntry::Vsock(vid) => self.vfs.vsock.send_stream(*vid, src),
            VfsEntry::VirtioConsole => self.vfs.vconsole.write_bytes(src),
            VfsEntry::PvPanicDev => self.vfs.phase21.pvpanic.write_bytes(src),
            VfsEntry::IvshmemDev => {
                let off = file.offset();
                let n = self.vfs.phase22.ivshmem.write_at(off, src)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::SdhciMmcDev => {
                let n = self.vfs.phase23.sdhci_mmc.write_at(file.offset(), src)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::PciEduDev => {
                let n = self.vfs.phase24.pci_edu.write_at(file.offset(), src)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::BpfDev(slot) => self.vfs.phase26.bpf_filter.inject_or_tap_packet_raw(*slot as usize, src),
            VfsEntry::PciVmxnet3Dev => self.vfs.phase27.pci_vmxnet3.transmit_eth_frame_raw(src),
            VfsEntry::PciRtl8139Dev => self.vfs.phase28.pci_rtl8139.transmit_eth_frame_raw(src),
            VfsEntry::PciTulipDev => self.vfs.phase29.pci_tulip.transmit_eth_frame_raw(src),
            VfsEntry::Socket(sid) => {
                if self.vfs.phase25.kctl_utun.has_utun_session(self.owner_pid, *sid as u64) {
                    return self.vfs.phase25.kctl_utun.inject_utun_packet_raw(self.owner_pid, *sid as u64, src);
                }
                self.vfs.net_stack.sendto(*sid, src, None).map_err(Errno::from_net_error)
            }
            VfsEntry::PosixShm(shm) => {
                let off = file.offset();
                let use_hw = self.vfs.shared_region_vm.lock().uses_hardware_pmap();
                let n = shm.write_bytes_at(off, src, use_hw)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::DiskDevice(disk) => {
                let n = disk.write_bytes_at(file.offset() as u64, src)?;
                file.advance_offset(n);
                Ok(n)
            }
            VfsEntry::StreamingApfsFile { .. } => Err(Errno::Erofs),
            VfsEntry::Directory(_)
            | VfsEntry::Symlink { .. }
            | VfsEntry::Kqueue(_)
            | VfsEntry::PipeRead(_)
            | VfsEntry::HidDevice(_)
            | VfsEntry::PtmxMux
            | VfsEntry::FsEventsControl
            | VfsEntry::FsEventsClone(_)
            | VfsEntry::PciOhciDev | VfsEntry::PciEhciDev | VfsEntry::IoSurfaceDev | VfsEntry::CorpseDev | VfsEntry::DlilDev | VfsEntry::HypervisorHvDev | VfsEntry::NstatDev | VfsEntry::DriverKitDextDev | VfsEntry::IpsecDev | VfsEntry::SmcDev | VfsEntry::ContentFilterDev | VfsEntry::IohidDev | VfsEntry::PfRouteDev | VfsEntry::KperfDev | VfsEntry::PciEhci2Dev | VfsEntry::TrustCacheDev | VfsEntry::MachBootDev | VfsEntry::DummynetDev | VfsEntry::IoAccelDev | VfsEntry::PciMegasasDev | VfsEntry::TccDev | VfsEntry::MachReplyDev | VfsEntry::PktapDev | VfsEntry::VmCompDev | VfsEntry::PciLsi53cDev | VfsEntry::LaunchConsDev | VfsEntry::MachLabelDev | VfsEntry::L4sKevDev | VfsEntry::VmReclaimDev | VfsEntry::PciRockerDev | VfsEntry::RunningBoardDev | VfsEntry::DisplayControl | VfsEntry::PacketFilter | VfsEntry::NecpHandle(_) | VfsEntry::SkywalkCtl(_) | VfsEntry::SkywalkChannel(_) | VfsEntry::VsockDev | VfsEntry::VirtioBalloon | VfsEntry::EndpointSec | VfsEntry::EventlinkDev | VfsEntry::VirtioScsi | VfsEntry::VirtioCrypto | VfsEntry::WatchdogDev => Err(Errno::Eacces),
        }
    }

    pub fn pread(&self, fd: i32, dst: &mut [u8], offset: usize) -> BsdResult<usize> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (entry.file.flags() & 0x3) == O_WRONLY {
            return Err(Errno::Ebadf);
        }
        match &entry.file.entry {
            VfsEntry::RegularFile { path, buf, .. } => {
                let g = buf.lock();
                Ok(self.vfs.ubc.cached_read(path, &g, offset, dst))
            }
            VfsEntry::StreamingApfsFile { source, .. } => {
                crate::dylib_cache::cached_streaming_read_at(source, offset as u64, dst)
                    .map_err(Errno::from_kern_return)
            }
            VfsEntry::DiskDevice(disk) => disk.read_bytes_at(offset as u64, dst),
            VfsEntry::IvshmemDev => self.vfs.phase22.ivshmem.read_at(offset, dst),
            VfsEntry::SdhciMmcDev => self.vfs.phase23.sdhci_mmc.read_at(offset, dst),
            VfsEntry::PciEduDev => self.vfs.phase24.pci_edu.read_at(offset, dst),
            VfsEntry::PciOhciDev => self.vfs.phase25.pci_ohci.read_topology_bytes(offset, dst),
            VfsEntry::PciEhciDev => self.vfs.phase26.pci_ehci.read_topology_bytes(offset, dst),
            VfsEntry::PciVmxnet3Dev => self.vfs.phase27.pci_vmxnet3.read_status_bytes(offset, dst),
            VfsEntry::HypervisorHvDev => self.vfs.phase27.hypervisor_hv.read_at(offset, dst),
            VfsEntry::PciRtl8139Dev => self.vfs.phase28.pci_rtl8139.read_status_bytes(offset, dst),
            VfsEntry::DriverKitDextDev => self.vfs.phase28.driverkit_dext.read_at(offset, dst),
            VfsEntry::SmcDev => self.vfs.phase29.iopm_smc.read_at(offset, dst),
            VfsEntry::PciTulipDev => self.vfs.phase29.pci_tulip.read_status_bytes(offset, dst),
            VfsEntry::ContentFilterDev => self.vfs.phase29.content_filter_cfil.read_at(offset, dst),
            VfsEntry::IohidDev => self.vfs.phase30.iohid_event_sys.read_at(offset, dst),
            VfsEntry::KperfDev => self.vfs.phase30.kperf_x86_state.read_at(offset, dst),
            VfsEntry::PciEhci2Dev => self.vfs.phase30.pci_ehci2.read_topology_bytes(offset, dst),
            VfsEntry::TrustCacheDev => self.vfs.phase30.trustcache_execpol.read_at(offset, dst),
            VfsEntry::MachBootDev => self.vfs.phase31.mach_audit_ool.read_at(offset, dst),
            VfsEntry::IoAccelDev => self.vfs.phase31.ioaccel_vblank.read_at(offset, dst),
            VfsEntry::PciMegasasDev => self.vfs.phase31.pci_megasas.read_status_bytes(offset, dst),
            VfsEntry::TccDev => self.vfs.phase31.tcc_lwcr_v30.read_at(offset, dst),
            VfsEntry::MachReplyDev => self.vfs.phase32.mach_reply_sync.read_at(offset, dst),
            VfsEntry::PktapDev => self.vfs.phase32.pktap_mcast.read_at(offset, dst),
            VfsEntry::VmCompDev => self.vfs.phase32.vm_compressor_wkdm.read_at(offset, dst),
            VfsEntry::PciLsi53cDev => self.vfs.phase32.pci_lsi53c895a.read_status_bytes(offset, dst),
            VfsEntry::LaunchConsDev => self.vfs.phase32.launch_constraints_v31.read_at(offset, dst),
            VfsEntry::MachLabelDev => self.vfs.phase33.mach_service_label.read_at(offset, dst),
            VfsEntry::L4sKevDev => self.vfs.phase33.l4s_kev_net.read_at(offset, dst),
            VfsEntry::VmReclaimDev => self.vfs.phase33.vm_deferred_reclaim.read_at(offset, dst),
            VfsEntry::PciRockerDev => self.vfs.phase33.pci_rocker.read_status_bytes(offset, dst),
            VfsEntry::RunningBoardDev => self.vfs.phase33.runningboard_v32.read_at(offset, dst),
            VfsEntry::PosixShm(shm) => {
                let use_hw = self.vfs.shared_region_vm.lock().uses_hardware_pmap();
                shm.read_bytes_at(offset, dst, use_hw)
            }
            _ => Err(Errno::Espipe),
        }
    }

    pub fn pwrite(&self, fd: i32, src: &[u8], offset: usize) -> BsdResult<usize> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (entry.file.flags() & 0x3) == O_RDONLY {
            return Err(Errno::Ebadf);
        }
        match &entry.file.entry {
            VfsEntry::RegularFile {
                path,
                buf,
                cache_id,
                mode,
            } => {
                let end = offset.saturating_add(src.len());
                if end > MAX_RAMFS_FILE_BYTES {
                    return Err(Errno::Efbig);
                }
                self.vfs.rlimit_ledger.check_fsize_and_record_write(
                    &self.vfs,
                    self.owner_pid,
                    end,
                    src.len(),
                )?;
                let mut g = buf.lock();
                let extended = end > g.len();
                if extended {
                    g.resize(end, 0);
                }
                g[offset..end].copy_from_slice(src);
                let need_fat = self.vfs.match_fat32_mount(path).is_some();
                let need_apfs = self.vfs.has_apfs_rw_target(path);
                let snap = if need_fat || need_apfs {
                    Some(g.clone())
                } else {
                    None
                };
                drop(g);
                rotate_regular_file_cache_id(cache_id);
                self.vfs.ubc.invalidate_file(path);
                if let Some(ref b) = snap {
                    if need_fat {
                        self.vfs.persist_fat32_file_if_mounted(path, b)?;
                    }
                    if need_apfs {
                        self.vfs.persist_apfs_rw_file_if_mounted(path, *mode, b)?;
                    }
                }
                let notes = if extended {
                    NOTE_WRITE | NOTE_EXTEND
                } else {
                    NOTE_WRITE
                };
                self.vfs
                    .emit_vfs_mutation_event(path, notes, 0, Some(FSE_CONTENT_MODIFIED));
                Ok(src.len())
            }
            VfsEntry::DiskDevice(disk) => disk.write_bytes_at(offset as u64, src),
            VfsEntry::IvshmemDev => self.vfs.phase22.ivshmem.write_at(offset, src),
            VfsEntry::SdhciMmcDev => self.vfs.phase23.sdhci_mmc.write_at(offset, src),
            VfsEntry::PciEduDev => self.vfs.phase24.pci_edu.write_at(offset, src),
            VfsEntry::PosixShm(shm) => {
                let use_hw = self.vfs.shared_region_vm.lock().uses_hardware_pmap();
                shm.write_bytes_at(offset, src, use_hw)
            }
            _ => Err(Errno::Espipe),
        }
    }

    pub fn lseek(&mut self, fd: i32, offset: i64, whence: i32) -> BsdResult<u64> {
        let file = Arc::clone(&self.table.get(&fd).ok_or(Errno::Ebadf)?.file);
        let len: i64 = match &file.entry {
            VfsEntry::RegularFile { buf, .. } => buf.lock().len() as i64,
            VfsEntry::StreamingApfsFile { source, .. } => source.file_len() as i64,
            VfsEntry::DiskDevice(disk) => disk.total_bytes() as i64,
            VfsEntry::PosixShm(shm) => shm.size_bytes() as i64,
            VfsEntry::IvshmemDev => self.vfs.phase22.ivshmem.shm_size_bytes() as i64,
            VfsEntry::SdhciMmcDev => self.vfs.phase23.sdhci_mmc.total_size_bytes() as i64,
            VfsEntry::PciEduDev => self.vfs.phase24.pci_edu.sram_size_bytes() as i64,
            _ => return Err(Errno::Espipe),
        };
        if whence == SEEK_HOLE {
            if offset < 0 || offset >= len {
                return Err(Errno::Enxio);
            }
            file.set_offset(len as usize);
            return Ok(len as u64);
        }
        if whence == SEEK_DATA {
            if offset < 0 || offset >= len {
                return Err(Errno::Enxio);
            }
            file.set_offset(offset as usize);
            return Ok(offset as u64);
        }
        let base: i64 = match whence {
            SEEK_SET => 0,
            SEEK_CUR => file.offset() as i64,
            SEEK_END => len,
            _ => return Err(Errno::Einval),
        };
        let new_pos = base.checked_add(offset).ok_or(Errno::Einval)?;
        if new_pos < 0 {
            return Err(Errno::Einval);
        }
        file.set_offset(new_pos as usize);
        Ok(new_pos as u64)
    }

    pub fn get_file_page_source(&self, fd: i32) -> BsdResult<Arc<dyn FilePageSource>> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (entry.file.flags() & 0x3) == O_WRONLY {
            return Err(Errno::Eacces);
        }
        match &entry.file.entry {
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
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &entry.file.entry {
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

}

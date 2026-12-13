//! Phase XV (`v13.1.0 -> v14.0.0` GA) `FdTable` Descriptor Extensions:
//! - Stage M71 (`v13.1.0`): `VfsEntry::NecpHandle(u64)` (`#501 necp_open`, `#522 necp_session_open`)

use super::*;

impl FdTable {
    pub fn alloc_necp_fd(&mut self, handle_id: u64) -> BsdResult<i32> {
        let fd = self.alloc_free_fd_from(0)?;
        let file = OpenFile::new(VfsEntry::NecpHandle(handle_id), O_RDWR, 0, &self.vfs);
        self.table.insert(fd, FdEntry::new(file, true));
        Ok(fd)
    }

    pub fn get_necp_handle(&self, fd: i32) -> BsdResult<u64> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match entry.file.entry {
            VfsEntry::NecpHandle(hid) => Ok(hid),
            _ => Err(Errno::Einval),
        }
    }

    pub fn alloc_skywalk_ctl_fd(&mut self, ctl_handle: u64) -> BsdResult<i32> {
        let fd = self.alloc_free_fd_from(0)?;
        let file = OpenFile::new(VfsEntry::SkywalkCtl(ctl_handle), O_RDWR, 0, &self.vfs);
        self.table.insert(fd, FdEntry::new(file, true));
        Ok(fd)
    }

    pub fn alloc_skywalk_channel_fd(&mut self, chan_handle: u64) -> BsdResult<i32> {
        let fd = self.alloc_free_fd_from(0)?;
        let file = OpenFile::new(VfsEntry::SkywalkChannel(chan_handle), O_RDWR, 0, &self.vfs);
        self.table.insert(fd, FdEntry::new(file, true));
        Ok(fd)
    }

    pub fn get_skywalk_handle(&self, fd: i32) -> BsdResult<u64> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match entry.file.entry {
            VfsEntry::SkywalkCtl(hid) | VfsEntry::SkywalkChannel(hid) => Ok(hid),
            _ => Err(Errno::Einval),
        }
    }

    pub fn alloc_vsock_fd(&mut self, vsock_id: u32) -> BsdResult<i32> {
        let fd = self.alloc_free_fd_from(0)?;
        let file = OpenFile::new(VfsEntry::Vsock(vsock_id), O_RDWR, 0, &self.vfs);
        self.table.insert(fd, FdEntry::new(file, false));
        Ok(fd)
    }

    pub fn get_vsock_id(&self, fd: i32) -> Option<u32> {
        match self.table.get(&fd)?.file.entry {
            VfsEntry::Vsock(vid) => Some(vid),
            _ => None,
        }
    }

    pub fn is_vsock_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::VsockDev))
            .unwrap_or(false)
    }

    pub fn is_vconsole_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::VirtioConsole))
            .unwrap_or(false)
    }

    pub fn is_vballoon_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::VirtioBalloon))
            .unwrap_or(false)
    }

    pub fn is_endpoint_sec_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::EndpointSec))
            .unwrap_or(false)
    }

    pub fn is_eventlink_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::EventlinkDev))
            .unwrap_or(false)
    }

    pub fn is_vscsi_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::VirtioScsi))
            .unwrap_or(false)
    }

    pub fn is_vcrypto_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::VirtioCrypto))
            .unwrap_or(false)
    }

    pub fn is_watchdog_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::WatchdogDev))
            .unwrap_or(false)
    }

    pub fn check_write_syscall_guard(&self, fd: i32, guard_opt: Option<u64>) -> BsdResult<()> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match guard_opt {
            Some(gid) => self.vfs.guarded_fd.check_guarded_write(self.owner_pid, fd, entry, gid),
            None => self.vfs.guarded_fd.check_unguarded_write(self.owner_pid, fd, entry),
        }
    }

    pub fn clone_open_file_for_ipc(&self, fd: i32) -> BsdResult<Arc<OpenFile>> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        self.vfs.guarded_fd.check_socket_ipc(self.owner_pid, fd, entry)?;
        Ok(Arc::clone(&entry.file))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_change_fdguard_entry(
        &mut self,
        fd: i32,
        cur_guard: u64,
        cur_flags: u32,
        new_guard: u64,
        new_flags: u32,
        fdflags_inout: Option<&mut i32>,
    ) -> BsdResult<()> {
        let pid = self.owner_pid;
        let vfs = Arc::clone(&self.vfs);
        let entry = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        vfs.guarded_fd.apply_change_fdguard(
            pid,
            fd,
            entry,
            cur_guard,
            cur_flags,
            new_guard,
            new_flags,
            fdflags_inout,
        )
    }

    pub fn clone_all_for_posix_spawn(&self) -> Self {
        Self {
            vfs: Arc::clone(&self.vfs),
            owner_pid: self.owner_pid,
            table: self.table.clone(),
        }
    }

    pub fn force_spawn_close(&mut self, fd: i32) {
        let _ = self.table.remove(&fd);
    }

    pub fn unguard_inherited_spawn_fd(&mut self, fd: i32) {
        if let Some(entry) = self.table.get_mut(&fd) {
            entry.fd_flags &= !FD_CLOEXEC;
            entry.guard_id = 0;
            entry.guard_flags = 0;
        }
    }

    pub fn force_spawn_dup2(&mut self, old_fd: i32, new_fd: i32) -> BsdResult<i32> {
        let limit = self.vfs.rlimit_ledger.effective_nofile_limit(self.owner_pid);
        if new_fd < 0 || (new_fd as usize) >= limit {
            return Err(Errno::Ebadf);
        }
        let src = self.table.get(&old_fd).ok_or(Errno::Ebadf)?;
        self.vfs.guarded_fd.check_dup_source(self.owner_pid, old_fd, src)?;
        if old_fd == new_fd {
            self.unguard_inherited_spawn_fd(new_fd);
            return Ok(new_fd);
        }
        let file = Arc::clone(&src.file);
        self.table.insert(new_fd, FdEntry::new(file, false));
        Ok(new_fd)
    }

    pub fn close_cloexec_or_guarded_not_in(&mut self, keep: &alloc::collections::BTreeSet<i32>) {
        self.table.retain(|fd, entry| {
            keep.contains(fd)
                || (!entry.is_cloexec()
                    && crate::guarded_fd::GuardedFdSubsystem::should_inherit_on_fork(entry))
        });
    }
}

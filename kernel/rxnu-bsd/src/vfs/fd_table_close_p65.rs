#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — FdTable clone/install/close/guard ops.

use super::*;

impl FdTable {
    pub fn clone_fd_entry(&self, fd: i32) -> BsdResult<OpenFileDesc> {
        let desc = self.table.get(&fd).cloned().ok_or(Errno::Ebadf)?;
        Self::record_entry_holder_pid(&desc.file.entry, self.owner_pid);
        Ok(desc)
    }

    pub fn install_any_free_fd(&mut self, mut desc: OpenFileDesc) -> BsdResult<i32> {
        let fd = self.alloc_free_fd_from(0)?;
        desc.fd_flags &= !FD_CLOEXEC;
        desc.guard_id = 0;
        desc.guard_flags = 0;
        Self::record_entry_holder_pid(&desc.file.entry, self.owner_pid);
        self.table.insert(fd, desc);
        Ok(fd)
    }

    pub fn is_fd_dup_guarded(&self, fd: i32) -> bool {
        self.table.get(&fd).is_some_and(|e| {
            e.guard_id != 0 && (e.guard_flags & crate::vfs::consts::GUARD_DUP) != 0
        })
    }

    pub fn install_inherited_fd(&mut self, dst_fd: i32, mut desc: OpenFileDesc) -> BsdResult<()> {
        let limit = self.vfs.rlimit_ledger.effective_nofile_limit(self.owner_pid);
        if dst_fd < 0 || (dst_fd as usize) >= limit {
            return Err(Errno::Ebadf);
        }
        if let Some(existing) = self.table.get(&dst_fd) {
            self.vfs.guarded_fd.check_unguarded_close(self.owner_pid, dst_fd, existing)?;
        }
        desc.fd_flags &= !FD_CLOEXEC;
        desc.guard_id = 0;
        desc.guard_flags = 0;
        Self::record_entry_holder_pid(&desc.file.entry, self.owner_pid);
        self.table.insert(dst_fd, desc);
        Ok(())
    }

    pub fn close_unlisted_fds(&mut self, keep: &alloc::collections::BTreeSet<i32>) {
        self.table.retain(|fd, ent| {
            keep.contains(fd)
                || (ent.guard_id != 0 && (ent.guard_flags & crate::vfs::consts::GUARD_CLOSE) != 0)
        });
    }

    pub fn close_all(&mut self) {
        self.table.clear();
    }

    pub(super) fn purge_fd_knotes_in_table(&self, fd: i32) {
        for entry in self.table.values() {
            if let VfsEntry::Kqueue(ref kq) = entry.file.entry {
                kq.remove_fd_knotes(fd);
            }
        }
    }

    pub fn close(&mut self, fd: i32) -> BsdResult<()> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        self.vfs.guarded_fd.check_unguarded_close(self.owner_pid, fd, entry)?;
        crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.clear_fd_nosigpipe(self.owner_pid, fd);
        self.purge_fd_knotes_in_table(fd);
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
        crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.clear_fd_nosigpipe(self.owner_pid, fd);
        self.purge_fd_knotes_in_table(fd);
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
}

#[path = "fd_poll_dup_tty.rs"]
mod fd_poll_dup_tty;

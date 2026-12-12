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
}

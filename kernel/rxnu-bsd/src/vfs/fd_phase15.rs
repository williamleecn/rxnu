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
}

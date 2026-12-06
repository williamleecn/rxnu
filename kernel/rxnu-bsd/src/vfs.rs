//! Modular capability-safe VFS (`RamFs` + mounted `rxnu-apfs` + `KqueueInstance` + `PipeBuffer` + `PtyPair`)
//! and per-process `FdTable`.

use crate::errno::{BsdResult, Errno};
use crate::ipc_tty::{PipeBuffer, PtyPair, TIOCGWINSZ};
use crate::kqueue::KqueueInstance;
use crate::shared_region::SharedRegionState;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use drv_hid_input::HidEventQueue;
use rxnu_apfs::ApfsVolume;
use rxnu_net::NetStack;
use rxnu_hal::kprint;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::TaskVmSpace;

pub const O_RDONLY: i32 = 0x0000;
pub const O_WRONLY: i32 = 0x0001;
pub const O_RDWR: i32 = 0x0002;
pub const O_CREAT: i32 = 0x0200;
pub const O_TRUNC: i32 = 0x0400;

pub const SEEK_SET: i32 = 0;
pub const SEEK_CUR: i32 = 1;
pub const SEEK_END: i32 = 2;

#[derive(Clone)]
pub enum VfsEntry {
    RegularFile(Arc<Vec<u8>>),
    CharConsole,
    CharNull,
    Kqueue(Arc<KqueueInstance>),
    PipeRead(Arc<PipeBuffer>),
    PipeWrite(Arc<PipeBuffer>),
    PtyMaster(Arc<PtyPair>),
    PtySlave(Arc<PtyPair>),
    Socket(u32),
    HidDevice(Arc<HidEventQueue>),
}

pub fn normalize_vfs_path(path: &str) -> BsdResult<String> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(Errno::Einval);
    }
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let _ = parts.pop();
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        return Ok(String::from("/"));
    }
    let mut out = String::new();
    for seg in parts {
        out.push('/');
        out.push_str(seg);
    }
    Ok(out)
}

pub struct RamFs {
    files: IrqSpinLock<BTreeMap<String, VfsEntry>>,
    console_capture: IrqSpinLock<Vec<u8>>,
    echo_to_serial: bool,
    pub shared_region_state: IrqSpinLock<SharedRegionState>,
    pub shared_region_vm: IrqSpinLock<TaskVmSpace>,
    pub default_pty: Arc<PtyPair>,
    pub default_hid: Arc<HidEventQueue>,
    pub net_stack: Arc<NetStack>,
    next_proc_slot: AtomicU64,
    next_spawn_pid: AtomicU32,
    exited_children: IrqSpinLock<BTreeMap<u32, i32>>,
}

impl RamFs {
    pub fn new(echo_to_serial: bool) -> Arc<Self> {
        let pty = PtyPair::new();
        let hid = HidEventQueue::new();
        let net_stack = Arc::new(NetStack::new([0x52, 0x54, 0x00, 0x12, 0x34, 0x56], [10, 0, 2, 15]));
        let mut init = BTreeMap::new();
        init.insert(String::from("/dev/console"), VfsEntry::CharConsole);
        init.insert(String::from("/dev/null"), VfsEntry::CharNull);
        init.insert(String::from("/dev/ptmx"), VfsEntry::PtyMaster(Arc::clone(&pty)));
        init.insert(String::from("/dev/ttys000"), VfsEntry::PtySlave(Arc::clone(&pty)));
        init.insert(String::from("/dev/hid0"), VfsEntry::HidDevice(Arc::clone(&hid)));
        Arc::new(Self {
            files: IrqSpinLock::new(init),
            console_capture: IrqSpinLock::new(Vec::new()),
            echo_to_serial,
            shared_region_state: IrqSpinLock::new(SharedRegionState::default()),
            shared_region_vm: IrqSpinLock::new(TaskVmSpace::with_slot(false, 60)),
            default_pty: pty,
            default_hid: hid,
            net_stack,
            next_proc_slot: AtomicU64::new(0),
            next_spawn_pid: AtomicU32::new(2),
            exited_children: IrqSpinLock::new(BTreeMap::new()),
        })
    }

    pub fn alloc_proc_slot(&self) -> u64 {
        self.next_proc_slot.fetch_add(1, Ordering::Relaxed)
    }

    pub fn alloc_child_pid(&self) -> u32 {
        self.next_spawn_pid.fetch_add(1, Ordering::Relaxed)
    }

    pub fn record_child_exit(&self, pid: u32, exit_code: i32) {
        self.exited_children.lock().insert(pid, exit_code);
    }

    pub fn reap_child_exit(&self, pid: i32) -> Option<(u32, i32)> {
        let mut g = self.exited_children.lock();
        if pid > 0 {
            let p = pid as u32;
            g.remove(&p).map(|st| (p, st))
        } else {
            let first = g.keys().next().copied()?;
            g.remove(&first).map(|st| (first, st))
        }
    }

    pub fn mount_apfs_volume(
        &self,
        vol: &ApfsVolume,
        mount_as_root_overlay: bool,
    ) -> BsdResult<usize> {
        let exported = vol.export_all_files().map_err(|_| Errno::Eio)?;
        let clean_vol = vol.volume_name().replace(' ', "");
        let count = exported.len();
        for (rel_path, bytes) in exported {
            let vol_path = format!("/Volumes/{}{}", clean_vol, rel_path);
            self.insert_file(&vol_path, bytes.clone())?;
            if mount_as_root_overlay {
                self.insert_file(&rel_path, bytes)?;
            }
        }
        Ok(count)
    }

    pub fn insert_file(&self, path: &str, contents: Vec<u8>) -> BsdResult<()> {
        let norm = normalize_vfs_path(path)?;
        self.files
            .lock()
            .insert(norm, VfsEntry::RegularFile(Arc::new(contents)));
        Ok(())
    }

    pub fn lookup(&self, path: &str) -> BsdResult<VfsEntry> {
        let norm = normalize_vfs_path(path)?;
        self.files.lock().get(&norm).cloned().ok_or(Errno::Enoent)
    }

    pub fn read_file_bytes(&self, path: &str) -> BsdResult<Arc<Vec<u8>>> {
        match self.lookup(path)? {
            VfsEntry::RegularFile(bytes) => Ok(bytes),
            _ => Err(Errno::Einval),
        }
    }

    pub fn write_console(&self, data: &[u8]) {
        self.console_capture.lock().extend_from_slice(data);
        if self.echo_to_serial {
            if let Ok(s) = core::str::from_utf8(data) {
                kprint!("{}", s);
            }
        }
    }

    pub fn captured_console_output(&self) -> Vec<u8> {
        self.console_capture.lock().clone()
    }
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

    fn alloc_free_fd(&mut self) -> BsdResult<i32> {
        if self.table.len() >= 256 {
            return Err(Errno::Emfile);
        }
        while self.table.contains_key(&self.next_fd) {
            self.next_fd += 1;
        }
        let fd = self.next_fd;
        self.next_fd += 1;
        Ok(fd)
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

    pub fn poll_fd_readiness(&self, fd: i32) -> (usize, bool) {
        let Some(desc) = self.table.get(&fd) else {
            return (0, false);
        };
        match &desc.entry {
            VfsEntry::Socket(sid) => self.vfs.net_stack.poll_readiness(*sid),
            VfsEntry::PipeRead(p) => (p.readable_bytes(), false),
            VfsEntry::PipeWrite(_) => (0, true),
            VfsEntry::HidDevice(h) => (h.readable_bytes(), false),
            VfsEntry::RegularFile(b) => (b.len().saturating_sub(desc.offset), false),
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

    pub fn dup2(&mut self, old_fd: i32, new_fd: i32) -> BsdResult<i32> {
        if new_fd < 0 || new_fd >= 256 {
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
        let entry = match self.vfs.lookup(path) {
            Ok(e) => e,
            Err(Errno::Enoent) if (flags & O_CREAT) != 0 => {
                self.vfs.insert_file(path, Vec::new())?;
                self.vfs.lookup(path)?
            }
            Err(e) => return Err(e),
        };
        let fd = self.alloc_free_fd()?;
        self.table.insert(
            fd,
            OpenFileDesc {
                entry,
                flags,
                offset: 0,
            },
        );
        Ok(fd)
    }

    pub fn clone_fd_entry(&self, fd: i32) -> BsdResult<OpenFileDesc> {
        self.table.get(&fd).cloned().ok_or(Errno::Ebadf)
    }

    pub fn install_inherited_fd(&mut self, dst_fd: i32, desc: OpenFileDesc) -> BsdResult<()> {
        if dst_fd < 0 || dst_fd >= 256 {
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
            VfsEntry::RegularFile(buf) => {
                if desc.offset >= buf.len() {
                    return Ok(0);
                }
                let avail = (buf.len() - desc.offset).min(dst.len());
                dst[..avail].copy_from_slice(&buf[desc.offset..desc.offset + avail]);
                desc.offset += avail;
                Ok(avail)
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
            VfsEntry::CharConsole | VfsEntry::CharNull => Ok(0),
            VfsEntry::Kqueue(_) | VfsEntry::PipeWrite(_) => Err(Errno::Einval),
        }
    }

    pub fn write(&mut self, fd: i32, src: &[u8]) -> BsdResult<usize> {
        let desc = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        if (desc.flags & 0x3) == O_RDONLY {
            return Err(Errno::Ebadf);
        }
        match &desc.entry {
            VfsEntry::CharConsole => {
                self.vfs.write_console(src);
                Ok(src.len())
            }
            VfsEntry::CharNull => Ok(src.len()),
            VfsEntry::PipeWrite(pipe) => pipe.write(src),
            VfsEntry::PtyMaster(pty) => pty.write_master(src),
            VfsEntry::PtySlave(pty) => pty.write_slave(src),
            VfsEntry::Socket(sid) => self
                .vfs
                .net_stack
                .sendto(*sid, src, None)
                .map_err(Errno::from_net_error),
            VfsEntry::RegularFile(_) | VfsEntry::Kqueue(_) | VfsEntry::PipeRead(_) | VfsEntry::HidDevice(_) => {
                Err(Errno::Eacces)
            }
        }
    }

    pub fn lseek(&mut self, fd: i32, offset: i64, whence: i32) -> BsdResult<u64> {
        let desc = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        let VfsEntry::RegularFile(ref buf) = desc.entry else {
            return Err(Errno::Espipe);
        };
        let base: i64 = match whence {
            SEEK_SET => 0,
            SEEK_CUR => desc.offset as i64,
            SEEK_END => buf.len() as i64,
            _ => return Err(Errno::Einval),
        };
        let new_pos = base.checked_add(offset).ok_or(Errno::Einval)?;
        if new_pos < 0 {
            return Err(Errno::Einval);
        }
        desc.offset = new_pos as usize;
        Ok(new_pos as u64)
    }

    pub fn get_regular_file_bytes(&self, fd: i32) -> BsdResult<Arc<Vec<u8>>> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &desc.entry {
            VfsEntry::RegularFile(b) => Ok(Arc::clone(b)),
            _ => Err(Errno::Einval),
        }
    }
}

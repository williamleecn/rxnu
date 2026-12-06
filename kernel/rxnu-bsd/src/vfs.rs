//! Modular capability-safe VFS (`RamFs` + mounted `rxnu-apfs` `ApfsVolume` + `KqueueInstance`)
//! and per-process `FdTable`.

use crate::errno::{BsdResult, Errno};
use crate::kqueue::KqueueInstance;
use crate::shared_region::SharedRegionState;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use rxnu_apfs::ApfsVolume;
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

/// Root VFS namespace (`RamFs` + mounted `ApfsVolume` + system-wide `dyld` Shared Region + child exit table).
pub struct RamFs {
    files: IrqSpinLock<BTreeMap<String, VfsEntry>>,
    console_capture: IrqSpinLock<Vec<u8>>,
    echo_to_serial: bool,
    pub shared_region_state: IrqSpinLock<SharedRegionState>,
    pub shared_region_vm: IrqSpinLock<TaskVmSpace>,
    next_proc_slot: AtomicU64,
    next_spawn_pid: AtomicU32,
    exited_children: IrqSpinLock<BTreeMap<u32, i32>>,
}

impl RamFs {
    pub fn new(echo_to_serial: bool) -> Arc<Self> {
        let mut init = BTreeMap::new();
        init.insert(String::from("/dev/console"), VfsEntry::CharConsole);
        init.insert(String::from("/dev/null"), VfsEntry::CharNull);
        Arc::new(Self {
            files: IrqSpinLock::new(init),
            console_capture: IrqSpinLock::new(Vec::new()),
            echo_to_serial,
            shared_region_state: IrqSpinLock::new(SharedRegionState::default()),
            shared_region_vm: IrqSpinLock::new(TaskVmSpace::with_slot(false, 60)),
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

    /// Mounts a verified read-only `ApfsVolume` into VFS both under `/Volumes/<vol_tag>` and root overlay (`/`)!
    pub fn mount_apfs_volume(&self, vol: &ApfsVolume, mount_as_root_overlay: bool) -> BsdResult<usize> {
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

    pub fn alloc_kqueue(&mut self) -> BsdResult<i32> {
        if self.table.len() >= 256 {
            return Err(Errno::Emfile);
        }
        let fd = self.next_fd;
        self.next_fd += 1;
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
        if self.table.len() >= 256 {
            return Err(Errno::Emfile);
        }
        let entry = match self.vfs.lookup(path) {
            Ok(e) => e,
            Err(Errno::Enoent) if (flags & O_CREAT) != 0 => {
                self.vfs.insert_file(path, Vec::new())?;
                self.vfs.lookup(path)?
            }
            Err(e) => return Err(e),
        };

        let fd = self.next_fd;
        self.next_fd += 1;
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

    pub fn close(&mut self, fd: i32) -> BsdResult<()> {
        self.table.remove(&fd).map(|_| ()).ok_or(Errno::Ebadf)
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
            VfsEntry::CharConsole | VfsEntry::CharNull => Ok(0),
            VfsEntry::Kqueue(_) => Err(Errno::Einval),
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
            VfsEntry::RegularFile(_) | VfsEntry::Kqueue(_) => Err(Errno::Eacces),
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

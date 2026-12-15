//! Two-Level Darwin File Descriptor Architecture (`fileproc -> fileglob` / `FdEntry -> Arc<OpenFile>`):
//! - `OpenFile` (`fileglob`) owns the underlying `VfsEntry`, shared `AtomicUsize` file offset,
//!   shared `AtomicI32` open status flags (`O_NONBLOCK`, `O_APPEND`, access mode), advisory `flock`
//!   ownership (`NOTE_FUNLOCK`), and exact RAII endpoint reference counting (`PipeRead` reader count,
//!   `PipeWrite` writer count, `PtyMaster` last-close `SIGHUP`+`SIGCONT`, and last-holder `Socket` close)!
//! - `FdEntry` (`fileproc`) owns an `Arc<OpenFile>` plus per-descriptor `fd_flags` (`FD_CLOEXEC`)
//!   and optional Darwin guarded-FD attributes (`GUARD_CLOSE`, `guardid`) for `/sbin/launchd`!

use super::*;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

/// Kernel-wide shared open file object (`struct fileglob` in XNU `bsd/sys/file_internal.h`).
pub struct OpenFile {
    pub entry: VfsEntry,
    status_flags: AtomicI32,
    offset: AtomicUsize,
    flocked: AtomicBool,
    vfs: Weak<RamFs>,
}

impl OpenFile {
    pub fn new(entry: VfsEntry, flags: i32, init_offset: usize, vfs: &Arc<RamFs>) -> Arc<Self> {
        match &entry {
            VfsEntry::PipeRead(p) => p.add_reader(),
            VfsEntry::PipeWrite(p) => p.add_writer(),
            VfsEntry::PtyMaster(p) => p.add_master(),
            VfsEntry::PtySlave(p) => p.add_slave(),
            _ => {}
        }
        Arc::new(Self {
            entry,
            status_flags: AtomicI32::new(flags & !O_CLOEXEC),
            offset: AtomicUsize::new(init_offset),
            flocked: AtomicBool::new(false),
            vfs: Arc::downgrade(vfs),
        })
    }

    #[inline]
    pub fn set_flocked(&self, locked: bool) -> bool {
        self.flocked.swap(locked, Ordering::AcqRel)
    }

    #[inline]
    pub fn flags(&self) -> i32 {
        self.status_flags.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_status_flags(&self, new_flags: i32) {
        let cur = self.status_flags.load(Ordering::Acquire);
        let merged = (cur & 0x3) | ((new_flags & !O_CLOEXEC) & !0x3);
        self.status_flags.store(merged, Ordering::Release);
    }

    #[inline]
    pub fn offset(&self) -> usize {
        self.offset.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_offset(&self, pos: usize) {
        self.offset.store(pos, Ordering::Release);
    }

    #[inline]
    pub fn advance_offset(&self, delta: usize) {
        self.offset.fetch_add(delta, Ordering::AcqRel);
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        if self.flocked.swap(false, Ordering::AcqRel) {
            if let Some(vfs) = self.vfs.upgrade() {
                match &self.entry {
                    VfsEntry::RegularFile { path, .. }
                    | VfsEntry::StreamingApfsFile { path, .. }
                    | VfsEntry::Symlink { path, .. }
                    | VfsEntry::Directory(path) => {
                        vfs.emit_vfs_mutation_event(
                            path,
                            super::fsevents_consts::NOTE_FUNLOCK,
                            0,
                            None,
                        );
                    }
                    _ => {}
                }
            }
        }
        match &self.entry {
            VfsEntry::PipeRead(p) => p.remove_reader(),
            VfsEntry::PipeWrite(p) => p.remove_writer(),
            VfsEntry::PtyMaster(p) => {
                if let Some(fg_pgid) = p.remove_master_hup_pgid() {
                    if let Some(vfs) = self.vfs.upgrade() {
                        let _ = vfs.signal_process_group(fg_pgid, crate::signal::SIGHUP);
                        let _ = vfs.signal_process_group(fg_pgid, crate::signal::SIGCONT);
                    }
                }
            }
            VfsEntry::PtySlave(p) => p.remove_slave(),
            VfsEntry::Socket(sid) => {
                if let Some(vfs) = self.vfs.upgrade() {
                    let _ = vfs.net_stack.shutdown_or_close(*sid, true);
                }
            }
            VfsEntry::NecpHandle(hid) => {
                if let Some(vfs) = self.vfs.upgrade() {
                    vfs.necp.close_handle(*hid);
                }
            }
            VfsEntry::SkywalkCtl(hid) => {
                if let Some(vfs) = self.vfs.upgrade() {
                    vfs.skywalk.close_nexus_ctl_handle(*hid);
                }
            }
            VfsEntry::SkywalkChannel(hid) => {
                if let Some(vfs) = self.vfs.upgrade() {
                    vfs.skywalk.close_channel_handle(*hid);
                }
            }
            VfsEntry::Vsock(vid) => {
                if let Some(vfs) = self.vfs.upgrade() {
                    let _ = vfs.vsock.close_socket(*vid);
                }
            }
            _ => {}
        }
    }
}

/// Per-descriptor slot (`struct fileproc` in XNU): holds `Arc<OpenFile>` + per-FD `FD_CLOEXEC` & guard state.
#[derive(Clone)]
pub struct FdEntry {
    pub file: Arc<OpenFile>,
    pub fd_flags: u32,
    pub guard_id: u64,
    pub guard_flags: u32,
}

impl FdEntry {
    #[inline]
    pub fn new(file: Arc<OpenFile>, cloexec: bool) -> Self {
        Self {
            file,
            fd_flags: if cloexec { FD_CLOEXEC } else { 0 },
            guard_id: 0,
            guard_flags: 0,
        }
    }

    #[inline]
    pub fn new_guarded(file: Arc<OpenFile>, cloexec: bool, guard_id: u64, guard_flags: u32) -> Self {
        Self {
            file,
            fd_flags: if cloexec { FD_CLOEXEC } else { 0 },
            guard_id,
            guard_flags,
        }
    }

    #[inline]
    pub const fn is_cloexec(&self) -> bool {
        (self.fd_flags & FD_CLOEXEC) != 0
    }

    #[inline]
    pub const fn is_close_guarded(&self) -> bool {
        (self.guard_flags & GUARD_CLOSE) != 0 && self.guard_id != 0
    }

    #[inline]
    pub const fn is_dup_guarded(&self) -> bool {
        (self.guard_flags & GUARD_DUP) != 0 && self.guard_id != 0
    }
}

/// Type alias preserved for source compatibility with `posix_spawn` inherited FD helpers.
pub type OpenFileDesc = FdEntry;

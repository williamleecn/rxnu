//! Modular capability-safe VFS (`RamFs` + `UnifiedBufferCache` + mounted `rxnu-apfs` + `KqueueInstance` + `PipeBuffer` + `PtyPair`)
//! and per-process `FdTable`.

use crate::errno::{BsdResult, Errno};
use crate::ipc_tty::{PipeBuffer, PtyPair, TIOCGWINSZ};
use crate::signal::SignalTable;
use alloc::sync::Weak;
use crate::kqueue::KqueueInstance;
use crate::shared_region::SharedRegionState;
use crate::ubc::UnifiedBufferCache;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use drv_hid_input::HidEventQueue;
use rxnu_apfs::ApfsVolume;
use rxnu_hal::kprint;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::TaskVmSpace;
use rxnu_net::NetStack;

pub const O_RDONLY: i32 = 0x0000;
pub const O_WRONLY: i32 = 0x0001;
pub const O_RDWR: i32 = 0x0002;
pub const O_NONBLOCK: i32 = 0x0004;
pub const O_APPEND: i32 = 0x0008;
pub const O_CREAT: i32 = 0x0200;
pub const O_TRUNC: i32 = 0x0400;

pub const SEEK_SET: i32 = 0;
pub const SEEK_CUR: i32 = 1;
pub const SEEK_END: i32 = 2;

#[derive(Clone)]
pub enum VfsEntry {
    RegularFile(String, Arc<IrqSpinLock<Vec<u8>>>),
    Directory(String),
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

pub fn resolve_cwd_path(cwd: &str, path: &str) -> BsdResult<String> {
    if path.is_empty() {
        return Err(Errno::Enoent);
    }
    if path.starts_with('/') {
        normalize_vfs_path(path)
    } else if cwd == "/" {
        normalize_vfs_path(&format!("/{}", path))
    } else {
        normalize_vfs_path(&format!("{}/{}", cwd, path))
    }
}

pub struct RamFs {
    files: IrqSpinLock<BTreeMap<String, VfsEntry>>,
    console_capture: IrqSpinLock<Vec<u8>>,
    echo_to_serial: bool,
    interactive_serial_in: AtomicBool,
    pub ubc: UnifiedBufferCache,
    pub shared_region_state: IrqSpinLock<SharedRegionState>,
    pub shared_region_vm: IrqSpinLock<TaskVmSpace>,
    pub default_pty: Arc<PtyPair>,
    pub default_hid: Arc<HidEventQueue>,
    pub net_stack: Arc<NetStack>,
    next_proc_slot: AtomicU64,
    next_spawn_pid: AtomicU32,
    exited_children: IrqSpinLock<BTreeMap<u32, i32>>,
    proc_signals: IrqSpinLock<
        BTreeMap<
            u32,
            (
                Arc<AtomicU32>,
                u32,
                Arc<IrqSpinLock<String>>,
                Weak<IrqSpinLock<SignalTable>>,
            ),
        >,
    >,
}

impl RamFs {
    pub fn new(echo_to_serial: bool) -> Arc<Self> {
        let pty = PtyPair::new();
        let hid = HidEventQueue::new();
        let net_stack = Arc::new(NetStack::new([0x52, 0x54, 0x00, 0x12, 0x34, 0x56], [10, 0, 2, 15]));
        let mut init = BTreeMap::new();
        init.insert(String::from("/"), VfsEntry::Directory(String::from("/")));
        init.insert(String::from("/dev"), VfsEntry::Directory(String::from("/dev")));
        init.insert(String::from("/tmp"), VfsEntry::Directory(String::from("/tmp")));
        init.insert(String::from("/dev/console"), VfsEntry::CharConsole);
        init.insert(String::from("/dev/null"), VfsEntry::CharNull);
        init.insert(String::from("/dev/ptmx"), VfsEntry::PtyMaster(Arc::clone(&pty)));
        init.insert(String::from("/dev/ttys000"), VfsEntry::PtySlave(Arc::clone(&pty)));
        init.insert(String::from("/dev/hid0"), VfsEntry::HidDevice(Arc::clone(&hid)));
        Arc::new(Self {
            files: IrqSpinLock::new(init),
            console_capture: IrqSpinLock::new(Vec::new()),
            echo_to_serial,
            interactive_serial_in: AtomicBool::new(false),
            ubc: UnifiedBufferCache::new(),
            shared_region_state: IrqSpinLock::new(SharedRegionState::default()),
            shared_region_vm: IrqSpinLock::new(TaskVmSpace::with_slot(false, 60)),
            default_pty: pty,
            default_hid: hid,
            net_stack,
            next_proc_slot: AtomicU64::new(0),
            next_spawn_pid: AtomicU32::new(2),
            exited_children: IrqSpinLock::new(BTreeMap::new()),
            proc_signals: IrqSpinLock::new(BTreeMap::new()),
        })
    }

    pub fn alloc_proc_slot(&self) -> u64 {
        self.next_proc_slot.fetch_add(1, Ordering::Relaxed)
    }

    pub fn alloc_child_pid(&self) -> u32 {
        self.next_spawn_pid.fetch_add(1, Ordering::Relaxed)
    }

    pub fn register_process_signals(
        &self,
        pid: u32,
        uid: u32,
        pgid: Arc<AtomicU32>,
        comm: Arc<IrqSpinLock<String>>,
        sigs: &Arc<IrqSpinLock<SignalTable>>,
    ) {
        let mut g = self.proc_signals.lock();
        g.retain(|_, (_, _, _, w)| w.strong_count() > 0);
        g.insert(pid, (pgid, uid, comm, Arc::downgrade(sigs)));
    }

    pub fn format_proc_table(&self) -> Vec<u8> {
        let mut g = self.proc_signals.lock();
        g.retain(|_, (_, _, _, w)| w.strong_count() > 0);
        let mut out = String::from("PID\tPGID\tUID\tCMD\n");
        for (&pid, (pg, uid, comm, _)) in g.iter() {
            let pgid = pg.load(Ordering::Acquire);
            let name = comm.lock().clone();
            out.push_str(&format!("{}\t{}\t{}\t{}\n", pid, pgid, uid, name));
        }
        out.into_bytes()
    }

    pub fn format_df_table(&self) -> Vec<u8> {
        let g = self.files.lock();
        let mut file_count = 0usize;
        let mut total_bytes = 0usize;
        for entry in g.values() {
            if let VfsEntry::RegularFile(_, b) = entry {
                file_count += 1;
                total_bytes += b.lock().len();
            }
        }
        format!(
            "Filesystem\tFiles\tBytes\tMounted on\nRamFs+APFS\t{}\t{}\t/\n",
            file_count, total_bytes
        )
        .into_bytes()
    }

    pub fn signal_pid(&self, target_pid: u32, signo: u32) -> BsdResult<()> {
        let g = self.proc_signals.lock();
        let Some((_, _, _, w)) = g.get(&target_pid) else {
            return Err(Errno::Esrch);
        };
        let Some(sigs) = w.upgrade() else {
            return Err(Errno::Esrch);
        };
        let res = sigs.lock().post_signal(signo);
        res
    }

    pub fn set_pid_pgid(&self, target_pid: u32, new_pgid: u32) -> BsdResult<()> {
        let g = self.proc_signals.lock();
        let Some((pg, _, _, w)) = g.get(&target_pid) else {
            return Err(Errno::Esrch);
        };
        if w.strong_count() == 0 {
            return Err(Errno::Esrch);
        }
        pg.store(new_pgid, Ordering::Release);
        Ok(())
    }

    pub fn signal_process_group(&self, target_pgid: u32, signo: u32) -> BsdResult<usize> {
        let g = self.proc_signals.lock();
        let mut delivered = 0usize;
        for (pg, _, _, w) in g.values() {
            if pg.load(Ordering::Acquire) == target_pgid {
                if let Some(sigs) = w.upgrade() {
                    sigs.lock().post_signal(signo)?;
                    delivered += 1;
                }
            }
        }
        if delivered == 0 {
            Err(Errno::Esrch)
        } else {
            Ok(delivered)
        }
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

    fn ensure_parent_dirs(map: &mut BTreeMap<String, VfsEntry>, norm: &str) {
        let mut acc = String::new();
        let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() <= 1 {
            return;
        }
        for seg in &parts[..parts.len() - 1] {
            acc.push('/');
            acc.push_str(seg);
            map.entry(acc.clone())
                .or_insert_with(|| VfsEntry::Directory(acc.clone()));
        }
    }

    pub fn insert_file(&self, path: &str, contents: Vec<u8>) -> BsdResult<()> {
        let norm = normalize_vfs_path(path)?;
        self.ubc.invalidate_file(&norm);
        let mut g = self.files.lock();
        Self::ensure_parent_dirs(&mut g, &norm);
        g.insert(
            norm.clone(),
            VfsEntry::RegularFile(norm, Arc::new(IrqSpinLock::new(contents))),
        );
        Ok(())
    }

    pub fn mkdir(&self, path: &str) -> BsdResult<()> {
        let norm = normalize_vfs_path(path)?;
        let mut g = self.files.lock();
        if g.contains_key(&norm) {
            return Err(Errno::Einval);
        }
        Self::ensure_parent_dirs(&mut g, &norm);
        g.insert(norm.clone(), VfsEntry::Directory(norm));
        Ok(())
    }

    pub fn unlink(&self, path: &str) -> BsdResult<()> {
        let norm = normalize_vfs_path(path)?;
        let mut g = self.files.lock();
        match g.get(&norm) {
            Some(VfsEntry::RegularFile(_, _)) => {
                g.remove(&norm);
                drop(g);
                self.ubc.invalidate_file(&norm);
                Ok(())
            }
            Some(VfsEntry::Directory(_)) => Err(Errno::Eperm),
            Some(_) => Err(Errno::Eperm),
            None => Err(Errno::Enoent),
        }
    }

    pub fn rmdir(&self, path: &str) -> BsdResult<()> {
        let norm = normalize_vfs_path(path)?;
        if norm == "/" {
            return Err(Errno::Eperm);
        }
        let prefix = format!("{}/", norm);
        let mut g = self.files.lock();
        if !matches!(g.get(&norm), Some(VfsEntry::Directory(_))) {
            return Err(Errno::Enoent);
        }
        if g.keys().any(|k| k.starts_with(&prefix)) {
            return Err(Errno::Einval);
        }
        g.remove(&norm);
        Ok(())
    }

    pub fn rename(&self, old_path: &str, new_path: &str) -> BsdResult<()> {
        let old_norm = normalize_vfs_path(old_path)?;
        let new_norm = normalize_vfs_path(new_path)?;
        if old_norm == new_norm {
            return Ok(());
        }
        let mut g = self.files.lock();
        let removed = g.remove(&old_norm).ok_or(Errno::Enoent)?;
        Self::ensure_parent_dirs(&mut g, &new_norm);
        let updated = match removed {
            VfsEntry::RegularFile(_, buf) => VfsEntry::RegularFile(new_norm.clone(), buf),
            VfsEntry::Directory(_) => VfsEntry::Directory(new_norm.clone()),
            other => other,
        };
        g.insert(new_norm.clone(), updated);
        drop(g);
        self.ubc.invalidate_file(&old_norm);
        self.ubc.invalidate_file(&new_norm);
        Ok(())
    }

    /// Lists immediate children `(name, is_dir, size_bytes)` under `dir_path`.
    pub fn list_dir_entries(&self, dir_path: &str) -> BsdResult<Vec<(String, bool, u64)>> {
        let norm = normalize_vfs_path(dir_path)?;
        let g = self.files.lock();
        if !matches!(g.get(&norm), Some(VfsEntry::Directory(_))) {
            return Err(Errno::Enoent);
        }
        let prefix = if norm == "/" {
            String::from("/")
        } else {
            format!("{}/", norm)
        };
        let mut seen: BTreeMap<String, (bool, u64)> = BTreeMap::new();
        for (k, entry) in g.iter() {
            if k == &norm || !k.starts_with(&prefix) {
                continue;
            }
            let rest = &k[prefix.len()..];
            if rest.is_empty() {
                continue;
            }
            if let Some(slash_idx) = rest.find('/') {
                let child_dir = String::from(&rest[..slash_idx]);
                seen.entry(child_dir).or_insert((true, 0));
            } else {
                let (is_dir, sz) = match entry {
                    VfsEntry::Directory(_) => (true, 0),
                    VfsEntry::RegularFile(_, b) => (false, b.lock().len() as u64),
                    _ => (false, 0),
                };
                seen.insert(String::from(rest), (is_dir, sz));
            }
        }
        Ok(seen
            .into_iter()
            .map(|(n, (d, sz))| (n, d, sz))
            .collect())
    }


    pub fn stat_path(&self, path: &str) -> BsdResult<(bool, bool, u64, u64)> {
        let norm = normalize_vfs_path(path)?;
        let mut ino_hash: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in norm.as_bytes() {
            ino_hash ^= b as u64;
            ino_hash = ino_hash.wrapping_mul(0x0100_0000_01b3);
        }
        match self.lookup(&norm)? {
            VfsEntry::Directory(_) => Ok((true, false, ino_hash, 0)),
            VfsEntry::RegularFile(_, b) => Ok((false, false, ino_hash, b.lock().len() as u64)),
            _ => Ok((false, true, ino_hash, 0)),
        }
    }

    pub fn lookup(&self, path: &str) -> BsdResult<VfsEntry> {
        let norm = normalize_vfs_path(path)?;
        self.files.lock().get(&norm).cloned().ok_or(Errno::Enoent)
    }

    pub fn read_file_bytes(&self, path: &str) -> BsdResult<Arc<Vec<u8>>> {
        match self.lookup(path)? {
            VfsEntry::RegularFile(_, bytes) => Ok(Arc::new(bytes.lock().clone())),
            _ => Err(Errno::Einval),
        }
    }

    pub fn set_interactive_serial_input(&self, enabled: bool) {
        self.interactive_serial_in.store(enabled, Ordering::Release);
    }

    pub fn is_interactive_serial_input(&self) -> bool {
        self.interactive_serial_in.load(Ordering::Acquire)
    }

    pub fn write_console(&self, data: &[u8]) {
        if self.is_interactive_serial_input() {
            rxnu_hal::console::write_serial_bytes(data);
            return;
        }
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
            VfsEntry::PipeRead(p) => (p.readable_bytes(), false),
            VfsEntry::PipeWrite(_) => (0, true),
            VfsEntry::HidDevice(h) => (h.readable_bytes(), false),
            VfsEntry::RegularFile(_, b) => (b.lock().len().saturating_sub(desc.offset), true),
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
        let entry = match self.vfs.lookup(path) {
            Ok(e) => e,
            Err(Errno::Enoent) if (flags & O_CREAT) != 0 => {
                self.vfs.insert_file(path, Vec::new())?;
                self.vfs.lookup(path)?
            }
            Err(e) => return Err(e),
        };

        let mut init_offset = 0usize;
        if let VfsEntry::RegularFile(ref norm, ref buf) = entry {
            if (flags & O_TRUNC) != 0 && (flags & 0x3) != O_RDONLY {
                buf.lock().clear();
                self.vfs.ubc.invalidate_file(norm);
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
            VfsEntry::RegularFile(norm, buf) => {
                let g = buf.lock();
                let avail = self.vfs.ubc.cached_read(norm, &g, desc.offset, dst);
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
            VfsEntry::Directory(_) | VfsEntry::Kqueue(_) | VfsEntry::PipeWrite(_) => {
                Err(Errno::Einval)
            }
        }
    }

    pub fn write(&mut self, fd: i32, src: &[u8]) -> BsdResult<usize> {
        let desc = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        if (desc.flags & 0x3) == O_RDONLY {
            return Err(Errno::Ebadf);
        }
        match &desc.entry {
            VfsEntry::RegularFile(norm, buf) => {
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
                drop(g);
                self.vfs.ubc.invalidate_file(norm);
                Ok(src.len())
            }
            VfsEntry::CharConsole => {
                self.vfs.write_console(src);
                Ok(src.len())
            }
            VfsEntry::CharNull => Ok(src.len()),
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
            VfsEntry::Directory(_)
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
            VfsEntry::RegularFile(norm, buf) => {
                buf.lock().resize(new_len, 0);
                self.vfs.ubc.invalidate_file(norm);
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
            VfsEntry::RegularFile(norm, buf) => {
                let g = buf.lock();
                Ok(self.vfs.ubc.cached_read(norm, &g, offset, dst))
            }
            _ => Err(Errno::Espipe),
        }
    }

    pub fn pwrite(&self, fd: i32, src: &[u8], offset: usize) -> BsdResult<usize> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (desc.flags & 0x3) == O_RDONLY {
            return Err(Errno::Ebadf);
        }
        match &desc.entry {
            VfsEntry::RegularFile(norm, buf) => {
                let mut g = buf.lock();
                let end = offset.saturating_add(src.len());
                if end > g.len() {
                    g.resize(end, 0);
                }
                g[offset..end].copy_from_slice(src);
                drop(g);
                self.vfs.ubc.invalidate_file(norm);
                Ok(src.len())
            }
            _ => Err(Errno::Espipe),
        }
    }

    pub fn lseek(&mut self, fd: i32, offset: i64, whence: i32) -> BsdResult<u64> {
        let desc = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        let VfsEntry::RegularFile(_, ref buf) = desc.entry else {
            return Err(Errno::Espipe);
        };
        let len = buf.lock().len() as i64;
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

    pub fn get_regular_file_bytes(&self, fd: i32) -> BsdResult<Arc<Vec<u8>>> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &desc.entry {
            VfsEntry::RegularFile(_, b) => Ok(Arc::new(b.lock().clone())),
            _ => Err(Errno::Einval),
        }
    }


    pub fn get_fd_path(&self, fd: i32) -> BsdResult<String> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &desc.entry {
            VfsEntry::RegularFile(p, _) | VfsEntry::Directory(p) => Ok(p.clone()),
            VfsEntry::CharConsole => Ok(String::from("/dev/console")),
            VfsEntry::CharNull => Ok(String::from("/dev/null")),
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
        let entries = self.vfs.list_dir_entries(&dir_path)?;
        let base_off = cur_idx as u64;
        if cur_idx >= entries.len() {
            return Ok((Vec::new(), base_off));
        }

        let mut out = Vec::new();
        let mut idx = cur_idx;
        while idx < entries.len() {
            let (ref name, is_dir, _) = entries[idx];
            let namlen = name.len().min(255);
            let reclen = (21 + namlen + 1 + 7) & !7usize;
            if out.len() + reclen > max_bytes {
                break;
            }
            let mut ino: u64 = 0xcbf2_9ce4_8422_2325;
            for &b in name.as_bytes() {
                ino ^= b as u64;
                ino = ino.wrapping_mul(0x0100_0000_01b3);
            }
            let seekoff = (idx + 1) as u64;
            let dtype: u8 = if is_dir { 4 } else { 8 };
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

    pub fn stat_fd(&self, fd: i32) -> BsdResult<(bool, u64)> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &desc.entry {
            VfsEntry::Directory(_) => Ok((true, 0)),
            VfsEntry::RegularFile(_, b) => Ok((false, b.lock().len() as u64)),
            _ => Ok((false, 0)),
        }
    }
}

pub type HwIfconfigFn = fn() -> String;
pub type HwPingFn = fn([u8; 4], u16) -> Option<u64>;

static GLOBAL_HW_IFCONFIG_HOOK: IrqSpinLock<Option<HwIfconfigFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_PING_HOOK: IrqSpinLock<Option<HwPingFn>> = IrqSpinLock::new(None);

pub fn register_hw_network_hooks(ifcfg: Option<HwIfconfigFn>, ping: Option<HwPingFn>) {
    *GLOBAL_HW_IFCONFIG_HOOK.lock() = ifcfg;
    *GLOBAL_HW_PING_HOOK.lock() = ping;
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

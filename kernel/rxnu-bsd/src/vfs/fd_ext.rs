//! Extended `FdTable` Descriptor Metadata (`stat_fd_ex`, `stat_fd`, `SCM_RIGHTS` FD-passing),
//! Hardware Network Bridge Hooks (`pump_hw_network_io`, `query_hw_ifconfig`, `execute_hw_ping`),
//! Stage M49 VirtIO-HID / VirtIO-GPU Hooks, & Stage M51 VirtIO-RNG Hardware Entropy Hooks.

use super::*;
use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicU64, Ordering};

impl RamFs {
    /// Enqueues `SCM_RIGHTS` (`SOL_SOCKET = 0xFFFF`, `SCM_RIGHTS = 1`) open file handles
    /// onto `peer_sid` so cross-process `recvmsg()` (`sshd` `mm_send_fd`/`mm_receive_fd`) installs them!
    pub fn push_scm_rights(&self, peer_sid: u32, files: Vec<Arc<OpenFile>>) {
        if !files.is_empty() {
            self.scm_rights_queues
                .lock()
                .entry(peer_sid)
                .or_insert_with(VecDeque::new)
                .push_back(files);
        }
    }

    pub fn pop_scm_rights(&self, sid: u32) -> Option<Vec<Arc<OpenFile>>> {
        let mut g = self.scm_rights_queues.lock();
        let q = g.get_mut(&sid)?;
        let res = q.pop_front();
        if q.is_empty() {
            g.remove(&sid);
        }
        res
    }
}

impl FdTable {
    pub fn clone_open_file(&self, fd: i32) -> BsdResult<Arc<OpenFile>> {
        Ok(Arc::clone(&self.table.get(&fd).ok_or(Errno::Ebadf)?.file))
    }

    pub fn install_open_file(&mut self, file: Arc<OpenFile>, cloexec: bool) -> BsdResult<i32> {
        for cand in 0..4096i32 {
            if !self.table.contains_key(&cand) {
                self.table.insert(cand, FdEntry::new(file, cloexec));
                return Ok(cand);
            }
        }
        Err(Errno::Emfile)
    }

    pub fn get_disk_device(&self, fd: i32) -> Option<Arc<super::disk_dev::VirtualDiskDevice>> {
        match &self.table.get(&fd)?.file.entry {
            VfsEntry::DiskDevice(d) => Some(Arc::clone(d)),
            _ => None,
        }
    }

    pub fn get_oslog_kind(&self, fd: i32) -> Option<bool> {
        match self.table.get(&fd)?.file.entry {
            VfsEntry::OsLog { stream } => Some(stream),
            _ => None,
        }
    }

    pub fn stat_fd_ex(&self, fd: i32) -> BsdResult<VfsStatInfo> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        let mtime_sec = 1_733_529_600;
        let info = match &entry.file.entry {
            VfsEntry::Directory(p) => {
                if let Some(hi) = self.vfs.stat_hfs_fallback(p) {
                    hi
                } else {
                    VfsStatInfo {
                        mode: 0o040755,
                        ino: fnv1a_ino(p),
                        size: 0,
                        mtime_sec,
                    }
                }
            }
            VfsEntry::RegularFile {
                path, buf, mode, ..
            } => VfsStatInfo {
                mode: *mode,
                ino: fnv1a_ino(path),
                size: buf.lock().len() as u64,
                mtime_sec,
            },
            VfsEntry::StreamingApfsFile {
                path, source, mode, ..
            } => {
                if let Some(hi) = self.vfs.stat_hfs_fallback(path) {
                    hi
                } else {
                    VfsStatInfo {
                        mode: *mode,
                        ino: fnv1a_ino(path),
                        size: source.file_len(),
                        mtime_sec,
                    }
                }
            }
            VfsEntry::Symlink { path, target } => {
                if !self.vfs.files.lock().contains_key(path) {
                    if let Some(hi) = self.vfs.stat_hfs_fallback(path) {
                        return Ok(hi);
                    }
                }
                VfsStatInfo {
                    mode: 0o120777,
                    ino: fnv1a_ino(path),
                    size: target.len() as u64,
                    mtime_sec,
                }
            }
            VfsEntry::DiskDevice(disk) => VfsStatInfo {
                mode: disk.stat_mode(),
                ino: (0xD150_0000u64) | (disk.rdev() as u64),
                size: 0,
                mtime_sec,
            },
            VfsEntry::PosixShm(shm) => VfsStatInfo {
                mode: shm.mode(),
                ino: shm.ino(),
                size: shm.size_bytes(),
                mtime_sec,
            },
            _ => VfsStatInfo {
                mode: 0o020666,
                ino: 0x1000 + (fd as u64),
                size: 0,
                mtime_sec,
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
pub type HwHidPollFn = fn();
pub type HwRngReseedFn = fn();
pub type HwSummaryFn = fn() -> String;

static GLOBAL_HW_IFCONFIG_HOOK: IrqSpinLock<Option<HwIfconfigFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_PING_HOOK: IrqSpinLock<Option<HwPingFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_NET_PUMP_HOOK: IrqSpinLock<Option<HwNetPumpFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_HID_POLL_HOOK: IrqSpinLock<Option<HwHidPollFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_HID_SUMMARY_HOOK: IrqSpinLock<Option<HwSummaryFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_GPU_SUMMARY_HOOK: IrqSpinLock<Option<HwSummaryFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_RNG_RESEED_HOOK: IrqSpinLock<Option<HwRngReseedFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_RNG_SUMMARY_HOOK: IrqSpinLock<Option<HwSummaryFn>> = IrqSpinLock::new(None);
static HID_PUMP_DECIMATOR: AtomicU64 = AtomicU64::new(0);
static RNG_RESEED_DECIMATOR: AtomicU64 = AtomicU64::new(0);

pub fn register_hw_network_hooks(ifcfg: Option<HwIfconfigFn>, ping: Option<HwPingFn>) {
    *GLOBAL_HW_IFCONFIG_HOOK.lock() = ifcfg;
    *GLOBAL_HW_PING_HOOK.lock() = ping;
}

pub fn register_hw_net_pump_hook(pump: Option<HwNetPumpFn>) {
    *GLOBAL_HW_NET_PUMP_HOOK.lock() = pump;
}

pub fn register_hw_hid_and_display_hooks(
    hid_poll: Option<HwHidPollFn>,
    hid_summary: Option<HwSummaryFn>,
    gpu_summary: Option<HwSummaryFn>,
) {
    *GLOBAL_HW_HID_POLL_HOOK.lock() = hid_poll;
    *GLOBAL_HW_HID_SUMMARY_HOOK.lock() = hid_summary;
    *GLOBAL_HW_GPU_SUMMARY_HOOK.lock() = gpu_summary;
}

pub fn register_hw_rng_hooks(reseed: Option<HwRngReseedFn>, summary: Option<HwSummaryFn>) {
    *GLOBAL_HW_RNG_RESEED_HOOK.lock() = reseed;
    *GLOBAL_HW_RNG_SUMMARY_HOOK.lock() = summary;
}

#[inline]
pub fn maybe_reseed_from_hw_rng() {
    if (RNG_RESEED_DECIMATOR.fetch_add(1, Ordering::Relaxed) & 0x3F) == 0 {
        let cb_opt = *GLOBAL_HW_RNG_RESEED_HOOK.lock();
        if let Some(cb) = cb_opt {
            cb();
        }
    }
}

pub fn query_hw_rng_summary() -> String {
    if let Some(cb) = *GLOBAL_HW_RNG_SUMMARY_HOOK.lock() {
        return cb();
    }
    let (reseeds, bytes) = rxnu_hal::csprng::external_hw_entropy_stats();
    format!(
        "online=0 vtd_domain=0 requests=0 entropy_bytes={} csprng_reseeds={}",
        bytes, reseeds
    )
}

#[inline]
pub fn pump_hw_network_io() {
    rxnu_hal::console::poll_serial_rx_fifo();
    let cb_opt = *GLOBAL_HW_NET_PUMP_HOOK.lock();
    if let Some(cb) = cb_opt {
        cb();
    }
    if (HID_PUMP_DECIMATOR.fetch_add(1, Ordering::Relaxed) & 0x3F) == 0 {
        let hid_cb = *GLOBAL_HW_HID_POLL_HOOK.lock();
        if let Some(hcb) = hid_cb {
            hcb();
        }
    }
}

pub fn query_hw_hid_summary(vfs: &RamFs) -> String {
    let hid_cb = *GLOBAL_HW_HID_POLL_HOOK.lock();
    if let Some(hcb) = hid_cb {
        hcb();
    }
    if let Some(cb) = *GLOBAL_HW_HID_SUMMARY_HOOK.lock() {
        return cb();
    }
    let (px, py) = vfs.default_hid.pointer_position();
    format!(
        "devices=0 events={} pointer={},{}",
        vfs.default_hid.total_events_pushed(),
        px,
        py
    )
}

pub fn query_hw_gpu_summary() -> String {
    if let Some(cb) = *GLOBAL_HW_GPU_SUMMARY_HOOK.lock() {
        return cb();
    }
    String::from("scanouts=0 double_buffered=0 flips=0 damage_flushes=0 cursorq_cmds=0 cursor=0,0")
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

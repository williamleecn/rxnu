#![forbid(unsafe_code)]
//! Wave 44 Track 10 (Phase 328): Darwin 25 (`xnu-12377.121.6`) parity for
//! `bsd/miscfs/{devfs/devfs.h,fifofs/fifo.h,specfs/specdev.h,nullfs/nullfs.h}`
//! and `bsd/sys/{loadable_fs.h,mach_swapon.h,vlimit.h}`.
//! Pure safe `#![no_std]` + `alloc`.

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::rlimit_ledger_consts::{
    RLIMIT_AS, RLIMIT_CORE, RLIMIT_CPU, RLIMIT_DATA, RLIMIT_FSIZE, RLIMIT_STACK, RLIM_INFINITY,
};

pub type DevT = u32;
pub type Errno = i32;

// Darwin errno (`bsd/sys/errno.h`) & open flags (`bsd/sys/fcntl.h`).
pub const EPERM: Errno = 1;
pub const ENOENT: Errno = 2;
pub const ENXIO: Errno = 6;
pub const EBUSY: Errno = 16;
pub const EEXIST: Errno = 17;
pub const EINVAL: Errno = 22;
pub const EROFS: Errno = 30;
pub const EPIPE: Errno = 32;
pub const EAGAIN: Errno = 35;
pub const ELOOP: Errno = 62;
pub const ENAMETOOLONG: Errno = 63;

pub const O_RDONLY: u32 = 0x0000;
pub const O_WRONLY: u32 = 0x0001;
pub const O_RDWR: u32 = 0x0002;
pub const O_ACCMODE: u32 = 0x0003;
pub const O_NONBLOCK: u32 = 0x0004;

// ---- 1. devfs (`bsd/miscfs/devfs/devfs.h`, `devfsdefs.h`) ----
pub const DEVMAXNAMESIZE: usize = 32;
pub const DEVMAXPATHSIZE: usize = 128;
pub const DEVFS_CHAR: i32 = 0;
pub const DEVFS_BLOCK: i32 = 1;
pub const DEVFS_CLONE_ALLOC: i32 = 1;
pub const DEVFS_CLONE_FREE: i32 = 0;

pub const UID_ROOT: u32 = 0; pub const UID_BIN: u32 = 3; pub const UID_UUCP: u32 = 66; pub const UID_LOGD: u32 = 272;
pub const GID_WHEEL: u32 = 0; pub const GID_KMEM: u32 = 2; pub const GID_TTY: u32 = 4; pub const GID_OPERATOR: u32 = 5;
pub const GID_BIN: u32 = 7; pub const GID_GAMES: u32 = 13; pub const GID_DIALER: u32 = 68;
pub const GID_WINDOWSERVER: u32 = 88; pub const GID_LOGD: u32 = 272;

#[inline] #[must_use] pub const fn makedev(major: u32, minor: u32) -> DevT {
    (major << 24) | (minor & 0x00ff_ffff)
}
#[inline] #[must_use] pub const fn major(dev: DevT) -> u32 { (dev >> 24) & 0xff }
#[inline] #[must_use] pub const fn minor(dev: DevT) -> u32 { dev & 0x00ff_ffff }

/// `devnode_type_t` modeled for `/dev` namespace entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevnodeType { Char, Block, Dir, Symlink }
impl DevnodeType {
    #[must_use] pub const fn from_chrblk(chrblk: i32) -> Option<Self> {
        match chrblk { DEVFS_CHAR => Some(Self::Char), DEVFS_BLOCK => Some(Self::Block), _ => None }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DevfsHandle(pub u64);
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevfsNode {
    pub handle: DevfsHandle, pub path: String, pub node_type: DevnodeType,
    pub dev: DevT, pub uid: u32, pub gid: u32, pub perms: u16,
    pub target: Option<String>, pub links: Vec<String>,
}

/// Dynamic `/dev` character/block device node & symlink tree.
#[derive(Debug, Default)]
pub struct DevfsTree {
    next_id: u64,
    nodes_by_handle: BTreeMap<DevfsHandle, DevfsNode>,
    path_to_handle: BTreeMap<String, DevfsHandle>,
    dev_to_handle: BTreeMap<DevT, DevfsHandle>,
}

impl DevfsTree {
    #[must_use] pub fn new() -> Self { Self::default() }

    fn validate_dev_path(path: &str) -> Result<(), Errno> {
        if path.is_empty() || !path.starts_with('/') { return Err(EINVAL); }
        if path.len() >= DEVMAXPATHSIZE { return Err(ENAMETOOLONG); }
        if path.split('/').filter(|s| !s.is_empty()).any(|c| c.len() >= DEVMAXNAMESIZE) {
            return Err(ENAMETOOLONG);
        }
        Ok(())
    }

    pub fn devfs_make_node(
        &mut self, dev: DevT, chrblk: i32, uid: u32, gid: u32, perms: u16, path: &str,
    ) -> Result<DevfsHandle, Errno> {
        let node_type = DevnodeType::from_chrblk(chrblk).ok_or(EINVAL)?;
        Self::validate_dev_path(path)?;
        if self.path_to_handle.contains_key(path) { return Err(EEXIST); }
        self.next_id = self.next_id.wrapping_add(1);
        let handle = DevfsHandle(self.next_id);
        let node = DevfsNode {
            handle, path: path.to_string(), node_type, dev, uid, gid, perms,
            target: None, links: Vec::new(),
        };
        self.path_to_handle.insert(path.to_string(), handle);
        self.dev_to_handle.entry(dev).or_insert(handle);
        self.nodes_by_handle.insert(handle, node);
        Ok(handle)
    }

    pub fn devfs_make_link(&mut self, handle: DevfsHandle, link_path: &str) -> Result<(), Errno> {
        Self::validate_dev_path(link_path)?;
        if self.path_to_handle.contains_key(link_path) { return Err(EEXIST); }
        let target_path = self.nodes_by_handle.get(&handle).ok_or(ENOENT)?.path.clone();
        self.next_id = self.next_id.wrapping_add(1);
        let lh = DevfsHandle(self.next_id);
        self.path_to_handle.insert(link_path.to_string(), lh);
        self.nodes_by_handle.insert(lh, DevfsNode {
            handle: lh, path: link_path.to_string(), node_type: DevnodeType::Symlink,
            dev: 0, uid: UID_ROOT, gid: GID_WHEEL, perms: 0o755,
            target: Some(target_path), links: Vec::new(),
        });
        if let Some(parent) = self.nodes_by_handle.get_mut(&handle) {
            parent.links.push(link_path.to_string());
        }
        Ok(())
    }

    pub fn devfs_remove(&mut self, handle: DevfsHandle) -> Result<(), Errno> {
        let node = self.nodes_by_handle.remove(&handle).ok_or(ENOENT)?;
        self.path_to_handle.remove(&node.path);
        if self.dev_to_handle.get(&node.dev) == Some(&handle) {
            self.dev_to_handle.remove(&node.dev);
        }
        for link_path in node.links {
            if let Some(lh) = self.path_to_handle.remove(&link_path) {
                self.nodes_by_handle.remove(&lh);
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn lookup_path(&self, path: &str) -> Option<&DevfsNode> {
        let mut cur = path;
        for _ in 0..8 {
            let node = self.nodes_by_handle.get(self.path_to_handle.get(cur)?)?;
            if node.node_type == DevnodeType::Symlink {
                cur = node.target.as_deref()?;
            } else {
                return Some(node);
            }
        }
        None
    }

    #[must_use]
    pub fn lookup_dev(&self, dev: DevT) -> Option<&DevfsNode> {
        self.nodes_by_handle.get(self.dev_to_handle.get(&dev)?)
    }

    #[must_use] pub fn node_count(&self) -> usize { self.nodes_by_handle.len() }
}

// ---- 2. fifofs (`bsd/miscfs/fifofs/fifo.h`) ----
pub const FIFO_INCREATE: u32 = 1;
pub const FIFO_CREATEWAIT: u32 = 2;
pub const FIFO_CREATED: u32 = 4;
pub const FIFO_DEFAULT_CAP: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FifoOpenStatus { Opened, WaitingForPeer }

/// POSIX named pipe (`S_IFIFO`) rendezvous state machine mirroring `struct fifoinfo`.
#[derive(Debug, Clone)]
pub struct FifoInfo {
    pub fi_flags: u32,
    pub fi_readers: u32,
    pub fi_writers: u32,
    pub fi_count: usize,
    capacity: usize,
    buf: VecDeque<u8>,
}

impl FifoInfo {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            fi_flags: 0, fi_readers: 0, fi_writers: 0, fi_count: 0,
            capacity: capacity.max(1), buf: VecDeque::new(),
        }
    }

    pub fn fifo_open(&mut self, flags: u32) -> Result<FifoOpenStatus, Errno> {
        let acc = flags & O_ACCMODE;
        let nonblock = (flags & O_NONBLOCK) != 0;
        match acc {
            O_RDONLY => {
                self.fi_readers = self.fi_readers.saturating_add(1);
                if self.fi_writers > 0 {
                    self.fi_flags |= FIFO_CREATED;
                    Ok(FifoOpenStatus::Opened)
                } else if nonblock {
                    Ok(FifoOpenStatus::Opened)
                } else {
                    self.fi_flags |= FIFO_CREATEWAIT;
                    Ok(FifoOpenStatus::WaitingForPeer)
                }
            }
            O_WRONLY => {
                if self.fi_readers == 0 {
                    if nonblock { return Err(ENXIO); }
                    self.fi_writers = self.fi_writers.saturating_add(1);
                    self.fi_flags |= FIFO_CREATEWAIT;
                    return Ok(FifoOpenStatus::WaitingForPeer);
                }
                self.fi_writers = self.fi_writers.saturating_add(1);
                self.fi_flags |= FIFO_CREATED;
                Ok(FifoOpenStatus::Opened)
            }
            O_RDWR => {
                self.fi_readers = self.fi_readers.saturating_add(1);
                self.fi_writers = self.fi_writers.saturating_add(1);
                self.fi_flags |= FIFO_CREATED;
                Ok(FifoOpenStatus::Opened)
            }
            _ => Err(EINVAL),
        }
    }

    pub fn fifo_close(&mut self, flags: u32) {
        let acc = flags & O_ACCMODE;
        if acc == O_RDONLY || acc == O_RDWR { self.fi_readers = self.fi_readers.saturating_sub(1); }
        if acc == O_WRONLY || acc == O_RDWR { self.fi_writers = self.fi_writers.saturating_sub(1); }
        if self.fi_readers == 0 && self.fi_writers == 0 {
            self.fi_flags &= !(FIFO_CREATEWAIT | FIFO_INCREATE);
        }
    }

    pub fn fifo_write(&mut self, data: &[u8]) -> Result<usize, Errno> {
        if self.fi_readers == 0 { return Err(EPIPE); }
        let avail = self.capacity.saturating_sub(self.buf.len());
        if avail == 0 && !data.is_empty() { return Err(EAGAIN); }
        let n = data.len().min(avail);
        for &b in &data[..n] { self.buf.push_back(b); }
        self.fi_count = self.buf.len();
        Ok(n)
    }

    pub fn fifo_read(&mut self, out: &mut [u8], nonblock: bool) -> Result<usize, Errno> {
        if !self.buf.is_empty() {
            let n = out.len().min(self.buf.len());
            for slot in &mut out[..n] {
                if let Some(b) = self.buf.pop_front() { *slot = b; }
            }
            self.fi_count = self.buf.len();
            return Ok(n);
        }
        if self.fi_writers == 0 { return Ok(0); } // EOF on last writer close
        if nonblock { Err(EAGAIN) } else { Ok(0) }
    }

    #[must_use] pub fn fifo_charcount(&self) -> usize { self.buf.len() }
    #[must_use] pub fn fifo_freespace(&self) -> usize { self.capacity.saturating_sub(self.buf.len()) }
}

// ---- 3. specfs (`bsd/miscfs/specfs/specdev.h`) ----
pub const SPECHSZ: usize = 64;
pub const SI_MOUNTEDON: u32 = 0x0001;
pub const SI_ALIASED: u32 = 0x0002;
pub const SI_MOUNTING: u32 = 0x0004;
pub const SI_REVOKEWAIT: u32 = 0x0008;

/// `SPECHASH(rdev)` from `bsd/miscfs/specfs/specdev.h`.
#[inline] #[must_use]
pub const fn spec_hash(rdev: DevT) -> usize {
    (((rdev >> 21).wrapping_add(rdev)) as usize) & (SPECHSZ - 1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecIoctl { GetBlockSize, GetBlockCount, GetDevSize }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecInfo {
    pub si_flags: u32,
    pub si_rdev: DevT,
    pub si_opencount: i32,
    pub si_size: u64,
    pub si_devsize: u64,
    pub si_isssd: u16,
    pub is_block: bool,
}

/// `speclisth[SPECHSZ]` major/minor hash-chain manager.
#[derive(Debug)]
pub struct SpecHashTable { buckets: Vec<Vec<SpecInfo>> }

impl Default for SpecHashTable {
    fn default() -> Self { Self::new() }
}

impl SpecHashTable {
    #[must_use] pub fn new() -> Self { Self { buckets: vec![Vec::new(); SPECHSZ] } }

    pub fn register(
        &mut self, rdev: DevT, is_block: bool, block_size: u64, dev_size: u64, is_ssd: bool,
    ) -> Result<(), Errno> {
        let idx = spec_hash(rdev);
        if self.buckets[idx].iter().any(|s| s.si_rdev == rdev) { return Err(EEXIST); }
        self.buckets[idx].push(SpecInfo {
            si_flags: 0, si_rdev: rdev, si_opencount: 0,
            si_size: block_size, si_devsize: dev_size, si_isssd: u16::from(is_ssd), is_block,
        });
        Ok(())
    }

    fn get_mut(&mut self, rdev: DevT) -> Option<&mut SpecInfo> {
        self.buckets[spec_hash(rdev)].iter_mut().find(|s| s.si_rdev == rdev)
    }

    #[must_use]
    pub fn get(&self, rdev: DevT) -> Option<&SpecInfo> {
        self.buckets[spec_hash(rdev)].iter().find(|s| s.si_rdev == rdev)
    }

    /// Block-device exclusive-mounted guard (`EBUSY`) vs multiple char-device opens.
    pub fn spec_open(&mut self, rdev: DevT, for_mount: bool) -> Result<i32, Errno> {
        let si = self.get_mut(rdev).ok_or(ENOENT)?;
        if si.is_block {
            if (si.si_flags & (SI_MOUNTEDON | SI_MOUNTING)) != 0 { return Err(EBUSY); }
            if for_mount {
                if si.si_opencount > 0 { return Err(EBUSY); }
                si.si_flags |= SI_MOUNTEDON;
            }
        }
        si.si_opencount = si.si_opencount.saturating_add(1);
        Ok(si.si_opencount)
    }

    pub fn spec_close(&mut self, rdev: DevT, was_mount: bool) -> Result<i32, Errno> {
        let si = self.get_mut(rdev).ok_or(ENOENT)?;
        si.si_opencount = (si.si_opencount - 1).max(0);
        if was_mount { si.si_flags &= !(SI_MOUNTEDON | SI_MOUNTING); }
        Ok(si.si_opencount)
    }

    pub fn spec_ioctl(&self, rdev: DevT, cmd: SpecIoctl) -> Result<u64, Errno> {
        let si = self.get(rdev).ok_or(ENOENT)?;
        match cmd {
            SpecIoctl::GetBlockSize => Ok(si.si_size),
            SpecIoctl::GetDevSize => Ok(si.si_devsize),
            SpecIoctl::GetBlockCount => {
                if si.si_size == 0 { Err(EINVAL) } else { Ok(si.si_devsize / si.si_size) }
            }
        }
    }
}

// ---- 4. nullfs (`bsd/miscfs/nullfs/nullfs.h`) ----
pub const NULLM_CACHE: u64 = 0x0001;
pub const NULLM_CASEINSENSITIVE: u64 = 0x0002;
pub const NULLM_UNVEIL: u64 = 1u64 << 2;
pub const NULL_FLAG_HASHED: u32 = 0x0000_0001;
pub const NULLV_NOUNLOCK: u32 = 0x0001;
pub const NULLV_DROP: u32 = 0x0002;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NullMount {
    pub mount_point: String,
    pub lower_root: String,
    pub flags: u64,
    pub read_only: bool,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Default)]
pub struct NullfsTable { mounts: Vec<NullMount> }

impl NullfsTable {
    #[must_use] pub fn new() -> Self { Self::default() }

    fn normalize(path: &str) -> String {
        if path.len() > 1 { path.trim_end_matches('/').to_string() } else { path.to_string() }
    }

    fn is_prefix_or_eq(prefix: &str, path: &str) -> bool {
        if prefix == "/" { return path.starts_with('/'); }
        path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
    }

    pub fn mount(
        &mut self, mount_point: &str, lower_root: &str, read_only: bool,
        flags: u64, uid: u32, gid: u32,
    ) -> Result<usize, Errno> {
        let mp = Self::normalize(mount_point);
        let lr = Self::normalize(lower_root);
        if !mp.starts_with('/') || !lr.starts_with('/') { return Err(EINVAL); }
        if Self::is_prefix_or_eq(&mp, &lr) || Self::is_prefix_or_eq(&lr, &mp) {
            return Err(ELOOP);
        }
        let mut cursor = lr.clone();
        for _ in 0..=self.mounts.len() {
            if Self::is_prefix_or_eq(&mp, &cursor) || Self::is_prefix_or_eq(&cursor, &mp) {
                return Err(ELOOP);
            }
            if let Some(m) = self.mounts.iter().find(|m| Self::is_prefix_or_eq(&m.mount_point, &cursor)) {
                let suffix = &cursor[m.mount_point.len()..];
                cursor = if m.lower_root == "/" { suffix.to_string() }
                         else { alloc::format!("{}{}", m.lower_root, suffix) };
            } else { break; }
        }
        let idx = self.mounts.len();
        self.mounts.push(NullMount { mount_point: mp, lower_root: lr, flags, read_only, uid, gid });
        Ok(idx)
    }

    pub fn translate_path(&self, path: &str, is_write: bool) -> Result<String, Errno> {
        let best = self.mounts.iter()
            .filter(|m| Self::is_prefix_or_eq(&m.mount_point, path))
            .max_by_key(|m| m.mount_point.len())
            .ok_or(ENOENT)?;
        if is_write && best.read_only { return Err(EROFS); }
        let rest = &path[best.mount_point.len()..];
        if best.lower_root == "/" && !rest.is_empty() { Ok(rest.to_string()) }
        else { Ok(alloc::format!("{}{}", best.lower_root, rest)) }
    }
}

// ---- 5. loadable_fs.h, mach_swapon.h, vlimit.h ----
pub const FS_DIR_LOCATION: &str = "/System/Library/Filesystems";
pub const FS_DIR_SUFFIX: &str = ".fs";
pub const FS_UTIL_SUFFIX: &str = ".util";
pub const FSUC_PROBE: u8 = b'p';
pub const FSUC_PROBEFORINIT: u8 = b'P';
pub const FSUC_MOUNT: u8 = b'm';
pub const FSUC_REPAIR: u8 = b'r';
pub const FSUC_UNMOUNT: u8 = b'u';
pub const FSUC_MOUNT_FORCE: u8 = b'M';
pub const FSUC_INITIALIZE: u8 = b'i';

pub const FSUR_RECOGNIZED: i32 = -1;
pub const FSUR_UNRECOGNIZED: i32 = -2;
pub const FSUR_IO_SUCCESS: i32 = -3;
pub const FSUR_IO_FAIL: i32 = -4;
pub const FSUR_IO_UNCLEAN: i32 = -5;
pub const FSUR_INVAL: i32 = -6;
pub const FSUR_LOADERR: i32 = -7;
pub const FSUR_INITRECOGNIZED: i32 = -8;
pub const DEVICE_READONLY: &str = "readonly";
pub const DEVICE_WRITABLE: &str = "writable";
pub const DEVICE_REMOVABLE: &str = "removable";
pub const DEVICE_FIXED: &str = "fixed";

#[must_use]
pub const fn fsuc_is_valid(cmd: u8) -> bool {
    matches!(cmd, FSUC_PROBE | FSUC_PROBEFORINIT | FSUC_INITIALIZE | FSUC_MOUNT
        | FSUC_REPAIR | FSUC_UNMOUNT | FSUC_MOUNT_FORCE)
}

pub const MS_PREFER: u32 = 0x1;
pub const MS_ENCRYPTED: u32 = 0x2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapEntry {
    pub path: String,
    pub size_bytes: u64,
    pub priority: i32,
    pub flags: u32,
    pub encrypted: bool,
    pub active: bool,
}

#[derive(Debug, Default)]
pub struct SwapRegistry { entries: Vec<SwapEntry> }

impl SwapRegistry {
    #[must_use] pub fn new() -> Self { Self::default() }

    pub fn mach_swapon(
        &mut self, path: &str, size_bytes: u64, priority: i32, flags: u32,
    ) -> Result<usize, Errno> {
        if path.is_empty() || size_bytes == 0 { return Err(EINVAL); }
        if self.entries.iter().any(|e| e.active && e.path == path) { return Err(EBUSY); }
        let idx = self.entries.len();
        self.entries.push(SwapEntry {
            path: path.to_string(), size_bytes, priority, flags,
            encrypted: (flags & MS_ENCRYPTED) != 0, active: true,
        });
        Ok(idx)
    }

    pub fn mach_swapoff(&mut self, path: &str) -> Result<(), Errno> {
        let e = self.entries.iter_mut().find(|e| e.active && e.path == path).ok_or(ENOENT)?;
        e.active = false;
        Ok(())
    }

    #[must_use]
    pub fn active_entries_by_priority(&self) -> Vec<&SwapEntry> {
        let mut active: Vec<&SwapEntry> = self.entries.iter().filter(|e| e.active).collect();
        active.sort_by(|a, b| {
            ((b.flags & MS_PREFER) != 0).cmp(&((a.flags & MS_PREFER) != 0))
                .then_with(|| b.priority.cmp(&a.priority))
        });
        active
    }

    #[must_use] pub fn total_swap_bytes(&self) -> u64 {
        self.entries.iter().filter(|e| e.active).map(|e| e.size_bytes).sum()
    }
    #[must_use] pub fn encrypted_swap_bytes(&self) -> u64 {
        self.entries.iter().filter(|e| e.active && e.encrypted).map(|e| e.size_bytes).sum()
    }
}

pub const LIM_NORAISE: i32 = 0;
pub const LIM_CPU: i32 = 1;
pub const LIM_FSIZE: i32 = 2;
pub const LIM_DATA: i32 = 3;
pub const LIM_STACK: i32 = 4;
pub const LIM_CORE: i32 = 5;
pub const LIM_MAXRSS: i32 = 6;
pub const NLIMITS: i32 = 6;
pub const VLIMIT_INFINITY: i32 = 0x7fff_ffff;

pub const fn vlimit_to_rlimit(lim: i32) -> Result<usize, Errno> {
    match lim {
        LIM_CPU => Ok(RLIMIT_CPU),
        LIM_FSIZE => Ok(RLIMIT_FSIZE),
        LIM_DATA => Ok(RLIMIT_DATA),
        LIM_STACK => Ok(RLIMIT_STACK),
        LIM_CORE => Ok(RLIMIT_CORE),
        LIM_MAXRSS => Ok(RLIMIT_AS),
        _ => Err(EINVAL),
    }
}

pub const fn vlimit_value_to_rlimit(val: i32) -> Result<u64, Errno> {
    if val < 0 { Err(EINVAL) }
    else if val == VLIMIT_INFINITY { Ok(RLIM_INFINITY) }
    else { Ok(val as u64) }
}

#[derive(Debug, Clone)]
pub struct VlimitAdapter {
    pub no_raise: bool,
    limits: [u64; 6],
}

impl Default for VlimitAdapter {
    fn default() -> Self { Self { no_raise: false, limits: [RLIM_INFINITY; 6] } }
}

impl VlimitAdapter {
    pub fn apply_vlimit(&mut self, lim: i32, val: i32) -> Result<u64, Errno> {
        if lim == LIM_NORAISE {
            if val != 0 { self.no_raise = true; }
            return Ok(u64::from(self.no_raise));
        }
        let idx = vlimit_to_rlimit(lim)?;
        let new_val = vlimit_value_to_rlimit(val)?;
        if self.no_raise && new_val > self.limits[idx] { return Err(EPERM); }
        self.limits[idx] = new_val;
        Ok(new_val)
    }

    #[must_use]
    pub fn get_rlimit(&self, lim: i32) -> Option<u64> {
        vlimit_to_rlimit(lim).ok().map(|idx| self.limits[idx])
    }
}

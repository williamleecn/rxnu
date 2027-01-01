//! Stage M115 (`v22.0.0` Major Milestone GA), Phase LVII (`M282a`, `v56.0.0` GA) & Phase LVIII
//! (`M287c`) — Generic & Live Read-Write APFS (`332`-Byte `apfs_mount_args`) Dynamic VFS Mount
//! Lifecycle (`#167 mount`, `#526 fmount`, `#159 unmount`, `#164 funmount`) with Firmlink Folding
//! & `MNT_UPDATE` `EROFS` Validation, Darwin `#152 setprivexec`, `#535 objc_bp_assist_cfg_np`,
//! Classic System V `#252 msgsys` / `#253 shmsys` Multiplexers, and `sysctl [1, 196]`.

#[path = "mount_privexec_ext.rs"]
mod mount_privexec_ext;

pub use crate::mount_privexec_consts::*;

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};
use crate::vfs::normalize_vfs_path;
use crate::vfs::xattr_firmlink::translate_data_firmlink_to_canonical;

/// Wire length in bytes of Darwin's `#pragma pack(4)` `struct apfs_mount_args` (`0x14C = 332`).
pub const APFS_MOUNT_ARGS_WIRE_LEN: usize = 332;

/// Darwin `APFS_MOUNT_FILESYSTEM` mode (`mount_mode == 1`) in `struct apfs_mount_args`.
pub const APFS_MOUNT_FILESYSTEM: u16 = 1;

#[inline]
fn normalize_mount_table_dir(norm_dir: &str) -> BsdResult<String> {
    let canonical = normalize_vfs_path(norm_dir)?;
    if let Some(folded) = translate_data_firmlink_to_canonical(&canonical) {
        Ok(folded)
    } else {
        Ok(canonical)
    }
}

/// Decoded header of Darwin's 332-byte (`0x14C`) `#pragma pack(4)` `struct apfs_mount_args`:
/// - `+0x00`: `fspec_va: u64` (C-string pointer, e.g. `"/dev/disk5"` or `"/dev/rdisk5"`)
/// - `+0x08`: `apfs_flags: u64`
/// - `+0x10`: `mount_mode: u16` (`1 = APFS_MOUNT_FILESYSTEM`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApfsMountArgsWire {
    pub fspec_va: u64,
    pub apfs_flags: u64,
    pub mount_mode: u16,
}

impl ApfsMountArgsWire {
    pub const SIZE: usize = APFS_MOUNT_ARGS_WIRE_LEN;

    #[inline]
    pub const fn new_filesystem(fspec_va: u64, apfs_flags: u64) -> Self {
        Self {
            fspec_va,
            apfs_flags,
            mount_mode: APFS_MOUNT_FILESYSTEM,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; APFS_MOUNT_ARGS_WIRE_LEN] {
        let mut out = [0u8; APFS_MOUNT_ARGS_WIRE_LEN];
        out[0..8].copy_from_slice(&self.fspec_va.to_le_bytes());
        out[8..16].copy_from_slice(&self.apfs_flags.to_le_bytes());
        out[16..18].copy_from_slice(&self.mount_mode.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < APFS_MOUNT_ARGS_WIRE_LEN {
            return None;
        }
        Some(Self {
            fspec_va: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            apfs_flags: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            mount_mode: u16::from_le_bytes([raw[16], raw[17]]),
        })
    }
}

struct DynamicMountTable {
    next_fsid0: i32,
    entries: BTreeMap<String, DynamicMountRecord>,
}

/// Kernel-wide Stage M115 (`v22.0.0` GA), Phase LVII (`v56.0.0` GA) & Phase LVIII (`M287c`)
/// subsystem managing the VFS dynamic mount table (`#167 mount`, `#526 fmount`, `#159 unmount`,
/// `#164 funmount`), per-process Darwin `#152 setprivexec` & `#535 objc_bp_assist_cfg_np` state,
/// and classic System V `#252 msgsys` / `#253 shmsys` syscall multiplexers.
struct TrackedPidMap<V> {
    lock: IrqRwLock<BTreeMap<u32, V>>,
    active_pids: AtomicUsize,
}

struct TrackedPidMapWriteGuard<'a, V> {
    guard: IrqRwWriteGuard<'a, BTreeMap<u32, V>>,
    active_pids: &'a AtomicUsize,
}

impl<V> Deref for TrackedPidMapWriteGuard<'_, V> {
    type Target = BTreeMap<u32, V>;
    #[inline]
    fn deref(&self) -> &BTreeMap<u32, V> {
        &self.guard
    }
}

impl<V> DerefMut for TrackedPidMapWriteGuard<'_, V> {
    #[inline]
    fn deref_mut(&mut self) -> &mut BTreeMap<u32, V> {
        &mut self.guard
    }
}

impl<V> Drop for TrackedPidMapWriteGuard<'_, V> {
    fn drop(&mut self) {
        self.active_pids.store(self.guard.len(), Ordering::Release);
    }
}

impl<V> TrackedPidMap<V> {
    const fn new() -> Self {
        Self {
            lock: IrqRwLock::new(BTreeMap::new()),
            active_pids: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_count(&self) -> usize {
        self.active_pids.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, BTreeMap<u32, V>> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> TrackedPidMapWriteGuard<'_, V> {
        TrackedPidMapWriteGuard {
            guard: self.lock.write(),
            active_pids: &self.active_pids,
        }
    }
}

/// Kernel-wide Stage M115 (`v22.0.0` GA), Phase LVII (`v56.0.0` GA) & Phase LVIII (`M287c`)
/// subsystem managing the VFS dynamic mount table (`#167 mount`, `#526 fmount`, `#159 unmount`,
/// `#164 funmount`), per-process Darwin `#152 setprivexec` & `#535 objc_bp_assist_cfg_np` state,
/// and classic System V `#252 msgsys` / `#253 shmsys` syscall multiplexers.
pub struct MountPrivexecSubsystem {
    mounts: IrqRwLock<DynamicMountTable>,
    privexec_by_pid: TrackedPidMap<bool>,
    objc_bp_by_pid: TrackedPidMap<ObjcBpAssistCfgWire>,
    mount_ops: AtomicU64,
    unmount_ops: AtomicU64,
    privexec_ops: AtomicU64,
    objc_bp_cfgs: AtomicU64,
    sysv_mux_calls: AtomicU64,
}

impl Default for MountPrivexecSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl MountPrivexecSubsystem {
    /// Creates an empty `MountPrivexecSubsystem` with zeroed dynamic mount state and telemetry.
    pub const fn new() -> Self {
        Self {
            mounts: IrqRwLock::new(DynamicMountTable {
                next_fsid0: DYNAMIC_MOUNT_FSID0_BASE,
                entries: BTreeMap::new(),
            }),
            privexec_by_pid: TrackedPidMap::new(),
            objc_bp_by_pid: TrackedPidMap::new(),
            mount_ops: AtomicU64::new(0),
            unmount_ops: AtomicU64::new(0),
            privexec_ops: AtomicU64::new(0),
            objc_bp_cfgs: AtomicU64::new(0),
            sysv_mux_calls: AtomicU64::new(0),
        }
    }

    /// Registers or updates (`MNT_UPDATE`) a generic VFS dynamic mount at `norm_dir`.
    pub fn mount_raw(
        &self,
        caller_euid: u32,
        fstype: &str,
        norm_dir: &str,
        flags: i32,
    ) -> BsdResult<i32> {
        if caller_euid != MOUNT_SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        if fstype.is_empty()
            || fstype.len() > MAX_MOUNT_FSTYPE_LEN
            || !fstype.is_ascii()
            || fstype.bytes().any(|b| b == 0 || b.is_ascii_control())
        {
            return Err(Errno::Einval);
        }
        if norm_dir.is_empty() || !norm_dir.starts_with('/') {
            return Err(Errno::Einval);
        }
        let canonical_dir = normalize_mount_table_dir(norm_dir)?;
        let stored_flags = flags & !MNT_CMDFLAGS_MASK;

        if (flags & MNT_UPDATE) != 0 {
            let mut g = self.mounts.write();
            if let Some(rec) = g.entries.get_mut(&canonical_dir) {
                rec.flags = stored_flags;
                let fsid0 = rec.fsid0;
                drop(g);
                self.mount_ops.fetch_add(1, Ordering::Relaxed);
                return Ok(fsid0);
            }
            drop(g);
            if canonical_dir == "/" {
                self.mount_ops.fetch_add(1, Ordering::Relaxed);
                return Ok(0);
            }
            return Err(Errno::Enoent);
        }

        if canonical_dir == "/" {
            return Err(Errno::Ebusy);
        }

        let fsid0 = {
            let mut g = self.mounts.write();
            if g.entries.contains_key(&canonical_dir) {
                return Err(Errno::Ebusy);
            }
            if g.entries.len() >= MAX_DYNAMIC_VFS_MOUNTS {
                return Err(Errno::Enospc);
            }
            let assigned = g.next_fsid0;
            g.next_fsid0 = g.next_fsid0.wrapping_add(1).max(1);
            g.entries.insert(
                canonical_dir.clone(),
                DynamicMountRecord {
                    fstype: String::from(fstype),
                    mount_point: canonical_dir,
                    flags: stored_flags,
                    fsid0: assigned,
                },
            );
            assigned
        };

        self.mount_ops.fetch_add(1, Ordering::Relaxed);
        Ok(fsid0)
    }

    /// Unmounts an active generic VFS dynamic mount at `norm_dir`, protecting system root `"/"` (`Ebusy`).
    pub fn unmount_raw(&self, caller_euid: u32, norm_dir: &str, _flags: i32) -> BsdResult<()> {
        if caller_euid != MOUNT_SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        if norm_dir.is_empty() || !norm_dir.starts_with('/') {
            return Err(Errno::Einval);
        }
        let canonical_dir = normalize_mount_table_dir(norm_dir)?;
        if canonical_dir == "/" {
            return Err(Errno::Ebusy);
        }
        let removed = self.mounts.write().entries.remove(&canonical_dir);
        if removed.is_none() {
            return Err(Errno::Einval);
        }
        self.unmount_ops.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Looks up the active `DynamicMountRecord` mounted at `norm_dir`, if present.
    pub fn lookup_dynamic_mount(&self, norm_dir: &str) -> Option<DynamicMountRecord> {
        if norm_dir.is_empty() || !norm_dir.starts_with('/') {
            return None;
        }
        let canonical_dir = normalize_mount_table_dir(norm_dir).ok()?;
        self.mounts.read().entries.get(&canonical_dir).cloned()
    }

    /// Sets the Darwin `#152 setprivexec` flag (`flag != 0`) for `pid`, returning previous `0` or `1`.
    pub fn setprivexec_raw(&self, pid: u32, flag: i32) -> i32 {
        let enabled = flag != 0;
        let prev = {
            let mut map = self.privexec_by_pid.write();
            if enabled {
                map.insert(pid, true).unwrap_or(false)
            } else {
                map.remove(&pid).unwrap_or(false)
            }
        };
        self.privexec_ops.fetch_add(1, Ordering::Relaxed);
        if prev {
            1
        } else {
            0
        }
    }

    /// Queries the current Darwin `privexec` state (`0` or `1`) for `pid`.
    #[inline]
    pub fn get_privexec(&self, pid: u32) -> i32 {
        if self.privexec_by_pid.active_count() == 0 {
            return 0;
        }
        if self
            .privexec_by_pid
            .read()
            .get(&pid)
            .copied()
            .unwrap_or(false)
        {
            1
        } else {
            0
        }
    }

    /// Validates and records `#535 objc_bp_assist_cfg_np` Objective-C branch-prediction assist metadata for `pid`.
    pub fn configure_objc_bp_assist_raw(
        &self,
        pid: u32,
        cfg: ObjcBpAssistCfgWire,
    ) -> BsdResult<()> {
        if cfg.version != OBJC_BP_ASSIST_CFG_VERSION_V1
            || cfg.isa_mask == 0
            || cfg.bp_table_va >= OBJC_BP_USER_CANONICAL_VA_LIMIT
        {
            return Err(Errno::Einval);
        }
        self.objc_bp_by_pid.write().insert(pid, cfg);
        self.objc_bp_cfgs.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Queries the stored `#535 objc_bp_assist_cfg_np` descriptor for `pid`, if configured.
    #[inline]
    pub fn get_objc_bp_assist_cfg(&self, pid: u32) -> Option<ObjcBpAssistCfgWire> {
        if self.objc_bp_by_pid.active_count() == 0 {
            return None;
        }
        self.objc_bp_by_pid.read().get(&pid).copied()
    }

    /// Reclaims per-process `setprivexec` and `objc_bp_assist_cfg_np` state upon process termination.
    pub fn on_process_exit(&self, pid: u32) {
        if self.privexec_by_pid.active_count() > 0
            && self.privexec_by_pid.read().contains_key(&pid)
        {
            self.privexec_by_pid.write().remove(&pid);
        }
        if self.objc_bp_by_pid.active_count() > 0
            && self.objc_bp_by_pid.read().contains_key(&pid)
        {
            self.objc_bp_by_pid.write().remove(&pid);
        }
    }

    #[inline]
    pub fn active_mounts_count(&self) -> usize {
        self.mounts.read().entries.len()
    }

    #[inline]
    pub fn mount_ops_count(&self) -> u64 {
        self.mount_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn unmount_ops_count(&self) -> u64 {
        self.unmount_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn privexec_ops_count(&self) -> u64 {
        self.privexec_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn objc_bp_cfgs_count(&self) -> u64 {
        self.objc_bp_cfgs.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn sysv_mux_calls_count(&self) -> u64 {
        self.sysv_mux_calls.load(Ordering::Relaxed)
    }
}

#![forbid(unsafe_code)]

//! Stage M110 (`v21.0.0` Major Milestone GA) — Darwin `#424 __mac_mount` / `#425 __mac_get_mount` /
//! `#426 __mac_getfsstat` Mount-Level MAC Policy Engine, `#161 getfh` / `#248 fhopen`
//! Cryptographically Tagged File Handles, `#66 vfork` Accounting, and `sysctl [1, 191]`
//! (`kern.fh_mac_mount_summary`) Subsystem.

#[path = "fh_mac_mount_p64.rs"]
mod fh_mac_mount_p64;

pub use crate::fh_mac_mount_consts::*;

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::vfs::normalize_vfs_path;

static NEXT_FH_SECRET_NONCE: AtomicU64 = AtomicU64::new(FH_BOOT_SECRET_SEED);

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Kernel-wide Stage M110 (`v21.0.0` GA) subsystem managing cryptographically tagged VFS file
/// handles (`#161 getfh` / `#248 fhopen`), per-mountpoint Mandatory Access Control policy labels
/// (`#424 __mac_mount` / `#425 __mac_get_mount` / `#426 __mac_getfsstat`), and `#66 vfork` telemetry.
pub struct FhMacMountSubsystem {
    boot_secret: u64,
    next_fh_gen: AtomicU64,
    fh_table: IrqRwLock<BTreeMap<u64, (String, u64)>>,
    mount_labels: IrqRwLock<BTreeMap<String, String>>,
    getfh_calls: AtomicU64,
    fhopen_calls: AtomicU64,
    stale_rejects: AtomicU64,
    mac_mounts: AtomicU64,
    mac_mount_queries: AtomicU64,
    vfork_calls: AtomicU64,
}

impl Default for FhMacMountSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl FhMacMountSubsystem {
    /// Creates a new `FhMacMountSubsystem` seeded with a per-instance 64-bit boot authentication key.
    pub fn new() -> Self {
        let nonce = NEXT_FH_SECRET_NONCE.fetch_add(FH_BOOT_SECRET_STEP, Ordering::Relaxed);
        let secret = FH_BOOT_SECRET_SEED ^ nonce.rotate_left(17);
        let boot_secret = if secret == 0 { FH_BOOT_SECRET_SEED } else { secret };
        Self {
            boot_secret,
            next_fh_gen: AtomicU64::new(1),
            fh_table: IrqRwLock::new(BTreeMap::new()),
            mount_labels: IrqRwLock::new(BTreeMap::new()),
            getfh_calls: AtomicU64::new(0),
            fhopen_calls: AtomicU64::new(0),
            stale_rejects: AtomicU64::new(0),
            mac_mounts: AtomicU64::new(0),
            mac_mount_queries: AtomicU64::new(0),
            vfork_calls: AtomicU64::new(0),
        }
    }

    /// Mints a cryptographically tagged 132-byte `FhandleWire` (`fh_len = 32`) for `norm_path`
    /// (`#161 getfh`), enforcing `caller_euid == 0` (`Eperm`) and normalized absolute paths (`Einval`).
    pub fn issue_fhandle_raw(
        &self,
        caller_euid: u32,
        fsid: u64,
        norm_path: &str,
    ) -> BsdResult<FhandleWire> {
        if caller_euid != SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        if norm_path.is_empty() || !norm_path.starts_with('/') {
            return Err(Errno::Einval);
        }
        let canonical = normalize_vfs_path(norm_path)?;

        let (obj_id, gen) = {
            let mut table = self.fh_table.write();
            let mut cand = fnv1a_path_obj_id(&canonical);
            loop {
                match table.get(&cand) {
                    Some((existing_path, existing_gen)) if existing_path == &canonical => {
                        break (cand, *existing_gen);
                    }
                    Some(_) => {
                        cand = cand.wrapping_add(1);
                        if cand == 0 {
                            cand = 1;
                        }
                    }
                    None => {
                        let new_gen = self.next_fh_gen.fetch_add(1, Ordering::Relaxed);
                        table.insert(cand, (canonical.clone(), new_gen));
                        break (cand, new_gen);
                    }
                }
            }
        };

        let auth_tag = compute_fh_tag(self.boot_secret, fsid, obj_id, gen);
        let mut fh_data = [0u8; NFSV4_MAX_FH_SIZE];
        fh_data[0..8].copy_from_slice(&fsid.to_le_bytes());
        fh_data[8..16].copy_from_slice(&obj_id.to_le_bytes());
        fh_data[16..24].copy_from_slice(&gen.to_le_bytes());
        fh_data[24..32].copy_from_slice(&auth_tag.to_le_bytes());

        self.getfh_calls.fetch_add(1, Ordering::Relaxed);
        Ok(FhandleWire {
            fh_len: RXNU_CANONICAL_FH_LEN,
            fh_data,
        })
    }

    /// Validates and resolves a 132-byte `FhandleWire` back to its VFS path (`#248 fhopen`),
    /// enforcing root `caller_euid == 0` (`Eperm`), canonical `fh_len == 32` (`Einval`),
    /// boot-secret MAC tag integrity, generation matching, and live VFS existence (`Estale`).
    pub fn resolve_fhandle_raw(
        &self,
        caller_euid: u32,
        fh: &FhandleWire,
        path_exists_fn: impl FnOnce(&str) -> bool,
    ) -> BsdResult<String> {
        if caller_euid != SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        if fh.fh_len != RXNU_CANONICAL_FH_LEN {
            return Err(Errno::Einval);
        }

        let fsid = read_u64_le(&fh.fh_data, 0);
        let obj_id = read_u64_le(&fh.fh_data, 8);
        let gen = read_u64_le(&fh.fh_data, 16);
        let auth_tag = read_u64_le(&fh.fh_data, 24);

        let expected_tag = compute_fh_tag(self.boot_secret, fsid, obj_id, gen);
        if auth_tag != expected_tag {
            self.stale_rejects.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Estale);
        }

        let entry_opt = self.fh_table.read().get(&obj_id).cloned();
        let Some((saved_path, saved_gen)) = entry_opt else {
            self.stale_rejects.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Estale);
        };
        if saved_gen != gen || !path_exists_fn(&saved_path) {
            self.stale_rejects.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Estale);
        }

        self.fhopen_calls.fetch_add(1, Ordering::Relaxed);
        Ok(saved_path)
    }

    /// Assigns a MAC policy `label` to `mount_dir` (`#424 __mac_mount`), enforcing root
    /// `caller_euid == 0` (`Eperm`) and `1 <= label.len() <= MAX_MOUNT_MAC_LABEL_LEN` (`Einval`).
    pub fn set_mount_mac_label_raw(
        &self,
        caller_euid: u32,
        mount_dir: &str,
        label: &str,
    ) -> BsdResult<()> {
        if caller_euid != SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        if mount_dir.is_empty() || !mount_dir.starts_with('/') {
            return Err(Errno::Einval);
        }
        if label.is_empty()
            || label.len() > MAX_MOUNT_MAC_LABEL_LEN
            || label.as_bytes().contains(&0)
        {
            return Err(Errno::Einval);
        }
        let norm_dir = normalize_vfs_path(mount_dir)?;
        self.mount_labels
            .write()
            .insert(norm_dir, String::from(label));
        self.mac_mounts.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Queries the effective MAC policy label for `mount_dir` (`#425 __mac_get_mount` / `#426 __mac_getfsstat`),
    /// defaulting to `DEFAULT_ROOT_MOUNT_MAC_LABEL` for `"/"` and `DEFAULT_DATA_MOUNT_MAC_LABEL` otherwise.
    pub fn get_mount_mac_label_raw(&self, mount_dir: &str) -> String {
        self.mac_mount_queries.fetch_add(1, Ordering::Relaxed);
        let norm = if mount_dir.starts_with('/') {
            normalize_vfs_path(mount_dir).unwrap_or_else(|_| String::from(mount_dir))
        } else {
            String::from(mount_dir)
        };
        if let Some(custom) = self.mount_labels.read().get(&norm) {
            return custom.clone();
        }
        if norm == "/" || norm.is_empty() {
            String::from(DEFAULT_ROOT_MOUNT_MAC_LABEL)
        } else {
            String::from(DEFAULT_DATA_MOUNT_MAC_LABEL)
        }
    }

    /// Records a `#66 vfork` child creation event in Phase 22 telemetry.
    #[inline]
    pub fn record_vfork_event(&self, _parent_pid: u32, _child_pid: u32) {
        self.vfork_calls.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn getfh_calls_count(&self) -> u64 {
        self.getfh_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn fhopen_calls_count(&self) -> u64 {
        self.fhopen_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn stale_rejects_count(&self) -> u64 {
        self.stale_rejects.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn mac_mounts_count(&self) -> u64 {
        self.mac_mounts.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn mac_mount_queries_count(&self) -> u64 {
        self.mac_mount_queries.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn vfork_calls_count(&self) -> u64 {
        self.vfork_calls.load(Ordering::Relaxed)
    }
}

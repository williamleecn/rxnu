#![forbid(unsafe_code)]

//! Stage M110 (`v21.0.0` Major Milestone GA) — Darwin `#424 __mac_mount` / `#425 __mac_get_mount` /
//! `#426 __mac_getfsstat` Mount-Level MAC Policy Engine, `#161 getfh` / `#248 fhopen`
//! Cryptographically Tagged File Handles, `#66 vfork` Accounting, and `sysctl [1, 191]`
//! (`kern.fh_mac_mount_summary`) Subsystem.

pub use crate::fh_mac_mount_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::{normalize_vfs_path, resolve_cwd_path};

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

    fn resolve_user_vfs_path(proc: &BsdProcess, path_va: u64) -> BsdResult<String> {
        if path_va == 0 {
            return Err(Errno::Efault);
        }
        let raw_path = proc
            .task
            .vm
            .lock()
            .read_user_cstring(path_va, MAX_FH_MAC_PATH_LEN)
            .map_err(Errno::from_kern_return)?;
        let cwd = proc.cwd.lock().clone();
        let cwd_norm = resolve_cwd_path(&cwd, &raw_path)?;
        proc.vfs.resolve_path_with_symlinks(&cwd_norm, true)
    }

    fn read_mac_hdr(proc: &BsdProcess, mac_p_va: u64) -> BsdResult<User64MountMacHdr> {
        if mac_p_va == 0 {
            return Err(Errno::Efault);
        }
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(mac_p_va, USER64_MAC_HDR_LEN)
            .map_err(Errno::from_kern_return)?;
        User64MountMacHdr::decode(&raw).ok_or(Errno::Einval)
    }

    fn write_nul_label_to_user(
        proc: &BsdProcess,
        hdr: &User64MountMacHdr,
        label: &str,
    ) -> BsdResult<()> {
        if hdr.m_buflen == 0 || hdr.m_string_va == 0 {
            return Err(Errno::Einval);
        }
        let needed = label.len().saturating_add(1);
        if (hdr.m_buflen as usize) < needed {
            return Err(Errno::Erange);
        }
        let mut out = Vec::with_capacity(needed);
        out.extend_from_slice(label.as_bytes());
        out.push(0);
        proc.task
            .vm
            .lock()
            .write_user_bytes(hdr.m_string_va, &out)
            .map_err(Errno::from_kern_return)
    }

    /// Handles Darwin BSD syscall `#161 getfh(const char *fname, fhandle_t *fhp)`.
    pub fn handle_sys_getfh(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let path_va = frame.arg0_rdi;
        let fhp_va = frame.arg1_rsi;
        let caller_euid = proc.euid.load(Ordering::Acquire);
        if caller_euid != SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        if path_va == 0 || fhp_va == 0 {
            return Err(Errno::Efault);
        }
        let norm = Self::resolve_user_vfs_path(proc, path_va)?;
        let _ = proc.vfs.stat_path_ex(&norm, true)?;
        let fsid = proc.vfs.fast_fsid0_for_path(&norm) as u64;
        let fh = self.issue_fhandle_raw(caller_euid, fsid, &norm)?;
        proc.task
            .vm
            .lock()
            .write_user_bytes(fhp_va, &fh.encode())
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#248 fhopen(const struct fhandle *u_fhp, int flags)`.
    pub fn handle_sys_fhopen(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let fhp_va = frame.arg0_rdi;
        let flags = frame.arg1_rsi as i32;
        let caller_euid = proc.euid.load(Ordering::Acquire);
        if caller_euid != SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        if fhp_va == 0 {
            return Err(Errno::Efault);
        }
        let raw_fh = proc
            .task
            .vm
            .lock()
            .read_user_bytes(fhp_va, FHANDLE_WIRE_LEN)
            .map_err(Errno::from_kern_return)?;
        let fh = FhandleWire::decode(&raw_fh).ok_or(Errno::Einval)?;
        if (flags & FHOPEN_FORBIDDEN_O_CREAT) != 0 {
            return Err(Errno::Einval);
        }
        let path = self.resolve_fhandle_raw(caller_euid, &fh, |p| {
            proc.vfs.stat_path_ex(p, false).is_ok()
        })?;
        let fd = proc.fds.lock().open(&path, flags)?;
        Ok(fd as i64)
    }

    /// Handles Darwin BSD syscall `#424 __mac_mount(type, dir, flags, data, mac_p)`.
    pub fn handle_sys_mac_mount(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let _type_va = frame.arg0_rdi;
        let dir_va = frame.arg1_rsi;
        let _flags = frame.arg2_rdx as i32;
        let _data_va = frame.arg3_r10;
        let mac_p_va = frame.arg4_r8;

        let caller_euid = proc.euid.load(Ordering::Acquire);
        if caller_euid != SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        let norm_dir = Self::resolve_user_vfs_path(proc, dir_va)?;
        let st = proc.vfs.stat_path_ex(&norm_dir, true)?;
        if (st.mode & S_IFMT_MASK) != S_IFDIR_MODE {
            return Err(Errno::Enotdir);
        }

        if mac_p_va != 0 {
            let hdr = Self::read_mac_hdr(proc, mac_p_va)?;
            if hdr.m_string_va == 0 {
                return Err(Errno::Efault);
            }
            if hdr.m_buflen == 0 {
                return Err(Errno::Einval);
            }
            let label = proc
                .task
                .vm
                .lock()
                .read_user_cstring(hdr.m_string_va, MAX_MOUNT_MAC_LABEL_LEN + 2)
                .map_err(Errno::from_kern_return)?;
            self.set_mount_mac_label_raw(caller_euid, &norm_dir, &label)?;
        }
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#425 __mac_get_mount(const char *path, struct mac *mac_p)`.
    pub fn handle_sys_mac_get_mount(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let path_va = frame.arg0_rdi;
        let mac_p_va = frame.arg1_rsi;
        let norm = Self::resolve_user_vfs_path(proc, path_va)?;
        let _ = proc.vfs.stat_path_ex(&norm, true)?;
        let hdr = Self::read_mac_hdr(proc, mac_p_va)?;
        let label = self.get_mount_mac_label_raw(&norm);
        Self::write_nul_label_to_user(proc, &hdr, &label)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#426 __mac_getfsstat(buf, bufsize, mac, macsize, flags)`.
    pub fn handle_sys_mac_getfsstat(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let buf_va = frame.arg0_rdi;
        let bufsize = frame.arg1_rsi as usize;
        let mac_va = frame.arg2_rdx;
        let macsize = frame.arg3_r10 as usize;
        let _flags = frame.arg4_r8 as i32;

        let mounts = proc.vfs.active_mount_entries();
        if buf_va == 0 {
            return Ok(mounts.len() as i64);
        }

        let count = (bufsize / STATFS64_WIRE_LEN).min(mounts.len());
        {
            let mut vm = proc.task.vm.lock();
            for (i, m) in mounts.iter().take(count).enumerate() {
                let wire = m.encode_statfs64();
                vm.write_user_bytes(buf_va + (i * STATFS64_WIRE_LEN) as u64, &wire)
                    .map_err(Errno::from_kern_return)?;
            }
        }

        if mac_va != 0 {
            let max_mac = (macsize / USER64_MAC_HDR_LEN).min(count);
            for (i, m) in mounts.iter().take(max_mac).enumerate() {
                let slot_va = mac_va + (i * USER64_MAC_HDR_LEN) as u64;
                let hdr = Self::read_mac_hdr(proc, slot_va)?;
                if hdr.m_string_va != 0 {
                    let label = self.get_mount_mac_label_raw(&m.mnton);
                    Self::write_nul_label_to_user(proc, &hdr, &label)?;
                }
            }
        }

        Ok(count as i64)
    }

    /// Formats `sysctl kern.fh_mac_mount_summary` (`[1, 191]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} getfh_calls={} fhopen_calls={} stale_rejects={} mac_mounts={} mac_mount_queries={} vfork_calls={}",
            RXNU_V21_RELEASE_TAG,
            RXNU_V21_MILESTONE_COUNT,
            RXNU_V21_VTD_DOMAINS,
            self.getfh_calls_count(),
            self.fhopen_calls_count(),
            self.stale_rejects_count(),
            self.mac_mounts_count(),
            self.mac_mount_queries_count(),
            self.vfork_calls_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub` / `Phase21Hub` / `Phase22Hub` conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}

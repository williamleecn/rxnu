#![forbid(unsafe_code)]

//! Darwin `#161 getfh`, `#248 fhopen`, `#424 __mac_mount`, `#425 __mac_get_mount`,
//! `#426 __mac_getfsstat` syscall handlers and `sysctl kern.fh_mac_mount_summary` (`[1, 191]`)
//! telemetry for `FhMacMountSubsystem`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use super::{
    compute_mount_extflags, is_valid_getfsstat_flags, FhMacMountSubsystem, FhandleWire,
    User64MountMacHdr, FHANDLE_WIRE_LEN, FHOPEN_FORBIDDEN_O_CREAT, MAX_FH_MAC_PATH_LEN,
    MAX_MOUNT_MAC_LABEL_LEN, MNT_EXT_VALID_MASK, RXNU_V21_MILESTONE_COUNT, RXNU_V21_RELEASE_TAG,
    RXNU_V21_VTD_DOMAINS, STATFS64_F_FLAGS_EXT_OFFSET, STATFS64_WIRE_LEN, SUPERUSER_EUID,
    S_IFDIR_MODE, S_IFMT_MASK, USER64_MAC_HDR_LEN,
};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::{normalize_vfs_path, resolve_cwd_path};

static MOUNT_EXTFLAGS_OVERRIDES: IrqRwLock<BTreeMap<String, u32>> = IrqRwLock::new(BTreeMap::new());

impl FhMacMountSubsystem {
    /// Sets per-mount Darwin 25 `statfs64.f_flags_ext` flags (`MNT_EXT_ROOT_DATA_VOL`, `MNT_EXT_FSKIT`).
    pub fn set_mount_extflags_raw(
        &self,
        caller_euid: u32,
        mount_dir: &str,
        extflags: u32,
    ) -> BsdResult<()> {
        if caller_euid != SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        if mount_dir.is_empty() || !mount_dir.starts_with('/') {
            return Err(Errno::Einval);
        }
        if (extflags & !MNT_EXT_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        let norm_dir = normalize_vfs_path(mount_dir)?;
        let mut map = MOUNT_EXTFLAGS_OVERRIDES.write();
        if extflags == 0 {
            map.remove(&norm_dir);
        } else {
            map.insert(norm_dir, extflags);
        }
        Ok(())
    }

    /// Queries explicitly tracked per-mount Darwin 25 `statfs64.f_flags_ext` flags for `mount_dir`.
    pub fn get_mount_extflags_raw(&self, mount_dir: &str) -> u32 {
        let norm = if mount_dir.starts_with('/') {
            normalize_vfs_path(mount_dir).unwrap_or_else(|_| String::from(mount_dir))
        } else {
            String::from(mount_dir)
        };
        MOUNT_EXTFLAGS_OVERRIDES
            .read()
            .get(&norm)
            .copied()
            .unwrap_or(0)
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
        let flags = frame.arg4_r8 as i32;
        if !is_valid_getfsstat_flags(flags) {
            return Err(Errno::Einval);
        }

        let mounts = proc.vfs.active_mount_entries();
        if buf_va == 0 {
            return Ok(mounts.len() as i64);
        }

        let count = (bufsize / STATFS64_WIRE_LEN).min(mounts.len());
        {
            let mut vm = proc.task.vm.lock();
            for (i, m) in mounts.iter().take(count).enumerate() {
                let mut wire = m.encode_statfs64();
                let ext = compute_mount_extflags(
                    &m.mnton,
                    m.fstype_name,
                    self.get_mount_extflags_raw(&m.mnton),
                );
                wire[STATFS64_F_FLAGS_EXT_OFFSET..STATFS64_F_FLAGS_EXT_OFFSET + 4]
                    .copy_from_slice(&ext.to_le_bytes());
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

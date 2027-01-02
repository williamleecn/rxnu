#![forbid(unsafe_code)]

//! Darwin 144-byte `stat64`, 648-byte `kinfo_proc` & `sysctl` MIB Evaluators
//! (including macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0` `BaseSystem` `/sbin/launchd`,
//! `logd` `bootsessionuuid`, `libsystem_darwin` `os_variant`, `Seatbelt` `kern.sandbox_summary`,
//! `vfs.generic.vfsidlist` `[3, 0, 5]`, `security.mac.amfi.{allow_any_signature,dyld_policy_allow_all}`,
//! `CTL_USER`/`USER_CS_PATH`, `net.inet.{tcp,udp,raw}.pcblist_n`, & Phase LXV `kern.*` `[1, 300..=306]`).

mod darwin_ident;
mod hw_vm_introspect_p66;
mod kern_introspect_p65;
mod kern_introspect_p67;
mod kern_introspect_p68;
mod kern_introspect_p69;
mod kern_introspect_p70;
mod kern_introspect_p71;
mod kern_introspect_p72;
mod kern_introspect_p73;
mod kern_introspect_p74;
mod net_hw_io;

pub(crate) use self::darwin_ident::darwin_var_folder_owner_uid;
pub(super) use self::darwin_ident::{
    encode_darwin_stat64_info, map_sysctl_name_to_mib, resolve_dirfd_path,
};
use self::darwin_ident::resolve_mounted_apfs_os_identity;
pub(super) use self::net_hw_io::write_sysctl_output;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use rxnu_hal::apic::online_cpu_count;

static SYSCTL_INITPROC_SPAWNED: AtomicI32 = AtomicI32::new(0);
static SYSCTL_OSVARIANT_STATUS: AtomicU64 = AtomicU64::new(0);
static SYSCTL_SINGLE_USER_MODE: AtomicI32 = AtomicI32::new(0);
static SYSCTL_MINIMAL_BOOT: AtomicI32 = AtomicI32::new(0);
pub(super) struct SysctlRwVec(rxnu_hal::sync::IrqRwLock<Vec<u8>>);

impl SysctlRwVec {
    const fn new() -> Self {
        Self(rxnu_hal::sync::IrqRwLock::new(Vec::new()))
    }

    #[inline]
    pub(super) fn write(&self) -> rxnu_hal::sync::IrqRwWriteGuard<'_, Vec<u8>> {
        self.0.write()
    }

    /// Read-shared guard for sibling `net_hw_io.rs`.
    #[inline]
    pub(super) fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, Vec<u8>> {
        self.0.read()
    }

    /// Read-shared compatibility wrapper for sibling `net_hw_io.rs`.
    #[inline]
    #[allow(dead_code)]
    pub(super) fn lock(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, Vec<u8>> {
        self.0.read()
    }
}

static SYSCTL_KERN_HOSTNAME: rxnu_hal::sync::IrqRwLock<Vec<u8>> =
    rxnu_hal::sync::IrqRwLock::new(Vec::new());
pub(super) static SYSCTL_HW_MEMPATH: SysctlRwVec = SysctlRwVec::new();

pub fn set_launchd_single_user_mode(enabled: bool) {
    SYSCTL_SINGLE_USER_MODE.store(i32::from(enabled), Ordering::Release);
}

pub(super) fn apply_sysctl_write_if_any(
    proc: &BsdProcess,
    mib: &[i32],
    newp: u64,
    newlen: usize,
) -> BsdResult<()> {
    if newp == 0 || newlen == 0 {
        return Ok(());
    }
    if mib.len() < 2 {
        return Err(Errno::Einval);
    }
    if newlen >= 4 && kern_introspect_p65::try_apply_phase_ctl_wire(proc, mib, newp, newlen) {
        return Ok(());
    }
    let is_root = proc.euid.load(Ordering::Acquire) == 0;
    if !is_root {
        return Err(Errno::Eperm);
    }
    if matches!((mib[0], mib[1]), (1, 1..=4) | (1, 65) | (1, 101) | (1, 103) | (1, 111) | (1, 113) | (1, 118) | (6, 3) | (6, 7) | (6, 24)) {
        return Err(Errno::Eperm);
    }
    if mib == [9, 1, 1, 8] || mib == [9, 1, 1, 9] {
        let enabled = if newlen >= 4 {
            let raw = proc.task.vm.lock().read_user_bytes(newp, 4).map_err(Errno::from_kern_return)?;
            i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != 0
        } else {
            let raw = proc.task.vm.lock().read_user_bytes(newp, 1).map_err(Errno::from_kern_return)?;
            raw[0] != 0
        };
        if mib[3] == 8 {
            crate::amfi::set_amfi_allow_any_signature(enabled);
        } else {
            crate::amfi::set_amfi_dyld_policy_allow_all(enabled);
        }
        return Ok(());
    }
    if (mib[0], mib[1]) == (1, 10) {
        if newlen > 256 {
            return Err(Errno::Enametoolong);
        }
        let mut raw = proc.task.vm.lock().read_user_bytes(newp, newlen).map_err(Errno::from_kern_return)?;
        if let Some(nul) = raw.iter().position(|&b| b == 0) {
            raw.truncate(nul + 1);
        } else {
            raw.push(0);
        }
        *SYSCTL_KERN_HOSTNAME.write() = raw;
        return Ok(());
    }
    if (mib[0], mib[1]) == (1, 293) {
        let take = newlen.min(256);
        let raw = proc.task.vm.lock().read_user_bytes(newp, take).map_err(Errno::from_kern_return)?;
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let pat = core::str::from_utf8(&raw[..end]).unwrap_or("").trim();
        crate::sched::rxnu_trace::set_trace_comm(pat);
        return Ok(());
    }
    if (mib[0], mib[1]) == (6, 114) {
        let take = newlen.min(1024);
        let mut raw = proc.task.vm.lock().read_user_bytes(newp, take).map_err(Errno::from_kern_return)?;
        if !raw.ends_with(&[0]) {
            raw.push(0);
        }
        *SYSCTL_HW_MEMPATH.write() = raw;
        return Ok(());
    }
    if newlen < 4 {
        let _ = proc.task.vm.lock().read_user_bytes(newp, newlen).map_err(Errno::from_kern_return)?;
        return Ok(());
    }
    if (mib[0], mib[1]) == (1, 108) && newlen >= 8 && proc.pid == 1 {
        let raw8 = proc.task.vm.lock().read_user_bytes(newp, 8).map_err(Errno::from_kern_return)?;
        SYSCTL_OSVARIANT_STATUS.store(u64::from_le_bytes(raw8.try_into().unwrap()), Ordering::Release);
        return Ok(());
    }
    let raw = proc.task.vm.lock().read_user_bytes(newp, 4).map_err(Errno::from_kern_return)?;
    let val = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    match (mib[0], mib[1]) {
        (1, 105) if proc.pid == 1 => SYSCTL_SINGLE_USER_MODE.store(val, Ordering::Release),
        (1, 109) if proc.pid == 1 => SYSCTL_MINIMAL_BOOT.store(val, Ordering::Release),
        (1, 110) if proc.pid == 1 => SYSCTL_INITPROC_SPAWNED.store(val, Ordering::Release),
        (1, 290) => crate::sched::rxnu_trace::set_trace_pid(val),
        (1, 292) => crate::sched::rxnu_trace::set_trace_flags(val as u32),
        (1, 361) => crate::sched::boot_audit::control_from_sysctl(val),
        (1, 299) if proc.pid == 1 && val != 0 => proc.vfs.os_reason.mark_launchd_fast_logout(),
        (1, 143) if val == 1 => {
            let _ = rxnu_hal::sync::run_kernel_lock_selftest();
        }
        (1, 150) if val == 1 => {
            let _ = crate::vfs::trigger_hw_vnet_probe();
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn evaluate_sysctl_mib(
    proc: &BsdProcess,
    mib: &[i32],
    is_native: bool,
) -> BsdResult<(Vec<u8>, bool)> {
    if mib.len() < 2 {
        return Err(Errno::Einval);
    }
    match (mib[0], mib[1]) {
        (0, 100) => {
            if mib.get(2).copied().unwrap_or(0) < 0 {
                return Err(Errno::Esrch);
            }
            Ok((0i32.to_le_bytes().to_vec(), true))
        }
        (1, 1) => Ok((b"Darwin\0".to_vec(), false)),
        (1, 2) => {
            if let Some(id) = resolve_mounted_apfs_os_identity(&proc.vfs) {
                return Ok((id.osrelease_nul, false));
            }
            Ok((if is_native { b"24.2.0\0".to_vec() } else { b"24.0.0\0".to_vec() }, false))
        }
        (1, 3) => Ok((199506i32.to_le_bytes().to_vec(), true)),
        (1, 4) => {
            if let Some(id) = resolve_mounted_apfs_os_identity(&proc.vfs) {
                return Ok((id.kern_version_nul, false));
            }
            let ver = if is_native {
                &b"Darwin Kernel Version 24.2.0: RXNU v40.0.0 Pure-Rust x86_64 Framekernel\0"[..]
            } else {
                &b"RXNU Kernel Version 4.0.0: RXNU v40.0.0 Pure-Rust x86_64 Framekernel\0"[..]
            };
            Ok((ver.to_vec(), false))
        }
        (1, 5) => Ok((65536i32.to_le_bytes().to_vec(), true)),
        (1, 6) => Ok((1024i32.to_le_bytes().to_vec(), true)),
        (1, 7) => Ok((12288i32.to_le_bytes().to_vec(), true)),
        (1, 8) => Ok((262_144i32.to_le_bytes().to_vec(), true)),
        (1, 9) => Ok((0i32.to_le_bytes().to_vec(), true)),
        (1, 10) => {
            let h = SYSCTL_KERN_HOSTNAME.read();
            Ok((if h.is_empty() { b"rxnu-q35.local\0".to_vec() } else { h.clone() }, false))
        }
        (1, 11) => Ok((0i32.to_le_bytes().to_vec(), true)),
        (1, 14) => {
            if mib.len() == 2 && !is_native {
                Ok((proc.vfs.format_proc_table(), false))
            } else {
                let what = mib.get(2).copied().unwrap_or(0);
                let arg = mib.get(3).copied().unwrap_or(0);
                Ok((crate::macos_cli_top_ps::encode_kern_proc_kinfo_list(&proc.vfs, what, arg), false))
            }
        }
        (1, 18) => Ok((16i32.to_le_bytes().to_vec(), true)),
        (1, 20) => Ok((1i32.to_le_bytes().to_vec(), true)),
        (1, 21) => {
            let (sec, _) = rxnu_hal::time::wall_clock_unix_us();
            let mut tv = [0u8; 16];
            tv[0..8].copy_from_slice(&sec.saturating_sub(5).to_le_bytes());
            Ok((tv.to_vec(), false))
        }
        (1, 29) => Ok((10240i32.to_le_bytes().to_vec(), true)),
        (1, 30) => Ok((512i32.to_le_bytes().to_vec(), true)),
        (1, 38) | (1, 49) => {
            let target_pid = mib.get(2).copied().unwrap_or(proc.pid as i32) as u32;
            Ok((crate::macos_cli_top_ps::encode_kern_procargs2(&proc.vfs, target_pid)?, false))
        }
        (1, 100) => Ok((b"normal\0".to_vec(), false)),
        (1, 59) => Ok((proc.user_stack_top.load(Ordering::Acquire).to_le_bytes().to_vec(), true)),
        (1, 65) => {
            if let Some(id) = resolve_mounted_apfs_os_identity(&proc.vfs) {
                return Ok((id.osversion_nul, false));
            }
            Ok((b"24C101\0".to_vec(), false))
        }
        (1, 71) => Ok((0i32.to_le_bytes().to_vec(), true)),
        (1, 101) => {
            if let Some(id) = resolve_mounted_apfs_os_identity(&proc.vfs) {
                return Ok((id.osproductversion_nul, false));
            }
            let mut fallback = Vec::from(&b"15"[..]);
            fallback.extend_from_slice(b".2\0");
            Ok((fallback, false))
        }
        (1, 102) => {
            let single_user = SYSCTL_SINGLE_USER_MODE.load(Ordering::Acquire) != 0;
            Ok((super::sysctl_phase25::resolve_live_kern_bootargs(single_user), false))
        }
        (1, 103) | (1, 118) => Ok((b"52584E55-1502-6000-8000-001122334455\0".to_vec(), false)),
        (1, 104) => Ok((0i32.to_le_bytes().to_vec(), true)),
        (1, 105) => Ok((SYSCTL_SINGLE_USER_MODE.load(Ordering::Acquire).to_le_bytes().to_vec(), true)),
        (1, 106) => Ok((1i32.to_le_bytes().to_vec(), true)),
        (1, 107) => Ok((b"\0".to_vec(), false)),
        (1, 108) => Ok((SYSCTL_OSVARIANT_STATUS.load(Ordering::Acquire).to_le_bytes().to_vec(), true)),
        (1, 109) => Ok((SYSCTL_MINIMAL_BOOT.load(Ordering::Acquire).to_le_bytes().to_vec(), true)),
        (1, 110) => Ok((SYSCTL_INITPROC_SPAWNED.load(Ordering::Acquire).to_le_bytes().to_vec(), true)),
        (1, 111) => Ok((b"/\0".to_vec(), false)),
        (1, 112) => Ok((b"Release\0".to_vec(), false)),
        (1, 113) => {
            if let Some(ios) =
                resolve_mounted_apfs_os_identity(&proc.vfs).and_then(|id| id.iossupportversion_nul)
            {
                return Ok((ios, false));
            }
            Ok((b"18.2\0".to_vec(), false))
        }
        (1, 114) => {
            let flags: u64 = if proc.vfs.mounted_hfsplus_root().is_some() { 0x0000_0008 } else { 0 };
            Ok((flags.to_le_bytes().to_vec(), true))
        }
        (1, 115) => Ok((b"release\0".to_vec(), false)),
        (1, 116) => Ok((proc.vfs.oslog.msgbuf_limit_i32().to_le_bytes().to_vec(), true)),
        (1, 117) => Ok((0u32.to_le_bytes().to_vec(), true)),
        (1, 119) => Ok(((rxnu_hal::time::monotonic_ns() / 1_000).to_le_bytes().to_vec(), true)),
        (1, 120) => Ok(((rxnu_hal::time::monotonic_ns() / 1_000_000_000).to_le_bytes().to_vec(), true)),
        (1, 121) => Ok(([0u8; 16].to_vec(), false)),
        (1, 122) => Ok((0u64.to_le_bytes().to_vec(), true)),
        (1, 123) => {
            let mut b = proc.vfs.oslog.snapshot_msgbuf_bytes();
            if !b.ends_with(&[0]) {
                b.push(0);
            }
            Ok((b, false))
        }
        (1, 124) | (1, 125) | (1, 126) => {
            let ncpus = (online_cpu_count().max(1) as usize).min(rxnu_hal::smp_tlb::MAX_SMP_CPUS);
            let mut s = alloc::string::String::new();
            for slot in 0..ncpus {
                if slot > 0 {
                    s.push(' ');
                }
                let val = match mib[1] {
                    124 => rxnu_hal::smp_tlb::cpu_ring3_dispatch_count(slot),
                    125 => rxnu_hal::smp_tlb::cpu_preempt_syscall_count(slot),
                    _ => rxnu_hal::smp_tlb::cpu_preempt_tick_count(slot),
                };
                s.push_str(&alloc::format!("cpu{}={}", slot, val));
            }
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 127) => {
            let xid = proc.vfs.apfs_data_volume_telemetry().map(|(_, x, ..)| x).unwrap_or(0);
            Ok((xid.to_le_bytes().to_vec(), true))
        }
        (1, leaf @ 128..=288) => {
            super::sysctl_phase25::try_resolve_phase_summary_oid(proc, leaf)
                .unwrap_or(Err(Errno::Enoent))
        }
        (1, 289) => Ok((Vec::new(), false)),
        (1, 290) => Ok((crate::sched::rxnu_trace::get_trace_pid().to_le_bytes().to_vec(), true)),
        (1, 291) => {
            let mut b = crate::sched::rxnu_trace::format_trace_dump().into_bytes();
            b.push(0);
            Ok((b, false))
        }
        (1, 292) => Ok((crate::sched::rxnu_trace::get_trace_flags().to_le_bytes().to_vec(), true)),
        (1, 293) => {
            let mut b = crate::sched::rxnu_trace::get_trace_comm().into_bytes();
            b.push(0);
            Ok((b, false))
        }
        (1, 295) => {
            if mib.get(2).copied().unwrap_or(0) < 0 {
                return Err(Errno::Esrch);
            }
            Ok((0x0100_0007u32.to_le_bytes().to_vec(), true))
        }
        (1, 296) => Ok((1i32.to_le_bytes().to_vec(), true)),
        (1, 297) | (1, 298) => Ok((0u64.to_le_bytes().to_vec(), true)),
        (1, 299) => Ok((i32::from(proc.vfs.os_reason.is_launchd_fast_logout()).to_le_bytes().to_vec(), true)),
        (1, leaf @ 300..=306) => kern_introspect_p65::try_evaluate_kern_p65(proc, leaf),
        (1, leaf @ 307..=312) => hw_vm_introspect_p66::try_evaluate_kern_p66(proc, leaf),
        (1, leaf @ 313..=318) => kern_introspect_p67::try_evaluate_kern_p67(proc, leaf),
        (1, leaf @ 319..=324) => kern_introspect_p68::try_evaluate_kern_p68(proc, leaf),
        (1, leaf @ 325..=330) => kern_introspect_p69::try_evaluate_kern_p69(proc, leaf),
        (1, leaf @ 331..=336) => kern_introspect_p70::try_evaluate_kern_p70(proc, leaf),
        (1, leaf @ 337..=342) => kern_introspect_p71::try_evaluate_kern_p71(proc, leaf),
        (1, leaf @ 343..=348) => kern_introspect_p72::try_evaluate_kern_p72(proc, leaf),
        (1, leaf @ 349..=354) => kern_introspect_p73::try_evaluate_kern_p73(proc, leaf),
        (1, leaf @ 355..=360) => kern_introspect_p74::try_evaluate_kern_p74(proc, leaf),
        (1, 361) => Ok((crate::sched::boot_audit::get_enabled_i32().to_le_bytes().to_vec(), true)),
        (1, 362) => {
            let mut b = crate::sched::boot_audit::format_summary().into_bytes();
            b.push(0);
            Ok((b, false))
        }
        (1, 363) => {
            let mut b = crate::sched::boot_audit::format_execs().into_bytes();
            b.push(0);
            Ok((b, false))
        }
        (1, 364) => {
            let mut b = crate::sched::boot_audit::format_files().into_bytes();
            b.push(0);
            Ok((b, false))
        }
        (1, 365) => {
            let mut b = crate::sched::boot_audit::format_dsc_map().into_bytes();
            b.push(0);
            Ok((b, false))
        }
        (1, 366) => {
            let mut b = crate::sched::boot_audit::format_dsc_ranges().into_bytes();
            b.push(0);
            Ok((b, false))
        }
        (3, 0) if mib == [3, 0, 5] => Ok((proc.vfs.encode_vfsidlist_bytes(), false)),
        _ => net_hw_io::evaluate_non_kern_sysctl_mib(proc, mib, is_native),
    }
}

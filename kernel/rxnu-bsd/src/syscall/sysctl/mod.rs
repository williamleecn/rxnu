#![forbid(unsafe_code)]

//! Darwin 144-byte `stat64`, 648-byte `kinfo_proc` & `sysctl` MIB Evaluators
//! (including macOS 15.2 `BaseSystem` `/sbin/launchd`, `logd` `bootsessionuuid`,
//! `libsystem_darwin` `os_variant`, `Seatbelt` `kern.sandbox_summary`,
//! `kern.dylib_cache_summary`, `kern.virtio_rng_summary`, `kern.fsevents_summary`,
//! `CTL_USER`/`USER_CS_PATH` (`confstr`), & `net.inet.{tcp,udp,raw}.pcblist_n` MIBs).

mod darwin_ident;

pub(super) use self::darwin_ident::{
    encode_darwin_stat64_info, map_sysctl_name_to_mib, resolve_dirfd_path,
};
use self::darwin_ident::resolve_mounted_apfs_os_identity;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::{execute_hw_ping, query_hw_ifconfig};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use rxnu_hal::apic::online_cpu_count;

static SYSCTL_INITPROC_SPAWNED: AtomicI32 = AtomicI32::new(0);
static SYSCTL_OSVARIANT_STATUS: AtomicU64 = AtomicU64::new(0);
static SYSCTL_SINGLE_USER_MODE: AtomicI32 = AtomicI32::new(0);
static SYSCTL_MINIMAL_BOOT: AtomicI32 = AtomicI32::new(0);
static SYSCTL_HW_MEMPATH: rxnu_hal::sync::IrqSpinLock<Vec<u8>> =
    rxnu_hal::sync::IrqSpinLock::new(Vec::new());

pub fn set_launchd_single_user_mode(enabled: bool) {
    SYSCTL_SINGLE_USER_MODE.store(i32::from(enabled), Ordering::Release);
}

pub(super) fn apply_sysctl_write_if_any(
    proc: &BsdProcess,
    mib: &[i32],
    newp: u64,
    newlen: usize,
) {
    if newp == 0 || newlen == 0 || mib.len() < 2 {
        return;
    }
    if (mib[0], mib[1]) == (6, 114) {
        let take = newlen.min(1024);
        if let Ok(mut raw) = proc.task.vm.lock().read_user_bytes(newp, take) {
            if !raw.ends_with(&[0]) {
                raw.push(0);
            }
            *SYSCTL_HW_MEMPATH.lock() = raw;
        }
        return;
    }
    if newlen < 4 {
        return;
    }
    if (mib[0], mib[1]) == (1, 209)
        && newlen >= crate::thread_rt_workgroup::THREAD_RT_CTL_WIRE_LEN
    {
        if let Ok(raw24) = proc
            .task
            .vm
            .lock()
            .read_user_bytes(newp, crate::thread_rt_workgroup::THREAD_RT_CTL_WIRE_LEN)
        {
            let _ = proc
                .vfs
                .phase26
                .thread_rt_workgroup
                .apply_sysctl_ctl_wire(proc.pid, &raw24);
        }
        return;
    }
    if (mib[0], mib[1]) == (1, 214) && newlen >= crate::atm_bank_voucher::ATM_BANK_CTL_WIRE_LEN {
        if let Ok(raw24) = proc
            .task
            .vm
            .lock()
            .read_user_bytes(newp, crate::atm_bank_voucher::ATM_BANK_CTL_WIRE_LEN)
        {
            let _ = proc
                .vfs
                .phase27
                .atm_bank_voucher
                .apply_sysctl_ctl_wire(proc.pid, &raw24);
        }
        return;
    }
    if (mib[0], mib[1]) == (1, 217) && newlen >= crate::mk_timer_sem::MK_TIMER_SEM_CTL_WIRE_LEN {
        if let Ok(raw24) = proc
            .task
            .vm
            .lock()
            .read_user_bytes(newp, crate::mk_timer_sem::MK_TIMER_SEM_CTL_WIRE_LEN)
        {
            let _ = proc
                .vfs
                .phase28
                .mk_timer_sem
                .apply_sysctl_ctl_wire(proc.pid, &raw24);
        }
        return;
    }
    if (mib[0], mib[1]) == (1, 219)
        && newlen >= crate::dyld_named_entry::DYLD_NAMED_CTL_WIRE_LEN
    {
        if let Ok(raw24) = proc
            .task
            .vm
            .lock()
            .read_user_bytes(newp, crate::dyld_named_entry::DYLD_NAMED_CTL_WIRE_LEN)
        {
            let _ = proc
                .vfs
                .phase28
                .dyld_named_entry
                .apply_sysctl_ctl_wire(proc.pid, &raw24);
        }
        return;
    }
    if (mib[0], mib[1]) == (1, 222) && newlen >= crate::mach_clock_rpc::MACH_CLOCK_CTL_WIRE_LEN {
        if let Ok(raw24) = proc
            .task
            .vm
            .lock()
            .read_user_bytes(newp, crate::mach_clock_rpc::MACH_CLOCK_CTL_WIRE_LEN)
        {
            let _ = proc
                .vfs
                .phase29
                .mach_clock_rpc
                .apply_sysctl_ctl_wire(proc.pid, &raw24);
        }
        return;
    }
    if (mib[0], mib[1]) == (1, 108) && newlen >= 8 && proc.pid == 1 {
        if let Ok(raw8) = proc.task.vm.lock().read_user_bytes(newp, 8) {
            let v64 = u64::from_le_bytes(raw8.try_into().unwrap());
            SYSCTL_OSVARIANT_STATUS.store(v64, Ordering::Release);
        }
        return;
    }
    let Ok(raw) = proc.task.vm.lock().read_user_bytes(newp, 4) else {
        return;
    };
    let val = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    match (mib[0], mib[1]) {
        (1, 105) if proc.pid == 1 => SYSCTL_SINGLE_USER_MODE.store(val, Ordering::Release),
        (1, 109) if proc.pid == 1 => SYSCTL_MINIMAL_BOOT.store(val, Ordering::Release),
        (1, 110) if proc.pid == 1 => SYSCTL_INITPROC_SPAWNED.store(val, Ordering::Release),
        (1, 299) if proc.pid == 1 && val != 0 => proc.vfs.os_reason.mark_launchd_fast_logout(),
        (1, 143) if val == 1 => {
            let _ = rxnu_hal::sync::run_kernel_lock_selftest();
        }
        (1, 150) if val == 1 => {
            let _ = crate::vfs::trigger_hw_vnet_probe();
        }
        _ => {}
    }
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
            if let Some(&target_pid) = mib.get(2) {
                if target_pid < 0 {
                    return Err(Errno::Esrch);
                }
            }
            Ok((0i32.to_le_bytes().to_vec(), true))
        }
        (1, 1) => Ok((b"Darwin\0".to_vec(), false)),
        (1, 2) => {
            if let Some(id) = resolve_mounted_apfs_os_identity(&proc.vfs) {
                return Ok((id.osrelease_nul, false));
            }
            Ok((
                if is_native {
                    b"24.2.0\0".to_vec()
                } else {
                    b"24.0.0\0".to_vec()
                },
                false,
            ))
        }
        (1, 3) => Ok((199506i32.to_le_bytes().to_vec(), true)),
        (1, 4) => {
            if let Some(id) = resolve_mounted_apfs_os_identity(&proc.vfs) {
                return Ok((id.kern_version_nul, false));
            }
            Ok((
                if is_native {
                    b"Darwin Kernel Version 24.2.0: RXNU v40.0.0 Pure-Rust x86_64 Framekernel\0"
                        .to_vec()
                } else {
                    b"RXNU Kernel Version 4.0.0: RXNU v40.0.0 Pure-Rust x86_64 Framekernel\0"
                        .to_vec()
                },
                false,
            ))
        }
        (1, 5) => Ok((65536i32.to_le_bytes().to_vec(), true)),
        (1, 6) => Ok((1024i32.to_le_bytes().to_vec(), true)),
        (1, 7) => Ok((12288i32.to_le_bytes().to_vec(), true)),
        (1, 8) => Ok((262_144i32.to_le_bytes().to_vec(), true)),
        (1, 9) => Ok((0i32.to_le_bytes().to_vec(), true)),
        (1, 10) => Ok((b"rxnu-q35.local\0".to_vec(), false)),
        (1, 11) => Ok((0i32.to_le_bytes().to_vec(), true)),
        (1, 14) => {
            if mib.len() == 2 && !is_native {
                Ok((proc.vfs.format_proc_table(), false))
            } else {
                let what = mib.get(2).copied().unwrap_or(0);
                let arg = mib.get(3).copied().unwrap_or(0);
                Ok((
                    crate::macos_cli_top_ps::encode_kern_proc_kinfo_list(&proc.vfs, what, arg),
                    false,
                ))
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
            Ok((
                crate::macos_cli_top_ps::encode_kern_procargs2(&proc.vfs, target_pid)?,
                false,
            ))
        }
        (1, 100) => Ok((b"normal\0".to_vec(), false)),
        (1, 59) => {
            let ustack = proc.user_stack_top.load(Ordering::Acquire);
            Ok((ustack.to_le_bytes().to_vec(), true))
        }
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
            Ok((b"15.2\0".to_vec(), false))
        }
        (1, 102) => {
            let single_user = SYSCTL_SINGLE_USER_MODE.load(Ordering::Acquire) != 0;
            Ok((
                super::sysctl_phase25::resolve_live_kern_bootargs(single_user),
                false,
            ))
        }
        (1, 103) | (1, 118) => Ok((b"52584E55-1502-6000-8000-001122334455\0".to_vec(), false)),
        (1, 104) => Ok((0i32.to_le_bytes().to_vec(), true)),
        (1, 105) => Ok((
            SYSCTL_SINGLE_USER_MODE
                .load(Ordering::Acquire)
                .to_le_bytes()
                .to_vec(),
            true,
        )),
        (1, 106) => Ok((1i32.to_le_bytes().to_vec(), true)),
        (1, 107) => Ok((b"\0".to_vec(), false)),
        (1, 108) => {
            let status = SYSCTL_OSVARIANT_STATUS.load(Ordering::Acquire);
            Ok((status.to_le_bytes().to_vec(), true))
        }
        (1, 109) => Ok((
            SYSCTL_MINIMAL_BOOT
                .load(Ordering::Acquire)
                .to_le_bytes()
                .to_vec(),
            true,
        )),
        (1, 110) => Ok((
            SYSCTL_INITPROC_SPAWNED
                .load(Ordering::Acquire)
                .to_le_bytes()
                .to_vec(),
            true,
        )),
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
            let flags: u64 = if proc.vfs.mounted_hfsplus_root().is_some() {
                0x0000_0008
            } else {
                0
            };
            Ok((flags.to_le_bytes().to_vec(), true))
        }
        (1, 115) => Ok((b"release\0".to_vec(), false)),
        (1, 116) => Ok((proc.vfs.oslog.msgbuf_limit_i32().to_le_bytes().to_vec(), true)),
        (1, 117) => Ok((0u32.to_le_bytes().to_vec(), true)),
        (1, 119) => {
            let us = rxnu_hal::time::monotonic_ns() / 1_000;
            Ok((us.to_le_bytes().to_vec(), true))
        }
        (1, 120) => {
            let secs = rxnu_hal::time::monotonic_ns() / 1_000_000_000;
            Ok((secs.to_le_bytes().to_vec(), true))
        }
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
            let xid = proc
                .vfs
                .apfs_data_volume_telemetry()
                .map(|(_, x, ..)| x)
                .unwrap_or(0);
            Ok((xid.to_le_bytes().to_vec(), true))
        }
        (1, leaf @ 128..=288) => {
            super::sysctl_phase25::try_resolve_phase_summary_oid(proc, leaf)
                .unwrap_or(Err(Errno::Enoent))
        }
        (1, 289) => Ok((Vec::new(), false)),
        (1, 295) => {
            if let Some(&target_pid) = mib.get(2) {
                if target_pid < 0 {
                    return Err(Errno::Esrch);
                }
            }
            Ok((0x0100_0007u32.to_le_bytes().to_vec(), true))
        }
        (1, 296) => Ok((1i32.to_le_bytes().to_vec(), true)),
        (1, 297) | (1, 298) => Ok((0u64.to_le_bytes().to_vec(), true)),
        (1, 299) => Ok((
            i32::from(proc.vfs.os_reason.is_launchd_fast_logout())
                .to_le_bytes()
                .to_vec(),
            true,
        )),
        (2, 2) => {
            let mut la = [0u8; 24];
            la[0..4].copy_from_slice(&450u32.to_le_bytes());
            la[4..8].copy_from_slice(&368u32.to_le_bytes());
            la[8..12].copy_from_slice(&307u32.to_le_bytes());
            la[16..24].copy_from_slice(&2048u64.to_le_bytes());
            Ok((la.to_vec(), false))
        }
        (2, 5) => {
            let mut sw = [0u8; 32];
            sw[24..28].copy_from_slice(&4096u32.to_le_bytes());
            sw[28..32].copy_from_slice(&1u32.to_le_bytes());
            Ok((sw.to_vec(), false))
        }
        (3, 1) => Ok((proc.vfs.format_df_table(), false)),
        (4, 2) => {
            let proto = mib.get(2).copied().unwrap_or(0);
            let leaf = mib.get(3).copied().unwrap_or(0);
            match (proto, leaf) {
                (6, 301) => Ok((
                    proc.vfs.net_stack.encode_pcblist_n(rxnu_net::IPPROTO_TCP),
                    false,
                )),
                (17, 301) => Ok((
                    proc.vfs.net_stack.encode_pcblist_n(rxnu_net::IPPROTO_UDP),
                    false,
                )),
                (0, 301) => Ok((
                    proc.vfs.net_stack.encode_pcblist_n(rxnu_net::IPPROTO_ICMP),
                    false,
                )),
                (6, 302) | (17, 302) | (0, 302) => Ok((vec![0u8; 512], false)),
                (0, 1) => Ok((0i32.to_le_bytes().to_vec(), true)),
                _ => Err(Errno::Enoent),
            }
        }
        (4, 17) => {
            if !is_native && mib.len() == 2 {
                Ok((query_hw_ifconfig(), false))
            } else {
                let af = mib.get(3).copied().unwrap_or(0);
                let op = mib.get(4).copied().unwrap_or(rxnu_net::NET_RT_IFLIST2);
                let if_idx = mib.get(5).copied().unwrap_or(0).max(0) as u16;
                Ok((
                    proc.vfs
                        .net_stack
                        .encode_net_rt_sysctl_filtered(op, af, if_idx),
                    false,
                ))
            }
        }
        (4, 18) => {
            let ip = if mib.len() >= 3 {
                (mib[2] as u32).to_be_bytes()
            } else {
                [10, 0, 3, 2]
            };
            let seq = if mib.len() >= 4 { mib[3] as u16 } else { 1 };
            let (ok, rtt_us) = execute_hw_ping(ip, seq);
            let mut b = Vec::with_capacity(16);
            b.extend_from_slice(&ok.to_le_bytes());
            b.extend_from_slice(&rtt_us.to_le_bytes());
            Ok((b, false))
        }
        (4, 30) => {
            let leaf = mib.get(3).copied().unwrap_or(0);
            match leaf {
                1 => Ok((0i32.to_le_bytes().to_vec(), true)),
                302 => Ok((vec![0u8; 512], false)),
                _ => Err(Errno::Enoent),
            }
        }
        (6, 1) => Ok((b"x86_64\0".to_vec(), false)),
        (6, 2) => Ok((b"MacPro7,1\0".to_vec(), false)),
        (6, 3) | (6, 25) => {
            let cpus = (online_cpu_count().max(1) as i32).to_le_bytes();
            Ok((cpus.to_vec(), true))
        }
        (6, 4) => Ok((1234i32.to_le_bytes().to_vec(), true)),
        (6, 5) | (6, 6) => Ok(((2048u64 * 1024 * 1024).to_le_bytes().to_vec(), true)),
        (6, 7) => Ok((4096u64.to_le_bytes().to_vec(), true)),
        (6, 24) | (6, 240) => Ok((
            crate::macos_cli_top_ps::live_hw_memsize_bytes()
                .to_le_bytes()
                .to_vec(),
            true,
        )),
        (6, 101) => Ok((0x0100_0007u32.to_le_bytes().to_vec(), true)),
        (6, 102) => Ok((3u32.to_le_bytes().to_vec(), true)),
        (6, 103) => Ok((1u32.to_le_bytes().to_vec(), true)),
        (6, 104) => Ok((0x6B5A_4CD2u32.to_le_bytes().to_vec(), true)),
        (6, 105) => Ok((64u64.to_le_bytes().to_vec(), true)),
        (6, 106) => Ok((32768u64.to_le_bytes().to_vec(), true)),
        (6, 107) => Ok((262144u64.to_le_bytes().to_vec(), true)),
        (6, 108) => Ok((1u32.to_le_bytes().to_vec(), true)),
        (6, 109) => Ok((0u32.to_le_bytes().to_vec(), true)),
        (6, 110) => Ok((b"RXNU Virtual x86_64 CPU\0".to_vec(), false)),
        (6, 111) => Ok((b"Mac\0".to_vec(), false)),
        (6, 112) => Ok((1_000_000_000u64.to_le_bytes().to_vec(), true)),
        (6, 113) => Ok((0u32.to_le_bytes().to_vec(), true)),
        (6, 114) => {
            let g = SYSCTL_HW_MEMPATH.lock();
            if g.is_empty() {
                Ok((b"\0".to_vec(), false))
            } else {
                Ok((g.clone(), false))
            }
        }
        (7, _) | (9, _) => super::sysctl_phase25::try_evaluate_wave13_sysctl_mib(mib)
            .unwrap_or(Err(Errno::Enoent)),
        (8, 1) => Ok((b"/usr/bin:/bin:/usr/sbin:/sbin\0".to_vec(), false)),
        (8, leaf @ 2..=20) => {
            let v: i32 = match leaf {
                2 | 4 => 99,
                3 | 8 => 2048,
                5 => 1000,
                6 => 2,
                7 => 32,
                9 | 20 => 255,
                10 => 200112,
                14 | 15 => 0,
                19 => 20,
                _ => 1,
            };
            Ok((v.to_le_bytes().to_vec(), true))
        }
        _ => Err(Errno::Enoent),
    }
}

pub(super) fn write_sysctl_output(
    proc: &BsdProcess,
    oldp: u64,
    oldlenp: u64,
    val_bytes: &[u8],
    is_numeric: bool,
) -> BsdResult<i64> {
    if oldp == 0 && oldlenp == 0 {
        return Ok(0);
    }
    let mut vm = proc.task.vm.lock();
    let caller_cap = if oldlenp != 0 {
        let b = vm
            .read_user_bytes(oldlenp, 8)
            .map_err(Errno::from_kern_return)?;
        Some(u64::from_le_bytes(b.try_into().unwrap()) as usize)
    } else {
        None
    };

    if oldp == 0 {
        let reported = if is_numeric {
            if let Some(cap) = caller_cap {
                if cap == 4 || cap == 8 {
                    cap
                } else {
                    val_bytes.len()
                }
            } else {
                val_bytes.len()
            }
        } else {
            val_bytes.len()
        };
        if oldlenp != 0 {
            vm.write_user_bytes(oldlenp, &(reported as u64).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        return Ok(0);
    }

    if is_numeric {
        let cap = caller_cap.unwrap_or(val_bytes.len());
        if cap == 4 && val_bytes.len() >= 4 {
            vm.write_user_bytes(oldp, &val_bytes[0..4])
                .map_err(Errno::from_kern_return)?;
            if oldlenp != 0 {
                vm.write_user_bytes(oldlenp, &4u64.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(0);
        } else if cap == 8 && val_bytes.len() == 4 {
            let mut ext = [0u8; 8];
            ext[0..4].copy_from_slice(val_bytes);
            vm.write_user_bytes(oldp, &ext)
                .map_err(Errno::from_kern_return)?;
            if oldlenp != 0 {
                vm.write_user_bytes(oldlenp, &8u64.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(0);
        }
    }

    let copy_len = match caller_cap {
        Some(cap) => val_bytes.len().min(cap),
        None => val_bytes.len(),
    };
    if copy_len > 0 {
        vm.write_user_bytes(oldp, &val_bytes[..copy_len])
            .map_err(Errno::from_kern_return)?;
    }
    if oldlenp != 0 {
        vm.write_user_bytes(oldlenp, &(val_bytes.len() as u64).to_le_bytes())
            .map_err(Errno::from_kern_return)?;
    }
    if let Some(cap) = caller_cap {
        if cap < val_bytes.len() {
            return Err(Errno::Enomem);
        }
    }
    Ok(0)
}

#![forbid(unsafe_code)]

//! Extracted `CTL_VM`, `CTL_VFS`, `CTL_NET`, `CTL_HW`, `CTL_MACHDEP`, `CTL_USER`,
//! Darwin 25 `security.mac.amfi.*` (`[9, 1, 1, 8..=9]`) MIB Evaluators, and
//! `write_sysctl_output` User-Buffer Formatter (`Phase LXII` / `M306`).

use super::SYSCTL_HW_MEMPATH;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::{execute_hw_ping, query_hw_ifconfig};
use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::apic::online_cpu_count;

pub(super) fn evaluate_non_kern_sysctl_mib(
    proc: &BsdProcess,
    mib: &[i32],
    is_native: bool,
) -> BsdResult<(Vec<u8>, bool)> {
    match (mib[0], mib[1]) {
        (2, 2) => Ok((super::hw_vm_introspect_p66::encode_vm_loadavg(), false)),
        (2, 5) => Ok((super::hw_vm_introspect_p66::encode_vm_swapusage(), false)),
        (2, 10) => {
            let free_pages = (crate::rlimit_ledger::available_physical_memory_bytes()
                / (rxnu_hal::mm::PAGE_SIZE as u64))
                .min(u32::MAX as u64) as u32;
            Ok((free_pages.to_le_bytes().to_vec(), true))
        }
        (2, 11) => Ok((0u32.to_le_bytes().to_vec(), true)),
        (2, 12) => {
            let active = (rxnu_hal::mm::allocated_frame_count() as u64).min(u32::MAX as u64) as u32;
            Ok((active.to_le_bytes().to_vec(), true))
        }
        (2, 13) => {
            let inactive = ((rxnu_hal::mm::allocated_frame_count() / 4) as u64).min(u32::MAX as u64) as u32;
            Ok((inactive.to_le_bytes().to_vec(), true))
        }
        (2, 14) => Ok((0u32.to_le_bytes().to_vec(), true)),
        (2, 15) => {
            let wired = ((rxnu_hal::mm::allocated_frame_count() / 2) as u64).min(u32::MAX as u64) as u32;
            Ok((wired.to_le_bytes().to_vec(), true))
        }
        (2, 16) => Ok((4i32.to_le_bytes().to_vec(), true)),
        (2, 17) => {
            let purgeable = proc
                .vfs
                .phase25
                .mach_vm_purgable
                .live_purgeable_pages()
                .min(u32::MAX as u64) as u32;
            Ok((purgeable.to_le_bytes().to_vec(), true))
        }
        (2, 18) => {
            let pageable_internal =
                (rxnu_hal::mm::allocated_frame_count() as u64).min(u32::MAX as u64) as u32;
            Ok((pageable_internal.to_le_bytes().to_vec(), true))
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
        (6, 7) => Ok((4096i32.to_le_bytes().to_vec(), true)),
        (6, 24) | (6, 240) => Ok((
            crate::macos_cli_top_ps::live_hw_memsize_bytes()
                .to_le_bytes()
                .to_vec(),
            true,
        )),
        (6, 101) => Ok((0x0100_0007u32.to_le_bytes().to_vec(), true)),
        (6, 102) => {
            let sub: u32 = if rxnu_hal::arch::is_xsave_avx_active() { 8 } else { 3 };
            Ok((sub.to_le_bytes().to_vec(), true))
        }
        (6, 103) => Ok((1u32.to_le_bytes().to_vec(), true)),
        (6, 104) => Ok((crate::commpage::compute_cpufamily().to_le_bytes().to_vec(), true)),
        (6, 105) => Ok((64u64.to_le_bytes().to_vec(), true)),
        (6, 106) => Ok((32768u64.to_le_bytes().to_vec(), true)),
        (6, 107) => Ok((262144u64.to_le_bytes().to_vec(), true)),
        (6, 108) => Ok((1u32.to_le_bytes().to_vec(), true)),
        (6, 109) => {
            let v = i32::from(rxnu_hal::arch::query_cpu_simd_capabilities().has_bmi2);
            Ok((v.to_le_bytes().to_vec(), true))
        }
        (6, 110) => {
            let (brand, len) = rxnu_hal::arch::query_cpu_brand_string();
            let mut out = Vec::with_capacity(len + 1);
            out.extend_from_slice(&brand[..len]);
            out.push(0);
            Ok((out, false))
        }
        (6, 111) => Ok((b"Mac\0".to_vec(), false)),
        (6, 112) => Ok((1_000_000_000u64.to_le_bytes().to_vec(), true)),
        (6, 113) => Ok((0u32.to_le_bytes().to_vec(), true)),
        (6, 114) => {
            let g = SYSCTL_HW_MEMPATH.read();
            if g.is_empty() {
                Ok((b"\0".to_vec(), false))
            } else {
                Ok((g.clone(), false))
            }
        }
        (6, 115) => Ok((4096u64.to_le_bytes().to_vec(), true)),
        (6, 120) => Ok((1i32.to_le_bytes().to_vec(), true)),
        (6, 121) => Ok((0i32.to_le_bytes().to_vec(), true)),
        (6, 122) => Ok((2u32.to_le_bytes().to_vec(), true)),
        (6, 123) => Ok((1u32.to_le_bytes().to_vec(), true)),
        (6, 124) => Ok((1u64.to_le_bytes().to_vec(), true)),
        (6, 125) => Ok((262144u64.to_le_bytes().to_vec(), true)),
        (6, 126) => Ok(((online_cpu_count().max(1) as i32).to_le_bytes().to_vec(), true)),
        (6, 127) => {
            let v = i32::from(
                rxnu_hal::arch::is_xsave_avx_active()
                    && rxnu_hal::arch::query_cpu_simd_capabilities().has_avx,
            );
            Ok((v.to_le_bytes().to_vec(), true))
        }
        (6, 128) => {
            let v = i32::from(
                rxnu_hal::arch::is_xsave_avx_active()
                    && rxnu_hal::arch::query_cpu_simd_capabilities().has_avx2,
            );
            Ok((v.to_le_bytes().to_vec(), true))
        }
        (6, 129) => {
            let v = i32::from(
                rxnu_hal::arch::is_xsave_avx_active()
                    && rxnu_hal::arch::query_cpu_simd_capabilities().has_fma,
            );
            Ok((v.to_le_bytes().to_vec(), true))
        }
        (6, 130) => {
            let v = i32::from(
                rxnu_hal::arch::is_xsave_avx_active()
                    && rxnu_hal::arch::query_cpu_simd_capabilities().has_f16c,
            );
            Ok((v.to_le_bytes().to_vec(), true))
        }
        (6, 131) => {
            let v = i32::from(rxnu_hal::arch::query_cpu_simd_capabilities().has_bmi1);
            Ok((v.to_le_bytes().to_vec(), true))
        }
        (6, 132) => {
            let v = i32::from(rxnu_hal::arch::query_cpu_simd_capabilities().has_erms);
            Ok((v.to_le_bytes().to_vec(), true))
        }
        (6, 133) => {
            let hz = rxnu_hal::time::tsc_freq_hz();
            let eff_hz = if hz >= 100_000_000 { hz } else { 3_500_000_000 };
            Ok((eff_hz.to_le_bytes().to_vec(), true))
        }
        (6, 134) => Ok((100_000_000u64.to_le_bytes().to_vec(), true)),
        (6, 135) => Ok(((16u64 * 1024 * 1024).to_le_bytes().to_vec(), true)),
        (6, 136) => Ok((1i32.to_le_bytes().to_vec(), true)),
        (6, 137) => Ok((1i32.to_le_bytes().to_vec(), true)),
        (6, 138) => Ok((262144u64.to_le_bytes().to_vec(), true)),
        (6, 139) => Ok((b"Performance\0".to_vec(), false)),
        (9, 1) if mib == [9, 1, 1, 8] => Ok((
            i32::from(crate::amfi::is_amfi_allow_any_signature())
                .to_le_bytes()
                .to_vec(),
            true,
        )),
        (9, 1) if mib == [9, 1, 1, 9] => Ok((
            i32::from(crate::amfi::is_amfi_dyld_policy_allow_all())
                .to_le_bytes()
                .to_vec(),
            true,
        )),
        (7, _) | (9, _) => crate::syscall::sysctl_phase25::try_evaluate_wave13_sysctl_mib(mib)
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
        _ => super::darwin_ident::evaluate_darwin25_numeric_mib(mib).ok_or(Errno::Enoent),
    }
}

pub(in crate::syscall) fn write_sysctl_output(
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
        let reported = val_bytes.len();
        if oldlenp != 0 {
            vm.write_user_bytes(oldlenp, &(reported as u64).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        return Ok(0);
    }

    if is_numeric {
        let cap = caller_cap.unwrap_or(val_bytes.len());
        if val_bytes.len() == 8 && cap < 8 {
            if oldlenp != 0 {
                vm.write_user_bytes(oldlenp, &8u64.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            return Err(Errno::Enomem);
        }
        if cap == 4 && val_bytes.len() == 4 {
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
                let out_len: u64 = if proc.task.is_native_ipc() { 4 } else { 8 };
                vm.write_user_bytes(oldlenp, &out_len.to_le_bytes())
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

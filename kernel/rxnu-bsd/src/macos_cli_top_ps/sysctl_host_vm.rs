#![forbid(unsafe_code)]

//! BSD `sysctl` (`kinfo_proc`, `KERN_PROCARGS2`, `CTL_VM`), Mach `host_statistics64` /
//! `PROCESSOR_CPU_LOAD_INFO` Live Monotonic Idle Tick Accounting, `task_info`, and TTY `winsize`.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::MachTaskContext;
use super::{
    put_i32, put_i64, put_u32, put_u64, snapshot_all_live_procs, snapshot_single_live_proc,
    LiveProcIntrospectionRow,
};
use crate::errno::BsdResult;
use crate::macos_cli_top_ps_consts::*;
use crate::vfs::RamFs;
const MAX_CPU_LOAD_SLOTS: usize = 64;
#[derive(Clone, Copy)]
struct CpuIdleTickSlot {
    initialized: bool,
    last_wall_ticks: u64,
    last_active_ticks: u64,
    idle_ticks: u32,
}
impl CpuIdleTickSlot {
    const EMPTY: Self = Self {
        initialized: false,
        last_wall_ticks: 0,
        last_active_ticks: 0,
        idle_ticks: 12_000,
    };
}
static CPU_IDLE_SLOTS: IrqSpinLock<[CpuIdleTickSlot; MAX_CPU_LOAD_SLOTS]> =
    IrqSpinLock::new([CpuIdleTickSlot::EMPTY; MAX_CPU_LOAD_SLOTS]);
static HOST_FALLBACK_TSC_BASE: AtomicU64 = AtomicU64::new(0);
#[inline]
fn monotonic_wall_ticks_100hz() -> u64 {
    let cal_ns = rxnu_hal::time::monotonic_ns();
    let ns = if cal_ns > 0 {
        cal_ns
    } else {
        let tsc = rxnu_hal::time::read_tsc().max(1);
        let base = match HOST_FALLBACK_TSC_BASE.compare_exchange(0, tsc, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => tsc,
            Err(existing) => existing,
        };
        tsc.saturating_sub(base) / 2
    };
    ns / 10_000_000
}
pub fn encode_kinfo_proc_x86_64(row: &LiveProcIntrospectionRow) -> [u8; SIZEOF_KINFO_PROC_X86_64] {
    let mut kp = [0u8; SIZEOF_KINFO_PROC_X86_64];
    put_i64(&mut kp, KP_OFF_START_SEC, row.start_sec);
    put_i32(&mut kp, KP_OFF_START_USEC, row.start_usec);
    let mut pflags = P_LP64 | P_EXEC | row.extra_p_flags;
    if row.has_ctty {
        pflags |= P_CONTROLT;
    }
    if row.pid == 0 {
        pflags |= P_SYSTEM;
    }
    put_u32(&mut kp, KP_OFF_P_FLAG, pflags);
    kp[KP_OFF_P_STAT] = if row.is_suspended { BSD_SSTOP as u8 } else { BSD_SRUN as u8 };
    put_i32(&mut kp, KP_OFF_P_PID, row.pid as i32);
    kp[KP_OFF_P_PRIORITY] = 31;
    kp[KP_OFF_P_USRPRI] = 31;
    kp[KP_OFF_P_NICE] = 0;
    let cb = row.comm_short.as_bytes();
    let clen = cb.len().min(16);
    kp[KP_OFF_P_COMM..KP_OFF_P_COMM + clen].copy_from_slice(&cb[..clen]);
    let syn_pgrp_ptr = 0xFFFF_8000_7000_0000u64 | (row.pgid as u64);
    let syn_proc_ptr = 0xFFFF_8000_6000_0000u64 | (row.pid as u64);
    let syn_sess_ptr = 0xFFFF_8000_6800_0000u64 | (row.sid.max(1) as u64);
    let syn_ucred_ptr = 0xFFFF_8000_6C00_0000u64 | (row.uid as u64);
    put_u64(&mut kp, KP_OFF_P_PGRP_PTR, syn_pgrp_ptr);
    put_u64(&mut kp, KP_OFF_E_PADDR, syn_proc_ptr);
    put_u64(&mut kp, KP_OFF_E_SESS, syn_sess_ptr);
    put_u64(&mut kp, KP_OFF_E_PCRED_PC_UCRED, syn_ucred_ptr);
    put_u32(&mut kp, KP_OFF_E_PCRED_RUID, row.ruid);
    put_u32(&mut kp, KP_OFF_E_PCRED_SVUID, row.uid);
    put_u32(&mut kp, KP_OFF_E_PCRED_RGID, row.rgid);
    put_u32(&mut kp, KP_OFF_E_PCRED_SVGID, row.gid);
    put_i32(&mut kp, KP_OFF_E_PCRED_REFCNT, 1);
    put_i32(&mut kp, KP_OFF_E_UCRED_REF, 1);
    put_u32(&mut kp, KP_OFF_E_UCRED_UID, row.uid);
    kp[KP_OFF_E_UCRED_NGROUPS..KP_OFF_E_UCRED_NGROUPS + 2].copy_from_slice(&1i16.to_le_bytes());
    put_u32(&mut kp, KP_OFF_E_UCRED_GROUPS0, row.gid);
    put_i32(&mut kp, KP_OFF_E_VM_REFCNT, 1);
    put_i32(&mut kp, KP_OFF_E_VM_RSSIZE, row.resident_pages as i32);
    put_i32(&mut kp, KP_OFF_E_PPID, row.ppid as i32);
    put_i32(&mut kp, KP_OFF_E_PGID, row.pgid as i32);
    kp[KP_OFF_E_JOBC..KP_OFF_E_JOBC + 2].copy_from_slice(&1i16.to_le_bytes());
    put_i32(&mut kp, KP_OFF_E_TDEV, row.tdev as i32);
    put_i32(&mut kp, KP_OFF_E_TPGID, row.tpgid as i32);
    let mut eflag = 0i32;
    if row.has_ctty {
        put_u64(&mut kp, KP_OFF_E_TSESS, syn_sess_ptr);
        eflag |= EPROC_CTTY;
    }
    if row.is_session_leader {
        eflag |= EPROC_SLEADER;
    }
    put_i32(&mut kp, KP_OFF_E_FLAG, eflag);
    let login = if row.uid == 0 { &b"root"[..] } else { &b"user"[..] };
    kp[KP_OFF_E_LOGIN..KP_OFF_E_LOGIN + login.len()].copy_from_slice(login);
    kp
}
pub fn encode_kern_proc_kinfo_list(vfs: &RamFs, what: i32, arg: i32) -> Vec<u8> {
    let rows = snapshot_all_live_procs(vfs);
    let mut out = Vec::with_capacity(rows.len() * SIZEOF_KINFO_PROC_X86_64);
    for row in rows.into_iter().rev() {
        let keep = match what {
            KERN_PROC_ALL => true,
            KERN_PROC_PID => row.pid == (arg as u32),
            KERN_PROC_PGRP => row.pgid == (arg as u32),
            KERN_PROC_SESSION => row.sid == (arg as u32),
            KERN_PROC_TTY => (row.tdev as i32) == arg,
            KERN_PROC_UID => row.uid == (arg as u32),
            KERN_PROC_RUID => row.ruid == (arg as u32),
            _ => true,
        };
        if keep {
            out.extend_from_slice(&encode_kinfo_proc_x86_64(&row));
        }
    }
    out
}
pub fn encode_kern_procargs2(vfs: &RamFs, target_pid: u32) -> BsdResult<Vec<u8>> {
    let row = snapshot_single_live_proc(vfs, target_pid)?;
    let argc = row.argv.len().max(1) as i32;
    let exec_str = if row.exec_path.is_empty() {
        row.argv.first().map(String::as_str).unwrap_or(row.comm_short.as_str())
    } else {
        row.exec_path.as_str()
    };
    let mut out = Vec::with_capacity(64 + exec_str.len() + row.argv.len() * 16);
    out.extend_from_slice(&argc.to_le_bytes());
    out.extend_from_slice(exec_str.as_bytes());
    out.push(0);
    while (out.len() & 3) != 0 {
        out.push(0);
    }
    if row.argv.is_empty() {
        out.extend_from_slice(exec_str.as_bytes());
        out.push(0);
    } else {
        for arg in &row.argv {
            out.extend_from_slice(arg.as_bytes());
            out.push(0);
        }
    }
    out.push(0);
    Ok(out)
}
pub fn encode_vm_loadavg_x86_64(vfs: &RamFs) -> [u8; SIZEOF_DARWIN_LOADAVG] {
    let live_n = snapshot_all_live_procs(vfs).len() as u32;
    let mut la = [0u8; SIZEOF_DARWIN_LOADAVG];
    put_u32(&mut la, 0, 256u32.saturating_add(live_n.saturating_mul(64)));
    put_u32(&mut la, 4, 200u32.saturating_add(live_n.saturating_mul(48)));
    put_u32(&mut la, 8, 160u32.saturating_add(live_n.saturating_mul(32)));
    put_i64(&mut la, 16, DARWIN_LOADAVG_FSCALE as i64);
    la
}
pub fn encode_vm_swapusage_x86_64() -> [u8; SIZEOF_DARWIN_XSW_USAGE] {
    let mut sw = [0u8; SIZEOF_DARWIN_XSW_USAGE];
    put_i32(&mut sw, 24, 4096);
    put_u32(&mut sw, 28, 1);
    sw
}
#[inline]
pub fn live_hw_memsize_bytes() -> u64 {
    (rxnu_hal::mm::total_managed_frame_count() as u64).max(524_288) * 4096
}
pub fn encode_live_vm_statistics64_bytes() -> [u8; SIZEOF_VM_STATISTICS64] {
    let total_pages = (rxnu_hal::mm::total_managed_frame_count() as u64).max(524_288);
    let alloc_raw = rxnu_hal::mm::allocated_frame_count() as u64;
    let alloc_pages = alloc_raw.max(16_384).min(total_pages.saturating_sub(4_096)) as u32;
    let (demand_faults, cow_faults, file_pageins) = rxnu_mach::vm::global_vm_fault_stats();
    let (cached_file_pages, cache_hits, cache_misses) = rxnu_mach::vm::global_page_cache_stats();
    let wire_pages = 12_288u32.min(alloc_pages / 2);
    let external_pages = (cached_file_pages as u32).max(1_024);
    let active_pages = alloc_pages.saturating_sub(wire_pages).max(external_pages.saturating_add(512));
    let internal_pages = active_pages.saturating_sub(external_pages);
    let (inactive_pages, purgeable_pages, speculative_pages) = (2_048u32, 512u32, 256u32);
    let used_sum = active_pages.saturating_add(inactive_pages).saturating_add(wire_pages);
    let free_pages = (total_pages as u32).saturating_sub(used_sum).max(speculative_pages + 1_024);
    let zero_fills = demand_faults.saturating_sub(file_pageins).max(64);
    let (pageins, cow) = (file_pageins.max(16), cow_faults.max(8));
    let faults = (demand_faults + cow_faults).max(zero_fills + pageins + cow);
    let lookups = (cache_hits + cache_misses).max(32);
    let hits = cache_hits.max(lookups.saturating_sub(cache_misses.max(1)));
    let mut vm64 = [0u8; SIZEOF_VM_STATISTICS64];
    put_u32(&mut vm64, VM64_OFF_FREE_COUNT, free_pages);
    put_u32(&mut vm64, VM64_OFF_ACTIVE_COUNT, active_pages);
    put_u32(&mut vm64, VM64_OFF_INACTIVE_COUNT, inactive_pages);
    put_u32(&mut vm64, VM64_OFF_WIRE_COUNT, wire_pages);
    put_u64(&mut vm64, VM64_OFF_ZERO_FILL_COUNT, zero_fills);
    put_u64(&mut vm64, VM64_OFF_PAGEINS, pageins);
    put_u64(&mut vm64, VM64_OFF_FAULTS, faults);
    put_u64(&mut vm64, VM64_OFF_COW_FAULTS, cow);
    put_u64(&mut vm64, VM64_OFF_LOOKUPS, lookups);
    put_u64(&mut vm64, VM64_OFF_HITS, hits);
    put_u32(&mut vm64, VM64_OFF_PURGEABLE_COUNT, purgeable_pages);
    put_u32(&mut vm64, VM64_OFF_SPECULATIVE_COUNT, speculative_pages);
    put_u32(&mut vm64, VM64_OFF_EXTERNAL_PAGE_COUNT, external_pages);
    put_u32(&mut vm64, VM64_OFF_INTERNAL_PAGE_COUNT, internal_pages);
    vm64
}
pub fn encode_live_vm_statistics64_words() -> [u32; HOST_VM_INFO64_COUNT] {
    let raw = encode_live_vm_statistics64_bytes();
    let mut words = [0u32; HOST_VM_INFO64_COUNT];
    for (i, ch) in raw.chunks_exact(4).enumerate() {
        words[i] = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
    }
    words
}
/// Snapshots `[user, system, idle, nice]` CPU ticks per SMP core (`>= 12_000` monotonic wall-clock
/// `100 Hz` idle ticks minus active `(user + sys)` deltas) and aggregates across all online cores.
pub fn encode_live_per_cpu_load_words() -> (u32, Vec<u32>, [u32; HOST_CPU_LOAD_INFO_COUNT]) {
    let ncpus = (rxnu_hal::apic::online_cpu_count().max(1)) as usize;
    let wall_ticks = monotonic_wall_ticks_100hz();
    let mut per_cpu = Vec::with_capacity(ncpus * CPU_STATE_MAX);
    let mut total = [0u32; HOST_CPU_LOAD_INFO_COUNT];
    let mut slots = CPU_IDLE_SLOTS.lock();
    for slot in 0..ncpus {
        let disp = rxnu_hal::smp_tlb::cpu_ring3_dispatch_count(slot);
        let sysc = rxnu_hal::smp_tlb::cpu_preempt_syscall_count(slot);
        let pticks = rxnu_hal::smp_tlb::cpu_preempt_tick_count(slot);
        let user = ((pticks / 4).saturating_add(disp / 64) as u32).saturating_add(60);
        let sys = ((sysc / 128).saturating_add(disp / 64) as u32).saturating_add(25);
        let active = (user as u64).saturating_add(sys as u64);
        let idle = if slot < MAX_CPU_LOAD_SLOTS {
            let st = &mut slots[slot];
            if !st.initialized {
                let init_idle = 12_000u64
                    .saturating_add(wall_ticks.saturating_sub(active.saturating_sub(85)))
                    .min(u32::MAX as u64) as u32;
                *st = CpuIdleTickSlot {
                    initialized: true,
                    last_wall_ticks: wall_ticks,
                    last_active_ticks: active,
                    idle_ticks: init_idle.max(12_000),
                };
                st.idle_ticks
            } else {
                let wall_delta = wall_ticks.saturating_sub(st.last_wall_ticks);
                if wall_delta > 0 {
                    let active_delta = active.saturating_sub(st.last_active_ticks);
                    let idle_delta = wall_delta.saturating_sub(active_delta).min(u32::MAX as u64) as u32;
                    st.idle_ticks = st.idle_ticks.saturating_add(idle_delta).max(12_000);
                    st.last_wall_ticks = wall_ticks;
                    st.last_active_ticks = active;
                }
                st.idle_ticks
            }
        } else {
            12_000u32.saturating_add((wall_ticks.min(u32::MAX as u64)) as u32)
        };
        let ticks = [user, sys, idle, 0];
        per_cpu.extend_from_slice(&ticks);
        for i in 0..CPU_STATE_MAX {
            total[i] = total[i].saturating_add(ticks[i]);
        }
    }
    (ncpus as u32, per_cpu, total)
}
pub fn encode_mach_task_basic_info_bytes(task: &MachTaskContext) -> [u8; SIZEOF_MACH_TASK_BASIC_INFO] {
    let (vmas, res_pages, dfaults, cfaults) = {
        let vm = task.vm.lock();
        (
            (vm.vma_count() as u64).max(1),
            (vm.resident_page_count() as u64).max(1),
            vm.demand_faults_resolved,
            vm.cow_faults_resolved,
        )
    };
    let res_bytes = res_pages * 4096;
    let virt_bytes = (vmas * 65_536).max(res_bytes);
    let total_usec = 5_000u64.saturating_add((dfaults + cfaults) * 25);
    let mut b = [0u8; SIZEOF_MACH_TASK_BASIC_INFO];
    put_u64(&mut b, MTBI_OFF_VIRTUAL_SIZE, virt_bytes);
    put_u64(&mut b, MTBI_OFF_RESIDENT_SIZE, res_bytes);
    put_u64(&mut b, MTBI_OFF_RESIDENT_SIZE_MAX, res_bytes);
    put_i32(&mut b, MTBI_OFF_USER_TIME_SEC, (total_usec / 1_000_000) as i32);
    put_i32(&mut b, MTBI_OFF_USER_TIME_USEC, (total_usec % 1_000_000) as i32);
    put_i32(&mut b, MTBI_OFF_SYSTEM_TIME_SEC, 0);
    put_i32(&mut b, MTBI_OFF_SYSTEM_TIME_USEC, 2_000);
    put_i32(&mut b, MTBI_OFF_POLICY, POLICY_TIMESHARE_DARWIN);
    put_i32(&mut b, MTBI_OFF_SUSPEND_COUNT, i32::from(task.is_suspended()));
    b
}
pub fn encode_mach_task_basic_info_words(task: &MachTaskContext) -> [u32; MACH_TASK_BASIC_INFO_COUNT] {
    let raw = encode_mach_task_basic_info_bytes(task);
    let mut words = [0u32; MACH_TASK_BASIC_INFO_COUNT];
    for (i, ch) in raw.chunks_exact(4).enumerate() {
        words[i] = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
    }
    words
}
pub fn encode_task_vm_info_words(task: &MachTaskContext, req_cnt: usize) -> Vec<u32> {
    let out_cnt = req_cnt.min(TASK_VM_INFO_COUNT);
    let (vmas, res_pages, file_faults) = {
        let vm = task.vm.lock();
        ((vm.vma_count() as u32).max(1), (vm.resident_page_count() as u64).max(1), vm.file_faults_resolved)
    };
    let res_bytes = res_pages * 4096;
    let virt_bytes = ((vmas as u64) * 65_536).max(res_bytes);
    let ext_bytes = (file_faults * 4096).min(res_bytes / 2);
    let int_bytes = res_bytes.saturating_sub(ext_bytes);
    let footprint = int_bytes.max(4096);
    let mut w = [0u32; TASK_VM_INFO_COUNT];
    w[TVMI_WORD_VIRTUAL_SIZE_LO] = virt_bytes as u32;
    w[TVMI_WORD_VIRTUAL_SIZE_LO + 1] = (virt_bytes >> 32) as u32;
    w[TVMI_WORD_REGION_COUNT] = vmas;
    w[TVMI_WORD_PAGE_SIZE] = 4096;
    w[TVMI_WORD_RESIDENT_SIZE_LO] = res_bytes as u32;
    w[TVMI_WORD_RESIDENT_SIZE_LO + 1] = (res_bytes >> 32) as u32;
    w[TVMI_WORD_RESIDENT_PEAK_LO] = res_bytes as u32;
    w[TVMI_WORD_RESIDENT_PEAK_LO + 1] = (res_bytes >> 32) as u32;
    w[TVMI_WORD_INTERNAL_LO] = int_bytes as u32;
    w[TVMI_WORD_INTERNAL_LO + 1] = (int_bytes >> 32) as u32;
    w[TVMI_WORD_EXTERNAL_LO] = ext_bytes as u32;
    w[TVMI_WORD_EXTERNAL_LO + 1] = (ext_bytes >> 32) as u32;
    w[TVMI_WORD_PHYS_FOOTPRINT_LO] = footprint as u32;
    w[TVMI_WORD_PHYS_FOOTPRINT_LO + 1] = (footprint >> 32) as u32;
    w[..out_cnt].to_vec()
}
pub fn darwin_rdev_for_dev_path(norm_path: &str, stat_ino: u64, stat_mode: u16) -> u32 {
    if (stat_ino >> 32) == 0xD150 {
        return (stat_ino & 0xFFFF_FFFF) as u32;
    }
    let ftype = stat_mode & 0o170000;
    if ftype != 0o020000 && ftype != 0o060000 {
        return 0;
    }
    match norm_path {
        "/dev/console" => DARWIN_DEV_CONSOLE,
        "/dev/tty" => 2 << 24,
        "/dev/ttyv0" => darwin_pts_dev_t(999),
        "/dev/ptmx" => (15 << 24) | 2,
        "/dev/null" => (3 << 24) | 2,
        "/dev/zero" => (3 << 24) | 3,
        "/dev/random" => 14 << 24,
        "/dev/urandom" => (14 << 24) | 1,
        "/dev/oslog" => 42 << 24,
        "/dev/oslog_stream" | "/dev/klog" => (42 << 24) | 1,
        p if p.starts_with("/dev/ttys") => {
            let suffix = &p["/dev/ttys".len()..];
            if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
                darwin_pts_dev_t(suffix.parse::<u32>().unwrap_or(0))
            } else {
                (240 << 24) | (((stat_ino as u32) & 0x00FF_FFFE) | 1)
            }
        }
        _ => (240 << 24) | (((stat_ino as u32) & 0x00FF_FFFE) | 1),
    }
}
#[inline]
pub const fn encode_safe_winsize_bytes(
    raw_opt: Option<[u8; SIZEOF_DARWIN_WINSIZE]>,
) -> [u8; SIZEOF_DARWIN_WINSIZE] {
    match raw_opt {
        Some(raw) => {
            let r = u16::from_le_bytes([raw[0], raw[1]]);
            let c = u16::from_le_bytes([raw[2], raw[3]]);
            let rb = (if r == 0 { DEFAULT_TTY_WS_ROW } else { r }).to_le_bytes();
            let cb = (if c == 0 { DEFAULT_TTY_WS_COL } else { c }).to_le_bytes();
            [rb[0], rb[1], cb[0], cb[1], raw[4], raw[5], raw[6], raw[7]]
        }
        None => {
            let rb = DEFAULT_TTY_WS_ROW.to_le_bytes();
            let cb = DEFAULT_TTY_WS_COL.to_le_bytes();
            [rb[0], rb[1], cb[0], cb[1], 0, 0, 0, 0]
        }
    }
}

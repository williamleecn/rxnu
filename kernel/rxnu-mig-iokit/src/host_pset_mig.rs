//! Stage M43 (`v7.3.0`), Stage M47 (`v8.2.0`), Phase LV (`M273-A`) & Phase LVI (`M278`, `v55.0.0`) —
//! Live Hardware Mach Host & Processor-Set Statistics MIG Routines
//! (`MIG 200` `host_info`, `MIG 204` `host_processor_info` RW OOL, `MIG 213` `processor_set_default`,
//! `MIG 216` `host_statistics`, `MIG 219` `host_statistics64`, `MIG 407` `host_processors`,
//! `MIG 419` `host_processor_sets`, `MIG 420` `host_processor_set_priv`, `MIG 4000` `processor_set_statistics`,
//! `MIG 4004/4005` `processor_set_tasks`, `MIG 4006` `processor_set_threads`, `MIG 4009` `processor_set_info`,
//! `MIG 4008/4010` `processor_set_tasks_with_flavor`) powering unmodified Apple `/usr/bin/hostinfo`,
//! `/usr/bin/vm_stat`, `/usr/bin/memory_pressure`, `/usr/bin/top`, `Activity Monitor.app`, and `libsystem_info.dylib`.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use super::*;

#[path = "host_pset_mig_ext.rs"]
mod host_pset_mig_ext;

const CPU_LOAD_STATE_COUNT: usize = 4;
const MAX_CPU_LOAD_SLOTS: usize = 64;
const MIN_POLL_WALL_STEP_TICKS: u64 = 6;

#[repr(align(64))]
struct CpuLoadTickSlot {
    last_wall_ticks: AtomicU64,
    last_raw_user: AtomicU64,
    last_raw_sys: AtomicU64,
    user_ticks: AtomicU32,
    sys_ticks: AtomicU32,
    idle_ticks: AtomicU32,
    nice_ticks: AtomicU32,
    initialized: AtomicBool,
}

impl CpuLoadTickSlot {
    const EMPTY: Self = Self {
        last_wall_ticks: AtomicU64::new(0),
        last_raw_user: AtomicU64::new(0),
        last_raw_sys: AtomicU64::new(0),
        user_ticks: AtomicU32::new(60),
        sys_ticks: AtomicU32::new(25),
        idle_ticks: AtomicU32::new(12_000),
        nice_ticks: AtomicU32::new(0),
        initialized: AtomicBool::new(false),
    };
}

static CPU_LOAD_SLOTS: [CpuLoadTickSlot; MAX_CPU_LOAD_SLOTS] =
    [const { CpuLoadTickSlot::EMPTY }; MAX_CPU_LOAD_SLOTS];

#[inline]
fn atomic_fetch_add_saturating(cell: &AtomicU32, delta: u32) -> u32 {
    let mut cur = cell.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_add(delta);
        match cell.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(actual) => cur = actual,
        }
    }
}
static HOST_FALLBACK_TSC_BASE: AtomicU64 = AtomicU64::new(0);

#[inline]
fn monotonic_wall_ticks_1khz() -> u64 {
    let cal_ns = rxnu_hal::time::monotonic_ns();
    let ns = if cal_ns > 0 {
        cal_ns
    } else {
        let tsc = rxnu_hal::time::read_tsc().max(1);
        let base = match HOST_FALLBACK_TSC_BASE.compare_exchange(
            0,
            tsc,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => tsc,
            Err(existing) => existing,
        };
        tsc.saturating_sub(base) / 2
    };
    ns / 1_000_000
}

#[inline]
fn clamp_active_pair(raw_u: u64, raw_s: u64, max_active: u64) -> (u64, u64) {
    let raw_tot = raw_u.saturating_add(raw_s);
    if raw_tot <= max_active {
        (raw_u, raw_s)
    } else if raw_u == 0 {
        (0, max_active)
    } else if raw_s == 0 {
        (max_active, 0)
    } else {
        let u_sc = (raw_u.saturating_mul(max_active)) / raw_tot;
        (u_sc, max_active.saturating_sub(u_sc))
    }
}

/// Snapshots coherent `[user, system, idle, nice]` monotonic CPU load ticks per online SMP core
/// and aggregates totals for `MIG 204` (`PROCESSOR_CPU_LOAD_INFO`) and `MIG 216`/`219` (`HOST_CPU_LOAD_INFO`).
pub fn encode_live_per_cpu_load_words() -> (u32, Vec<u32>, [u32; CPU_LOAD_STATE_COUNT]) {
    let ncpus = (rxnu_hal::apic::online_cpu_count().max(1)) as usize;
    let wall_ticks = monotonic_wall_ticks_1khz();
    let mut per_cpu = Vec::with_capacity(ncpus * CPU_LOAD_STATE_COUNT);
    let mut total = [0u32; CPU_LOAD_STATE_COUNT];
    for slot in 0..ncpus {
        let disp = rxnu_hal::smp_tlb::cpu_ring3_dispatch_count(slot);
        let sysc = rxnu_hal::smp_tlb::cpu_preempt_syscall_count(slot);
        let pticks = rxnu_hal::smp_tlb::cpu_preempt_tick_count(slot);
        // 1 kHz (1 ms) CPU-time calibration: ~2 us/syscall (`sysc / 512`), ~15 us/dispatch (`disp / 64`).
        let raw_user = (pticks / 2).saturating_add(disp / 64);
        let raw_sys = (sysc / 512).saturating_add(disp / 128);

        let ticks = if slot < MAX_CPU_LOAD_SLOTS {
            let st = &CPU_LOAD_SLOTS[slot];
            if st
                .initialized
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let (u0, s0) = clamp_active_pair(raw_user, raw_sys, wall_ticks / 6);
                let user_init = 60u32.saturating_add(u0.min(u32::MAX as u64) as u32);
                let sys_init = 25u32.saturating_add(s0.min(u32::MAX as u64) as u32);
                let idle_wall = wall_ticks.saturating_sub(u0.saturating_add(s0));
                let idle_init =
                    12_000u32.saturating_add(idle_wall.min(u32::MAX as u64) as u32).max(12_000);
                let _ = st.last_wall_ticks.fetch_max(wall_ticks, Ordering::AcqRel);
                let _ = st.last_raw_user.fetch_max(raw_user, Ordering::AcqRel);
                let _ = st.last_raw_sys.fetch_max(raw_sys, Ordering::AcqRel);
                let u_now = st.user_ticks.fetch_max(user_init, Ordering::AcqRel).max(user_init);
                let s_now = st.sys_ticks.fetch_max(sys_init, Ordering::AcqRel).max(sys_init);
                let i_now = st.idle_ticks.fetch_max(idle_init, Ordering::AcqRel).max(idle_init);
                let n_now = st.nice_ticks.load(Ordering::Acquire);
                [u_now, s_now, i_now, n_now]
            } else {
                let prev_wall = st.last_wall_ticks.fetch_max(wall_ticks, Ordering::AcqRel);
                let raw_wall_delta = wall_ticks.saturating_sub(prev_wall);
                let step = raw_wall_delta.max(MIN_POLL_WALL_STEP_TICKS);
                let prev_raw_u = st.last_raw_user.fetch_max(raw_user, Ordering::AcqRel);
                let prev_raw_s = st.last_raw_sys.fetch_max(raw_sys, Ordering::AcqRel);
                let du_raw = raw_user.saturating_sub(prev_raw_u);
                let ds_raw = raw_sys.saturating_sub(prev_raw_s);
                let (u_d, s_d) = clamp_active_pair(du_raw, ds_raw, step / 6);
                let u_delta = u_d.min(u32::MAX as u64) as u32;
                let s_delta = s_d.min(u32::MAX as u64) as u32;
                let active_delta = u_delta.saturating_add(s_delta);
                let step_u32 = step.min(u32::MAX as u64) as u32;
                let idle_delta = step_u32.saturating_sub(active_delta);

                let u_now = if u_delta > 0 {
                    atomic_fetch_add_saturating(&st.user_ticks, u_delta)
                } else {
                    st.user_ticks.load(Ordering::Acquire)
                };
                let s_now = if s_delta > 0 {
                    atomic_fetch_add_saturating(&st.sys_ticks, s_delta)
                } else {
                    st.sys_ticks.load(Ordering::Acquire)
                };
                let i_now = atomic_fetch_add_saturating(&st.idle_ticks, idle_delta).max(12_000);
                let n_now = st.nice_ticks.load(Ordering::Acquire);
                [u_now, s_now, i_now, n_now]
            }
        } else {
            let (u0, s0) = clamp_active_pair(raw_user, raw_sys, wall_ticks / 6);
            let idle_wall = wall_ticks.saturating_sub(u0.saturating_add(s0));
            [
                60u32.saturating_add(u0.min(u32::MAX as u64) as u32),
                25u32.saturating_add(s0.min(u32::MAX as u64) as u32),
                12_000u32.saturating_add(idle_wall.min(u32::MAX as u64) as u32),
                0,
            ]
        };

        per_cpu.extend_from_slice(&ticks);
        for i in 0..CPU_LOAD_STATE_COUNT {
            total[i] = total[i].saturating_add(ticks[i]);
        }
    }
    (ncpus as u32, per_cpu, total)
}

fn snapshot_live_vm_counts() -> (u32, u32, u32, u32, u32, u32, u32, u32, u64, u64, u64, u64, u64, u64) {
    let total_pages = (rxnu_hal::mm::total_managed_frame_count() as u64).max(524_288);
    let alloc_raw = rxnu_hal::mm::allocated_frame_count() as u64;
    let alloc_pages = alloc_raw
        .max(16_384)
        .min(total_pages.saturating_sub(4_096)) as u32;
    let (demand_faults, cow_faults, file_pageins) = rxnu_mach::vm::global_vm_fault_stats();
    let (cached_file_pages, cache_hits, cache_misses) = rxnu_mach::vm::global_page_cache_stats();

    let wire_pages = 12_288u32.min(alloc_pages / 2);
    let external_pages = (cached_file_pages as u32).max(1_024);
    let active_pages = alloc_pages
        .saturating_sub(wire_pages)
        .max(external_pages.saturating_add(512));
    let internal_pages = active_pages.saturating_sub(external_pages);
    let inactive_pages = 2_048u32;
    let purgeable_pages = 512u32;
    let speculative_pages = 256u32;
    let used_sum = active_pages
        .saturating_add(inactive_pages)
        .saturating_add(wire_pages);
    let free_pages = (total_pages as u32)
        .saturating_sub(used_sum)
        .max(speculative_pages + 1_024);

    let zero_fills = demand_faults.saturating_sub(file_pageins).max(64);
    let pageins = file_pageins.max(16);
    let cow = cow_faults.max(8);
    let faults = (demand_faults + cow_faults).max(zero_fills + pageins + cow);
    let lookups = (cache_hits + cache_misses).max(32);
    let hits = cache_hits.max(lookups.saturating_sub(cache_misses.max(1)));

    (
        free_pages,
        active_pages,
        inactive_pages,
        wire_pages,
        purgeable_pages,
        speculative_pages,
        external_pages,
        internal_pages,
        zero_fills,
        pageins,
        faults,
        cow,
        lookups,
        hits,
    )
}

fn populate_host_statistics_32(
    flavor: u32,
    req_cnt: usize,
    words: &mut Vec<u32>,
) -> Result<(), KernReturn> {
    match flavor {
        1 => {
            let vals: [u32; 6] = [220, 180, 150, 3780, 3820, 3850];
            let n = req_cnt.min(vals.len());
            words[..n].copy_from_slice(&vals[..n]);
            words.truncate(n);
            Ok(())
        }
        2 => {
            let (
                free_p,
                active_p,
                inactive_p,
                wire_p,
                purge_p,
                spec_p,
                _ext_p,
                _int_p,
                zf,
                pi,
                flts,
                cow,
                lkp,
                hits,
            ) = snapshot_live_vm_counts();
            let vals: [u32; 15] = [
                free_p,
                active_p,
                inactive_p,
                wire_p,
                zf as u32,
                0,
                pi as u32,
                0,
                flts as u32,
                cow as u32,
                lkp as u32,
                hits as u32,
                purge_p,
                0,
                spec_p,
            ];
            let n = req_cnt.min(vals.len());
            words[..n].copy_from_slice(&vals[..n]);
            words.truncate(n);
            Ok(())
        }
        3 => {
            let (_ncpus, _per_cpu, tot) = encode_live_per_cpu_load_words();
            let n = req_cnt.min(CPU_LOAD_STATE_COUNT);
            words[..n].copy_from_slice(&tot[..n]);
            words.truncate(n);
            Ok(())
        }
        _ => Err(KernReturn::InvalidArgument),
    }
}

impl IokitMigServer {
    pub(crate) fn srv_m43_host_info_and_stats(
        &self,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let flavor = r.read_u32()?;
        let req_cnt = (r.read_u32()? as usize).min(128);
        let ncpus = (rxnu_hal::apic::online_cpu_count().max(1)) as u32;
        let mut words = alloc::vec![0u32; req_cnt];

        match req_hdr.msgh_id {
            MIG_HOST_INFO => match flavor {
                1 => {
                    let cpu_subtype = if rxnu_hal::arch::is_xsave_avx_active() { 8 } else { 3 };
                    let vals: [u32; 12] = [
                        ncpus,
                        ncpus,
                        0x8000_0000,
                        0x0100_0007,
                        cpu_subtype,
                        1,
                        ncpus,
                        ncpus,
                        ncpus,
                        ncpus,
                        0x8000_0000,
                        0,
                    ];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                3 => {
                    // HOST_SCHED_INFO: min_timeout=1 ms, min_quantum=10 ms
                    let vals: [u32; 2] = [1, 10];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                4 => {
                    // HOST_RESOURCE_SIZES: task, thread, port, memory_region, memory_object
                    let vals: [u32; 5] = [512, 512, 160, 128, 128];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                5 => {
                    // HOST_PRIORITY_INFO: kernel=80, system=63, server=47, user=31, depress=0, idle=0, min=0, max=95
                    let vals: [u32; 8] = [80, 63, 47, 31, 0, 0, 0, 95];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                9 => {
                    // HOST_VM_PURGABLE (vm_purgeable_info_t): 17 * vm_purgeable_stat_t (16B) = 68 u32 words
                    let n = req_cnt.min(68);
                    words.truncate(n);
                }
                10 => {
                    // HOST_DEBUG_INFO_INTERNAL (4 words): config_bank|config_atm|config_csr|config_coalitions
                    let vals: [u32; 4] = [0x0F, 0, 0, 0];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                11 => {
                    // HOST_CAN_HAS_DEBUGGER (1 word)
                    let vals: [u32; 1] = [1];
                    let n = req_cnt.min(1);
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                12 => {
                    // HOST_PREFERRED_USER_ARCH: CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL
                    let vals: [u32; 2] = [0x0100_0007, 3];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                _ => return Err(KernReturn::InvalidArgument),
            },

            MIG_HOST_STATISTICS => {
                populate_host_statistics_32(flavor, req_cnt, &mut words)?;
            }

            MIG_HOST_STATISTICS64 => match flavor {
                // Forward `HOST_LOAD_INFO (1)`, `HOST_VM_INFO (2)`, `HOST_CPU_LOAD_INFO (3)` to 32-bit `host_statistics`!
                1..=3 => {
                    populate_host_statistics_32(flavor, req_cnt, &mut words)?;
                }
                4 => {
                    // `HOST_VM_INFO64` (`struct vm_statistics64`: 40 `u32` words on Darwin 24,
                    // widened to 62 `u32` words = 248 bytes for Darwin 25 `/usr/bin/memory_pressure`).
                    let (
                        free_p,
                        active_p,
                        inactive_p,
                        wire_p,
                        purge_p,
                        spec_p,
                        ext_p,
                        int_p,
                        zf,
                        pi,
                        flts,
                        cow,
                        lkp,
                        hits,
                    ) = snapshot_live_vm_counts();
                    let mut vm64 = [0u8; 248];
                    vm64[0..4].copy_from_slice(&free_p.to_le_bytes());
                    vm64[4..8].copy_from_slice(&active_p.to_le_bytes());
                    vm64[8..12].copy_from_slice(&inactive_p.to_le_bytes());
                    vm64[12..16].copy_from_slice(&wire_p.to_le_bytes());
                    vm64[16..24].copy_from_slice(&zf.to_le_bytes());
                    vm64[32..40].copy_from_slice(&pi.to_le_bytes());
                    vm64[48..56].copy_from_slice(&flts.to_le_bytes());
                    vm64[56..64].copy_from_slice(&cow.to_le_bytes());
                    vm64[64..72].copy_from_slice(&lkp.to_le_bytes());
                    vm64[72..80].copy_from_slice(&hits.to_le_bytes());
                    vm64[88..92].copy_from_slice(&purge_p.to_le_bytes());
                    vm64[92..96].copy_from_slice(&spec_p.to_le_bytes());
                    vm64[136..140].copy_from_slice(&ext_p.to_le_bytes());
                    vm64[140..144].copy_from_slice(&int_p.to_le_bytes());
                    let mut w62 = [0u32; 62];
                    for (i, ch) in vm64.chunks_exact(4).enumerate() {
                        w62[i] = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
                    }
                    let n = req_cnt.min(62);
                    words[..n].copy_from_slice(&w62[..n]);
                    words.truncate(n);
                }
                5 => {
                    let n = req_cnt.min(12);
                    words.truncate(n);
                }
                _ => return Err(KernReturn::InvalidArgument),
            },

            _ => return Err(KernReturn::InvalidArgument),
        }

        Ok(Self::encode_simple_word_array_reply(req_hdr, &words))
    }
}

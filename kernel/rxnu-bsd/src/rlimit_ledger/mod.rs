#![forbid(unsafe_code)]

//! Stage M55 (`v10.0.0` GA) — 100% `#![forbid(unsafe_code)]` Darwin Process Resource Limits
//! (`getrlimit`/`setrlimit` Live Enforcement: `RLIMIT_NOFILE`, `RLIMIT_FSIZE` + `SIGXFSZ`, `RLIMIT_AS`,
//! `RLIMIT_NPROC`), `proc_pid_rusage` (`RUSAGE_INFO_V0..V6`), Mach Task `ledger` (`#373`), &
//! Jetsam `memorystatus_control` (`#440`/`#453`/`#534`).

mod p64_ext;
mod syscalls;
pub use self::syscalls::*;

use crate::errno::{BsdResult, Errno};
use crate::rlimit_ledger_consts::*;
use crate::signal::SIGXFSZ;
use crate::vfs::RamFs;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use rxnu_hal::mm::{allocated_frame_count, PAGE_SIZE};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::MachTaskContext;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RlimitPair {
    pub cur: u64,
    pub max: u64,
}

#[derive(Debug, Clone)]
pub struct ProcessResourceState {
    pub limits: [RlimitPair; RLIM_NLIMITS],
    pub nproc_explicitly_set: bool,
    pub logical_writes_bytes: u64,
    pub logical_reads_bytes: u64,
    pub ledger_limits: [u64; RXNU_TASK_LEDGER_ENTRY_COUNT],
    pub ledger_refill_ns: [u64; RXNU_TASK_LEDGER_ENTRY_COUNT],
    pub jetsam_priority: i32,
    pub jetsam_user_data: u64,
    pub jetsam_memlimit_mb: i32,
}

impl Default for ProcessResourceState {
    fn default() -> Self {
        let inf = RlimitPair {
            cur: RLIM_INFINITY,
            max: RLIM_INFINITY,
        };
        let mut limits = [inf; RLIM_NLIMITS];
        limits[RLIMIT_STACK] = RlimitPair {
            cur: DEFAULT_RLIMIT_STACK_CUR,
            max: DEFAULT_RLIMIT_STACK_MAX,
        };
        limits[RLIMIT_CORE] = RlimitPair {
            cur: 0,
            max: RLIM_INFINITY,
        };
        limits[RLIMIT_NPROC] = RlimitPair {
            cur: DEFAULT_RLIMIT_NPROC_CUR,
            max: DEFAULT_RLIMIT_NPROC_MAX,
        };
        limits[RLIMIT_NOFILE] = RlimitPair {
            cur: DEFAULT_RLIMIT_NOFILE_CUR,
            max: DEFAULT_RLIMIT_NOFILE_MAX,
        };
        Self {
            limits,
            nproc_explicitly_set: false,
            logical_writes_bytes: 0,
            logical_reads_bytes: 0,
            ledger_limits: [RLIM_INFINITY; RXNU_TASK_LEDGER_ENTRY_COUNT],
            ledger_refill_ns: [0; RXNU_TASK_LEDGER_ENTRY_COUNT],
            jetsam_priority: JETSAM_PRIORITY_DEFAULT,
            jetsam_user_data: 0,
            jetsam_memlimit_mb: -1,
        }
    }
}

const LEDGER_TEMPLATES: [(&str, &str, &str); RXNU_TASK_LEDGER_ENTRY_COUNT] = [
    ("cpu_time", "sched", "ns"),
    ("tkm_private", "mem", "bytes"),
    ("phys_footprint", "mem", "bytes"),
    ("wired_mem", "mem", "bytes"),
    ("pageins", "mem", "pages"),
];

fn write_fixed_cstr(dst: &mut [u8], s: &str) {
    let b = s.as_bytes();
    let take = b.len().min(dst.len().saturating_sub(1));
    dst[..take].copy_from_slice(&b[..take]);
}

pub fn available_physical_memory_bytes() -> u64 {
    let used = (allocated_frame_count() as u64).saturating_mul(PAGE_SIZE as u64);
    DEFAULT_SYSTEM_TOTAL_RAM_BYTES
        .saturating_sub(used)
        .max(MIN_REPORTED_AVAILABLE_RAM_BYTES)
}

pub fn current_memory_pressure_percent() -> u32 {
    let avail = available_physical_memory_bytes();
    let free_pct = ((avail.saturating_mul(100)) / DEFAULT_SYSTEM_TOTAL_RAM_BYTES).clamp(5, 95) as u32;
    free_pct
}

pub struct RlimitLedgerSubsystem {
    procs: IrqSpinLock<BTreeMap<u32, ProcessResourceState>>,
    has_finite_as_limit: AtomicBool,
    getrlimit_calls: AtomicU64,
    setrlimit_calls: AtomicU64,
    rlimit_denials: AtomicU64,
    rusage_queries: AtomicU64,
    ledger_ops: AtomicU64,
    jetsam_ops: AtomicU64,
}

impl Default for RlimitLedgerSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl RlimitLedgerSubsystem {
    pub const fn new() -> Self {
        Self {
            procs: IrqSpinLock::new(BTreeMap::new()),
            has_finite_as_limit: AtomicBool::new(false),
            getrlimit_calls: AtomicU64::new(0),
            setrlimit_calls: AtomicU64::new(0),
            rlimit_denials: AtomicU64::new(0),
            rusage_queries: AtomicU64::new(0),
            ledger_ops: AtomicU64::new(0),
            jetsam_ops: AtomicU64::new(0),
        }
    }

    pub fn record_denial(&self) {
        self.rlimit_denials.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inherit_on_fork(&self, parent_pid: u32, child_pid: u32) {
        let mut g = self.procs.lock();
        let inherited = g.get(&parent_pid).cloned().unwrap_or_default();
        g.insert(child_pid, inherited);
    }

    pub fn cleanup_on_exit(&self, pid: u32) {
        self.procs.lock().remove(&pid);
    }

    pub fn get_rlimit_pair(&self, pid: u32, raw_resource: u32) -> BsdResult<RlimitPair> {
        let res_idx = (raw_resource & !RLIM_POSIX_FLAG) as usize;
        if res_idx >= RLIM_NLIMITS {
            return Err(Errno::Einval);
        }
        self.getrlimit_calls.fetch_add(1, Ordering::Relaxed);
        let g = self.procs.lock();
        if let Some(st) = g.get(&pid) {
            Ok(st.limits[res_idx])
        } else {
            Ok(ProcessResourceState::default().limits[res_idx])
        }
    }

    pub fn set_rlimit_pair(
        &self,
        pid: u32,
        caller_euid: u32,
        raw_resource: u32,
        mut new_cur: u64,
        mut new_max: u64,
    ) -> BsdResult<()> {
        let res_idx = (raw_resource & !RLIM_POSIX_FLAG) as usize;
        if res_idx >= RLIM_NLIMITS {
            return Err(Errno::Einval);
        }
        new_cur &= RLIM_INFINITY;
        new_max &= RLIM_INFINITY;
        if new_cur > new_max {
            return Err(Errno::Einval);
        }
        if res_idx == RLIMIT_NOFILE {
            new_max = new_max.min(OPEN_MAX_DARWIN);
            new_cur = new_cur.min(new_max);
        }
        let mut g = self.procs.lock();
        let st = g.entry(pid).or_default();
        if caller_euid != 0 && new_max > st.limits[res_idx].max {
            return Err(Errno::Eperm);
        }
        st.limits[res_idx] = RlimitPair {
            cur: new_cur,
            max: new_max,
        };
        if res_idx == RLIMIT_NPROC {
            st.nproc_explicitly_set = true;
        }
        if res_idx == RLIMIT_AS && new_cur != RLIM_INFINITY {
            self.has_finite_as_limit.store(true, Ordering::Release);
        }
        drop(g);
        self.setrlimit_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    #[inline]
    pub fn effective_nofile_limit(&self, pid: u32) -> usize {
        if pid == 0 {
            return DEFAULT_RLIMIT_NOFILE_CUR as usize;
        }
        let cur = {
            let g = self.procs.lock();
            g.get(&pid)
                .map(|s| s.limits[RLIMIT_NOFILE].cur)
                .unwrap_or(DEFAULT_RLIMIT_NOFILE_CUR)
        };
        cur.min(1024) as usize
    }

    pub fn record_logical_read(&self, pid: u32, bytes: usize) {
        if pid == 0 || bytes == 0 {
            return;
        }
        let mut g = self.procs.lock();
        g.entry(pid).or_default().logical_reads_bytes = g
            .entry(pid)
            .or_default()
            .logical_reads_bytes
            .saturating_add(bytes as u64);
    }

    /// Enforces `RLIMIT_FSIZE` on `write`, `pwrite`, and `ftruncate`: when `end_offset > rlim_cur`,
    /// posts `SIGXFSZ` (`25`) to `pid` and returns `Err(Errno::Efbig)` (`27`).
    pub fn check_fsize_and_record_write(
        &self,
        vfs: &RamFs,
        pid: u32,
        end_offset: usize,
        written_bytes: usize,
    ) -> BsdResult<()> {
        if pid != 0 {
            let fsize_cur = {
                let g = self.procs.lock();
                g.get(&pid)
                    .map(|s| s.limits[RLIMIT_FSIZE].cur)
                    .unwrap_or(RLIM_INFINITY)
            };
            if (end_offset as u64) > fsize_cur {
                self.record_denial();
                let _ = vfs.signal_pid(pid, SIGXFSZ);
                return Err(Errno::Efbig);
            }
            if written_bytes > 0 {
                let mut g = self.procs.lock();
                let st = g.entry(pid).or_default();
                st.logical_writes_bytes = st
                    .logical_writes_bytes
                    .saturating_add(written_bytes as u64);
            }
        }
        Ok(())
    }

    /// Enforces `RLIMIT_AS` on `SYS_MMAP` (`#197`): returns `Err(Errno::Enomem)` (`12`) when
    /// resident + requested virtual bytes exceed `RLIMIT_AS.cur`.
    pub fn check_as_limit(
        &self,
        pid: u32,
        task: &MachTaskContext,
        requested_len: usize,
    ) -> BsdResult<()> {
        if !self.has_finite_as_limit.load(Ordering::Acquire) {
            return Ok(());
        }
        let as_cur = {
            let g = self.procs.lock();
            g.get(&pid)
                .map(|s| s.limits[RLIMIT_AS].cur)
                .unwrap_or(RLIM_INFINITY)
        };
        if as_cur == RLIM_INFINITY {
            return Ok(());
        }
        let cur_bytes = (task.vm.lock().resident_page_count() as u64)
            .saturating_mul(PAGE_SIZE as u64);
        if cur_bytes.saturating_add(requested_len as u64) > as_cur {
            self.record_denial();
            return Err(Errno::Enomem);
        }
        Ok(())
    }

    /// Enforces `RLIMIT_NPROC` on `fork` (`#2`) & `posix_spawn` (`#244`): returns `Err(Errno::Eagain)` (`35`).
    pub fn check_nproc_limit(&self, vfs: &RamFs, caller_pid: u32, caller_euid: u32) -> BsdResult<()> {
        let (nproc_cur, explicit) = {
            let g = self.procs.lock();
            match g.get(&caller_pid) {
                Some(s) => (s.limits[RLIMIT_NPROC].cur, s.nproc_explicitly_set),
                None => (DEFAULT_RLIMIT_NPROC_CUR, false),
            }
        };
        if nproc_cur == RLIM_INFINITY || (caller_euid == 0 && !explicit) {
            return Ok(());
        }
        let live_for_uid = {
            let pg = vfs.proc_signals.lock();
            pg.values()
                .filter(|m| {
                    m.sigs.strong_count() > 0 && m.uid.load(Ordering::Acquire) == caller_euid
                })
                .count() as u64
        }
        .max(1);
        if live_for_uid >= nproc_cur {
            self.record_denial();
            return Err(Errno::Eagain);
        }
        Ok(())
    }
}

#![forbid(unsafe_code)]

//! Stage M88 (`v16.3.0`) — Darwin `#491 stack_snapshot_with_config` & `#492 microstackshot`
//! (`xnu/osfmk/kern/kcdata.h`, `xnu/osfmk/kern/stackshot.c`, `xnu/bsd/kern/kern_stackshot.c`)
//! Apple KCData (`0x59A2_5807`) Binary Kernel/User Callstack Snapshot, PMU Ring Sampler,
//! and `sysctl kern.stackshot_summary` (`[1, 169]`) Telemetry Subsystem.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::stackshot_consts::*;

/// Snapshot of a single live BSD/Mach task and its active threads collected prior to KCData emission.
struct SampledTaskSnapshot {
    ppid: u32,
    uid: u32,
    comm: String,
    threads: Vec<(u64, u32, u64, u64)>,
}

/// Appends a single 16-byte Apple KCData item header followed by `payload` bytes.
#[inline]
fn push_kcdata_item(out: &mut Vec<u8>, item_type: u32, flags: u64, payload: &[u8]) {
    let hdr = encode_kcdata_item_header(item_type, payload.len() as u32, flags);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
}

/// Collects live task & thread snapshots matching `target_pid` (`-1` for all live tasks, `> 0` for specific PID)
/// without holding nested `IrqSpinLock` guards across `proc_signals` and `comm`.
fn collect_sampled_tasks(
    proc: &BsdProcess,
    frame: &SyscallFrame,
    target_pid: i32,
) -> BTreeMap<u32, SampledTaskSnapshot> {
    let mut tasks = BTreeMap::new();

    if target_pid == STACKSHOT_TARGET_ALL_PIDS || proc.pid == target_pid as u32 {
        let comm = proc.comm.lock().clone();
        let uid = proc.euid.load(Ordering::Acquire);
        let mut threads = Vec::new();
        {
            let th_guard = proc.threads.lock();
            for th in th_guard.iter() {
                if th.active {
                    let state = if th.is_main {
                        STACKSHOT_THREAD_STATE_RUNNING
                    } else {
                        STACKSHOT_THREAD_STATE_WAITING
                    };
                    threads.push((th.tid, state, frame.user_rip, frame.user_rsp));
                }
            }
        }
        if threads.is_empty() {
            threads.push((
                canonical_main_tid(proc.pid),
                STACKSHOT_THREAD_STATE_RUNNING,
                frame.user_rip,
                frame.user_rsp,
            ));
        }
        tasks.insert(
            proc.pid,
            SampledTaskSnapshot {
                ppid: proc.ppid,
                uid,
                comm,
                threads,
            },
        );
    }

    let mut remote_procs = Vec::new();
    {
        let proc_map = proc.vfs.proc_signals.lock();
        for (&pid, meta) in proc_map.iter() {
            if pid == proc.pid {
                continue;
            }
            if target_pid != STACKSHOT_TARGET_ALL_PIDS && pid != target_pid as u32 {
                continue;
            }
            if meta.sigs.strong_count() == 0 {
                continue;
            }
            let ppid = meta.ppid.load(Ordering::Acquire);
            let uid = meta.uid.load(Ordering::Acquire);
            remote_procs.push((pid, ppid, uid, Arc::clone(&meta.comm)));
        }
    }

    for (pid, ppid, uid, comm_arc) in remote_procs {
        let comm = comm_arc.lock().clone();
        tasks.insert(
            pid,
            SampledTaskSnapshot {
                ppid,
                uid,
                comm,
                threads: vec![(
                    canonical_main_tid(pid),
                    STACKSHOT_THREAD_STATE_WAITING,
                    0,
                    0,
                )],
            },
        );
    }

    tasks
}

/// Kernel-wide Darwin `#491 stack_snapshot_with_config` & `#492 microstackshot` subsystem.
pub struct StackshotSubsystem {
    stackshots_taken: AtomicU64,
    kcdata_bytes_emitted: AtomicU64,
    tasks_sampled: AtomicU64,
    micro_calls: AtomicU64,
    pmu_records_emitted: AtomicU64,
}

impl Default for StackshotSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl StackshotSubsystem {
    pub const fn new() -> Self {
        Self {
            stackshots_taken: AtomicU64::new(0),
            kcdata_bytes_emitted: AtomicU64::new(0),
            tasks_sampled: AtomicU64::new(0),
            micro_calls: AtomicU64::new(0),
            pmu_records_emitted: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn stackshots_taken(&self) -> u64 {
        self.stackshots_taken.load(Ordering::Acquire)
    }

    #[inline]
    pub fn kcdata_bytes_emitted(&self) -> u64 {
        self.kcdata_bytes_emitted.load(Ordering::Acquire)
    }

    #[inline]
    pub fn tasks_sampled(&self) -> u64 {
        self.tasks_sampled.load(Ordering::Acquire)
    }

    #[inline]
    pub fn micro_calls(&self) -> u64 {
        self.micro_calls.load(Ordering::Acquire)
    }

    #[inline]
    pub fn pmu_records_emitted(&self) -> u64 {
        self.pmu_records_emitted.load(Ordering::Acquire)
    }

    /// `#491 stack_snapshot_with_config(version, config_va, config_size)` (`xnu/bsd/kern/kern_stackshot.c`).
    pub fn handle_sys_stack_snapshot_with_config(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }

        let config_version = frame.arg0_rdi as i32;
        let config_va = frame.arg1_rsi;
        let config_size = frame.arg2_rdx as usize;
        if config_version != STACKSHOT_CONFIG_VERSION
            || config_va == 0
            || config_size != STACKSHOT_CONFIG_WIRE_LEN
        {
            return Err(Errno::Einval);
        }

        let raw_cfg = proc
            .task
            .vm
            .lock()
            .read_user_bytes(config_va, STACKSHOT_CONFIG_WIRE_LEN)
            .map_err(Errno::from_kern_return)?;
        let cfg = StackshotConfigWire::decode(&raw_cfg).ok_or(Errno::Einval)?;

        if (cfg.flags & !STACKSHOT_VALID_FLAGS_MASK) != 0
            || cfg.out_buffer_va == 0
            || cfg.out_size_ptr_va == 0
            || cfg.out_buffer_size < STACKSHOT_MIN_OUT_BUFFER_SIZE
            || (cfg.target_pid != STACKSHOT_TARGET_ALL_PIDS && cfg.target_pid <= 0)
        {
            return Err(Errno::Einval);
        }

        let sampled_tasks = collect_sampled_tasks(proc, frame, cfg.target_pid);
        if cfg.target_pid > 0 && sampled_tasks.is_empty() {
            return Err(Errno::Esrch);
        }

        let mut kcdata = Vec::with_capacity(64 + sampled_tasks.len() * 160);
        push_kcdata_item(
            &mut kcdata,
            KCDATA_BUFFER_BEGIN_STACKSHOT,
            cfg.flags as u64,
            &[],
        );

        let pid_tag: i32 = if cfg.target_pid > 0 {
            cfg.target_pid
        } else {
            proc.pid as i32
        };
        push_kcdata_item(&mut kcdata, KCDATA_TYPE_PID, 0, &pid_tag.to_le_bytes());

        let kernel_frames = encode_default_kernel_frames64();
        for (&pid, task) in &sampled_tasks {
            let task_wire =
                TaskSnapshotWire::from_task_meta(pid, task.ppid, task.uid, cfg.flags, &task.comm);
            push_kcdata_item(
                &mut kcdata,
                KCDATA_TYPE_TASK_SNAPSHOT,
                pid as u64,
                &task_wire.encode(),
            );

            for &(tid, state, user_rip, user_rsp) in &task.threads {
                let thread_wire = ThreadSnapshotWire {
                    tid,
                    pid,
                    state,
                    user_rip,
                    user_rsp,
                };
                push_kcdata_item(
                    &mut kcdata,
                    KCDATA_TYPE_THREAD_SNAPSHOT,
                    tid,
                    &thread_wire.encode(),
                );
                push_kcdata_item(&mut kcdata, KCDATA_TYPE_KERNEL_FRAMES64, tid, &kernel_frames);
            }
        }

        push_kcdata_item(&mut kcdata, KCDATA_TYPE_BUFFER_END, 0, &[]);

        if kcdata.len() > cfg.out_buffer_size as usize {
            return Err(Errno::Enospc);
        }
        let written_u32 = u32::try_from(kcdata.len()).map_err(|_| Errno::Enospc)?;

        {
            let mut vm = proc.task.vm.lock();
            vm.write_user_bytes(cfg.out_buffer_va, &kcdata)
                .map_err(Errno::from_kern_return)?;
            vm.write_user_bytes(cfg.out_size_ptr_va, &written_u32.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }

        self.stackshots_taken.fetch_add(1, Ordering::Relaxed);
        self.kcdata_bytes_emitted
            .fetch_add(kcdata.len() as u64, Ordering::Relaxed);
        self.tasks_sampled
            .fetch_add(sampled_tasks.len() as u64, Ordering::Relaxed);

        Ok(0)
    }

    /// `#492 microstackshot(tracebuf_va, tracebuf_size, flags)` (`xnu/bsd/kern/kern_stackshot.c`).
    pub fn handle_sys_microstackshot(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let tracebuf_va = frame.arg0_rdi;
        let tracebuf_size = frame.arg1_rsi as usize;
        let flags = frame.arg2_rdx as u32;

        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        if tracebuf_va == 0 || tracebuf_size < MICROSTACKSHOT_RECORD_LEN {
            return Err(Errno::Einval);
        }

        let record_count =
            (tracebuf_size / MICROSTACKSHOT_RECORD_LEN).min(MICROSTACKSHOT_MAX_CPUS_SAMPLED);
        let base_ts = rxnu_hal::time::monotonic_ns().max(1);
        let rec_flags = (flags & 0xFFFF) as u16;

        let mut out = Vec::with_capacity(record_count * MICROSTACKSHOT_RECORD_LEN);
        for cpu_idx in 0..record_count {
            let rec = MicroStackshotRecordWire::new(
                cpu_idx as u16,
                rec_flags,
                proc.pid,
                frame.user_rip,
                base_ts.saturating_add(cpu_idx as u64),
            );
            out.extend_from_slice(&rec.encode());
        }

        proc.task
            .vm
            .lock()
            .write_user_bytes(tracebuf_va, &out)
            .map_err(Errno::from_kern_return)?;

        let bytes_written = out.len();
        self.micro_calls.fetch_add(1, Ordering::Relaxed);
        self.pmu_records_emitted
            .fetch_add(record_count as u64, Ordering::Relaxed);

        Ok(bytes_written as i64)
    }

    /// Formats `sysctl kern.stackshot_summary` (`[1, 169]`).
    pub fn telemetry_summary(&self) -> String {
        format!(
            "stackshots={} kcdata_bytes={} tasks_sampled={} micro_calls={} pmu_records={}",
            self.stackshots_taken.load(Ordering::Acquire),
            self.kcdata_bytes_emitted.load(Ordering::Acquire),
            self.tasks_sampled.load(Ordering::Acquire),
            self.micro_calls.load(Ordering::Acquire),
            self.pmu_records_emitted.load(Ordering::Acquire),
        )
    }
}

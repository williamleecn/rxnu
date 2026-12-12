//! Stage M77 (`v14.2.0`) — Darwin `#456 sfi_ctl` / `#457 sfi_pidctl` Selective Forced Idle
//! Thermal/Energy Duty-Cycle Engine (`xnu/bsd/kern/kern_sfi.c`, `xnu/osfmk/kern/sfi.c`)
//! & Mach `task_policy` Per-PID QoS Ceiling Subsystem.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::sched::ulock_consts::{
    THREAD_QOS_BACKGROUND, THREAD_QOS_MAINTENANCE, THREAD_QOS_UNSPECIFIED,
    THREAD_QOS_USER_INTERACTIVE, THREAD_QOS_UTILITY,
};
use crate::sfi_policy_consts::*;

/// Per-PID Mach `task_policy` state (`TASK_CATEGORY_POLICY`, `TASK_SUPPRESSION_POLICY`,
/// `TASK_BASE_QOS_POLICY`, `TASK_OVERRIDE_QOS_POLICY`) governing QoS ceilings and SFI classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskPolicyEntry {
    pub category_role: i32,
    pub suppression_active: bool,
    pub suppression_words: [i32; TASK_SUPPRESSION_POLICY_MAX_WORDS],
    pub suppression_len: usize,
    pub base_qos: u8,
    pub throughput_qos: u8,
    pub override_qos: u8,
    pub override_throughput_qos: u8,
    pub latency_qos: u8,
}

impl TaskPolicyEntry {
    pub const fn new() -> Self {
        Self {
            category_role: TASK_UNSPECIFIED,
            suppression_active: false,
            suppression_words: [0; TASK_SUPPRESSION_POLICY_MAX_WORDS],
            suppression_len: TASK_SUPPRESSION_POLICY_DEFAULT_WORDS,
            base_qos: THREAD_QOS_UNSPECIFIED,
            throughput_qos: THREAD_QOS_UNSPECIFIED,
            override_qos: THREAD_QOS_UNSPECIFIED,
            override_throughput_qos: THREAD_QOS_UNSPECIFIED,
            latency_qos: THREAD_QOS_UNSPECIFIED,
        }
    }
}

impl Default for TaskPolicyEntry {
    fn default() -> Self {
        Self::new()
    }
}

struct SfiState {
    window_usec: u64,
    class_offtime_usec: [u64; MAX_SFI_CLASS_ID],
    pid_flags: BTreeMap<u32, u32>,
    pid_task_policy: BTreeMap<u32, TaskPolicyEntry>,
}

impl SfiState {
    const fn new() -> Self {
        Self {
            window_usec: 0,
            class_offtime_usec: [0; MAX_SFI_CLASS_ID],
            pid_flags: BTreeMap::new(),
            pid_task_policy: BTreeMap::new(),
        }
    }
}

#[inline]
fn decode_qos_word(raw: i32) -> Option<u8> {
    if (0..=(THREAD_QOS_USER_INTERACTIVE as i32)).contains(&raw) {
        Some(raw as u8)
    } else if (raw & LATENCY_OR_THROUGHPUT_QOS_TIER_PREFIX_MASK)
        == LATENCY_OR_THROUGHPUT_QOS_TIER_PREFIX
    {
        let tier_idx = raw & 0xFF;
        if (0..=5).contains(&tier_idx) {
            Some((tier_idx + 1) as u8)
        } else {
            None
        }
    } else {
        None
    }
}

#[inline]
fn compute_qos_ceiling(ent: &TaskPolicyEntry) -> u8 {
    let mut ceiling = THREAD_QOS_USER_INTERACTIVE;
    if ent.category_role == TASK_THROTTLE_APPLICATION {
        ceiling = ceiling.min(THREAD_QOS_MAINTENANCE);
    } else if ent.category_role == TASK_BACKGROUND_APPLICATION || ent.suppression_active {
        ceiling = ceiling.min(THREAD_QOS_BACKGROUND);
    }
    if ent.base_qos != THREAD_QOS_UNSPECIFIED {
        ceiling = ceiling.min(ent.base_qos);
    }
    if ent.override_qos != THREAD_QOS_UNSPECIFIED {
        ceiling = ceiling.min(ent.override_qos);
    }
    ceiling
}

#[inline]
fn compute_sfi_class(pid: u32, pid_flag: u32, ent: &TaskPolicyEntry) -> u32 {
    if pid == 0 {
        return SFI_CLASS_KERNEL;
    }
    if ent.category_role == TASK_GRAPHICS_SERVER || ent.category_role == TASK_CONTROL_APPLICATION {
        return SFI_CLASS_OPTED_OUT;
    }
    let ceiling = compute_qos_ceiling(ent);
    let is_explicit_bg = ent.category_role == TASK_BACKGROUND_APPLICATION
        || ent.category_role == TASK_THROTTLE_APPLICATION
        || (ent.base_qos != THREAD_QOS_UNSPECIFIED && ent.base_qos <= THREAD_QOS_BACKGROUND)
        || (ent.override_qos != THREAD_QOS_UNSPECIFIED
            && ent.override_qos <= THREAD_QOS_BACKGROUND);
    if is_explicit_bg {
        return SFI_CLASS_DARWIN_BG;
    }
    if ent.suppression_active {
        return SFI_CLASS_APP_NAP;
    }
    if pid_flag == SFI_PROCESS_SET_MANAGED {
        return if ent.category_role == TASK_FOREGROUND_APPLICATION {
            SFI_CLASS_MANAGED_FOCAL
        } else {
            SFI_CLASS_MANAGED_NONFOCAL
        };
    }
    if ceiling == THREAD_QOS_UTILITY {
        return SFI_CLASS_UTILITY;
    }
    SFI_CLASS_DEFAULT
}

/// Kernel-wide Darwin Selective Forced Idle (`#456 sfi_ctl`, `#457 sfi_pidctl`) & Mach
/// `task_policy` Per-PID QoS Ceiling Engine protected by `IrqRwLock`.
pub struct SfiPolicySubsystem {
    state: IrqRwLock<SfiState>,
    window_updates: AtomicU64,
    class_updates: AtomicU64,
    pid_flag_updates: AtomicU64,
    task_policy_ops: AtomicU64,
    duty_evals: AtomicU64,
}

impl Default for SfiPolicySubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl SfiPolicySubsystem {
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(SfiState::new()),
            window_updates: AtomicU64::new(0),
            class_updates: AtomicU64::new(0),
            pid_flag_updates: AtomicU64::new(0),
            task_policy_ops: AtomicU64::new(0),
            duty_evals: AtomicU64::new(0),
        }
    }

    /// Handles `#456 sfi_ctl(uint32_t operation, uint32_t sfi_class, uint64_t time, uint64_t *out_time)`.
    pub fn handle_sys_sfi_ctl(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let operation = frame.arg0_rdi as u32;
        let sfi_class = frame.arg1_rsi as u32;
        let time = frame.arg2_rdx;
        let out_time_va = frame.arg3_r10;

        match operation {
            SFI_CTL_OPERATION_SFI_SET_WINDOW => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                if time > MAX_SFI_WINDOW_USEC {
                    return Err(Errno::Einval);
                }
                let eff_window = if time > 0 && time < MIN_SFI_WINDOW_USEC {
                    MIN_SFI_WINDOW_USEC
                } else {
                    time
                };
                {
                    let mut st = self.state.write();
                    if eff_window > 0 {
                        let mut c = 1usize;
                        while c < MAX_SFI_CLASS_ID {
                            let off = st.class_offtime_usec[c];
                            if off > 0 && off > eff_window {
                                return Err(Errno::Einval);
                            }
                            c += 1;
                        }
                    }
                    st.window_usec = eff_window;
                }
                self.window_updates.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            SFI_CTL_OPERATION_SFI_GET_WINDOW => {
                if out_time_va == 0 {
                    return Err(Errno::Einval);
                }
                let win = self.state.read().window_usec;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(out_time_va, &win.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SFI_CTL_OPERATION_SET_CLASS_OFFTIME => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                let class_idx = sfi_class as usize;
                if sfi_class < 1 || class_idx >= MAX_SFI_CLASS_ID || time > MAX_SFI_WINDOW_USEC {
                    return Err(Errno::Einval);
                }
                let eff_time = if time > 0 && time < MIN_SFI_OFFTIME_USEC {
                    MIN_SFI_OFFTIME_USEC
                } else {
                    time
                };
                {
                    let mut st = self.state.write();
                    if st.window_usec > 0 && eff_time > st.window_usec {
                        return Err(Errno::Einval);
                    }
                    st.class_offtime_usec[class_idx] = eff_time;
                }
                self.class_updates.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            SFI_CTL_OPERATION_GET_CLASS_OFFTIME => {
                let class_idx = sfi_class as usize;
                if sfi_class < 1 || class_idx >= MAX_SFI_CLASS_ID || out_time_va == 0 {
                    return Err(Errno::Einval);
                }
                let off = self.state.read().class_offtime_usec[class_idx];
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(out_time_va, &off.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Handles `#457 sfi_pidctl(uint32_t operation, pid_t pid, uint32_t sfi_flags, uint32_t *out_sfi_flags)`.
    pub fn handle_sys_sfi_pidctl(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let operation = frame.arg0_rdi as u32;
        let pid_raw = frame.arg1_rsi as i32;
        let sfi_flags = frame.arg2_rdx as u32;
        let out_sfi_flags_va = frame.arg3_r10;

        if pid_raw <= 0 {
            return Err(Errno::Einval);
        }
        let target_pid = pid_raw as u32;

        match operation {
            SFI_PIDCTL_OPERATION_PID_SET_FLAGS => {
                if proc.euid.load(Ordering::Acquire) != 0 && target_pid != proc.pid {
                    return Err(Errno::Eperm);
                }
                if sfi_flags != SFI_PROCESS_SET_MANAGED && sfi_flags != SFI_PROCESS_SET_UNMANAGED {
                    return Err(Errno::Einval);
                }
                self.state.write().pid_flags.insert(target_pid, sfi_flags);
                self.pid_flag_updates.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            SFI_PIDCTL_OPERATION_PID_GET_FLAGS => {
                if out_sfi_flags_va == 0 {
                    return Err(Errno::Einval);
                }
                let flags = self
                    .state
                    .read()
                    .pid_flags
                    .get(&target_pid)
                    .copied()
                    .unwrap_or(SFI_PROCESS_SET_UNMANAGED);
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(out_sfi_flags_va, &flags.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Applies a Mach `task_policy` flavor (`TASK_CATEGORY_POLICY`, `TASK_SUPPRESSION_POLICY`,
    /// `TASK_BASE_QOS_POLICY`, `TASK_OVERRIDE_QOS_POLICY`, `TASK_LATENCY_QOS_POLICY`,
    /// `TASK_THROUGHPUT_QOS_POLICY`) to `pid`.
    pub fn apply_task_policy(&self, pid: u32, flavor: u32, words: &[i32]) -> bool {
        if pid == 0 || words.is_empty() {
            return false;
        }
        let mut st = self.state.write();
        let mut entry = st.pid_task_policy.get(&pid).copied().unwrap_or_default();

        match flavor {
            TASK_CATEGORY_POLICY => {
                let role = words[0];
                if !(TASK_RENICED..=TASK_DEFAULT_APPLICATION).contains(&role) {
                    return false;
                }
                entry.category_role = role;
            }
            TASK_SUPPRESSION_POLICY => {
                if words.len() > TASK_SUPPRESSION_POLICY_MAX_WORDS || words[0] < 0 {
                    return false;
                }
                entry.suppression_active = words[0] != 0;
                entry.suppression_words = [0; TASK_SUPPRESSION_POLICY_MAX_WORDS];
                entry.suppression_words[..words.len()].copy_from_slice(words);
                entry.suppression_len = words.len().max(TASK_SUPPRESSION_POLICY_DEFAULT_WORDS);
            }
            TASK_BASE_QOS_POLICY => {
                let Some(base) = decode_qos_word(words[0]) else {
                    return false;
                };
                let tp = if words.len() >= 2 {
                    let Some(t) = decode_qos_word(words[1]) else {
                        return false;
                    };
                    t
                } else {
                    base
                };
                entry.base_qos = base;
                entry.throughput_qos = tp;
            }
            TASK_OVERRIDE_QOS_POLICY => {
                let Some(ovr) = decode_qos_word(words[0]) else {
                    return false;
                };
                let tp = if words.len() >= 2 {
                    let Some(t) = decode_qos_word(words[1]) else {
                        return false;
                    };
                    t
                } else {
                    ovr
                };
                entry.override_qos = ovr;
                entry.override_throughput_qos = tp;
            }
            TASK_LATENCY_QOS_POLICY => {
                let Some(lat) = decode_qos_word(words[0]) else {
                    return false;
                };
                entry.latency_qos = lat;
            }
            TASK_THROUGHPUT_QOS_POLICY => {
                let Some(tp) = decode_qos_word(words[0]) else {
                    return false;
                };
                entry.throughput_qos = tp;
            }
            _ => return false,
        }

        st.pid_task_policy.insert(pid, entry);
        drop(st);
        self.task_policy_ops.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Queries the current Mach `task_policy` integer words for `(pid, flavor)`.
    pub fn query_task_policy(&self, pid: u32, flavor: u32) -> Vec<i32> {
        if pid == 0 {
            return Vec::new();
        }
        let (entry, pid_flag) = {
            let st = self.state.read();
            let ent = st.pid_task_policy.get(&pid).copied().unwrap_or_default();
            let flg = st
                .pid_flags
                .get(&pid)
                .copied()
                .unwrap_or(SFI_PROCESS_SET_UNMANAGED);
            (ent, flg)
        };

        let out = match flavor {
            TASK_CATEGORY_POLICY => vec![entry.category_role],
            TASK_SUPPRESSION_POLICY => entry.suppression_words[..entry.suppression_len].to_vec(),
            TASK_POLICY_STATE => {
                let sfi_class = compute_sfi_class(pid, pid_flag, &entry);
                let ceiling = compute_qos_ceiling(&entry);
                let mut state_bits = 0i32;
                if sfi_class == SFI_CLASS_DARWIN_BG {
                    state_bits |= TASK_POLICY_STATE_FLAG_DARWIN_BG;
                }
                if entry.suppression_active {
                    state_bits |= TASK_POLICY_STATE_FLAG_APP_NAP;
                }
                if pid_flag == SFI_PROCESS_SET_MANAGED {
                    state_bits |= TASK_POLICY_STATE_FLAG_SFI_MANAGED;
                }
                vec![state_bits, state_bits, ceiling as i32, sfi_class as i32]
            }
            TASK_BASE_QOS_POLICY => vec![entry.base_qos as i32, entry.throughput_qos as i32],
            TASK_OVERRIDE_QOS_POLICY => {
                vec![
                    entry.override_qos as i32,
                    entry.override_throughput_qos as i32,
                ]
            }
            TASK_LATENCY_QOS_POLICY => vec![entry.latency_qos as i32],
            TASK_THROUGHPUT_QOS_POLICY => vec![entry.throughput_qos as i32],
            _ => return Vec::new(),
        };
        self.task_policy_ops.fetch_add(1, Ordering::Relaxed);
        out
    }

    /// Evaluates the active CPU duty cycle in per-mille (`0..=1000`) for `sfi_class`.
    pub fn evaluate_duty_cycle_permille(&self, sfi_class: u32) -> u32 {
        self.duty_evals.fetch_add(1, Ordering::Relaxed);
        let idx = sfi_class as usize;
        if sfi_class == SFI_CLASS_UNSPECIFIED
            || sfi_class == SFI_CLASS_OPTED_OUT
            || idx >= MAX_SFI_CLASS_ID
        {
            return SFI_FULL_DUTY_PERMILLE;
        }
        let (window, offtime) = {
            let st = self.state.read();
            (st.window_usec, st.class_offtime_usec[idx])
        };
        if window == 0 || offtime == 0 {
            SFI_FULL_DUTY_PERMILLE
        } else {
            (window.saturating_sub(offtime).saturating_mul(1000) / window) as u32
        }
    }

    /// Returns the effective Mach `task_policy` QoS ceiling (`1..=6`) for `pid`.
    pub fn effective_qos_ceiling(&self, pid: u32) -> u8 {
        let st = self.state.read();
        let entry = st.pid_task_policy.get(&pid).copied().unwrap_or_default();
        compute_qos_ceiling(&entry)
    }

    /// Clamps a thread's requested `THREAD_QOS_*` tier against `pid`'s Mach `task_policy` ceiling.
    pub fn clamp_thread_qos(&self, pid: u32, requested_qos: u8) -> u8 {
        let st = self.state.read();
        let entry = st.pid_task_policy.get(&pid).copied().unwrap_or_default();
        let ceiling = compute_qos_ceiling(&entry);
        if requested_qos == THREAD_QOS_UNSPECIFIED {
            if entry.base_qos != THREAD_QOS_UNSPECIFIED {
                entry.base_qos.min(ceiling)
            } else {
                THREAD_QOS_UNSPECIFIED
            }
        } else {
            requested_qos.min(ceiling)
        }
    }

    /// Classifies `pid` into its effective Darwin `sfi_class_id_t` (`xnu/osfmk/kern/sfi.c`).
    pub fn classify_pid_sfi_class(&self, pid: u32) -> u32 {
        let st = self.state.read();
        let entry = st.pid_task_policy.get(&pid).copied().unwrap_or_default();
        let flag = st
            .pid_flags
            .get(&pid)
            .copied()
            .unwrap_or(SFI_PROCESS_SET_UNMANAGED);
        compute_sfi_class(pid, flag, &entry)
    }

    /// Evaluates the effective CPU duty cycle in per-mille (`0..=1000`) for `pid`.
    pub fn evaluate_pid_duty_cycle_permille(&self, pid: u32) -> u32 {
        let sfi_class = self.classify_pid_sfi_class(pid);
        self.evaluate_duty_cycle_permille(sfi_class)
    }

    /// Inherits SFI flags and Mach `task_policy` ceiling across `fork` / `posix_spawn`.
    pub fn inherit_on_fork(&self, parent_pid: u32, child_pid: u32) {
        if parent_pid == 0 || child_pid == 0 {
            return;
        }
        let mut st = self.state.write();
        if let Some(&flags) = st.pid_flags.get(&parent_pid) {
            st.pid_flags.insert(child_pid, flags);
        }
        if let Some(&pol) = st.pid_task_policy.get(&parent_pid) {
            st.pid_task_policy.insert(child_pid, pol);
        }
    }

    /// Removes per-PID SFI managed flags and Mach `task_policy` state on process exit.
    pub fn remove_pid(&self, pid: u32) {
        let mut st = self.state.write();
        st.pid_flags.remove(&pid);
        st.pid_task_policy.remove(&pid);
    }

    /// Returns the currently configured system-wide SFI window in microseconds (`0` if disabled).
    pub fn window_usec(&self) -> u64 {
        self.state.read().window_usec
    }

    /// Returns the currently configured off-time in microseconds for `sfi_class`.
    pub fn class_offtime_usec(&self, sfi_class: u32) -> u64 {
        let idx = sfi_class as usize;
        if sfi_class < 1 || idx >= MAX_SFI_CLASS_ID {
            0
        } else {
            self.state.read().class_offtime_usec[idx]
        }
    }

    /// Formats `sysctl kern.sfi_policy_summary` (`[1, 158]`).
    pub fn telemetry_summary(&self) -> String {
        let (win, bg_off, nap_off, managed_pids) = {
            let st = self.state.read();
            let managed = st
                .pid_flags
                .values()
                .filter(|&&f| f == SFI_PROCESS_SET_MANAGED)
                .count();
            (
                st.window_usec,
                st.class_offtime_usec[SFI_CLASS_DARWIN_BG as usize],
                st.class_offtime_usec[SFI_CLASS_APP_NAP as usize],
                managed,
            )
        };
        format!(
            "window_us={} bg_off_us={} nap_off_us={} managed_pids={} win_ops={} class_ops={} pid_ops={} task_pol_ops={} duty_evals={}",
            win,
            bg_off,
            nap_off,
            managed_pids,
            self.window_updates.load(Ordering::Relaxed),
            self.class_updates.load(Ordering::Relaxed),
            self.pid_flag_updates.load(Ordering::Relaxed),
            self.task_policy_ops.load(Ordering::Relaxed),
            self.duty_evals.load(Ordering::Relaxed),
        )
    }
}

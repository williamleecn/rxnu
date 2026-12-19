#![forbid(unsafe_code)]

//! Stage M77 (`v14.2.0`) — Darwin `#456 sfi_ctl` / `#457 sfi_pidctl` Selective Forced Idle
//! Thermal/Energy Duty-Cycle Engine (`xnu/bsd/kern/kern_sfi.c`, `xnu/osfmk/kern/sfi.c`)
//! & Mach `task_policy` Per-PID QoS Ceiling Subsystem.

#[path = "sfi_policy_ext.rs"]
mod sfi_policy_ext;

use alloc::collections::BTreeMap;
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
}

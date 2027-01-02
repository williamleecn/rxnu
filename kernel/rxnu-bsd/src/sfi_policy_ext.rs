#![forbid(unsafe_code)]

//! Stage M77 (`v14.2.0`) — `SfiPolicySubsystem` Mach `task_policy` Querying, QoS Ceiling Clamping,
//! Duty-Cycle Evaluation, Fork Inheritance, and `sysctl [1, 158]` Telemetry.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{compute_qos_ceiling, compute_sfi_class, sfi_pid_shard, SfiPolicySubsystem, TaskPolicyEntry};
use crate::sched::ulock_consts::THREAD_QOS_UNSPECIFIED;
use crate::sfi_policy_consts::{
    MAX_SFI_CLASS_ID, SFI_CLASS_APP_NAP, SFI_CLASS_DARWIN_BG, SFI_CLASS_OPTED_OUT,
    SFI_CLASS_UNSPECIFIED, SFI_FULL_DUTY_PERMILLE, SFI_PROCESS_SET_MANAGED,
    SFI_PROCESS_SET_UNMANAGED, TASK_BASE_QOS_POLICY, TASK_CATEGORY_POLICY,
    TASK_LATENCY_QOS_POLICY, TASK_OVERRIDE_QOS_POLICY, TASK_POLICY_STATE,
    TASK_POLICY_STATE_FLAG_APP_NAP, TASK_POLICY_STATE_FLAG_DARWIN_BG,
    TASK_POLICY_STATE_FLAG_SFI_MANAGED, TASK_SUPPRESSION_POLICY, TASK_THROUGHPUT_QOS_POLICY,
};

impl SfiPolicySubsystem {
    /// Queries the current Mach `task_policy` integer words for `(pid, flavor)`.
    pub fn query_task_policy(&self, pid: u32, flavor: u32) -> Vec<i32> {
        if pid == 0 {
            return Vec::new();
        }
        let (entry, pid_flag) = if self.active_task_policies.load(Ordering::Acquire) == 0
            && self.active_pid_flags.load(Ordering::Acquire) == 0
        {
            (TaskPolicyEntry::new(), SFI_PROCESS_SET_UNMANAGED)
        } else {
            let shard = self.pid_shards[sfi_pid_shard(pid)].0.read();
            let slot = shard.get(&pid);
            let ent = slot.and_then(|e| e.policy).unwrap_or_default();
            let flg = slot
                .and_then(|e| e.flag)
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
        if self.window_usec_atomic.load(Ordering::Acquire) == 0
            || self.active_class_offtimes.load(Ordering::Acquire) == 0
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
        if self.active_task_policies.load(Ordering::Acquire) == 0 {
            return compute_qos_ceiling(&TaskPolicyEntry::new());
        }
        let entry = self.pid_shards[sfi_pid_shard(pid)]
            .0
            .read()
            .get(&pid)
            .and_then(|e| e.policy)
            .unwrap_or_default();
        compute_qos_ceiling(&entry)
    }

    /// Clamps a thread's requested `THREAD_QOS_*` tier against `pid`'s Mach `task_policy` ceiling.
    pub fn clamp_thread_qos(&self, pid: u32, requested_qos: u8) -> u8 {
        if self.active_task_policies.load(Ordering::Acquire) == 0 {
            return if requested_qos == THREAD_QOS_UNSPECIFIED {
                THREAD_QOS_UNSPECIFIED
            } else {
                requested_qos.min(compute_qos_ceiling(&TaskPolicyEntry::new()))
            };
        }
        let entry = self.pid_shards[sfi_pid_shard(pid)]
            .0
            .read()
            .get(&pid)
            .and_then(|e| e.policy)
            .unwrap_or_default();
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
        if self.active_task_policies.load(Ordering::Acquire) == 0
            && self.active_pid_flags.load(Ordering::Acquire) == 0
        {
            return compute_sfi_class(pid, SFI_PROCESS_SET_UNMANAGED, &TaskPolicyEntry::new());
        }
        let shard = self.pid_shards[sfi_pid_shard(pid)].0.read();
        let slot = shard.get(&pid);
        let entry = slot.and_then(|e| e.policy).unwrap_or_default();
        let flag = slot
            .and_then(|e| e.flag)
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
        if self.active_pid_flags.load(Ordering::Acquire) == 0
            && self.active_task_policies.load(Ordering::Acquire) == 0
        {
            return;
        }
        let copied = self.pid_shards[sfi_pid_shard(parent_pid)]
            .0
            .read()
            .get(&parent_pid)
            .copied();
        let Some(parent_entry) = copied else {
            return;
        };
        if parent_entry.flag.is_none() && parent_entry.policy.is_none() {
            return;
        }
        let mut child_shard = self.pid_shards[sfi_pid_shard(child_pid)].0.write();
        let child_slot = child_shard.entry(child_pid).or_default();
        if let Some(flags) = parent_entry.flag {
            let prev = child_slot.flag.replace(flags);
            if prev.is_none() {
                self.active_pid_flags.fetch_add(1, Ordering::Release);
            }
            let was_managed = prev == Some(SFI_PROCESS_SET_MANAGED);
            let is_managed = flags == SFI_PROCESS_SET_MANAGED;
            if !was_managed && is_managed {
                self.managed_pids_atomic.fetch_add(1, Ordering::Release);
            } else if was_managed && !is_managed {
                self.managed_pids_atomic.fetch_sub(1, Ordering::Release);
            }
        }
        if let Some(pol) = parent_entry.policy {
            if child_slot.policy.replace(pol).is_none() {
                self.active_task_policies.fetch_add(1, Ordering::Release);
            }
        }
    }

    /// Removes per-PID SFI managed flags and Mach `task_policy` state on process exit.
    pub fn remove_pid(&self, pid: u32) {
        if self.active_pid_flags.load(Ordering::Acquire) == 0
            && self.active_task_policies.load(Ordering::Acquire) == 0
        {
            return;
        }
        let shard = &self.pid_shards[sfi_pid_shard(pid)].0;
        if !shard.read().contains_key(&pid) {
            return;
        }
        if let Some(removed) = shard.write().remove(&pid) {
            if let Some(flag) = removed.flag {
                self.active_pid_flags.fetch_sub(1, Ordering::Release);
                if flag == SFI_PROCESS_SET_MANAGED {
                    self.managed_pids_atomic.fetch_sub(1, Ordering::Release);
                }
            }
            if removed.policy.is_some() {
                self.active_task_policies.fetch_sub(1, Ordering::Release);
            }
        }
    }

    /// Returns the currently configured system-wide SFI window in microseconds (`0` if disabled).
    #[inline]
    pub fn window_usec(&self) -> u64 {
        self.window_usec_atomic.load(Ordering::Acquire)
    }

    /// Returns the currently configured off-time in microseconds for `sfi_class`.
    pub fn class_offtime_usec(&self, sfi_class: u32) -> u64 {
        let idx = sfi_class as usize;
        if sfi_class < 1
            || idx >= MAX_SFI_CLASS_ID
            || self.active_class_offtimes.load(Ordering::Acquire) == 0
        {
            0
        } else {
            self.state.read().class_offtime_usec[idx]
        }
    }

    /// Formats `sysctl kern.sfi_policy_summary` (`[1, 158]`).
    pub fn telemetry_summary(&self) -> String {
        let win = self.window_usec_atomic.load(Ordering::Acquire);
        let (bg_off, nap_off) = if self.active_class_offtimes.load(Ordering::Acquire) == 0 {
            (0, 0)
        } else {
            let st = self.state.read();
            (
                st.class_offtime_usec[SFI_CLASS_DARWIN_BG as usize],
                st.class_offtime_usec[SFI_CLASS_APP_NAP as usize],
            )
        };
        let managed_pids = self.managed_pids_atomic.load(Ordering::Acquire);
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

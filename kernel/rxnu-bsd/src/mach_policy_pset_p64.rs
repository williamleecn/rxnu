#![forbid(unsafe_code)]

//! Extended Mach Traps (`Trap #17`, `Trap #51`, `Trap #62`), process-exit cleanup,
//! and `sysctl [1, 203]` telemetry counters for `MachPolicyPsetSubsystem`.

use super::*;
use alloc::format;
use alloc::string::String;

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::{MACH_PORT_NULL, MACH_PORT_RIGHT_SEND, MACH_PORT_RIGHT_SEND_ONCE, PortName};

use crate::proc::BsdProcess;

impl MachPolicyPsetSubsystem {
    /// Handles Mach `Trap -17` (`0x0100_0011` `_kernelrpc_mach_port_get_set_status_trap`):
    /// `(target = arg0_rdi as u32, pset_name = arg1_rsi as u32, members_va = arg2_rdx, count_va = arg3_r10)`.
    pub fn handle_trap_port_get_set_status(&self, proc: &BsdProcess, frame: &SyscallFrame) -> i64 {
        let _target = frame.arg0_rdi as u32;
        let pset_name = PortName(frame.arg1_rsi as u32);
        let members_va = frame.arg2_rdx;
        let count_va = frame.arg3_r10;

        if count_va == 0 {
            return KernReturn::InvalidArgument.code() as i64;
        }

        let caller_cap = match proc.task.vm.lock().read_user_bytes(count_va, MACH_U32_WIRE_LEN) {
            Ok(b) => u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize,
            Err(kr) => return kr.code() as i64,
        };

        let members = match proc.task.ipc.lock().get_pset_members(pset_name) {
            Ok(m) => m,
            Err(kr) => return kr.code() as i64,
        };

        let copy_len = members.len().min(caller_cap);
        if copy_len > 0 {
            if members_va == 0 {
                return KernReturn::InvalidAddress.code() as i64;
            }
            let mut raw = Vec::with_capacity(copy_len * MACH_U32_WIRE_LEN);
            for &name_raw in &members[..copy_len] {
                raw.extend_from_slice(&name_raw.to_le_bytes());
            }
            if let Err(kr) = proc.task.vm.lock().write_user_bytes(members_va, &raw) {
                return kr.code() as i64;
            }
        }

        let actual_count = members.len() as u32;
        if let Err(kr) = proc
            .task
            .vm
            .lock()
            .write_user_bytes(count_va, &actual_count.to_le_bytes())
        {
            return kr.code() as i64;
        }

        self.port_set_queries.fetch_add(1, Ordering::Relaxed);
        KernReturn::Success.code() as i64
    }

    /// Handles Mach `Trap -51` (`0x0100_0033` `thread_destruct_special_reply_port`):
    /// `(port_name = arg0_rdi as u32, disposition = arg1_rsi as u32)`.
    pub fn handle_trap_destruct_special_reply_port(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> i64 {
        let port_raw = frame.arg0_rdi as u32;
        let disposition = frame.arg1_rsi as u32;

        if disposition > THREAD_SPECIAL_REPLY_PORT_MAX_DISPOSITION {
            return KernReturn::InvalidArgument.code() as i64;
        }

        if port_raw != MACH_PORT_NULL {
            let pname = PortName(port_raw);
            if pname != proc.task_self_port
                && pname != proc.thread_self_port
                && pname != proc.host_self_port
            {
                let mut ipc = proc.task.ipc.lock();
                match disposition {
                    THREAD_SPECIAL_REPLY_PORT_RECEIVE_ONLY => {
                        let _ = ipc.destruct_port(pname, 0);
                    }
                    THREAD_SPECIAL_REPLY_PORT_SEND_ONLY => {
                        let _ = ipc.mod_refs(pname, MACH_PORT_RIGHT_SEND, -1);
                        let _ = ipc.mod_refs(pname, MACH_PORT_RIGHT_SEND_ONCE, -1);
                    }
                    _ => {
                        let _ = ipc.destruct_port(pname, -1);
                        let _ = ipc.mod_refs(pname, MACH_PORT_RIGHT_SEND_ONCE, -1);
                        let _ = ipc.deallocate_port(pname);
                    }
                }
            }
        }

        self.special_reply_destructs.fetch_add(1, Ordering::Relaxed);
        KernReturn::Success.code() as i64
    }

    /// Handles Mach `Trap -62` (`0x0100_003E` `clock_sleep_trap`):
    /// `(clock_name = arg0_rdi as u32, sleep_type = arg1_rsi as i32, sleep_sec = arg2_rdx as u32,
    ///   sleep_nsec = arg3_r10 as i32, wakeup_time_va = arg4_r8)`.
    pub fn handle_trap_clock_sleep(&self, proc: &BsdProcess, frame: &SyscallFrame) -> i64 {
        let _clock_name = frame.arg0_rdi as u32;
        let sleep_type = frame.arg1_rsi as i32;
        let ts = MachTimespecWire::new(frame.arg2_rdx as u32, frame.arg3_r10 as i32);
        let wakeup_time_va = frame.arg4_r8;

        let now = monotonic_ns();
        let wake_ns = match self.evaluate_clock_sleep_raw(sleep_type, ts, now) {
            Ok(w) => w,
            Err(kr) => return kr.code() as i64,
        };

        if wake_ns > now {
            let cap = now.saturating_add((wake_ns - now).min(CLOCK_SLEEP_TRAP_MAX_SPIN_NS));
            let mut spins = 0u32;
            while monotonic_ns() < cap && spins < 4096 {
                if spins >= 8 && monotonic_ns() == now {
                    break;
                }
                spins += 1;
                core::hint::spin_loop();
            }
        }

        if wakeup_time_va != 0 {
            let sampled_ns = monotonic_ns().max(wake_ns);
            let wake_wire = MachTimespecWire::from_nanos(sampled_ns);
            if let Err(kr) = proc
                .task
                .vm
                .lock()
                .write_user_bytes(wakeup_time_va, &wake_wire.encode())
            {
                return kr.code() as i64;
            }
        }

        KernReturn::Success.code() as i64
    }

    /// Reclaims stored task policy records when `pid` exits.
    pub fn on_process_exit(&self, pid: u32) {
        if self.policies.active() == 0 {
            return;
        }
        if !self.policies.read().contains_key(&pid) {
            return;
        }
        self.policies.write().remove(&pid);
    }

    #[inline]
    pub fn active_policies_count(&self) -> usize {
        self.policies.active()
    }

    #[inline]
    pub fn policy_set_calls_count(&self) -> u64 {
        self.policy_set_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn policy_get_calls_count(&self) -> u64 {
        self.policy_get_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn pset_queries_count(&self) -> u64 {
        self.pset_queries.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn port_set_queries_count(&self) -> u64 {
        self.port_set_queries.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn special_reply_destructs_count(&self) -> u64 {
        self.special_reply_destructs.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn clock_sleep_calls_count(&self) -> u64 {
        self.clock_sleep_calls.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.mach_policy_pset_summary` (`[1, 203]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_policies={} policy_sets={} policy_gets={} pset_queries={} portset_status_calls={} special_reply_destructs={} clock_sleeps={}",
            self.active_policies_count(),
            self.policy_set_calls_count(),
            self.policy_get_calls_count(),
            self.pset_queries_count(),
            self.port_set_queries_count(),
            self.special_reply_destructs_count(),
            self.clock_sleep_calls_count(),
        )
    }

    /// Alias for `format_summary` returning `sysctl kern.mach_policy_pset_summary` (`[1, 203]`).
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}

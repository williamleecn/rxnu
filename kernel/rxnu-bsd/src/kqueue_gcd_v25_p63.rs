#![forbid(unsafe_code)]

//! XNU BSD `#375 kevent_id` Syscall Handler, Process-Exit Cleanup, and `sysctl [1, 211]`
//! Telemetry (extracted from `kqueue_gcd_v25.rs`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;

use super::KqueueGcdV25Subsystem;
use crate::errno::{BsdResult, Errno};
use crate::kqueue_gcd_v25_consts::*;
use crate::proc::BsdProcess;

impl KqueueGcdV25Subsystem {
    /// Handles XNU BSD `#375 kevent_id(id, changelist, nchanges, eventlist, nevents, data_out, data_available, flags)`.
    pub fn handle_sys_kevent_id(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let id = frame.arg0_rdi;
        let changelist_va = frame.arg1_rsi;
        let nchanges = frame.arg2_rdx as i32;
        let eventlist_va = frame.arg3_r10;
        let nevents = frame.arg4_r8 as i32;
        let data_out_va = frame.arg5_r9;

        if id == 0 || nchanges < 0 || (nchanges as usize) > MAX_KEVENT_ID_CHANGES || nevents < 0 {
            return Err(Errno::Einval);
        }

        let nch = nchanges as usize;
        let max_ev = nevents.max(0) as usize;

        let mut changes = Vec::with_capacity(nch);
        if nch > 0 {
            if changelist_va == 0 {
                return Err(Errno::Efault);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(changelist_va, nch * KEVENT_ID_WIRE_LEN)
                .map_err(Errno::from_kern_return)?;
            for chunk in raw.chunks_exact(KEVENT_ID_WIRE_LEN) {
                let decoded = KeventIdQosWire::decode(chunk).ok_or(Errno::Einval)?;
                changes.push(decoded);
            }
        }

        if max_ev > 0 && eventlist_va == 0 {
            return Err(Errno::Efault);
        }

        let (da_ptr, da_opt_cap) = {
            let mut vm = proc.task.vm.lock();
            let ptr_val = vm
                .read_user_bytes(frame.user_rsp.wrapping_add(8), 8)
                .ok()
                .and_then(|b| {
                    if b.len() == 8 {
                        Some(u64::from_le_bytes([
                            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                        ]))
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            let cap_val = if ptr_val != 0 {
                vm.read_user_bytes(ptr_val, 8).ok().and_then(|b| {
                    if b.len() == 8 {
                        Some(u64::from_le_bytes([
                            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                        ]) as usize)
                    } else {
                        None
                    }
                })
            } else {
                None
            };
            let _flags_stack = vm
                .read_user_bytes(frame.user_rsp.wrapping_add(16), 4)
                .ok()
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                .unwrap_or(0);
            (ptr_val, cap_val)
        };

        let (ready, inline_payloads) =
            self.process_kevent_id_batch_internal(proc.pid, id, &changes, max_ev)?;

        if !ready.is_empty() && eventlist_va != 0 {
            let mut out_bytes = Vec::with_capacity(ready.len() * KEVENT_ID_WIRE_LEN);
            for ev in &ready {
                out_bytes.extend_from_slice(&ev.encode());
            }
            proc.task
                .vm
                .lock()
                .write_user_bytes(eventlist_va, &out_bytes)
                .map_err(Errno::from_kern_return)?;
        }

        if data_out_va != 0 {
            let mut cursor = data_out_va;
            let mut rem_cap = da_opt_cap;
            for payload in &inline_payloads {
                if payload.is_empty() {
                    continue;
                }
                let copy_len = match rem_cap {
                    Some(rem) => payload.len().min(rem),
                    None => payload.len(),
                };
                if copy_len > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(cursor, &payload[..copy_len])
                        .map_err(Errno::from_kern_return)?;
                    cursor = cursor.saturating_add(copy_len as u64);
                    if let Some(rem) = rem_cap.as_mut() {
                        *rem = rem.saturating_sub(copy_len);
                    }
                }
            }
            if da_ptr != 0 {
                if let Some(rem) = rem_cap {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(da_ptr, &(rem as u64).to_le_bytes());
                }
            }
        }

        Ok(ready.len() as i64)
    }

    /// Reclaims all dynamic workloop kqueue instances owned by `pid` on process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if self.workloops.active() == 0 {
            return;
        }
        if self
            .workloops
            .read()
            .range((pid, 0)..=(pid, u64::MAX))
            .next()
            .is_none()
        {
            return;
        }
        self.workloops
            .write()
            .retain(|&(owner_pid, _), _| owner_pid != pid);
    }

    #[inline]
    pub fn has_workloop(&self, pid: u32, kq_id: u64) -> bool {
        if self.workloops.active() == 0 {
            return false;
        }
        self.workloops.read().contains_key(&(pid, kq_id))
    }

    pub fn active_workloops_count(&self) -> usize {
        self.workloops.active()
    }

    #[inline]
    pub fn kevent_id_calls_count(&self) -> u64 {
        self.kevent_id_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn user_triggers_count(&self) -> u64 {
        self.user_triggers.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn machport_wakeups_count(&self) -> u64 {
        self.machport_wakeups.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn sock_events_count(&self) -> u64 {
        self.sock_events.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.kqueue_gcd_v25_summary` (`[1, 211]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_workloops={} kevent_id_calls={} user_triggers={} machport_wakeups={} sock_events={}",
            RXNU_V25_RELEASE_TAG,
            RXNU_V25_MILESTONE_COUNT,
            RXNU_V25_VTD_DOMAINS,
            RXNU_V25_BSD_SYSCALL_PARITY,
            RXNU_V25_BSD_SYSCALL_PARITY,
            self.active_workloops_count(),
            self.kevent_id_calls_count(),
            self.user_triggers_count(),
            self.machport_wakeups_count(),
            self.sock_events_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase26Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}

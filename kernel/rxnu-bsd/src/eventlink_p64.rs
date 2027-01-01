#![forbid(unsafe_code)]

//! Wave 8 — Sharded Darwin `#496 mach_eventlink_signal`, `#497 mach_eventlink_wait_until`,
//! `#498 mach_eventlink_signal_wait_until`, and `sysctl kern.mach_eventlink_summary` (`[1, 167]`)
//! handlers for `MachEventlinkSubsystem`.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;

use super::{
    encode_eventlink_retval, MachEventlinkSubsystem, EVENTLINK_ERR_DESTROYED, EVENTLINK_ERR_NONE,
    EVENTLINK_ERR_TIMED_OUT, EVENTLINK_SIGNAL_COUNT_MASK, KERN_CLOCK_MACH_ABSOLUTE_TIME,
    MELSW_VALID_OPTIONS_MASK,
};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

impl MachEventlinkSubsystem {
    /// Handles Darwin `#496 mach_eventlink_signal(eventlink_port, _signal_count)`.
    pub fn handle_sys_mach_eventlink_signal(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let port_raw = frame.arg0_rdi as u32;
        let _signal_count = frame.arg1_rsi;
        if port_raw == 0 {
            return Err(Errno::Ebadf);
        }

        let pair_id = *self
            .endpoint_shard(proc.pid, port_raw)
            .read()
            .get(&(proc.pid, port_raw))
            .ok_or(Errno::Ebadf)?;
        let new_count = {
            let mut g = self.pair_shard(pair_id).write();
            let rec = g.get_mut(&pair_id).ok_or(Errno::Ebadf)?;
            if rec.destroyed {
                return Ok(encode_eventlink_retval(0, EVENTLINK_ERR_DESTROYED) as i64);
            }
            if port_raw == rec.side_a_port {
                rec.a_to_b_count = rec.a_to_b_count.wrapping_add(1) & EVENTLINK_SIGNAL_COUNT_MASK;
                rec.a_to_b_count
            } else if port_raw == rec.side_b_port {
                rec.b_to_a_count = rec.b_to_a_count.wrapping_add(1) & EVENTLINK_SIGNAL_COUNT_MASK;
                rec.b_to_a_count
            } else {
                return Err(Errno::Ebadf);
            }
        };

        self.signal_ops.fetch_add(1, Ordering::Relaxed);
        Ok(encode_eventlink_retval(new_count, EVENTLINK_ERR_NONE) as i64)
    }

    /// Handles Darwin `#497 mach_eventlink_wait_until(port, wait_count, deadline, clock_id, option)`.
    pub fn handle_sys_mach_eventlink_wait_until(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let port_raw = frame.arg0_rdi as u32;
        let wait_count = frame.arg1_rsi;
        let _deadline = frame.arg2_rdx;
        let clock_id = frame.arg3_r10 as u32;
        let option = frame.arg4_r8 as u32;

        if clock_id != KERN_CLOCK_MACH_ABSOLUTE_TIME || (option & !MELSW_VALID_OPTIONS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if port_raw == 0 {
            return Err(Errno::Ebadf);
        }

        let pair_id = *self
            .endpoint_shard(proc.pid, port_raw)
            .read()
            .get(&(proc.pid, port_raw))
            .ok_or(Errno::Ebadf)?;
        let inbound_count = {
            let g = self.pair_shard(pair_id).read();
            let rec = g.get(&pair_id).ok_or(Errno::Ebadf)?;
            if rec.destroyed {
                return Ok(encode_eventlink_retval(0, EVENTLINK_ERR_DESTROYED) as i64);
            }
            if port_raw == rec.side_a_port {
                rec.b_to_a_count
            } else if port_raw == rec.side_b_port {
                rec.a_to_b_count
            } else {
                return Err(Errno::Ebadf);
            }
        };

        self.wait_ops.fetch_add(1, Ordering::Relaxed);
        if inbound_count > (wait_count & EVENTLINK_SIGNAL_COUNT_MASK) {
            Ok(encode_eventlink_retval(inbound_count, EVENTLINK_ERR_NONE) as i64)
        } else {
            self.timeout_ops.fetch_add(1, Ordering::Relaxed);
            Ok(encode_eventlink_retval(inbound_count, EVENTLINK_ERR_TIMED_OUT) as i64)
        }
    }

    /// Handles Darwin `#498 mach_eventlink_signal_wait_until(port, wait_count, signal_count, deadline, clock_id, option)`.
    pub fn handle_sys_mach_eventlink_signal_wait_until(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let port_raw = frame.arg0_rdi as u32;
        let wait_count = frame.arg1_rsi;
        let _signal_count = frame.arg2_rdx;
        let _deadline = frame.arg3_r10;
        let clock_id = frame.arg4_r8 as u32;
        let option = frame.arg5_r9 as u32;

        if clock_id != KERN_CLOCK_MACH_ABSOLUTE_TIME || (option & !MELSW_VALID_OPTIONS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if port_raw == 0 {
            return Err(Errno::Ebadf);
        }

        let pair_id = *self
            .endpoint_shard(proc.pid, port_raw)
            .read()
            .get(&(proc.pid, port_raw))
            .ok_or(Errno::Ebadf)?;
        let inbound_count = {
            let mut g = self.pair_shard(pair_id).write();
            let rec = g.get_mut(&pair_id).ok_or(Errno::Ebadf)?;
            if rec.destroyed {
                return Ok(encode_eventlink_retval(0, EVENTLINK_ERR_DESTROYED) as i64);
            }
            if port_raw == rec.side_a_port {
                rec.a_to_b_count = rec.a_to_b_count.wrapping_add(1) & EVENTLINK_SIGNAL_COUNT_MASK;
                rec.b_to_a_count
            } else if port_raw == rec.side_b_port {
                rec.b_to_a_count = rec.b_to_a_count.wrapping_add(1) & EVENTLINK_SIGNAL_COUNT_MASK;
                rec.a_to_b_count
            } else {
                return Err(Errno::Ebadf);
            }
        };

        self.handoff_ops.fetch_add(1, Ordering::Relaxed);
        self.signal_ops.fetch_add(1, Ordering::Relaxed);
        self.wait_ops.fetch_add(1, Ordering::Relaxed);

        if inbound_count > (wait_count & EVENTLINK_SIGNAL_COUNT_MASK) {
            Ok(encode_eventlink_retval(inbound_count, EVENTLINK_ERR_NONE) as i64)
        } else {
            self.timeout_ops.fetch_add(1, Ordering::Relaxed);
            Ok(encode_eventlink_retval(inbound_count, EVENTLINK_ERR_TIMED_OUT) as i64)
        }
    }

    /// Formats `sysctl kern.mach_eventlink_summary` (`[1, 167]`).
    pub fn telemetry_summary(&self) -> String {
        let active = self.active_pair_count.load(Ordering::Acquire);
        format!(
            "active_pairs={} created_pairs={} destroyed={} signals={} waits={} handoffs={} timeouts={}",
            active,
            self.created_pairs.load(Ordering::Acquire),
            self.destroyed_pairs.load(Ordering::Acquire),
            self.signal_ops.load(Ordering::Acquire),
            self.wait_ops.load(Ordering::Acquire),
            self.handoff_ops.load(Ordering::Acquire),
            self.timeout_ops.load(Ordering::Acquire),
        )
    }
}

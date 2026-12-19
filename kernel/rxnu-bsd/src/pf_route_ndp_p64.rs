#![forbid(unsafe_code)]

//! `/dev/pfroute` Character Device `ioctl` Handler, Counter Getters, & `sysctl [1, 228]` Telemetry.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    PfRouteCmdWire, PfRouteNdpSubsystem, PfRouteNdpWire, NDP_WIRE_OP_DAD_CHECK, NDP_WIRE_OP_DELETE,
    NDP_WIRE_OP_UPSERT_NA, PFROUTE_CMD_WIRE_LEN, PFROUTE_IOC_NDP_NEIGHBOR, PFROUTE_IOC_RTM_CMD,
    PFROUTE_NDP_WIRE_LEN, RTM_ADD, RTM_DELETE, RTM_GET,
};

impl PfRouteNdpSubsystem {
    /// Services `/dev/pfroute` character device `PFROUTE_IOC_*` `ioctl` commands.
    pub fn ioctl_dev_pfroute(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        match cmd {
            PFROUTE_IOC_RTM_CMD => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, PFROUTE_CMD_WIRE_LEN)?;
                let mut wire = PfRouteCmdWire::decode(&raw).ok_or(Errno::Einval)?;
                match wire.rtm_type {
                    RTM_ADD => {
                        self.route_add_scoped_v4_raw(
                            caller_euid,
                            wire.dst_ipv4,
                            wire.prefix_len,
                            wire.gw_ipv4,
                            wire.ifscope_idx,
                            wire.rtf_flags,
                        )?;
                        wire.out_matched_if = 0;
                    }
                    RTM_DELETE => {
                        self.route_delete_scoped_v4_raw(
                            caller_euid,
                            wire.dst_ipv4,
                            wire.prefix_len,
                            wire.ifscope_idx,
                        )?;
                        wire.out_matched_if = 0;
                    }
                    RTM_GET => {
                        let req_scope = if wire.ifscope_idx != 0 {
                            Some(wire.ifscope_idx)
                        } else {
                            None
                        };
                        let (matched_if, _gw, _plen) = self
                            .route_lookup_lpm_v4_raw(wire.dst_ipv4, req_scope)
                            .ok_or(Errno::Enoent)?;
                        wire.out_matched_if = matched_if;
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &wire.encode())?;
                Ok(0)
            }
            PFROUTE_IOC_NDP_NEIGHBOR => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, PFROUTE_NDP_WIRE_LEN)?;
                let mut wire = PfRouteNdpWire::decode(&raw).ok_or(Errno::Einval)?;
                match wire.op {
                    NDP_WIRE_OP_UPSERT_NA => {
                        self.ndp_upsert_neighbor_raw(
                            caller_euid,
                            wire.ipv6_addr,
                            wire.mac,
                            wire.if_index,
                            wire.nud_state,
                        )?;
                        wire.out_dad_conflict = 0;
                    }
                    NDP_WIRE_OP_DAD_CHECK => {
                        let conflict = self.ndp_check_dad_conflict_raw(
                            wire.ipv6_addr,
                            wire.mac,
                            wire.if_index,
                        );
                        wire.out_dad_conflict = u32::from(conflict);
                    }
                    NDP_WIRE_OP_DELETE => {
                        self.ndp_delete_neighbor_raw(caller_euid, wire.ipv6_addr, wire.if_index)?;
                        wire.out_dad_conflict = 0;
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &wire.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process exit hook (`PF_ROUTE` FIB entries and kernel NDP neighbor cache are system-global).
    #[inline]
    pub fn on_process_exit(&self, _pid: u32) {}

    /// Number of active IPv4 routes currently installed in the kernel FIB.
    #[inline]
    pub fn fib_routes_count(&self) -> usize {
        self.state.read().fib_v4.len()
    }

    /// Number of active IPv6 neighbor entries currently cached in the kernel NDP table.
    #[inline]
    pub fn ndp_neighbors_count(&self) -> usize {
        self.state.read().ndp_cache.len()
    }

    /// Cumulative `PF_ROUTE` `RTM_ADD` and `RTM_DELETE` FIB mutation messages processed.
    #[inline]
    pub fn rtm_messages_count(&self) -> u64 {
        self.rtm_messages.load(Ordering::Relaxed)
    }

    /// Cumulative Longest-Prefix-Match (LPM) FIB lookups performed.
    #[inline]
    pub fn lpm_lookups_count(&self) -> u64 {
        self.lpm_lookups.load(Ordering::Relaxed)
    }

    /// Cumulative RFC 4861 IPv6 Duplicate Address Detection (`DAD`) conflicts detected.
    #[inline]
    pub fn dad_conflicts_count(&self) -> u64 {
        self.dad_conflicts.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.pf_route_ndp_summary` (`[1, 228]`) telemetry string.
    pub fn format_summary(&self) -> String {
        format!(
            "fib_routes={} ndp_entries={} rtm_msgs={} lpm_lookups={} dad_conflicts={}",
            self.fib_routes_count(),
            self.ndp_neighbors_count(),
            self.rtm_messages_count(),
            self.lpm_lookups_count(),
            self.dad_conflicts_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase30Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }

    #[inline]
    const fn require_uptr(arg_va: u64) -> BsdResult<u64> {
        if arg_va == 0 {
            Err(Errno::Efault)
        } else {
            Ok(arg_va)
        }
    }

    #[inline]
    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }
}

#![forbid(unsafe_code)]

//! Stage M147 (`v28.2.0`, Phase XXX) — Darwin `PF_ROUTE` (`AF_ROUTE = 17`), `RTF_IFSCOPE`
//! Interface-Scoped Longest-Prefix-Match (LPM) Forwarding Information Base (FIB), Dual-Stack
//! ARP / IPv6 `NDP` (RFC 4861 NUD Reachability & `DAD` Duplicate Address Detection),
//! `/dev/pfroute` Character Device `ioctl` Handler, & `sysctl kern.pf_route_ndp_summary` (`[1, 228]`).

pub use crate::pf_route_ndp_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/pfroute` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PF_ROUTE_NDP: PfRouteNdpSubsystem = PfRouteNdpSubsystem::new();

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct FibRouteKey {
    masked_dst: [u8; 4],
    prefix_len: u8,
    scoped_opt: Option<u32>,
}

#[derive(Clone, Copy)]
struct FibRouteRecord {
    gw_ipv4: [u8; 4],
    out_if_idx: u32,
    rtf_flags: u32,
}

#[derive(Clone, Copy)]
struct NdpNeighborRecord {
    mac: [u8; 6],
    nud_state: u8,
}

struct PfRouteNdpState {
    fib_v4: BTreeMap<FibRouteKey, FibRouteRecord>,
    ndp_cache: BTreeMap<(u32, [u8; 16]), NdpNeighborRecord>,
}

impl PfRouteNdpState {
    const fn new() -> Self {
        Self {
            fib_v4: BTreeMap::new(),
            ndp_cache: BTreeMap::new(),
        }
    }
}

#[inline]
fn mask_ipv4_prefix(addr: [u8; 4], prefix_len: u8) -> [u8; 4] {
    let raw = u32::from_be_bytes(addr);
    let mask = if prefix_len == 0 {
        0u32
    } else if prefix_len >= 32 {
        !0u32
    } else {
        !0u32 << (32 - prefix_len)
    };
    (raw & mask).to_be_bytes()
}

/// Kernel-wide Stage M147 (`v28.2.0`) Darwin `PF_ROUTE` (`AF_ROUTE = 17`), `RTF_IFSCOPE` LPM FIB,
/// & RFC 4861 IPv6 `NDP` (`NUD` + `DAD` Duplicate Address Detection) Subsystem.
pub struct PfRouteNdpSubsystem {
    state: IrqRwLock<PfRouteNdpState>,
    rtm_messages: AtomicU64,
    lpm_lookups: AtomicU64,
    dad_conflicts: AtomicU64,
}

impl Default for PfRouteNdpSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl PfRouteNdpSubsystem {
    /// Const-constructible Darwin `PF_ROUTE` LPM FIB & IPv6 `NDP` subsystem.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(PfRouteNdpState::new()),
            rtm_messages: AtomicU64::new(0),
            lpm_lookups: AtomicU64::new(0),
            dad_conflicts: AtomicU64::new(0),
        }
    }

    /// Installs an IPv4 route into the Darwin FIB (`Eperm` if `caller_euid != 0`, `Einval` if
    /// `prefix_len > 32 || ifscope_idx == 0`, masks `dst_ipv4` by `prefix_len`, `Eexist` if an
    /// identical `(masked_dst, prefix_len, scoped_opt)` route already exists, and increments
    /// `rtm_messages`).
    pub fn route_add_scoped_v4_raw(
        &self,
        caller_euid: u32,
        dst_ipv4: [u8; 4],
        prefix_len: u8,
        gw_ipv4: [u8; 4],
        ifscope_idx: u32,
        flags: u32,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if prefix_len > 32 || ifscope_idx == 0 {
            return Err(Errno::Einval);
        }
        let masked_dst = mask_ipv4_prefix(dst_ipv4, prefix_len);
        let scoped_opt = if (flags & RTF_IFSCOPE) != 0 {
            Some(ifscope_idx)
        } else {
            None
        };
        let key = FibRouteKey {
            masked_dst,
            prefix_len,
            scoped_opt,
        };
        {
            let mut st = self.state.write();
            if st.fib_v4.contains_key(&key) {
                return Err(Errno::Eexist);
            }
            st.fib_v4.insert(
                key,
                FibRouteRecord {
                    gw_ipv4,
                    out_if_idx: ifscope_idx,
                    rtf_flags: flags | RTF_UP,
                },
            );
        }
        self.rtm_messages.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Deletes a scoped or unscoped IPv4 route from the Darwin FIB (`Eperm` if `caller_euid != 0`,
    /// `Enoent` if missing, and increments `rtm_messages`).
    pub fn route_delete_scoped_v4_raw(
        &self,
        caller_euid: u32,
        dst_ipv4: [u8; 4],
        prefix_len: u8,
        ifscope_idx: u32,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if prefix_len > 32 {
            return Err(Errno::Enoent);
        }
        let masked_dst = mask_ipv4_prefix(dst_ipv4, prefix_len);
        {
            let mut st = self.state.write();
            let scoped_key = FibRouteKey {
                masked_dst,
                prefix_len,
                scoped_opt: if ifscope_idx != 0 {
                    Some(ifscope_idx)
                } else {
                    None
                },
            };
            if st.fib_v4.remove(&scoped_key).is_none() {
                if ifscope_idx == 0 {
                    return Err(Errno::Enoent);
                }
                let unscoped_key = FibRouteKey {
                    masked_dst,
                    prefix_len,
                    scoped_opt: None,
                };
                match st.fib_v4.get(&unscoped_key) {
                    Some(rec) if rec.out_if_idx == ifscope_idx => {
                        st.fib_v4.remove(&unscoped_key);
                    }
                    _ => return Err(Errno::Enoent),
                }
            }
        }
        self.rtm_messages.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Performs an authentic Darwin Longest-Prefix-Match (LPM) lookup across active FIB routes:
    /// - When `req_ifscope == Some(if_idx)`: considers `RTF_IFSCOPE` routes matching `if_idx`
    ///   alongside unscoped fallback routes, preferring higher `prefix_len` and tie-breaking in
    ///   favor of `RTF_IFSCOPE`.
    /// - When `req_ifscope == None`: skips `RTF_IFSCOPE`-scoped routes and considers only unscoped
    ///   routes.
    /// Increments `lpm_lookups` and returns `Some((ifscope_idx, gw_ipv4, prefix_len))`.
    pub fn route_lookup_lpm_v4_raw(
        &self,
        dst_ipv4: [u8; 4],
        req_ifscope: Option<u32>,
    ) -> Option<(u32, [u8; 4], u8)> {
        self.lpm_lookups.fetch_add(1, Ordering::Relaxed);
        let st = self.state.read();
        let mut best: Option<((u8, bool), (u32, [u8; 4], u8))> = None;

        for (key, rec) in st.fib_v4.iter() {
            if (rec.rtf_flags & RTF_UP) == 0 {
                continue;
            }
            let is_scoped = match (req_ifscope, key.scoped_opt) {
                (Some(req_if), Some(route_if)) => {
                    if req_if != route_if {
                        continue;
                    }
                    true
                }
                (Some(_), None) => false,
                (None, Some(_)) => continue,
                (None, None) => false,
            };

            if mask_ipv4_prefix(dst_ipv4, key.prefix_len) != key.masked_dst {
                continue;
            }

            let rank = (key.prefix_len, is_scoped);
            let candidate = (rec.out_if_idx, rec.gw_ipv4, key.prefix_len);
            match best {
                None => best = Some((rank, candidate)),
                Some((best_rank, _)) if rank > best_rank => best = Some((rank, candidate)),
                _ => {}
            }
        }

        best.map(|(_, res)| res)
    }

    /// Inserts or updates an IPv6 `NDP` neighbor cache entry with RFC 4861 `NUD` reachability state
    /// (`Eperm` if `caller_euid != 0`, `Einval` if `ipv6 == [0; 16] || if_index == 0 ||
    /// !matches!(nud_state, 1..=4)`).
    pub fn ndp_upsert_neighbor_raw(
        &self,
        caller_euid: u32,
        ipv6: [u8; 16],
        mac: [u8; 6],
        if_index: u32,
        nud_state: u8,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if ipv6 == [0u8; 16]
            || if_index == 0
            || !matches!(nud_state, NDP_NUD_INCOMPLETE..=NDP_NUD_PROBE)
        {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        st.ndp_cache
            .insert((if_index, ipv6), NdpNeighborRecord { mac, nud_state });
        Ok(())
    }

    /// Removes an IPv6 `NDP` neighbor cache entry (`Eperm` if `caller_euid != 0`, `Einval` if
    /// `ipv6 == [0; 16] || if_index == 0`, `Enoent` if not present).
    pub fn ndp_delete_neighbor_raw(
        &self,
        caller_euid: u32,
        ipv6: [u8; 16],
        if_index: u32,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if ipv6 == [0u8; 16] || if_index == 0 {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        st.ndp_cache
            .remove(&(if_index, ipv6))
            .map(|_| ())
            .ok_or(Errno::Enoent)
    }

    /// Checks RFC 4861 IPv6 Duplicate Address Detection (`DAD`): returns `true` and increments
    /// `dad_conflicts` iff `(if_index, tentative_ipv6)` exists in the NDP neighbor cache with
    /// `entry.mac != local_mac`.
    pub fn ndp_check_dad_conflict_raw(
        &self,
        tentative_ipv6: [u8; 16],
        local_mac: [u8; 6],
        if_index: u32,
    ) -> bool {
        let conflict = {
            let st = self.state.read();
            match st.ndp_cache.get(&(if_index, tentative_ipv6)) {
                Some(entry) => {
                    let _ = entry.nud_state;
                    entry.mac != local_mac
                }
                None => false,
            }
        };
        if conflict {
            self.dad_conflicts.fetch_add(1, Ordering::Relaxed);
        }
        conflict
    }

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

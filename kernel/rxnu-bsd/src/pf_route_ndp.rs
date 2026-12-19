#![forbid(unsafe_code)]

//! Stage M147 (`v28.2.0`, Phase XXX) — Darwin `PF_ROUTE` (`AF_ROUTE = 17`), `RTF_IFSCOPE`
//! Interface-Scoped Longest-Prefix-Match (LPM) Forwarding Information Base (FIB), Dual-Stack
//! ARP / IPv6 `NDP` (RFC 4861 NUD Reachability & `DAD` Duplicate Address Detection),
//! `/dev/pfroute` Character Device `ioctl` Handler, & `sysctl kern.pf_route_ndp_summary` (`[1, 228]`).

#[path = "pf_route_ndp_p64.rs"]
mod pf_route_ndp_p64;

pub use crate::pf_route_ndp_consts::*;

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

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
}

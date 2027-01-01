#![forbid(unsafe_code)]

//! Stage M137 (`v26.2.0`, Phase XXVIII) — Darwin `PF_SYSTEM` `com.apple.network.statistics`
//! (`NSTAT` Flow Telemetry), `AF_MULTIPATH` (`PF_MULTIPATH = 39` RFC 8684 `MPTCP` Multi-Subflow
//! Aggregation & Lossy Subflow Failover), `gif0..gif3` IP-in-IP Tunnels, `/dev/nstat` Character
//! Device `ioctl` Handler, & `sysctl kern.nstat_mptcp_summary` (`[1, 218]`).

#[path = "nstat_mptcp_ext.rs"]
mod nstat_mptcp_ext;

pub use crate::nstat_mptcp_consts::*;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/nstat` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_NSTAT_MPTCP: NstatMptcpSubsystem = NstatMptcpSubsystem::new();

#[derive(Clone, Copy)]
struct NstatSourceRecord {
    owner_pid: u32,
    provider_id: u32,
    if_index: u32,
    rx_packets: u64,
    rx_bytes: u64,
    tx_packets: u64,
}

#[derive(Clone, Copy)]
struct MptcpSubflowRecord {
    if_index: u32,
    rtt_us: u32,
    lossy: bool,
}

struct MptcpSessionRecord {
    owner_pid: u32,
    subflows: Vec<MptcpSubflowRecord>,
}

#[derive(Clone, Copy)]
struct GifTunnelState {
    active: bool,
    outer_src_v4: [u8; 4],
    outer_dst_v4: [u8; 4],
}

impl GifTunnelState {
    const fn new() -> Self {
        Self {
            active: false,
            outer_src_v4: [0u8; 4],
            outer_dst_v4: [0u8; 4],
        }
    }
}

struct NstatMptcpState {
    next_src_ref: u64,
    next_session_id: u32,
    nstat_sources: BTreeMap<u64, NstatSourceRecord>,
    mptcp_sessions: BTreeMap<u32, MptcpSessionRecord>,
    gif_tunnels: [GifTunnelState; MAX_GIF_TUNNELS],
}

impl NstatMptcpState {
    const fn new() -> Self {
        Self {
            next_src_ref: 1,
            next_session_id: 1,
            nstat_sources: BTreeMap::new(),
            mptcp_sessions: BTreeMap::new(),
            gif_tunnels: [
                GifTunnelState::new(),
                GifTunnelState::new(),
                GifTunnelState::new(),
                GifTunnelState::new(),
            ],
        }
    }
}

/// Kernel-wide Stage M137 (`v26.2.0`) Darwin `PF_SYSTEM` `com.apple.network.statistics`
/// (`NSTAT` Flow Telemetry), `AF_MULTIPATH` (`PF_MULTIPATH = 39` RFC 8684 `MPTCP` Multi-Subflow
/// Scheduler & Lossy Subflow Failover), & `gif0..gif3` IP-in-IP Tunnel Subsystem.
struct NstatMptcpLock {
    lock: IrqRwLock<NstatMptcpState>,
    active_pid_items: AtomicUsize,
}

impl NstatMptcpLock {
    const fn new(inner: NstatMptcpState) -> Self {
        Self {
            lock: IrqRwLock::new(inner),
            active_pid_items: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, NstatMptcpState> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> NstatMptcpWriteGuard<'_> {
        NstatMptcpWriteGuard {
            guard: Some(self.lock.write()),
            active_pid_items: &self.active_pid_items,
        }
    }
}

struct NstatMptcpWriteGuard<'a> {
    guard: Option<rxnu_hal::sync::IrqRwWriteGuard<'a, NstatMptcpState>>,
    active_pid_items: &'a AtomicUsize,
}

impl core::ops::Deref for NstatMptcpWriteGuard<'_> {
    type Target = NstatMptcpState;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard active")
    }
}

impl core::ops::DerefMut for NstatMptcpWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard active")
    }
}

impl Drop for NstatMptcpWriteGuard<'_> {
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let inner: &NstatMptcpState = &guard;
            self.active_pid_items
                .store(inner.nstat_sources.len() + inner.mptcp_sessions.len(), Ordering::Release);
            drop(guard);
        }
    }
}

pub struct NstatMptcpSubsystem {
    state: NstatMptcpLock,
    nstat_sources_added: AtomicU64,
    nstat_queries: AtomicU64,
    mptcp_sessions_created: AtomicU64,
    subflows_joined: AtomicU64,
    mptcp_failovers: AtomicU64,
    mptcp_tx_bytes: AtomicU64,
    gif_tunnels_configured: AtomicU64,
}

impl Default for NstatMptcpSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl NstatMptcpSubsystem {
    /// Const-constructible Darwin `NSTAT` / `AF_MULTIPATH` `MPTCP` / `gif0..gif3` subsystem.
    pub const fn new() -> Self {
        Self {
            state: NstatMptcpLock::new(NstatMptcpState::new()),
            nstat_sources_added: AtomicU64::new(0),
            nstat_queries: AtomicU64::new(0),
            mptcp_sessions_created: AtomicU64::new(0),
            subflows_joined: AtomicU64::new(0),
            mptcp_failovers: AtomicU64::new(0),
            mptcp_tx_bytes: AtomicU64::new(0),
            gif_tunnels_configured: AtomicU64::new(0),
        }
    }

    /// Registers a new `NSTAT` source owned by `pid` (`Einval` unless `provider_id` is `2`, `4`,
    /// or `6`), allocating monotonic `src_ref >= 1`, seeding baseline `1` packet / `64` bytes,
    /// incrementing `nstat_sources_added`, and returning `Ok(src_ref)`.
    pub fn add_nstat_source_raw(
        &self,
        pid: u32,
        provider_id: u32,
        if_index: u32,
    ) -> BsdResult<u64> {
        if !matches!(
            provider_id,
            NSTAT_PROVIDER_TCP_KERNEL | NSTAT_PROVIDER_UDP_KERNEL | NSTAT_PROVIDER_IFNET
        ) {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        let src_ref = st.next_src_ref;
        st.next_src_ref = src_ref.saturating_add(1);
        st.nstat_sources.insert(
            src_ref,
            NstatSourceRecord {
                owner_pid: pid,
                provider_id,
                if_index,
                rx_packets: NSTAT_BASELINE_SEED_PACKETS,
                rx_bytes: NSTAT_BASELINE_SEED_BYTES,
                tx_packets: NSTAT_BASELINE_SEED_PACKETS,
            },
        );
        drop(st);

        self.nstat_sources_added.fetch_add(1, Ordering::Relaxed);
        Ok(src_ref)
    }

    /// Accumulates `(rx_pkts, rx_bytes, tx_pkts)` onto `NSTAT` source `src_ref` (`Enoent` if missing).
    pub fn record_nstat_traffic_raw(
        &self,
        src_ref: u64,
        rx_pkts: u64,
        rx_bytes: u64,
        tx_pkts: u64,
    ) -> BsdResult<()> {
        let mut st = self.state.write();
        let src = st.nstat_sources.get_mut(&src_ref).ok_or(Errno::Enoent)?;
        src.rx_packets = src.rx_packets.saturating_add(rx_pkts);
        src.rx_bytes = src.rx_bytes.saturating_add(rx_bytes);
        src.tx_packets = src.tx_packets.saturating_add(tx_pkts);
        Ok(())
    }

    /// Queries 32-byte `NstatCountsWire` for `src_ref` (`Enoent` if missing), incrementing `nstat_queries`.
    pub fn query_nstat_counts_raw(&self, src_ref: u64) -> BsdResult<NstatCountsWire> {
        let counts = {
            let st = self.state.read();
            let src = st.nstat_sources.get(&src_ref).ok_or(Errno::Enoent)?;
            let _ = (src.provider_id, src.if_index);
            NstatCountsWire::new(src_ref, src.rx_packets, src.rx_bytes, src.tx_packets)
        };
        self.nstat_queries.fetch_add(1, Ordering::Relaxed);
        Ok(counts)
    }

    /// Creates a new `AF_MULTIPATH` (`39`) RFC 8684 `MPTCP` session owned by `pid`, allocating
    /// monotonic `session_id >= 1` and incrementing `mptcp_sessions_created`.
    pub fn create_mptcp_session_raw(&self, pid: u32) -> BsdResult<u32> {
        let mut st = self.state.write();
        let session_id = st.next_session_id;
        st.next_session_id = session_id.saturating_add(1);
        st.mptcp_sessions.insert(
            session_id,
            MptcpSessionRecord {
                owner_pid: pid,
                subflows: Vec::new(),
            },
        );
        drop(st);

        self.mptcp_sessions_created.fetch_add(1, Ordering::Relaxed);
        Ok(session_id)
    }

    /// Joins subflow `(if_index, rtt_us)` to `session_id` (`Enoent` if session missing, `Einval`
    /// if `if_index == 0`, `Eexist` if `if_index` already joined, `Enospc` if `>= 4` subflows),
    /// incrementing `subflows_joined` and returning the active subflow count.
    pub fn join_mptcp_subflow_raw(
        &self,
        session_id: u32,
        if_index: u32,
        rtt_us: u32,
    ) -> BsdResult<usize> {
        let count = {
            let mut st = self.state.write();
            let sess = st
                .mptcp_sessions
                .get_mut(&session_id)
                .ok_or(Errno::Enoent)?;
            if if_index == 0 {
                return Err(Errno::Einval);
            }
            if sess.subflows.iter().any(|sf| sf.if_index == if_index) {
                return Err(Errno::Eexist);
            }
            if sess.subflows.len() >= MAX_MPTCP_SUBFLOWS_PER_SESSION {
                return Err(Errno::Enospc);
            }
            sess.subflows.push(MptcpSubflowRecord {
                if_index,
                rtt_us,
                lossy: false,
            });
            sess.subflows.len()
        };

        self.subflows_joined.fetch_add(1, Ordering::Relaxed);
        Ok(count)
    }

    /// Marks subflow `if_index` on `session_id` as lossy (`Enoent` if session or subflow missing).
    pub fn mark_mptcp_subflow_lossy_raw(&self, session_id: u32, if_index: u32) -> BsdResult<()> {
        let mut st = self.state.write();
        let sess = st
            .mptcp_sessions
            .get_mut(&session_id)
            .ok_or(Errno::Enoent)?;
        let sf = sess
            .subflows
            .iter_mut()
            .find(|sf| sf.if_index == if_index)
            .ok_or(Errno::Enoent)?;
        sf.lossy = true;
        Ok(())
    }

    /// Schedules an `MPTCP` payload transmit of `payload_bytes` across `session_id` (`Enoent` if
    /// session missing, `Einval` if `payload_bytes == 0`, `Enetunreach` if no healthy subflows),
    /// selecting the healthy non-lossy subflow with the lowest `rtt_us`, incrementing
    /// `mptcp_failovers` if any subflow in the session is marked lossy, adding `payload_bytes` to
    /// `mptcp_tx_bytes`, and returning the selected `if_index`.
    pub fn mptcp_schedule_send_raw(
        &self,
        session_id: u32,
        payload_bytes: usize,
    ) -> BsdResult<u32> {
        let (selected_if, had_lossy) = {
            let st = self.state.read();
            let sess = st.mptcp_sessions.get(&session_id).ok_or(Errno::Enoent)?;
            if payload_bytes == 0 {
                return Err(Errno::Einval);
            }
            let mut best: Option<(u32, u32)> = None;
            let mut any_lossy = false;
            for sf in &sess.subflows {
                if sf.lossy {
                    any_lossy = true;
                } else {
                    match best {
                        None => best = Some((sf.rtt_us, sf.if_index)),
                        Some((best_rtt, _)) if sf.rtt_us < best_rtt => {
                            best = Some((sf.rtt_us, sf.if_index));
                        }
                        _ => {}
                    }
                }
            }
            let Some((_, chosen_if)) = best else {
                return Err(Errno::Enetunreach);
            };
            (chosen_if, any_lossy)
        };

        if had_lossy {
            self.mptcp_failovers.fetch_add(1, Ordering::Relaxed);
        }
        self.mptcp_tx_bytes
            .fetch_add(payload_bytes as u64, Ordering::Relaxed);
        Ok(selected_if)
    }

    /// Closes `MPTCP` `session_id` owned by `pid` (`Enoent` if missing or not owned by `pid`).
    pub fn close_mptcp_session_raw(&self, pid: u32, session_id: u32) -> BsdResult<()> {
        let mut st = self.state.write();
        match st.mptcp_sessions.get(&session_id) {
            Some(sess) if sess.owner_pid == pid => {
                st.mptcp_sessions.remove(&session_id);
                Ok(())
            }
            _ => Err(Errno::Enoent),
        }
    }

    /// Configures `gif{unit}` (`0..=3`) IPv4-in-IPv4 tunnel endpoints (`Eperm` if
    /// `caller_euid != 0`, `Einval` if `unit >= MAX_GIF_TUNNELS` or either endpoint is `[0; 4]`),
    /// incrementing `gif_tunnels_configured`.
    pub fn configure_gif_tunnel_raw(
        &self,
        caller_euid: u32,
        unit: usize,
        outer_src_v4: [u8; 4],
        outer_dst_v4: [u8; 4],
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if unit >= MAX_GIF_TUNNELS || outer_src_v4 == [0u8; 4] || outer_dst_v4 == [0u8; 4] {
            return Err(Errno::Einval);
        }
        {
            let mut st = self.state.write();
            st.gif_tunnels[unit] = GifTunnelState {
                active: true,
                outer_src_v4,
                outer_dst_v4,
            };
        }
        self.gif_tunnels_configured.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Queries `(outer_src_v4, outer_dst_v4)` for an active `gif{unit}` (`0..=3`) tunnel.
    #[inline]
    pub fn inspect_gif_tunnel(&self, unit: usize) -> Option<([u8; 4], [u8; 4])> {
        if unit >= MAX_GIF_TUNNELS {
            return None;
        }
        let st = self.state.read();
        let g = &st.gif_tunnels[unit];
        if g.active {
            Some((g.outer_src_v4, g.outer_dst_v4))
        } else {
            None
        }
    }
}

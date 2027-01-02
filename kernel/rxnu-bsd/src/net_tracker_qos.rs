#![forbid(unsafe_code)]

//! Stage M83 (`v15.3.0`) — Darwin `#546 tracker_action` Network Privacy Domain Tracker Filter
//! TLV Table (`xnu/bsd/sys/socketvar.h`), `#525 net_qos_guideline` DSCP / Traffic-Class Guideline
//! Engine, & Monotonic Socket `SO_TIMESTAMP_MONOTONIC` (`0x0800`) Nanosecond Control-Message Encoder.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::{IrqRwLock, IrqRwWriteGuard};
use rxnu_hal::time::monotonic_ns;

use crate::errno::{BsdResult, Errno};
pub use crate::net_tracker_qos_consts::{
    decode_scm_timestamp_monotonic_cmsg, decode_tracker_dump_entries, is_darwin_private_sockopt,
    is_valid_flush_tc, private_bool_opt_flag, NetQosParamWire, SocketPrivateState,
    TrackerDomainRecord, SO_APPLICATION_ID, SO_AWDL_UNRESTRICTED, SO_CFIL_SOCK_ID,
    SO_CONNECTION_IDLE, SO_DEFUNCTIT, SO_DEFUNCTOK, SO_DELEGATED, SO_DELEGATED_UUID, SO_EXECPATH,
    SO_EXTENDED_BK_IDLE, SO_FALLBACK_MODE, SO_FLOW_DIVERT_TOKEN, SO_FLUSH, SO_INTCOPROC_ALLOW,
    SO_ISDEFUNCT, SO_MARK_APPROVED_APP_DOMAIN, SO_MARK_CELLFALLBACK, SO_MARK_CELLFALLBACK_UUID,
    SO_MARK_DOMAIN_INFO_SILENT, SO_MARK_KNOWN_TRACKER, SO_MARK_KNOWN_TRACKER_NON_APP_INITIATED,
    SO_MARK_WAKE_PKT, SO_MAX_PACING_RATE, SO_MPKL_SEND_INFO, SO_NECP_ATTRIBUTES,
    SO_NECP_CLIENTUUID, SO_NECP_LISTENUUID, SO_NET_SERVICE_TYPE, SO_NOAPNFALLBK,
    SO_NOWAKEFROMSLEEP, SO_OPPORTUNISTIC, SO_OPTION_UNUSED_0, SO_PRIVILEGED_TRAFFIC_CLASS,
    SO_QOSMARKING_POLICY_OVERRIDE, SO_QOS_MARKING_POLICY_OVERRIDE, SO_RECV_ANYIF,
    SO_RECV_TRAFFIC_CLASS, SO_RECV_WAKE_PKT, SO_RESTRICTIONS, SO_RESTRICT_DENY_CELLULAR,
    SO_RESTRICT_DENY_CONSTRAINED, SO_RESTRICT_DENY_EXPENSIVE, SO_RESTRICT_DENY_IN,
    SO_RESTRICT_DENY_OUT, SO_RESTRICT_VALID_MASK, SO_STATISTICS_EVENT, SO_TC_ALL, SO_TC_MAX,
    SO_TC_UNSPEC, SO_TIMESTAMP_CONTINUOUS, SO_TRAFFIC_CLASS_DBG, SO_TRAFFIC_MGT_BACKGROUND,
    SO_WANT_KEV_SOCKET_CLOSED,
};
use crate::net_tracker_qos_consts::*;
use crate::proc::BsdProcess;

/// Number of cache-line-aligned `IrqRwLock` shards for `NetTrackerQosSubsystem::records`.
pub const NET_TRACKER_SHARDS: usize = 16;

#[inline]
const fn tracker_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
fn tracker_record_shard(rec: &TrackerDomainRecord) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in rec.domain.as_bytes() {
        h ^= b.to_ascii_lowercase() as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    if let Some(ip) = rec.ipv4 {
        h ^= u32::from_le_bytes(ip) as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    if let Some(uuid) = rec.app_uuid {
        for &b in &uuid {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    (tracker_splitmix64(h) as usize) & (NET_TRACKER_SHARDS - 1)
}

#[repr(align(64))]
struct AlignedTrackerShard(IrqRwLock<Vec<TrackerDomainRecord>>);

impl AlignedTrackerShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(Vec::new()))
    }
}

macro_rules! tracker_shard_array {
    () => {
        [
            AlignedTrackerShard::new(),
            AlignedTrackerShard::new(),
            AlignedTrackerShard::new(),
            AlignedTrackerShard::new(),
            AlignedTrackerShard::new(),
            AlignedTrackerShard::new(),
            AlignedTrackerShard::new(),
            AlignedTrackerShard::new(),
            AlignedTrackerShard::new(),
            AlignedTrackerShard::new(),
            AlignedTrackerShard::new(),
            AlignedTrackerShard::new(),
            AlignedTrackerShard::new(),
            AlignedTrackerShard::new(),
            AlignedTrackerShard::new(),
            AlignedTrackerShard::new(),
        ]
    };
}

struct TrackerShardWriteGuard<'a> {
    guard: IrqRwWriteGuard<'a, Vec<TrackerDomainRecord>>,
    global_count: &'a AtomicUsize,
    start_len: usize,
}

impl Deref for TrackerShardWriteGuard<'_> {
    type Target = Vec<TrackerDomainRecord>;
    #[inline]
    fn deref(&self) -> &Vec<TrackerDomainRecord> {
        &self.guard
    }
}

impl DerefMut for TrackerShardWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Vec<TrackerDomainRecord> {
        &mut self.guard
    }
}

impl Drop for TrackerShardWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        let end_len = self.guard.len();
        if end_len > self.start_len {
            self.global_count
                .fetch_add(end_len - self.start_len, Ordering::Release);
        } else if self.start_len > end_len {
            self.global_count
                .fetch_sub(self.start_len - end_len, Ordering::Release);
        }
    }
}

#[repr(align(64))]
struct AlignedPrivSockoptShard(IrqRwLock<BTreeMap<u32, SocketPrivateState>>);

impl AlignedPrivSockoptShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

macro_rules! priv_sockopt_shard_array {
    () => {
        [
            AlignedPrivSockoptShard::new(),
            AlignedPrivSockoptShard::new(),
            AlignedPrivSockoptShard::new(),
            AlignedPrivSockoptShard::new(),
            AlignedPrivSockoptShard::new(),
            AlignedPrivSockoptShard::new(),
            AlignedPrivSockoptShard::new(),
            AlignedPrivSockoptShard::new(),
            AlignedPrivSockoptShard::new(),
            AlignedPrivSockoptShard::new(),
            AlignedPrivSockoptShard::new(),
            AlignedPrivSockoptShard::new(),
            AlignedPrivSockoptShard::new(),
            AlignedPrivSockoptShard::new(),
            AlignedPrivSockoptShard::new(),
            AlignedPrivSockoptShard::new(),
        ]
    };
}

#[inline]
const fn priv_sockopt_shard_idx(sid: u32) -> usize {
    (tracker_splitmix64(sid as u64) as usize) & (NET_TRACKER_SHARDS - 1)
}

/// Pure Darwin `SO_TC_*` -> `(dscp, pacing_kbps)` mapping helper.
#[inline]
pub const fn map_traffic_class_to_dscp(tc: u32) -> Option<(u8, u32)> {
    lookup_traffic_class_dscp(tc)
}

/// Kernel-wide Darwin Network Privacy Domain Tracker Filter (`#546 tracker_action`),
/// Traffic-Class / DSCP Guideline Engine (`#525 net_qos_guideline`), `SCM_TIMESTAMP_MONOTONIC`
/// Control-Message Encoder, & Darwin 25 `socket_private.h` per-socket option state
/// backed by 16 64B-aligned `IrqRwLock` shards.
pub struct NetTrackerQosSubsystem {
    shards: [AlignedTrackerShard; NET_TRACKER_SHARDS],
    priv_sockopt_shards: [AlignedPrivSockoptShard; NET_TRACKER_SHARDS],
    active_entries: AtomicUsize,
    active_priv_sockets: AtomicUsize,
    tracker_adds: AtomicU64,
    tracker_dumps: AtomicU64,
    tracker_matches: AtomicU64,
    tracker_blocks: AtomicU64,
    qos_guideline_evals: AtomicU64,
    scm_timestamp_cmsgs: AtomicU64,
}

impl Default for NetTrackerQosSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl NetTrackerQosSubsystem {
    pub const fn new() -> Self {
        Self {
            shards: tracker_shard_array!(),
            priv_sockopt_shards: priv_sockopt_shard_array!(),
            active_entries: AtomicUsize::new(0),
            active_priv_sockets: AtomicUsize::new(0),
            tracker_adds: AtomicU64::new(0),
            tracker_dumps: AtomicU64::new(0),
            tracker_matches: AtomicU64::new(0),
            tracker_blocks: AtomicU64::new(0),
            qos_guideline_evals: AtomicU64::new(0),
            scm_timestamp_cmsgs: AtomicU64::new(0),
        }
    }

    #[inline]
    fn write_shard(&self, idx: usize) -> TrackerShardWriteGuard<'_> {
        let guard = self.shards[idx].0.write();
        let start_len = guard.len();
        TrackerShardWriteGuard {
            guard,
            global_count: &self.active_entries,
            start_len,
        }
    }

    /// Returns the memory addresses of all 16 cache-line-aligned tracker shards.
    pub fn shard_addrs(&self) -> [usize; NET_TRACKER_SHARDS] {
        let mut addrs = [0usize; NET_TRACKER_SHARDS];
        for (i, shard) in self.shards.iter().enumerate() {
            addrs[i] = core::ptr::addr_of!(*shard) as usize;
        }
        addrs
    }

    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }

    /// Returns the number of active `TrackerDomainRecord` entries currently installed (0-lock).
    pub fn entry_count(&self) -> usize {
        self.active_entries.load(Ordering::Acquire)
    }

    /// Clones a snapshot of all currently installed `TrackerDomainRecord` entries (0-lock when empty).
    pub fn snapshot_records(&self) -> Vec<TrackerDomainRecord> {
        if self.active_entries.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(self.active_entries.load(Ordering::Relaxed));
        for shard in &self.shards {
            let g = shard.0.read();
            if !g.is_empty() {
                out.extend(g.iter().cloned());
            }
        }
        out
    }

    /// Maps a Darwin `SO_TRAFFIC_CLASS` (`SO_TC_*`) identifier to `Some((dscp, pacing_kbps))`,
    /// returning `None` for unrecognized traffic classes.
    #[inline]
    pub const fn map_traffic_class_to_dscp(tc: u32) -> Option<(u8, u32)> {
        lookup_traffic_class_dscp(tc)
    }

    /// Handles `#546 tracker_action(int action, void *buffer, size_t buffer_size)`.
    pub fn handle_sys_tracker_action(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let action = frame.arg0_rdi as i32;
        let buf_va = frame.arg1_rsi;
        let buf_len = frame.arg2_rdx as usize;

        match action {
            SO_TRACKER_ACTION_ADD => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                if buf_va == 0 || buf_len == 0 || buf_len > TRACKER_MAX_TLV_BUF_BYTES {
                    return Err(Errno::Einval);
                }
                let raw = Self::read_user(proc, buf_va, buf_len)?;
                let rec = TrackerDomainRecord::from_tlvs(&raw)?;
                let shard_idx = tracker_record_shard(&rec);
                {
                    let mut table = self.write_shard(shard_idx);
                    if let Some(existing) = table.iter_mut().find(|r| {
                        r.app_uuid == rec.app_uuid
                            && r.ipv4 == rec.ipv4
                            && r.ipv6 == rec.ipv6
                            && r.domain.eq_ignore_ascii_case(&rec.domain)
                    }) {
                        *existing = rec;
                    } else {
                        if self.active_entries.load(Ordering::Acquire) >= TRACKER_MAX_ENTRIES {
                            return Err(Errno::Enomem);
                        }
                        table.push(rec);
                    }
                }
                self.tracker_adds.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            SO_TRACKER_ACTION_DUMP_ALL => {
                if buf_va == 0 || buf_len == 0 || buf_len > TRACKER_MAX_TLV_BUF_BYTES {
                    return Err(Errno::Einval);
                }
                if self.active_entries.load(Ordering::Acquire) == 0 {
                    self.tracker_dumps.fetch_add(1, Ordering::Relaxed);
                    return Ok(0);
                }
                let mut serialized =
                    Vec::with_capacity(self.active_entries.load(Ordering::Relaxed) * 64);
                for shard in &self.shards {
                    let table = shard.0.read();
                    for rec in table.iter() {
                        rec.encode_dump_entry(&mut serialized);
                    }
                }
                if serialized.len() > buf_len {
                    return Err(Errno::Enomem);
                }
                if !serialized.is_empty() {
                    Self::write_user(proc, buf_va, &serialized)?;
                }
                self.tracker_dumps.fetch_add(1, Ordering::Relaxed);
                Ok(serialized.len() as i64)
            }
            SO_TRACKER_ACTION_DUMP_BY_APP => {
                if buf_va == 0 || buf_len == 0 || buf_len > TRACKER_MAX_TLV_BUF_BYTES {
                    return Err(Errno::Einval);
                }
                let query_len = buf_len.min(256);
                let in_bytes = Self::read_user(proc, buf_va, query_len)?;
                let target_uuid = extract_dump_by_app_uuid(&in_bytes)?;
                if self.active_entries.load(Ordering::Acquire) == 0 {
                    self.tracker_dumps.fetch_add(1, Ordering::Relaxed);
                    return Ok(0);
                }
                let mut serialized = Vec::new();
                for shard in &self.shards {
                    let table = shard.0.read();
                    for rec in table.iter() {
                        if rec.app_uuid == Some(target_uuid) {
                            rec.encode_dump_entry(&mut serialized);
                        }
                    }
                }
                if serialized.len() > buf_len {
                    return Err(Errno::Enomem);
                }
                if !serialized.is_empty() {
                    Self::write_user(proc, buf_va, &serialized)?;
                }
                self.tracker_dumps.fetch_add(1, Ordering::Relaxed);
                Ok(serialized.len() as i64)
            }
            SO_TRACKER_ACTION_CLEAR_ALL => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                if self.active_entries.load(Ordering::Acquire) == 0 {
                    return Ok(0);
                }
                for idx in 0..NET_TRACKER_SHARDS {
                    self.write_shard(idx).clear();
                }
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Evaluates an outbound domain and/or IPv4 destination against the kernel tracker table,
    /// returning `(is_tracker, is_blocked)` (0-lock when empty; shared `IrqRwLock` read when populated).
    pub fn evaluate_tracker_domain(
        &self,
        domain: &str,
        dst_ipv4: Option<[u8; 4]>,
    ) -> (bool, bool) {
        if self.active_entries.load(Ordering::Acquire) == 0 {
            return (false, false);
        }
        let clean_dom = domain.trim_matches('.').trim_end_matches('\0');
        let mut is_tracker = false;
        let mut is_blocked = false;

        for shard in &self.shards {
            let table = shard.0.read();
            for rec in table.iter() {
                let dom_hit = !clean_dom.is_empty()
                    && !rec.domain.is_empty()
                    && tracker_domain_matches(&rec.domain, clean_dom);
                let ip_hit = dst_ipv4.is_some() && rec.ipv4 == dst_ipv4;
                if dom_hit || ip_hit {
                    is_tracker = true;
                    if (rec.flags & TRACKER_FLAG_BLOCKED) != 0 {
                        is_blocked = true;
                    }
                }
            }
        }

        if is_tracker {
            self.tracker_matches.fetch_add(1, Ordering::Relaxed);
            if is_blocked {
                self.tracker_blocks.fetch_add(1, Ordering::Relaxed);
            }
        }
        (is_tracker, is_blocked)
    }

    /// Handles `#525 net_qos_guideline(struct net_qos_param *param, size_t param_len)`.
    pub fn handle_sys_net_qos_guideline(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let param_va = frame.arg0_rdi;
        let param_len = frame.arg1_rsi as usize;
        if param_va == 0 || param_len != NET_QOS_PARAM_WIRE_BYTES {
            return Err(Errno::Einval);
        }

        let raw = Self::read_user(proc, param_va, NET_QOS_PARAM_WIRE_BYTES)?;
        let mut wire = NetQosParamWire::from_bytes(&raw).ok_or(Errno::Einval)?;
        if (wire.flags & !NET_QOS_VALID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }

        let (dscp, base_pacing_kbps) =
            Self::map_traffic_class_to_dscp(wire.traffic_class).ok_or(Errno::Einval)?;
        let mut pacing = base_pacing_kbps;
        if (wire.flags & NET_QOS_FLAG_CELLULAR_EXPENSIVE) != 0 {
            pacing = (pacing / 2).max(NET_QOS_MIN_PACING_KBPS);
        }
        if (wire.flags & NET_QOS_FLAG_LOW_LATENCY) != 0 {
            pacing = pacing.saturating_add(pacing / 4);
        }

        let raw_ts = monotonic_ns();
        let ts_ns = if raw_ts == 0 { 1 } else { raw_ts };
        wire.out_dscp = (dscp.min(DSCP_MAX)) as u32;
        wire.out_pacing_kbps = pacing;
        wire.out_monotonic_ts_ns = ts_ns;

        Self::write_user(proc, param_va, &wire.to_bytes())?;
        self.qos_guideline_evals.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Encodes a 24-byte Darwin LP64 `SCM_TIMESTAMP_MONOTONIC` (`SOL_SOCKET = 0xFFFF`,
    /// `cmsg_type = 4`, `cmsg_len = 20`, 8-byte `CMSG_SPACE` padded) control message.
    pub fn encode_scm_timestamp_monotonic_cmsg(&self, ts_ns: u64) -> [u8; 24] {
        let mut cmsg = [0u8; SCM_TIMESTAMP_MONOTONIC_CMSG_SPACE];
        cmsg[0..4].copy_from_slice(&SCM_TIMESTAMP_MONOTONIC_CMSG_LEN.to_le_bytes());
        cmsg[4..8].copy_from_slice(&SOL_SOCKET.to_le_bytes());
        cmsg[8..12].copy_from_slice(&SCM_TIMESTAMP_MONOTONIC.to_le_bytes());
        cmsg[12..20].copy_from_slice(&ts_ns.to_le_bytes());
        self.scm_timestamp_cmsgs.fetch_add(1, Ordering::Relaxed);
        cmsg
    }

    /// Returns the number of sockets with modified Darwin 25 private options (0-lock).
    #[inline]
    pub fn private_socket_count(&self) -> usize {
        self.active_priv_sockets.load(Ordering::Acquire)
    }

    /// Snapshots [`SocketPrivateState`] for `sid` (0-lock when no private options are set).
    #[inline]
    pub fn socket_private_state_snapshot(&self, sid: u32) -> SocketPrivateState {
        if self.active_priv_sockets.load(Ordering::Acquire) == 0 {
            return SocketPrivateState::default();
        }
        self.priv_sockopt_shards[priv_sockopt_shard_idx(sid)]
            .0
            .read()
            .get(&sid)
            .copied()
            .unwrap_or_default()
    }

    /// Applies a Darwin 25 `bsd/sys/socket_private.h` `setsockopt(SOL_SOCKET, optname, raw)`.
    pub fn set_socket_private_opt(
        &self,
        proc: &BsdProcess,
        sid: u32,
        optname: i32,
        raw: &[u8],
    ) -> BsdResult<()> {
        let is_root = proc.euid.load(Ordering::Acquire) == 0;
        let read_i32 = || -> BsdResult<i32> {
            if raw.len() < 4 {
                return Err(Errno::Einval);
            }
            Ok(i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
        };
        let read_u32 = || -> BsdResult<u32> {
            if raw.len() < 4 {
                return Err(Errno::Einval);
            }
            Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
        };

        if optname == SO_ISDEFUNCT {
            return Err(Errno::Einval);
        }
        if optname == SO_PRIVILEGED_TRAFFIC_CLASS && !is_root {
            return Err(Errno::Eperm);
        }
        if optname == SO_DEFUNCTIT && !is_root {
            return Err(Errno::Eperm);
        }

        let mut shard = self.priv_sockopt_shards[priv_sockopt_shard_idx(sid)]
            .0
            .write();
        let existed = shard.contains_key(&sid);
        let mut st = shard.get(&sid).copied().unwrap_or_default();

        if let Some(bit) = private_bool_opt_flag(optname) {
            let val = read_i32()?;
            st.set_flag(bit, val != 0);
        } else {
            match optname {
                SO_DEFUNCTIT => {
                    if st.has_flag(SO_PRIV_FLAG_NODEFUNCT) {
                        return Err(Errno::Eperm);
                    }
                    st.set_flag(SO_PRIV_FLAG_DEFUNCT, true);
                }
                SO_DEFUNCTOK => {
                    let val = read_i32()?;
                    if st.has_flag(SO_PRIV_FLAG_DEFUNCT) {
                        return Err(Errno::Ebadf);
                    }
                    if val == 0 && !is_root {
                        return Err(Errno::Eperm);
                    }
                    st.set_flag(SO_PRIV_FLAG_NODEFUNCT, val == 0);
                }
                SO_RESTRICTIONS => {
                    let mask = read_u32()?;
                    if (mask & !SO_RESTRICT_VALID_MASK) != 0 {
                        return Err(Errno::Einval);
                    }
                    st.restrictions = mask;
                }
                SO_DELEGATED => {
                    st.delegated_pid = read_i32()?;
                }
                SO_DELEGATED_UUID => {
                    if raw.len() < 16 {
                        return Err(Errno::Einval);
                    }
                    st.delegated_uuid.copy_from_slice(&raw[..16]);
                }
                SO_FLUSH => {
                    let tc = read_i32()?;
                    if !is_valid_flush_tc(tc) {
                        return Err(Errno::Einval);
                    }
                    st.last_flushed_tc = tc;
                    st.flush_count = st.flush_count.saturating_add(1);
                }
                _ => return Err(Errno::Enoprotoopt),
            }
        }

        shard.insert(sid, st);
        if !existed {
            self.active_priv_sockets.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    /// Reads a Darwin 25 `bsd/sys/socket_private.h` `getsockopt(SOL_SOCKET, optname)`.
    pub fn get_socket_private_opt(&self, sid: u32, optname: i32) -> BsdResult<Vec<u8>> {
        if optname == SO_FLUSH || optname == SO_DEFUNCTIT {
            return Err(Errno::Einval);
        }
        let st = self.socket_private_state_snapshot(sid);
        if let Some(bit) = private_bool_opt_flag(optname) {
            return Ok((st.has_flag(bit) as i32).to_le_bytes().to_vec());
        }
        match optname {
            SO_DEFUNCTOK => Ok((!st.has_flag(SO_PRIV_FLAG_NODEFUNCT) as i32)
                .to_le_bytes()
                .to_vec()),
            SO_ISDEFUNCT => Ok((st.has_flag(SO_PRIV_FLAG_DEFUNCT) as i32)
                .to_le_bytes()
                .to_vec()),
            SO_RESTRICTIONS => Ok(st.restrictions.to_le_bytes().to_vec()),
            SO_DELEGATED => Ok(st.delegated_pid.to_le_bytes().to_vec()),
            SO_DELEGATED_UUID => Ok(st.delegated_uuid.to_vec()),
            _ => Err(Errno::Enoprotoopt),
        }
    }

    /// Formats `sysctl kern.net_tracker_qos_summary` (`[1, 164]`) telemetry string (0-lock).
    pub fn telemetry_summary(&self) -> String {
        let entries = self.active_entries.load(Ordering::Acquire);
        let priv_socks = self.active_priv_sockets.load(Ordering::Acquire);
        format!(
            "entries={} priv_socks={} adds={} dumps={} matches={} blocks={} qos_evals={} ts_cmsgs={}",
            entries,
            priv_socks,
            self.tracker_adds.load(Ordering::Relaxed),
            self.tracker_dumps.load(Ordering::Relaxed),
            self.tracker_matches.load(Ordering::Relaxed),
            self.tracker_blocks.load(Ordering::Relaxed),
            self.qos_guideline_evals.load(Ordering::Relaxed),
            self.scm_timestamp_cmsgs.load(Ordering::Relaxed),
        )
    }
}

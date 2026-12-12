//! Stage M83 (`v15.3.0`) — Darwin `#546 tracker_action` Network Privacy Domain Tracker Filter
//! TLV Table (`xnu/bsd/sys/socketvar.h`), `#525 net_qos_guideline` DSCP / Traffic-Class Guideline
//! Engine, & Monotonic Socket `SO_TIMESTAMP_MONOTONIC` (`0x0800`) Nanosecond Control-Message Encoder.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::time::monotonic_ns;

use crate::errno::{BsdResult, Errno};
pub use crate::net_tracker_qos_consts::{
    decode_scm_timestamp_monotonic_cmsg, decode_tracker_dump_entries, NetQosParamWire,
    TrackerDomainRecord,
};
use crate::net_tracker_qos_consts::*;
use crate::proc::BsdProcess;

/// Pure Darwin `SO_TC_*` -> `(dscp, pacing_kbps)` mapping helper.
#[inline]
pub const fn map_traffic_class_to_dscp(tc: u32) -> Option<(u8, u32)> {
    lookup_traffic_class_dscp(tc)
}

/// Kernel-wide Darwin Network Privacy Domain Tracker Filter (`#546 tracker_action`),
/// Traffic-Class / DSCP Guideline Engine (`#525 net_qos_guideline`), & `SCM_TIMESTAMP_MONOTONIC`
/// Control-Message Encoder protected by `IrqRwLock`.
pub struct NetTrackerQosSubsystem {
    records: IrqRwLock<Vec<TrackerDomainRecord>>,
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
            records: IrqRwLock::new(Vec::new()),
            tracker_adds: AtomicU64::new(0),
            tracker_dumps: AtomicU64::new(0),
            tracker_matches: AtomicU64::new(0),
            tracker_blocks: AtomicU64::new(0),
            qos_guideline_evals: AtomicU64::new(0),
            scm_timestamp_cmsgs: AtomicU64::new(0),
        }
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

    /// Returns the number of active `TrackerDomainRecord` entries currently installed.
    pub fn entry_count(&self) -> usize {
        self.records.read().len()
    }

    /// Clones a snapshot of all currently installed `TrackerDomainRecord` entries.
    pub fn snapshot_records(&self) -> Vec<TrackerDomainRecord> {
        self.records.read().clone()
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
                {
                    let mut table = self.records.write();
                    if let Some(existing) = table.iter_mut().find(|r| {
                        r.app_uuid == rec.app_uuid
                            && r.ipv4 == rec.ipv4
                            && r.ipv6 == rec.ipv6
                            && r.domain.eq_ignore_ascii_case(&rec.domain)
                    }) {
                        *existing = rec;
                    } else {
                        if table.len() >= TRACKER_MAX_ENTRIES {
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
                let serialized = {
                    let table = self.records.read();
                    let mut out = Vec::with_capacity(table.len() * 64);
                    for rec in table.iter() {
                        rec.encode_dump_entry(&mut out);
                    }
                    out
                };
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
                let serialized = {
                    let table = self.records.read();
                    let mut out = Vec::new();
                    for rec in table.iter() {
                        if rec.app_uuid == Some(target_uuid) {
                            rec.encode_dump_entry(&mut out);
                        }
                    }
                    out
                };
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
                self.records.write().clear();
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Evaluates an outbound domain and/or IPv4 destination against the kernel tracker table,
    /// returning `(is_tracker, is_blocked)` under a shared `IrqRwLock` read guard.
    pub fn evaluate_tracker_domain(
        &self,
        domain: &str,
        dst_ipv4: Option<[u8; 4]>,
    ) -> (bool, bool) {
        let clean_dom = domain.trim_matches('.').trim_end_matches('\0');
        let mut is_tracker = false;
        let mut is_blocked = false;

        {
            let table = self.records.read();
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

    /// Formats `sysctl kern.net_tracker_qos_summary` (`[1, 164]`) telemetry string.
    pub fn telemetry_summary(&self) -> String {
        let entries = self.records.read().len();
        format!(
            "entries={} adds={} dumps={} matches={} blocks={} qos_evals={} ts_cmsgs={}",
            entries,
            self.tracker_adds.load(Ordering::Relaxed),
            self.tracker_dumps.load(Ordering::Relaxed),
            self.tracker_matches.load(Ordering::Relaxed),
            self.tracker_blocks.load(Ordering::Relaxed),
            self.qos_guideline_evals.load(Ordering::Relaxed),
            self.scm_timestamp_cmsgs.load(Ordering::Relaxed),
        )
    }
}

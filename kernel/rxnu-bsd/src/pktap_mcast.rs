#![forbid(unsafe_code)]

//! Stage M157 (`v30.2.0`, Phase XXXII) — Darwin `pktap` (`DLT_PKTAP = 258` Process /
//! Effective-PID / UUID / Traffic-Class BPF Packet Attribution Tap), Dual-Stack `IGMPv3` /
//! `MLDv2` (RFC 3376 / RFC 3810 `MCAST_INCLUDE` / `MCAST_EXCLUDE` Source-Specific Multicast
//! `SSM` Filter Engine `/dev/pktap`), & `sysctl kern.pktap_mcast_summary` (`[1, 238]`).

pub use crate::pktap_mcast_consts::*;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/pktap` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PKTAP_MCAST: PktapMcastSubsystem = PktapMcastSubsystem::new();

/// Snapshot of the most recent Darwin `DLT_PKTAP` (`258`) attributed packet metadata frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PktapFrameSnapshot {
    pub pid: u32,
    pub effective_pid: u32,
    pub if_index: u16,
    pub protocol_family: u8,
    pub direction: u8,
    pub svc_class: u32,
    pub payload_len: u32,
    pub proc_uuid_prefix: [u8; 8],
}

/// Active per-`(if_index, group_key)` RFC 3376 (`IGMPv3`) / RFC 3810 (`MLDv2`) `SSM` filter state.
struct SsmGroupMembership {
    owner_pid: u32,
    addr_family: u16,
    filter_mode: u8,
    sources: BTreeSet<[u8; 8]>,
}

struct PktapMcastState {
    groups: BTreeMap<(u32, [u8; 8]), SsmGroupMembership>,
    last_frame: Option<PktapFrameSnapshot>,
}

impl PktapMcastState {
    const fn new() -> Self {
        Self {
            groups: BTreeMap::new(),
            last_frame: None,
        }
    }
}

/// Kernel-wide Stage M157 (`v30.2.0`) Darwin `pktap` (`DLT_PKTAP = 258`) Packet Attribution Tap &
/// Dual-Stack `IGMPv3` / `MLDv2` Source-Specific Multicast (`SSM`) Filter Engine (`/dev/pktap`).
pub struct PktapMcastSubsystem {
    state: IrqRwLock<PktapMcastState>,
    pktap_frames: AtomicU64,
    pktap_bytes: AtomicU64,
    mcast_reports: AtomicU64,
    ssm_allowed: AtomicU64,
    ssm_filtered_drops: AtomicU64,
}

impl Default for PktapMcastSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl PktapMcastSubsystem {
    /// Const-constructible Darwin `pktap` (`DLT_PKTAP = 258`) & `IGMPv3` / `MLDv2` `SSM` subsystem.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(PktapMcastState::new()),
            pktap_frames: AtomicU64::new(0),
            pktap_bytes: AtomicU64::new(0),
            mcast_reports: AtomicU64::new(0),
            ssm_allowed: AtomicU64::new(0),
            ssm_filtered_drops: AtomicU64::new(0),
        }
    }

    /// Captures and attributes a Darwin `DLT_PKTAP` (`258`) v2 (`108`-byte header) frame:
    /// - Returns `Err(Errno::Einval)` if `pid == 0 || if_index == 0 || payload_len == 0 || !matches!(direction, 1 | 2)`.
    /// - Increments `pktap_frames` by `1` and `pktap_bytes` by `payload_len as u64`.
    /// - Returns `Ok((PKTAP_HDR_LEN_V2, DLT_PKTAP))`.
    #[allow(clippy::too_many_arguments)]
    pub fn capture_pktap_frame_raw(
        &self,
        pid: u32,
        effective_pid: u32,
        if_index: u16,
        protocol_family: u8,
        direction: u8,
        svc_class: u32,
        payload_len: u32,
    ) -> BsdResult<(u32, u32)> {
        if pid == 0
            || if_index == 0
            || payload_len == 0
            || !matches!(direction, PKTAP_DIR_IN | PKTAP_DIR_OUT)
        {
            return Err(Errno::Einval);
        }

        let epid = if effective_pid == 0 {
            pid
        } else {
            effective_pid
        };
        let uuid_prefix = Self::synthesize_uuid_prefix(pid, epid);
        {
            let mut st = self.state.write();
            st.last_frame = Some(PktapFrameSnapshot {
                pid,
                effective_pid: epid,
                if_index,
                protocol_family,
                direction,
                svc_class,
                payload_len,
                proc_uuid_prefix: uuid_prefix,
            });
        }

        self.pktap_frames.fetch_add(1, Ordering::Relaxed);
        self.pktap_bytes
            .fetch_add(u64::from(payload_len), Ordering::Relaxed);
        Ok((PKTAP_HDR_LEN_V2, DLT_PKTAP))
    }

    /// Joins or updates an RFC 3376 (`IGMPv3`, `AF_INET = 2`) or RFC 3810 (`MLDv2`, `AF_INET6 = 30`)
    /// `(if_index, group_key)` Source-Specific Multicast (`SSM`) membership filter:
    /// - Returns `Err(Errno::Einval)` if `pid == 0 || if_index == 0 || !matches!(addr_family, 2 | 30)
    ///   || !matches!(filter_mode, 1 | 2) || group_key == [0; 8] || source_key == [0; 8]`.
    /// - Updates `(if_index, group_key)` filter mode & source set, increments `mcast_reports`,
    ///   and returns the active SSM group count.
    pub fn update_ssm_group_filter_raw(
        &self,
        pid: u32,
        if_index: u32,
        addr_family: u16,
        filter_mode: u8,
        group_key: [u8; 8],
        source_key: [u8; 8],
    ) -> BsdResult<usize> {
        if pid == 0
            || if_index == 0
            || !matches!(addr_family, AF_INET_DARWIN | AF_INET6_DARWIN)
            || !matches!(filter_mode, MCAST_INCLUDE | MCAST_EXCLUDE)
            || group_key == [0u8; 8]
            || source_key == [0u8; 8]
        {
            return Err(Errno::Einval);
        }

        let active = {
            let mut st = self.state.write();
            let entry =
                st.groups
                    .entry((if_index, group_key))
                    .or_insert_with(|| SsmGroupMembership {
                        owner_pid: pid,
                        addr_family,
                        filter_mode,
                        sources: BTreeSet::new(),
                    });
            if entry.filter_mode != filter_mode {
                entry.sources.clear();
                entry.filter_mode = filter_mode;
            }
            entry.owner_pid = pid;
            entry.addr_family = addr_family;
            entry.sources.insert(source_key);
            st.groups.len()
        };

        self.mcast_reports.fetch_add(1, Ordering::Relaxed);
        Ok(active)
    }

    /// Evaluates RFC 3376 / RFC 3810 Source-Specific Multicast (`SSM`) inbound packet delivery
    /// against `(if_index, group_key)` for unicast sender `source_key`:
    /// - If `(if_index, group_key)` has no active membership, increments `ssm_filtered_drops` and returns `false`.
    /// - `MCAST_INCLUDE`: allowed iff `sources.contains(&source_key)`.
    /// - `MCAST_EXCLUDE`: allowed iff `!sources.contains(&source_key)`.
    /// - Increments `ssm_allowed` when allowed, otherwise increments `ssm_filtered_drops`.
    pub fn evaluate_ssm_delivery_raw(
        &self,
        if_index: u32,
        group_key: [u8; 8],
        source_key: [u8; 8],
    ) -> bool {
        let allowed = {
            let st = self.state.read();
            match st.groups.get(&(if_index, group_key)) {
                None => false,
                Some(entry) => {
                    let _af = entry.addr_family;
                    match entry.filter_mode {
                        MCAST_INCLUDE => entry.sources.contains(&source_key),
                        MCAST_EXCLUDE => !entry.sources.contains(&source_key),
                        _ => false,
                    }
                }
            }
        };

        if allowed {
            self.ssm_allowed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.ssm_filtered_drops.fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }

    /// Leaves `(if_index, group_key)` multicast group membership (`Err(Errno::Enoent)` if absent),
    /// emitting a final `IGMPv3` / `MLDv2` state-change report (`mcast_reports += 1`).
    pub fn leave_ssm_group_raw(
        &self,
        pid: u32,
        if_index: u32,
        group_key: [u8; 8],
    ) -> BsdResult<()> {
        let _caller_pid = pid;
        let removed = {
            let mut st = self.state.write();
            st.groups.remove(&(if_index, group_key)).is_some()
        };
        if !removed {
            return Err(Errno::Enoent);
        }
        self.mcast_reports.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Returns the most recently captured `DLT_PKTAP` (`258`) attributed packet metadata snapshot.
    pub fn last_captured_frame(&self) -> Option<PktapFrameSnapshot> {
        self.state.read().last_frame
    }

    /// Serves a newline-terminated human-readable `/dev/pktap` telemetry snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let line = format!("{}\n", self.format_summary());
        let bytes = line.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/pktap`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services `/dev/pktap` character device `PKTAP_IOC_*` `ioctl` commands:
    /// - `PKTAP_IOC_TAP_PACKET` (`0xC020_5001`)
    /// - `PKTAP_IOC_SSM_GROUP` (`0xC020_5002`)
    pub fn ioctl_dev_pktap(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            PKTAP_IOC_TAP_PACKET => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, PKTAP_CAPTURE_WIRE_LEN)?;
                let mut wire = PktapCaptureWire::decode(&raw).ok_or(Errno::Einval)?;
                let epid = if wire.effective_pid == 0 {
                    proc.pid
                } else {
                    wire.effective_pid
                };
                let (hdr_len, dlt) = self.capture_pktap_frame_raw(
                    proc.pid,
                    epid,
                    wire.if_index,
                    wire.protocol_family,
                    wire.direction,
                    wire.svc_class,
                    wire.payload_len,
                )?;
                wire.effective_pid = epid;
                if wire.proc_uuid_prefix == [0u8; 8] {
                    wire.proc_uuid_prefix = Self::synthesize_uuid_prefix(proc.pid, epid);
                } else if let Some(frame) = self.state.write().last_frame.as_mut() {
                    frame.proc_uuid_prefix = wire.proc_uuid_prefix;
                }
                wire.out_hdr_len = hdr_len;
                wire.out_dlt = dlt;
                Self::write_user(proc, ptr, &wire.encode())?;
                Ok(0)
            }
            PKTAP_IOC_SSM_GROUP => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, MCAST_SSM_FILTER_WIRE_LEN)?;
                let mut wire = McastSsmFilterWire::decode(&raw).ok_or(Errno::Einval)?;
                match wire.op {
                    SSM_OP_SET_SOURCE => {
                        let active = self.update_ssm_group_filter_raw(
                            proc.pid,
                            wire.if_index,
                            wire.addr_family,
                            wire.filter_mode,
                            wire.group_key,
                            wire.source_key,
                        )?;
                        wire.out_allowed = 0;
                        wire.out_active_groups = active as u32;
                    }
                    SSM_OP_CHECK_DELIVER => {
                        let allowed = self.evaluate_ssm_delivery_raw(
                            wire.if_index,
                            wire.group_key,
                            wire.source_key,
                        );
                        wire.out_allowed = u32::from(allowed);
                        wire.out_active_groups = self.active_ssm_groups_count() as u32;
                    }
                    SSM_OP_LEAVE_GROUP => {
                        self.leave_ssm_group_raw(proc.pid, wire.if_index, wire.group_key)?;
                        wire.out_allowed = 0;
                        wire.out_active_groups = self.active_ssm_groups_count() as u32;
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &wire.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Crash-safe process exit hook: reaps all `IGMPv3` / `MLDv2` `SSM` memberships owned by `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut st = self.state.write();
        st.groups.retain(|_, entry| entry.owner_pid != pid);
    }

    /// Number of currently active `(if_index, group_key)` `IGMPv3` / `MLDv2` `SSM` memberships.
    #[inline]
    pub fn active_ssm_groups_count(&self) -> usize {
        self.state.read().groups.len()
    }

    /// Cumulative `DLT_PKTAP` (`258`) attributed frames captured via `pktap`.
    #[inline]
    pub fn pktap_frames_count(&self) -> u64 {
        self.pktap_frames.load(Ordering::Relaxed)
    }

    /// Cumulative packet payload bytes attributed across `DLT_PKTAP` (`258`) captures.
    #[inline]
    pub fn pktap_bytes_count(&self) -> u64 {
        self.pktap_bytes.load(Ordering::Relaxed)
    }

    /// Cumulative `IGMPv3` / `MLDv2` membership & state-change reports generated.
    #[inline]
    pub fn mcast_reports_count(&self) -> u64 {
        self.mcast_reports.load(Ordering::Relaxed)
    }

    /// Cumulative inbound multicast packets permitted by the `SSM` (`INCLUDE` / `EXCLUDE`) filter.
    #[inline]
    pub fn ssm_allowed_count(&self) -> u64 {
        self.ssm_allowed.load(Ordering::Relaxed)
    }

    /// Cumulative inbound multicast packets dropped by the `SSM` (`INCLUDE` / `EXCLUDE`) filter.
    #[inline]
    pub fn ssm_filtered_drops_count(&self) -> u64 {
        self.ssm_filtered_drops.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.pktap_mcast_summary` (`[1, 238]`) telemetry string.
    pub fn format_summary(&self) -> String {
        format!(
            "ssm_groups={} pktap_frames={} pktap_bytes={} mcast_reports={} ssm_allowed={} ssm_drops={}",
            self.active_ssm_groups_count(),
            self.pktap_frames_count(),
            self.pktap_bytes_count(),
            self.mcast_reports_count(),
            self.ssm_allowed_count(),
            self.ssm_filtered_drops_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase32Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }

    #[inline]
    fn synthesize_uuid_prefix(pid: u32, epid: u32) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&pid.to_le_bytes());
        out[4..8].copy_from_slice(&epid.to_le_bytes());
        out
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

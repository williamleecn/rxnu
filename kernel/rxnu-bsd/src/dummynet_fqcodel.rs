#![forbid(unsafe_code)]

//! Stage M152 (`v29.2.0`, Phase XXXI) — Darwin `IFCQ` 10-Class `FQ-CoDel` (RFC 8290 Fair-Queue
//! Controlled Delay AQM & RFC 3168 `ECN` `CE` In-Place Congestion Marking), `dummynet`
//! (`/dev/dummynet` Token-Bucket Bandwidth/Delay Shaper Pipe) Character Device `ioctl` Handler,
//! & `sysctl kern.dummynet_fqcodel_summary` (`[1, 233]`).

pub use crate::dummynet_fqcodel_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/dummynet` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_DUMMYNET_FQCODEL: DummynetFqCodelSubsystem = DummynetFqCodelSubsystem::new();

/// Configured `dummynet` token-bucket bandwidth & propagation-delay shaper pipe descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DummynetPipeConfig {
    pub bw_kbps: u32,
    pub delay_ms: u32,
    pub queue_limit_pkts: u32,
}

/// Per-service-class Darwin `IFCQ` `FQ-CoDel` accounting & fair-queue flow bucket state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IfcqClassQueueStats {
    pub passed_pkts: u64,
    pub passed_bytes: u64,
    pub ecn_ce_marks: u64,
    pub aqm_drops: u64,
    pub last_flow_hash: u32,
    pub active_bucket: u8,
}

impl IfcqClassQueueStats {
    const fn new() -> Self {
        Self {
            passed_pkts: 0,
            passed_bytes: 0,
            ecn_ce_marks: 0,
            aqm_drops: 0,
            last_flow_hash: 0,
            active_bucket: 0,
        }
    }
}

struct DummynetFqCodelState {
    pipes: BTreeMap<u32, DummynetPipeConfig>,
    classes: [IfcqClassQueueStats; IFCQ_SC_MAX_CLASSES],
}

impl DummynetFqCodelState {
    const fn new() -> Self {
        Self {
            pipes: BTreeMap::new(),
            classes: [IfcqClassQueueStats::new(); IFCQ_SC_MAX_CLASSES],
        }
    }
}

/// Kernel-wide Stage M152 (`v29.2.0`) Darwin `IFCQ` 10-Class `FQ-CoDel` (RFC 8290 AQM & RFC 3168
/// `ECN` `CE` In-Place Marking) & `/dev/dummynet` Token-Bucket Bandwidth/Delay Shaper Subsystem.
pub struct DummynetFqCodelSubsystem {
    state: IrqRwLock<DummynetFqCodelState>,
    packets_passed: AtomicU64,
    ecn_ce_marks: AtomicU64,
    aqm_drops: AtomicU64,
    passed_bytes: AtomicU64,
}

impl Default for DummynetFqCodelSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl DummynetFqCodelSubsystem {
    /// Const-constructible Darwin `IFCQ` 10-Class `FQ-CoDel` & `dummynet` shaper subsystem.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(DummynetFqCodelState::new()),
            packets_passed: AtomicU64::new(0),
            ecn_ce_marks: AtomicU64::new(0),
            aqm_drops: AtomicU64::new(0),
            passed_bytes: AtomicU64::new(0),
        }
    }

    /// Configures or updates a `dummynet` token-bucket bandwidth/delay shaper pipe (`Eperm` if
    /// `caller_euid != 0`, `Einval` if `pipe_id == 0 || bw_kbps == 0 || queue_limit_pkts == 0`),
    /// returning the current active pipe count.
    pub fn configure_dummynet_pipe_raw(
        &self,
        caller_euid: u32,
        pipe_id: u32,
        bw_kbps: u32,
        delay_ms: u32,
        queue_limit_pkts: u32,
    ) -> BsdResult<usize> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if pipe_id == 0 || bw_kbps == 0 || queue_limit_pkts == 0 {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        st.pipes.insert(
            pipe_id,
            DummynetPipeConfig {
                bw_kbps,
                delay_ms,
                queue_limit_pkts,
            },
        );
        Ok(st.pipes.len())
    }

    /// Deletes an active `dummynet` shaper pipe (`Eperm` if `caller_euid != 0`, `Enoent` if missing).
    pub fn delete_dummynet_pipe_raw(&self, caller_euid: u32, pipe_id: u32) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        let mut st = self.state.write();
        st.pipes
            .remove(&pipe_id)
            .map(|_| ())
            .ok_or(Errno::Enoent)
    }

    /// Looks up a configured `dummynet` pipe descriptor by `pipe_id`.
    pub fn lookup_dummynet_pipe_raw(&self, pipe_id: u32) -> Option<DummynetPipeConfig> {
        self.state.read().pipes.get(&pipe_id).copied()
    }

    /// Snapshots per-service-class Darwin `IFCQ` `FQ-CoDel` statistics for `svc_class < 10`.
    pub fn class_queue_stats_raw(&self, svc_class: u8) -> Option<IfcqClassQueueStats> {
        let idx = svc_class as usize;
        if idx >= IFCQ_SC_MAX_CLASSES {
            return None;
        }
        Some(self.state.read().classes[idx])
    }

    /// Evaluates RFC 8290 `FQ-CoDel` sojourn delay & RFC 3168 `ECN` `CE` in-place marking on one of
    /// Darwin's `10` `IFCQ` traffic service classes:
    /// - Validates `(svc_class as usize) < IFCQ_SC_MAX_CLASSES && pkt_bytes > 0 && (ecn_bits & !0b11) == 0`
    ///   (`Einval`).
    /// - `sojourn_ns <= FQCODEL_TARGET_SOJOURN_NS` (`5ms`): passes unmodified
    ///   (`(FQCODEL_ACTION_PASS, ecn_bits)`).
    /// - `ECT(0)` / `ECT(1)` / `CE` with `sojourn_ns < FQCODEL_DROP_SOJOURN_NS` (`100ms`): marks
    ///   `IP_ECN_CE` (`0b11`) in-place and passes (`(FQCODEL_ACTION_ECN_CE_MARKED, IP_ECN_CE)`).
    /// - Otherwise (`Not-ECT` above target or sojourn `>= 100ms`): drops packet via AQM
    ///   (`(FQCODEL_ACTION_AQM_DROPPED, ecn_bits)`).
    pub fn evaluate_fqcodel_sojourn_raw(
        &self,
        flow_hash: u32,
        svc_class: u8,
        pkt_bytes: u32,
        ecn_bits: u8,
        sojourn_ns: u64,
    ) -> BsdResult<(u8, u8)> {
        let sc_idx = svc_class as usize;
        if sc_idx >= IFCQ_SC_MAX_CLASSES || pkt_bytes == 0 || (ecn_bits & !IP_ECN_MASK) != 0 {
            return Err(Errno::Einval);
        }

        let bucket = ((flow_hash as usize) & (FQCODEL_FLOW_BUCKETS - 1)) as u8;
        let bytes = u64::from(pkt_bytes);

        if sojourn_ns <= FQCODEL_TARGET_SOJOURN_NS {
            {
                let mut st = self.state.write();
                let cls = &mut st.classes[sc_idx];
                cls.passed_pkts = cls.passed_pkts.saturating_add(1);
                cls.passed_bytes = cls.passed_bytes.saturating_add(bytes);
                cls.last_flow_hash = flow_hash;
                cls.active_bucket = bucket;
            }
            self.packets_passed.fetch_add(1, Ordering::Relaxed);
            self.passed_bytes.fetch_add(bytes, Ordering::Relaxed);
            Ok((FQCODEL_ACTION_PASS, ecn_bits))
        } else if matches!(ecn_bits, IP_ECN_ECT0 | IP_ECN_ECT1 | IP_ECN_CE)
            && sojourn_ns < FQCODEL_DROP_SOJOURN_NS
        {
            {
                let mut st = self.state.write();
                let cls = &mut st.classes[sc_idx];
                cls.ecn_ce_marks = cls.ecn_ce_marks.saturating_add(1);
                cls.passed_pkts = cls.passed_pkts.saturating_add(1);
                cls.passed_bytes = cls.passed_bytes.saturating_add(bytes);
                cls.last_flow_hash = flow_hash;
                cls.active_bucket = bucket;
            }
            self.ecn_ce_marks.fetch_add(1, Ordering::Relaxed);
            self.packets_passed.fetch_add(1, Ordering::Relaxed);
            self.passed_bytes.fetch_add(bytes, Ordering::Relaxed);
            Ok((FQCODEL_ACTION_ECN_CE_MARKED, IP_ECN_CE))
        } else {
            {
                let mut st = self.state.write();
                let cls = &mut st.classes[sc_idx];
                cls.aqm_drops = cls.aqm_drops.saturating_add(1);
                cls.last_flow_hash = flow_hash;
                cls.active_bucket = bucket;
            }
            self.aqm_drops.fetch_add(1, Ordering::Relaxed);
            Ok((FQCODEL_ACTION_AQM_DROPPED, ecn_bits))
        }
    }

    /// Services `/dev/dummynet` character device `DNET_IOC_*` `ioctl` commands.
    pub fn ioctl_dev_dummynet(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        match cmd {
            DNET_IOC_CFG_PIPE => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, DNET_PIPE_WIRE_LEN)?;
                let mut wire = DummynetPipeWire::decode(&raw).ok_or(Errno::Einval)?;
                match wire.op {
                    DNET_PIPE_OP_CFG => {
                        let active = self.configure_dummynet_pipe_raw(
                            caller_euid,
                            wire.pipe_id,
                            wire.bw_kbps,
                            wire.delay_ms,
                            wire.queue_limit_pkts,
                        )?;
                        wire.out_active_pipes = active as u32;
                    }
                    DNET_PIPE_OP_DEL => {
                        self.delete_dummynet_pipe_raw(caller_euid, wire.pipe_id)?;
                        wire.out_active_pipes = self.active_pipes_count() as u32;
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &wire.encode())?;
                Ok(0)
            }
            DNET_IOC_ENQ_DEQ_FQCODEL => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, FQCODEL_PACKET_WIRE_LEN)?;
                let mut wire = FqCodelPacketWire::decode(&raw).ok_or(Errno::Einval)?;
                let (action, out_ecn) = self.evaluate_fqcodel_sojourn_raw(
                    wire.flow_hash,
                    wire.svc_class,
                    wire.pkt_bytes,
                    wire.ecn_bits,
                    wire.sojourn_ns,
                )?;
                wire.out_action = action;
                wire.out_ecn_bits = u64::from(out_ecn);
                Self::write_user(proc, ptr, &wire.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Records live BSD socket packet/byte accounting through `IFCQ` `FQ-CoDel` (`IFCQ_SC_BE`).
    /// Never drops, ECN-marks, or delays normal traffic when no explicit `dummynet` rule fires.
    pub fn record_live_packet(&self, flow_hash: u32, pkt_bytes: usize) {
        if pkt_bytes == 0 {
            return;
        }
        let capped = pkt_bytes.min(u32::MAX as usize) as u32;
        let _ = self.evaluate_fqcodel_sojourn_raw(
            flow_hash,
            IFCQ_SC_BE,
            capped,
            IP_ECN_NOT_ECT,
            0,
        );
    }

    /// Process exit hook (`dummynet` shaper pipes and `IFCQ` `FQ-CoDel` state are system-global).
    #[inline]
    pub fn on_process_exit(&self, _pid: u32) {}

    /// Number of active `dummynet` token-bucket bandwidth/delay shaper pipes currently configured.
    #[inline]
    pub fn active_pipes_count(&self) -> usize {
        self.state.read().pipes.len()
    }

    /// Cumulative packets passed through `IFCQ` `FQ-CoDel` (unmodified + `ECN` `CE`-marked).
    #[inline]
    pub fn packets_passed_count(&self) -> u64 {
        self.packets_passed.load(Ordering::Relaxed)
    }

    /// Cumulative RFC 3168 `ECN` `CE` (`0b11`) in-place congestion marks applied by `FQ-CoDel`.
    #[inline]
    pub fn ecn_ce_marks_count(&self) -> u64 {
        self.ecn_ce_marks.load(Ordering::Relaxed)
    }

    /// Cumulative packets dropped by `FQ-CoDel` controlled-delay AQM.
    #[inline]
    pub fn aqm_drops_count(&self) -> u64 {
        self.aqm_drops.load(Ordering::Relaxed)
    }

    /// Cumulative byte volume passed through `IFCQ` `FQ-CoDel`.
    #[inline]
    pub fn passed_bytes_count(&self) -> u64 {
        self.passed_bytes.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.dummynet_fqcodel_summary` (`[1, 233]`) telemetry string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_pipes={} passed_pkts={} ecn_ce_marks={} aqm_drops={} passed_bytes={}",
            self.active_pipes_count(),
            self.packets_passed_count(),
            self.ecn_ce_marks_count(),
            self.aqm_drops_count(),
            self.passed_bytes_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase31Hub` telemetry conventions.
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

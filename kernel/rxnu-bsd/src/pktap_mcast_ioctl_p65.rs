#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — PKTAP/MCAST ioctl & telemetry helpers.

use super::*;

impl PktapMcastSubsystem {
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
        if pid == 0 || self.state.active_count() == 0 {
            return;
        }
        let has_pid = self
            .state
            .read()
            .groups
            .values()
            .any(|entry| entry.owner_pid == pid);
        if !has_pid {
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
    pub(crate) fn synthesize_uuid_prefix(pid: u32, epid: u32) -> [u8; 8] {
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
    pub(crate) fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    #[inline]
    pub(crate) fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }
}

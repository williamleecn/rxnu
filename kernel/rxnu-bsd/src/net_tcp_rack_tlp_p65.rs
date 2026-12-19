#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `net_tcp_rack_tlp.rs`.

use super::*;
use alloc::vec::Vec;

impl NetTcpRackTlpSubsystem {
    /// Updates the kernel-wide RFC 8985 §7.2 `min_pto_us` floor (`TRACK_OP_SET_GLOBAL_MIN_PTO`).
    /// Requires `caller_euid == 0` (else increments `unpriv_denials` and returns `Err(Errno::Eperm)`)
    /// and validates `new_min_pto_us` in `1_000..=1_000_000` (`Err(Errno::Einval)` otherwise).
    pub fn set_global_min_pto(&self, caller_euid: u32, new_min_pto_us: u32) -> BsdResult<u32> {
        if caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        if !is_valid_min_pto_us(new_min_pto_us) {
            return Err(Errno::Einval);
        }
        self.min_pto_us.store(new_min_pto_us, Ordering::Relaxed);
        Ok(new_min_pto_us)
    }

    /// Returns the currently configured kernel-wide minimum `PTO` duration in microseconds.
    #[inline]
    pub fn min_pto_us(&self) -> u32 {
        self.min_pto_us.load(Ordering::Relaxed)
    }

    /// Executes a `TRACK_IOC_RECORD_ACK` (`TcpRackSegmentAckWire`, `48` bytes) request in-place.
    pub fn record_ack_wire(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut TcpRackSegmentAckWire,
    ) -> BsdResult<()> {
        match req.op {
            TRACK_OP_SEND_SEG => {
                let snap = self.send_segment(
                    caller_pid,
                    req.flow_id,
                    req.seq_idx,
                    req.xmit_or_now_us,
                    req.min_rtt_us,
                )?;
                req.out_reo_wnd_us = snap.reo_wnd_us;
                req.out_newly_lost_segs = 0;
                req.out_loss_recoveries =
                    sat_u64_to_u32(self.rack_loss_recoveries.load(Ordering::Relaxed));
                req.out_dsack_adaptations =
                    sat_u64_to_u32(self.dsack_reo_adaptations.load(Ordering::Relaxed));
                Ok(())
            }
            TRACK_OP_PROCESS_SACK_DSACK => {
                let (snap, newly_lost, loss_recs, dsack_adapts) = self.process_sack_dsack(
                    req.flow_id,
                    req.seq_idx,
                    req.flags,
                    req.xmit_or_now_us,
                    req.min_rtt_us,
                    req.rack_rtt_us,
                )?;
                req.out_reo_wnd_us = snap.reo_wnd_us;
                req.out_newly_lost_segs = newly_lost;
                req.out_loss_recoveries = loss_recs;
                req.out_dsack_adaptations = dsack_adapts;
                Ok(())
            }
            TRACK_OP_SET_GLOBAL_MIN_PTO => {
                self.set_global_min_pto(caller_euid, req.min_rtt_us)?;
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Evaluates a `TRACK_IOC_EVAL_TLP` (`TcpTlpProbeEvalWire`, `40` bytes) RFC 8985 §7.2 Tail Loss
    /// Probe request in-place:
    /// - Validates `flow_id != 0` and `srtt_us > 0` (`Err(Errno::Einval)` otherwise).
    /// - Computes `pto_us = ((2 * srtt_us) + if flight_segs == 1 { wc_delack_us } else { 0 }).max(min_pto_us)`.
    /// - Fires TLP (`out_tlp_fired = 1`, `tlp_probes_sent += 1`) iff `flight_segs >= 1 && elapsed_idle_us >= pto_us`.
    pub fn eval_tlp_wire(&self, req: &mut TcpTlpProbeEvalWire) -> BsdResult<()> {
        if req.flow_id == 0 || req.srtt_us == 0 {
            return Err(Errno::Einval);
        }
        let min_pto = self.min_pto_us.load(Ordering::Relaxed);
        let pto_us =
            compute_rfc8985_pto_us(req.flight_segs, req.srtt_us, req.wc_delack_us, min_pto);
        let fired = req.flight_segs >= 1 && req.elapsed_idle_us >= pto_us;
        let total = if fired {
            self.tlp_probes_sent.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            self.tlp_probes_sent.load(Ordering::Relaxed)
        };

        req.out_pto_us = pto_us;
        req.out_tlp_fired = u32::from(fired);
        req.out_tlp_probes_total = sat_u64_to_u32(total);
        Ok(())
    }

    /// Queries a read-only snapshot of `flow_id` (`Err(Errno::Enoent)` if not active).
    pub fn get_flow(&self, flow_id: u32) -> BsdResult<TcpRackFlowSnapshot> {
        self.state
            .read()
            .find_slot(flow_id)
            .copied()
            .map(TcpRackFlowSlot::to_snapshot)
            .ok_or(Errno::Enoent)
    }

    /// Returns a snapshot vector of all currently active TCP `RACK-TLP` flow entries.
    pub fn snapshot_flows(&self) -> Vec<TcpRackFlowSnapshot> {
        self.state
            .read()
            .slots
            .iter()
            .filter(|s| s.active)
            .copied()
            .map(TcpRackFlowSlot::to_snapshot)
            .collect()
    }
}

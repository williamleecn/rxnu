#![forbid(unsafe_code)]

//! Global strict policy, `0-RTT` cookie/replay/amplification verification, and
//! listener snapshot queries for `NetTcpTfoCookieSubsystem`.

use super::*;
use alloc::vec::Vec;

impl NetTcpTfoCookieSubsystem {
    /// Configures kernel-wide `TCP Fast Open` global strict policy (`caller_euid == 0` required).
    pub fn set_global_strict(&self, caller_euid: u32, enabled: bool) -> BsdResult<bool> {
        if caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        self.global_strict.store(enabled, Ordering::Relaxed);
        Ok(enabled)
    }

    /// Returns `true` when kernel-wide `TCP Fast Open` strict mode is enabled.
    #[inline]
    pub fn is_global_strict(&self) -> bool {
        self.global_strict.load(Ordering::Relaxed)
    }

    /// Executes a `TCPTFO_IOC_ISSUE_ROTATE` (`TcpTfoCookieIssueWire`, `48` bytes) request in-place.
    pub fn issue_rotate_wire(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut TcpTfoCookieIssueWire,
    ) -> BsdResult<()> {
        match req.op {
            TCPTFO_OP_ISSUE_COOKIE => {
                let (snap, cookie64) = self.issue_cookie(
                    caller_pid,
                    caller_euid,
                    req.listener_id,
                    req.server_port,
                    req.client_net_hash,
                    req.key_material_xor,
                )?;
                req.out_cookie64 = cookie64;
                req.out_active_epoch = snap.active_epoch;
                req.out_key_rotations = sat_u64_to_u32(self.key_rotations_count());
                Ok(())
            }
            TCPTFO_OP_ROTATE_EPOCH_KEY => {
                let (snap, cookie64, total_rot) = self.rotate_epoch_key(
                    caller_pid,
                    caller_euid,
                    req.listener_id,
                    req.server_port,
                    req.client_net_hash,
                    req.key_material_xor,
                )?;
                req.out_cookie64 = cookie64;
                req.out_active_epoch = snap.active_epoch;
                req.out_key_rotations = total_rot;
                Ok(())
            }
            TCPTFO_OP_SET_GLOBAL_STRICT => {
                let enable = req.flags != 0 || req.listener_id != 0 || req.key_material_xor != 0;
                self.set_global_strict(caller_euid, enable)?;
                req.out_cookie64 = 0;
                req.out_active_epoch = 0;
                req.out_key_rotations = sat_u64_to_u32(self.key_rotations_count());
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Verifies an inbound RFC 7413 `0-RTT` `SYN` against the amplification budget, dual-epoch
    /// `SipHash-2-4` keys, and the `(cookie64, syn_isn, ts_val)` sliding anti-replay ring.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_zero_rtt(
        &self,
        listener_id: u32,
        syn_isn: u32,
        ts_val: u32,
        server_port: u16,
        payload_len: u16,
        client_net_hash: u64,
        cookie64: u64,
    ) -> BsdResult<u32> {
        if listener_id == 0 {
            return Err(Errno::Einval);
        }
        if payload_len > TFO_MAX_ZERO_RTT_PAYLOAD {
            self.amp_budget_drops.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Einval);
        }

        let mut tbl = self.state.write();
        let slot = tbl.find_slot_mut(listener_id).ok_or(Errno::Enoent)?;

        let expected_cur = compute_tfo_cookie64(
            slot.active_key_lo,
            slot.active_key_hi,
            client_net_hash,
            server_port,
            slot.active_epoch,
        );
        let cur_ok = (cookie64 != 0) & constant_time_u64_eq(cookie64, expected_cur);

        let prev_ok = if slot.has_prev_key {
            let expected_prev = compute_tfo_cookie64(
                slot.prev_key_lo,
                slot.prev_key_hi,
                client_net_hash,
                server_port,
                slot.prev_epoch,
            );
            (cookie64 != 0) & constant_time_u64_eq(cookie64, expected_prev)
        } else {
            false
        };

        let verdict = if cur_ok {
            TFO_VERDICT_0RTT_CURRENT_KEY
        } else if prev_ok {
            TFO_VERDICT_0RTT_PREV_KEY_REFRESH
        } else {
            drop(tbl);
            self.invalid_cookie_fallbacks.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        };

        if slot.contains_replay(cookie64, syn_isn, ts_val) {
            slot.replay_drops = slot.replay_drops.saturating_add(1);
            drop(tbl);
            self.zero_rtt_replay_drops.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        slot.record_replay(cookie64, syn_isn, ts_val);
        slot.zero_rtt_accepted = slot.zero_rtt_accepted.saturating_add(1);
        drop(tbl);

        self.zero_rtt_accepted.fetch_add(1, Ordering::Relaxed);
        Ok(verdict)
    }

    /// Evaluates a `TCPTFO_IOC_VERIFY_0RTT` (`TcpTfoZeroRttVerifyWire`, `40` bytes) request in-place.
    pub fn verify_zero_rtt_wire(&self, req: &mut TcpTfoZeroRttVerifyWire) -> BsdResult<()> {
        match self.verify_zero_rtt(
            req.listener_id,
            req.syn_isn,
            req.ts_val,
            req.server_port,
            req.payload_len,
            req.client_net_hash,
            req.cookie64,
        ) {
            Ok(verdict) => {
                req.out_verdict = verdict;
                req.out_replay_drops = sat_u64_to_u32(self.zero_rtt_replay_drops_count());
                Ok(())
            }
            Err(err @ (Errno::Eperm | Errno::Einval)) => {
                req.out_verdict = 0;
                req.out_replay_drops = sat_u64_to_u32(self.zero_rtt_replay_drops_count());
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Queries a read-only snapshot of `listener_id` (`Err(Errno::Enoent)` if not active).
    pub fn get_listener(&self, listener_id: u32) -> BsdResult<TcpTfoListenerSnapshot> {
        self.state
            .read()
            .find_slot(listener_id)
            .map(TcpTfoListenerSlot::to_snapshot)
            .ok_or(Errno::Enoent)
    }

    /// Returns a snapshot vector of all currently active `TCP Fast Open` listeners.
    pub fn snapshot_listeners(&self) -> Vec<TcpTfoListenerSnapshot> {
        self.state
            .read()
            .slots
            .iter()
            .filter(|s| s.active)
            .map(TcpTfoListenerSlot::to_snapshot)
            .collect()
    }
}

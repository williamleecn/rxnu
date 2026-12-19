#![forbid(unsafe_code)]

//! Global strict policy, `TcpAoMktControlWire` / `TcpAoSegmentVerifyWire` evaluation,
//! and connection snapshot queries for `NetTcpAoPawsSubsystem`.

use super::*;
use alloc::vec::Vec;

impl NetTcpAoPawsSubsystem {
    /// Configures kernel-wide `TCP-AO` global strict policy (`caller_euid == 0` required).
    pub fn set_global_strict(&self, caller_euid: u32, enabled: bool) -> BsdResult<bool> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        self.global_strict.store(enabled, Ordering::Relaxed);
        Ok(enabled)
    }

    /// Returns `true` when kernel-wide `TCP-AO` global strict policy is active.
    #[inline]
    pub fn is_global_strict(&self) -> bool {
        self.global_strict.load(Ordering::Relaxed)
    }

    /// Executes a `TCPAO_IOC_MKT_CONTROL` (`TcpAoMktControlWire`, `48` bytes) request in-place.
    pub fn mkt_control_wire(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut TcpAoMktControlWire,
    ) -> BsdResult<()> {
        match req.op {
            TCPAO_OP_INSTALL_MKT => {
                let (_, sample_mac, active_conns) = self.install_mkt(
                    caller_pid,
                    caller_euid,
                    req.conn_id,
                    req.send_key_id,
                    req.rnext_key_id,
                    req.sample_seg_flags,
                    req.sne_epoch,
                    req.mkt_secret_lo,
                    req.mkt_secret_hi,
                )?;
                req.out_sample_mac64 = sample_mac;
                req.out_active_conns = active_conns;
                req.out_mkt_rotations = sat_u64_to_u32(self.mkt_rotations_count());
                Ok(())
            }
            TCPAO_OP_ROTATE_RNEXT => {
                let (_, sample_mac, active_conns, rotations) = self.rotate_rnext(
                    caller_pid,
                    caller_euid,
                    req.conn_id,
                    req.send_key_id,
                    req.rnext_key_id,
                    req.sample_seg_flags,
                    req.sne_epoch,
                    req.mkt_secret_lo,
                    req.mkt_secret_hi,
                )?;
                req.out_sample_mac64 = sample_mac;
                req.out_active_conns = active_conns;
                req.out_mkt_rotations = rotations;
                Ok(())
            }
            TCPAO_OP_SET_GLOBAL_STRICT => {
                let enable = req.conn_id != 0
                    || req.send_key_id != 0
                    || req.rnext_key_id != 0
                    || req.sample_seg_flags != 0
                    || req.sne_epoch != 0
                    || (req.mkt_secret_lo | req.mkt_secret_hi) != 0;
                self.set_global_strict(caller_euid, enable)?;
                req.out_sample_mac64 = 0;
                req.out_active_conns = self.active_conns_count() as u32;
                req.out_mkt_rotations = sat_u64_to_u32(self.mkt_rotations_count());
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Authenticates an inbound `TCP-AO` segment and enforces RFC 7323 `PAWS` + RFC 5961 blind `RST`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_segment(
        &self,
        conn_id: u32,
        tcp_seq: u32,
        ts_val: u32,
        key_id: u8,
        seg_flags: u8,
        mac64: u64,
        rcv_nxt: u32,
    ) -> BsdResult<TcpAoConnSnapshot> {
        let mut tbl = self.state.write();
        let conn = tbl.find_slot_mut(conn_id).ok_or(Errno::Enoent)?;

        let primary_ok = conn
            .primary_mkt
            .verify_constant_time(conn_id, tcp_seq, ts_val, key_id, seg_flags, mac64);
        let backup_ok = conn
            .backup_mkt
            .verify_constant_time(conn_id, tcp_seq, ts_val, key_id, seg_flags, mac64);
        if !(primary_ok | backup_ok) {
            drop(tbl);
            self.ao_mac_drops.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        if (conn.has_ts_recent && ts_val < conn.ts_recent)
            || ((seg_flags & TCP_FLAG_RST) != 0 && tcp_seq != rcv_nxt)
        {
            drop(tbl);
            self.paws_rst_drops.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Einval);
        }

        conn.ts_recent = ts_val;
        conn.has_ts_recent = true;
        conn.segments_authenticated = conn.segments_authenticated.saturating_add(1);
        let snap = conn.to_snapshot();
        drop(tbl);

        self.segments_authenticated.fetch_add(1, Ordering::Relaxed);
        Ok(snap)
    }

    /// Evaluates a `TCPAO_IOC_VERIFY_SEGMENT` (`TcpAoSegmentVerifyWire`, `40` bytes) request in-place.
    pub fn verify_segment_wire(&self, req: &mut TcpAoSegmentVerifyWire) -> BsdResult<()> {
        match self.verify_segment(
            req.conn_id,
            req.tcp_seq,
            req.ts_val,
            req.key_id,
            req.seg_flags,
            req.mac64,
            req.rcv_nxt,
        ) {
            Ok(_) => {
                req.out_accepted = 1;
                req.out_mac_drops = sat_u64_to_u32(self.ao_mac_drops_count());
                req.out_paws_rst_drops = sat_u64_to_u32(self.paws_rst_drops_count());
                Ok(())
            }
            Err(err @ (Errno::Eperm | Errno::Einval)) => {
                req.out_accepted = 0;
                req.out_mac_drops = sat_u64_to_u32(self.ao_mac_drops_count());
                req.out_paws_rst_drops = sat_u64_to_u32(self.paws_rst_drops_count());
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Queries a read-only snapshot of `conn_id` (`Err(Errno::Enoent)` if not active).
    pub fn get_conn(&self, conn_id: u32) -> BsdResult<TcpAoConnSnapshot> {
        self.state
            .read()
            .find_slot(conn_id)
            .copied()
            .map(TcpAoConnSlot::to_snapshot)
            .ok_or(Errno::Enoent)
    }

    /// Returns a snapshot vector of all currently active `TCP-AO` + `PAWS` connections.
    pub fn snapshot_conns(&self) -> Vec<TcpAoConnSnapshot> {
        self.state
            .read()
            .slots
            .iter()
            .filter(|s| s.active)
            .copied()
            .map(TcpAoConnSlot::to_snapshot)
            .collect()
    }
}

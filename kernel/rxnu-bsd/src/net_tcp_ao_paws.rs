//! Stage M197 (`v38.2.0`, RXNU Bicentennial Phase XL) — Darwin 24.2 / IETF RFC 5925
//! `TCP-AO` (`Kind = 29`, `HMAC-SHA256-96` Zero-Downtime `MKT` Rotation & `SNE`) +
//! RFC 7323 `PAWS-TSopt` & RFC 5961 Blind `RST` Spoof Guard (`/dev/tcpao` and
//! `sysctl [1, 278]` `kern.net_tcp_ao_paws_summary`).

#[path = "net_tcp_ao_paws_ext.rs"]
mod net_tcp_ao_paws_ext;

pub use crate::net_tcp_ao_paws_consts::*;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/tcpao` Darwin 24.2 / IETF RFC 5925 `TCP-AO` + RFC 7323 `PAWS` subsystem.
pub static GLOBAL_NET_TCP_AO_PAWS: NetTcpAoPawsSubsystem = NetTcpAoPawsSubsystem::new();

/// Snapshot of a single RFC 5925 Master Key Tuple (`MKT`) slot (`primary` or `backup`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpAoMktEntry {
    pub valid: bool,
    pub send_key_id: u8,
    pub rnext_key_id: u8,
    pub sne_epoch: u32,
    pub secret_lo: u64,
    pub secret_hi: u64,
}

impl TcpAoMktEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            send_key_id: 0,
            rnext_key_id: 0,
            sne_epoch: 0,
            secret_lo: 0,
            secret_hi: 0,
        }
    }

    /// Branchless constant-time RFC 5925 `KeyID` & `MAC` check against this `MKT` entry.
    #[inline]
    fn verify_constant_time(
        &self,
        conn_id: u32,
        tcp_seq: u32,
        ts_val: u32,
        key_id: u8,
        seg_flags: u8,
        mac64: u64,
    ) -> bool {
        if !self.valid {
            return false;
        }
        let key_ok = constant_time_u8_eq(key_id, self.send_key_id)
            | constant_time_u8_eq(key_id, self.rnext_key_id);
        let expected = compute_tcpao_mac64(
            self.secret_lo,
            self.secret_hi,
            conn_id,
            self.sne_epoch,
            key_id,
            tcp_seq,
            ts_val,
            seg_flags,
        );
        key_ok & constant_time_u64_eq(mac64, expected)
    }
}

/// Read-only snapshot of an active `TCP-AO` + `PAWS` protected connection slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpAoConnSnapshot {
    pub conn_id: u32,
    pub owner_pid: u32,
    pub primary_mkt: TcpAoMktEntry,
    pub backup_mkt: TcpAoMktEntry,
    pub has_ts_recent: bool,
    pub ts_recent: u32,
    pub segments_authenticated: u32,
    pub mkt_rotations: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpAoConnSlot {
    active: bool,
    conn_id: u32,
    owner_pid: u32,
    primary_mkt: TcpAoMktEntry,
    backup_mkt: TcpAoMktEntry,
    has_ts_recent: bool,
    ts_recent: u32,
    segments_authenticated: u32,
    mkt_rotations: u32,
}

impl TcpAoConnSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            conn_id: 0,
            owner_pid: 0,
            primary_mkt: TcpAoMktEntry::empty(),
            backup_mkt: TcpAoMktEntry::empty(),
            has_ts_recent: false,
            ts_recent: 0,
            segments_authenticated: 0,
            mkt_rotations: 0,
        }
    }

    const fn to_snapshot(self) -> TcpAoConnSnapshot {
        TcpAoConnSnapshot {
            conn_id: self.conn_id,
            owner_pid: self.owner_pid,
            primary_mkt: self.primary_mkt,
            backup_mkt: self.backup_mkt,
            has_ts_recent: self.has_ts_recent,
            ts_recent: self.ts_recent,
            segments_authenticated: self.segments_authenticated,
            mkt_rotations: self.mkt_rotations,
        }
    }
}

struct TcpAoConnTable {
    slots: [TcpAoConnSlot; TCPAO_MAX_CONNS],
}

impl TcpAoConnTable {
    const fn new() -> Self {
        Self {
            slots: [TcpAoConnSlot::empty(); TCPAO_MAX_CONNS],
        }
    }

    #[inline]
    fn active_conns_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }

    #[inline]
    fn find_slot(&self, conn_id: u32) -> Option<&TcpAoConnSlot> {
        (conn_id != 0)
            .then(|| self.slots.iter().find(|s| s.active && s.conn_id == conn_id))
            .flatten()
    }

    #[inline]
    fn find_slot_mut(&mut self, conn_id: u32) -> Option<&mut TcpAoConnSlot> {
        (conn_id != 0)
            .then(|| self.slots.iter_mut().find(|s| s.active && s.conn_id == conn_id))
            .flatten()
    }
}

#[inline]
const fn sat_u64_to_u32(val: u64) -> u32 {
    if val > (u32::MAX as u64) {
        u32::MAX
    } else {
        val as u32
    }
}

/// Kernel-wide Stage M197 (`v38.2.0`, RXNU Bicentennial Phase XL) Darwin 24.2 / IETF RFC 5925
/// `TCP-AO` (`Kind = 29`, Zero-Downtime `MKT` Rotation & `SNE`) + RFC 7323 `PAWS-TSopt` &
/// RFC 5961 Exact-Sequence Blind `RST` Spoof Guard subsystem.
pub struct NetTcpAoPawsSubsystem {
    state: IrqRwLock<TcpAoConnTable>,
    global_strict: AtomicBool,
    segments_authenticated: AtomicU64,
    mkt_rotations: AtomicU64,
    ao_mac_drops: AtomicU64,
    paws_rst_drops: AtomicU64,
}

impl Default for NetTcpAoPawsSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl NetTcpAoPawsSubsystem {
    /// Const-constructible Darwin 24.2 / RFC 5925 `TCP-AO` + RFC 7323 `PAWS` subsystem.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(TcpAoConnTable::new()),
            global_strict: AtomicBool::new(false),
            segments_authenticated: AtomicU64::new(0),
            mkt_rotations: AtomicU64::new(0),
            ao_mac_drops: AtomicU64::new(0),
            paws_rst_drops: AtomicU64::new(0),
        }
    }

    /// Installs or updates a connection's primary `MKT` (`TCPAO_OP_INSTALL_MKT = 1`).
    #[allow(clippy::too_many_arguments)]
    pub fn install_mkt(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        conn_id: u32,
        send_key_id: u8,
        rnext_key_id: u8,
        sample_seg_flags: u16,
        sne_epoch: u32,
        mkt_secret_lo: u64,
        mkt_secret_hi: u64,
    ) -> BsdResult<(TcpAoConnSnapshot, u64, u32)> {
        if conn_id == 0 || (mkt_secret_lo | mkt_secret_hi) == 0 {
            return Err(Errno::Einval);
        }
        let new_primary = TcpAoMktEntry {
            valid: true,
            send_key_id,
            rnext_key_id,
            sne_epoch,
            secret_lo: mkt_secret_lo,
            secret_hi: mkt_secret_hi,
        };

        let mut tbl = self.state.write();
        let idx = if let Some(i) = tbl.slots.iter().position(|s| s.active && s.conn_id == conn_id) {
            let owner = tbl.slots[i].owner_pid;
            if owner != 0 && owner != caller_pid && caller_euid != 0 {
                return Err(Errno::Eperm);
            }
            if owner == 0 && caller_pid != 0 {
                tbl.slots[i].owner_pid = caller_pid;
            }
            tbl.slots[i].primary_mkt = new_primary;
            tbl.slots[i].backup_mkt = TcpAoMktEntry::empty();
            i
        } else {
            let free = tbl.slots.iter().position(|s| !s.active).ok_or(Errno::Enomem)?;
            tbl.slots[free] = TcpAoConnSlot {
                active: true,
                conn_id,
                owner_pid: caller_pid,
                primary_mkt: new_primary,
                backup_mkt: TcpAoMktEntry::empty(),
                has_ts_recent: false,
                ts_recent: 0,
                segments_authenticated: 0,
                mkt_rotations: 0,
            };
            free
        };

        let snap = tbl.slots[idx].to_snapshot();
        let active_conns = tbl.active_conns_count() as u32;
        drop(tbl);

        let sample_mac = compute_tcpao_mac64(
            mkt_secret_lo,
            mkt_secret_hi,
            conn_id,
            sne_epoch,
            send_key_id,
            TCPAO_SAMPLE_TCP_SEQ,
            TCPAO_SAMPLE_TS_VAL,
            sample_seg_flags as u8,
        );
        Ok((snap, sample_mac, active_conns))
    }

    /// Performs zero-downtime RFC 5925 `RNextKeyID` key rotation (`TCPAO_OP_ROTATE_RNEXT = 2`).
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_rnext(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        conn_id: u32,
        send_key_id: u8,
        rnext_key_id: u8,
        sample_seg_flags: u16,
        sne_epoch: u32,
        mkt_secret_lo: u64,
        mkt_secret_hi: u64,
    ) -> BsdResult<(TcpAoConnSnapshot, u64, u32, u32)> {
        if conn_id == 0 {
            return Err(Errno::Enoent);
        }
        let mut tbl = self.state.write();
        let idx = tbl
            .slots
            .iter()
            .position(|s| s.active && s.conn_id == conn_id)
            .ok_or(Errno::Enoent)?;
        if tbl.slots[idx].owner_pid != caller_pid && caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if (mkt_secret_lo | mkt_secret_hi) == 0 {
            return Err(Errno::Einval);
        }

        let slot = &mut tbl.slots[idx];
        slot.backup_mkt = slot.primary_mkt;
        slot.primary_mkt = TcpAoMktEntry {
            valid: true,
            send_key_id,
            rnext_key_id,
            sne_epoch,
            secret_lo: mkt_secret_lo,
            secret_hi: mkt_secret_hi,
        };
        slot.mkt_rotations = slot.mkt_rotations.saturating_add(1);
        let snap = slot.to_snapshot();
        let active_conns = tbl.active_conns_count() as u32;
        drop(tbl);

        let total_rotations = self.mkt_rotations.fetch_add(1, Ordering::Relaxed) + 1;
        let sample_mac = compute_tcpao_mac64(
            mkt_secret_lo,
            mkt_secret_hi,
            conn_id,
            sne_epoch,
            send_key_id,
            TCPAO_SAMPLE_TCP_SEQ,
            TCPAO_SAMPLE_TS_VAL,
            sample_seg_flags as u8,
        );
        Ok((snap, sample_mac, active_conns, sat_u64_to_u32(total_rotations)))
    }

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

#![forbid(unsafe_code)]

//! Stage M142 (`v27.2.0`, Phase XXIX) — Darwin `if_bond` (`bond0..bond3` IEEE `802.3ad` LACP
//! Link Aggregator), `PF_KEY` (`AF_KEY = 29` `PF_KEY_V2` `SADB` Security Association Database),
//! `IPsec ESP` (`IPPROTO_ESP = 50` RFC 4303 64-bit Sliding Anti-Replay Window & AEAD Frame
//! Validator), `/dev/ipsec` Character Device `ioctl` Handler, &
//! `sysctl kern.bond_ipsec_esp_summary` (`[1, 223]`).

#[path = "bond_ipsec_esp_p64.rs"]
mod bond_ipsec_esp_p64;

pub use crate::bond_ipsec_esp_consts::*;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/ipsec` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_BOND_IPSEC_ESP: BondIpsecEspSubsystem = BondIpsecEspSubsystem::new();

struct BondUnitState {
    active: bool,
    mode: u32,
    distributing_ports: Vec<u32>,
}

impl BondUnitState {
    const fn new() -> Self {
        Self {
            active: false,
            mode: 0,
            distributing_ports: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.active = false;
        self.mode = 0;
        self.distributing_ports.clear();
    }
}

#[derive(Clone, Copy)]
struct EspSaRecord {
    dst_ipv4: [u8; 4],
    ealg: u8,
    key_tag: u64,
    max_seq: u64,
    bitmap: u64,
}

struct BondIpsecEspState {
    bonds: [BondUnitState; MAX_BOND_UNITS],
    esp_sas: BTreeMap<u32, EspSaRecord>,
}

impl BondIpsecEspState {
    const fn new() -> Self {
        Self {
            bonds: [
                BondUnitState::new(),
                BondUnitState::new(),
                BondUnitState::new(),
                BondUnitState::new(),
            ],
            esp_sas: BTreeMap::new(),
        }
    }
}

/// Kernel-wide Stage M142 (`v27.2.0`) Darwin `if_bond` (`bond0..bond3` IEEE `802.3ad` LACP Link
/// Aggregator), `PF_KEY` (`AF_KEY = 29` `PF_KEY_V2` `SADB`), & `IPsec ESP` (`IPPROTO_ESP = 50`
/// RFC 4303 64-bit Sliding Anti-Replay Window & AEAD Validator) Subsystem.
pub struct BondIpsecEspSubsystem {
    state: IrqRwLock<BondIpsecEspState>,
    lacp_tx_selections: AtomicU64,
    sadb_sas_added: AtomicU64,
    esp_packets_verified: AtomicU64,
    esp_replay_drops: AtomicU64,
    esp_verified_bytes: AtomicU64,
}

impl Default for BondIpsecEspSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl BondIpsecEspSubsystem {
    /// Const-constructible Darwin `if_bond` / `PF_KEY_V2` `SADB` / `IPsec ESP` subsystem.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(BondIpsecEspState::new()),
            lacp_tx_selections: AtomicU64::new(0),
            sadb_sas_added: AtomicU64::new(0),
            esp_packets_verified: AtomicU64::new(0),
            esp_replay_drops: AtomicU64::new(0),
            esp_verified_bytes: AtomicU64::new(0),
        }
    }

    /// Creates `bond{bond_unit}` (`0..=3`) in `BOND_MODE_LACP` (`1`) or `BOND_MODE_STATIC` (`2`)
    /// (`Eperm` if `caller_euid != 0`, `Einval` if `bond_unit >= 4 || !matches!(mode, 1 | 2)`,
    /// `Eexist` if already active).
    pub fn create_bond_lacp_raw(
        &self,
        caller_euid: u32,
        bond_unit: usize,
        mode: u32,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if bond_unit >= MAX_BOND_UNITS || !matches!(mode, BOND_MODE_LACP | BOND_MODE_STATIC) {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        if st.bonds[bond_unit].active {
            return Err(Errno::Eexist);
        }
        st.bonds[bond_unit].reset();
        st.bonds[bond_unit].active = true;
        st.bonds[bond_unit].mode = mode;
        Ok(())
    }

    /// Joins `port_id` (`>= 1`) into `bond{bond_unit}`'s IEEE `802.3ad` LACP distributing group
    /// (`Enoent` if `bond_unit` is inactive, `Einval` if `bond_unit >= 4` or `port_id == 0`),
    /// returning the active distributing port count.
    pub fn bond_add_distributing_port_raw(
        &self,
        bond_unit: usize,
        port_id: u32,
    ) -> BsdResult<usize> {
        if bond_unit >= MAX_BOND_UNITS {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        let bond = &mut st.bonds[bond_unit];
        if !bond.active {
            return Err(Errno::Enoent);
        }
        if port_id == 0 {
            return Err(Errno::Einval);
        }
        let _ = bond.mode;
        if !bond.distributing_ports.contains(&port_id) {
            bond.distributing_ports.push(port_id);
        }
        Ok(bond.distributing_ports.len())
    }

    /// Deterministically selects an egress port `ports[(flow_hash as usize) % ports.len()]` across
    /// `bond{bond_unit}` (`Einval` if `bond_unit >= 4`, `Enoent` if inactive or empty),
    /// incrementing `lacp_tx_selections`.
    pub fn bond_select_egress_port_raw(
        &self,
        bond_unit: usize,
        flow_hash: u32,
    ) -> BsdResult<u32> {
        if bond_unit >= MAX_BOND_UNITS {
            return Err(Errno::Einval);
        }
        let selected_port = {
            let st = self.state.read();
            let bond = &st.bonds[bond_unit];
            if !bond.active || bond.distributing_ports.is_empty() {
                return Err(Errno::Enoent);
            }
            let idx = (flow_hash as usize) % bond.distributing_ports.len();
            bond.distributing_ports[idx]
        };
        self.lacp_tx_selections.fetch_add(1, Ordering::Relaxed);
        Ok(selected_port)
    }

    /// Tears down `bond{bond_unit}` (`Eperm` if `caller_euid != 0`, `Einval` if `bond_unit >= 4`,
    /// `Enoent` if inactive).
    pub fn destroy_bond_raw(&self, caller_euid: u32, bond_unit: usize) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if bond_unit >= MAX_BOND_UNITS {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        if !st.bonds[bond_unit].active {
            return Err(Errno::Enoent);
        }
        st.bonds[bond_unit].reset();
        Ok(())
    }

    /// Installs an `IPPROTO_ESP` (`50`) Security Association into the `PF_KEY_V2` SADB
    /// (`Eperm` if `caller_euid != 0`, `Einval` unless `spi >= 256 && dst_ipv4 != [0; 4] && key_tag != 0`,
    /// `Eexist` if `spi` already exists), initializing the 64-bit sliding anti-replay window
    /// (`max_seq = 0`, `bitmap = 0`) and incrementing `sadb_sas_added`.
    pub fn sadb_add_esp_sa_raw(
        &self,
        caller_euid: u32,
        spi: u32,
        dst_ipv4: [u8; 4],
        ealg: u8,
        key_tag: u64,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if spi < ESP_MIN_VALID_SPI || dst_ipv4 == [0u8; 4] || key_tag == 0 {
            return Err(Errno::Einval);
        }
        {
            let mut st = self.state.write();
            if st.esp_sas.contains_key(&spi) {
                return Err(Errno::Eexist);
            }
            st.esp_sas.insert(
                spi,
                EspSaRecord {
                    dst_ipv4,
                    ealg,
                    key_tag,
                    max_seq: 0,
                    bitmap: 0,
                },
            );
        }
        self.sadb_sas_added.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Deletes an `IPPROTO_ESP` (`50`) Security Association by `spi` from the `PF_KEY_V2` SADB
    /// (`Eperm` if `caller_euid != 0`, `Enoent` if `spi` is not present).
    pub fn sadb_delete_sa_raw(&self, caller_euid: u32, spi: u32) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        let mut st = self.state.write();
        let removed = st.esp_sas.remove(&spi).ok_or(Errno::Enoent)?;
        let _ = (removed.dst_ipv4, removed.ealg, removed.key_tag);
        Ok(())
    }

    /// Validates `seq_no` against `spi`'s RFC 4303 64-bit sliding anti-replay window and advances
    /// window state on authentic AEAD frames:
    /// - Returns `Enoent` if `spi` is unknown, `Einval` if `seq_no == 0`.
    /// - If `seq_no > max_seq`: shifts `bitmap` left by `(seq_no - max_seq).min(64)`, sets bit `0`,
    ///   and updates `max_seq = seq_no`.
    /// - Else if `max_seq - seq_no >= 64` or bit `(max_seq - seq_no)` is already set in `bitmap`:
    ///   increments `esp_replay_drops` and rejects with `Err(Errno::Eacces)`.
    /// - Otherwise sets bit `(max_seq - seq_no)` in `bitmap`.
    /// - Increments `esp_packets_verified` and adds `payload_bytes` to `esp_verified_bytes`.
    pub fn esp_check_and_advance_replay_raw(
        &self,
        spi: u32,
        seq_no: u64,
        payload_bytes: usize,
    ) -> BsdResult<()> {
        {
            let mut st = self.state.write();
            let sa = st.esp_sas.get_mut(&spi).ok_or(Errno::Enoent)?;
            if seq_no == 0 {
                return Err(Errno::Einval);
            }
            if seq_no > sa.max_seq {
                let shift = (seq_no - sa.max_seq).min(ESP_ANTI_REPLAY_WINDOW_BITS);
                sa.bitmap = if shift >= ESP_ANTI_REPLAY_WINDOW_BITS {
                    1u64
                } else {
                    (sa.bitmap << shift) | 1u64
                };
                sa.max_seq = seq_no;
            } else {
                let diff = sa.max_seq - seq_no;
                if diff >= ESP_ANTI_REPLAY_WINDOW_BITS || (sa.bitmap & (1u64 << diff)) != 0 {
                    drop(st);
                    self.esp_replay_drops.fetch_add(1, Ordering::Relaxed);
                    return Err(Errno::Eacces);
                }
                sa.bitmap |= 1u64 << diff;
            }
        }

        self.esp_packets_verified.fetch_add(1, Ordering::Relaxed);
        self.esp_verified_bytes
            .fetch_add(payload_bytes as u64, Ordering::Relaxed);
        Ok(())
    }
}

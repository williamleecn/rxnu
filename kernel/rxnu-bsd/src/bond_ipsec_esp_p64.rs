#![forbid(unsafe_code)]

//! `/dev/ipsec` character-device `ioctl` dispatch and `sysctl kern.bond_ipsec_esp_summary`
//! (`[1, 223]`) telemetry for `BondIpsecEspSubsystem`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{
    BondIpsecEspSubsystem, BondLacpCfgWire, IpsecEspSeqWire, IpsecSadbWire,
    BOND_LACP_CFG_WIRE_LEN, BOND_MODE_LACP, BOND_OP_ADD_PORT, BOND_OP_CREATE_LACP,
    BOND_OP_DESTROY, BOND_OP_HASH_SELECT, IPSEC_ESP_SEQ_WIRE_LEN, IPSEC_IOC_BOND_CFG,
    IPSEC_IOC_ESP_VERIFY_SEQ, IPSEC_IOC_SADB_SA, IPSEC_SADB_WIRE_LEN, SADB_WIRE_OP_ADD,
    SADB_WIRE_OP_DELETE,
};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

impl BondIpsecEspSubsystem {
    /// Services `/dev/ipsec` character device `IPSEC_IOC_*` `ioctl` commands.
    pub fn ioctl_dev_ipsec(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        match cmd {
            IPSEC_IOC_BOND_CFG => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, BOND_LACP_CFG_WIRE_LEN)?;
                let mut wire = BondLacpCfgWire::decode(&raw).ok_or(Errno::Einval)?;
                match wire.op {
                    BOND_OP_CREATE_LACP => {
                        let mode = if wire.port_or_flow_hash == 0 {
                            BOND_MODE_LACP
                        } else {
                            wire.port_or_flow_hash
                        };
                        self.create_bond_lacp_raw(caller_euid, wire.bond_unit as usize, mode)?;
                        wire.out_selected_port = 0;
                    }
                    BOND_OP_ADD_PORT => {
                        let count = self.bond_add_distributing_port_raw(
                            wire.bond_unit as usize,
                            wire.port_or_flow_hash,
                        )?;
                        wire.out_selected_port = count as u32;
                    }
                    BOND_OP_HASH_SELECT => {
                        let selected = self.bond_select_egress_port_raw(
                            wire.bond_unit as usize,
                            wire.port_or_flow_hash,
                        )?;
                        wire.out_selected_port = selected;
                    }
                    BOND_OP_DESTROY => {
                        self.destroy_bond_raw(caller_euid, wire.bond_unit as usize)?;
                        wire.out_selected_port = 0;
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &wire.encode())?;
                Ok(0)
            }
            IPSEC_IOC_SADB_SA => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, IPSEC_SADB_WIRE_LEN)?;
                let wire = IpsecSadbWire::decode(&raw).ok_or(Errno::Einval)?;
                match wire.op {
                    SADB_WIRE_OP_ADD => {
                        let _ = (wire.aalg, wire.replay_win);
                        self.sadb_add_esp_sa_raw(
                            caller_euid,
                            wire.spi_be,
                            wire.dst_ipv4,
                            wire.ealg,
                            wire.key_tag,
                        )?;
                    }
                    SADB_WIRE_OP_DELETE => {
                        self.sadb_delete_sa_raw(caller_euid, wire.spi_be)?;
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &wire.encode())?;
                Ok(0)
            }
            IPSEC_IOC_ESP_VERIFY_SEQ => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, IPSEC_ESP_SEQ_WIRE_LEN)?;
                let wire = IpsecEspSeqWire::decode(&raw).ok_or(Errno::Einval)?;
                self.esp_check_and_advance_replay_raw(
                    wire.spi_be,
                    wire.seq_no,
                    wire.payload_bytes as usize,
                )?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process exit hook (`if_bond` and kernel IPsec SADB associations are system-global).
    #[inline]
    pub fn on_process_exit(&self, _pid: u32) {}

    /// Number of currently active `bond0..bond3` link aggregator interfaces.
    #[inline]
    pub fn active_bonds_count(&self) -> usize {
        self.state
            .read()
            .bonds
            .iter()
            .filter(|b| b.active)
            .count()
    }

    /// Number of currently installed `IPPROTO_ESP` (`50`) Security Associations in the SADB.
    #[inline]
    pub fn active_esp_sas_count(&self) -> usize {
        self.state.read().esp_sas.len()
    }

    /// Cumulative LACP egress port hash-distribution selections performed.
    #[inline]
    pub fn lacp_tx_selections_count(&self) -> u64 {
        self.lacp_tx_selections.load(Ordering::Relaxed)
    }

    /// Cumulative `IPPROTO_ESP` (`50`) Security Associations added to the SADB.
    #[inline]
    pub fn sadb_sas_added_count(&self) -> u64 {
        self.sadb_sas_added.load(Ordering::Relaxed)
    }

    /// Cumulative authentic `IPPROTO_ESP` (`50`) packets passing anti-replay verification.
    #[inline]
    pub fn esp_packets_verified_count(&self) -> u64 {
        self.esp_packets_verified.load(Ordering::Relaxed)
    }

    /// Cumulative duplicate or stale `IPPROTO_ESP` (`50`) packets dropped with `EACCES`.
    #[inline]
    pub fn esp_replay_drops_count(&self) -> u64 {
        self.esp_replay_drops.load(Ordering::Relaxed)
    }

    /// Cumulative authenticated `IPPROTO_ESP` (`50`) payload bytes verified.
    #[inline]
    pub fn esp_verified_bytes_count(&self) -> u64 {
        self.esp_verified_bytes.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.bond_ipsec_esp_summary` (`[1, 223]`) telemetry string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_bonds={} active_sas={} lacp_selects={} sas_added={} esp_verified={} esp_replay_drops={} esp_bytes={}",
            self.active_bonds_count(),
            self.active_esp_sas_count(),
            self.lacp_tx_selections_count(),
            self.sadb_sas_added_count(),
            self.esp_packets_verified_count(),
            self.esp_replay_drops_count(),
            self.esp_verified_bytes_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase29Hub` telemetry conventions.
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

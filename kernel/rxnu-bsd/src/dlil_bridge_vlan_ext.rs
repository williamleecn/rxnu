#![forbid(unsafe_code)]

//! `/dev/dlil` character device `DLIL_IOC_*` `ioctl` dispatcher, telemetry counters,
//! and `sysctl kern.dlil_bridge_vlan_summary` (`[1, 213]`) formatter.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    BridgeUnitState, DlilBridgeCfgWire, DlilBridgeFwdWire, DlilBridgeVlanSubsystem,
    DlilVlanCfgWire, DEFAULT_BRIDGE_FWD_TEST_FRAME_LEN, DLIL_BRIDGE_CFG_WIRE_LEN,
    DLIL_BRIDGE_FWD_WIRE_LEN, DLIL_BRIDGE_OP_ADD_MEMBER_PORT, DLIL_BRIDGE_OP_CREATE,
    DLIL_BRIDGE_OP_DESTROY, DLIL_IOC_BRIDGE_CFG, DLIL_IOC_BRIDGE_FWD_TEST, DLIL_IOC_VLAN_CFG,
    DLIL_VLAN_CFG_WIRE_LEN, DLIL_VLAN_OP_ATTACH, DLIL_VLAN_OP_DETACH,
};

impl DlilBridgeVlanSubsystem {
    /// Services `/dev/dlil` character device `DLIL_IOC_*` `ioctl` commands.
    pub fn ioctl_dev_dlil(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let ptr = Self::require_uptr(arg_va)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        match cmd {
            DLIL_IOC_BRIDGE_CFG => {
                let raw = Self::read_user(proc, ptr, DLIL_BRIDGE_CFG_WIRE_LEN)?;
                let mut cfg = DlilBridgeCfgWire::decode(&raw).ok_or(Errno::Einval)?;
                match cfg.op {
                    DLIL_BRIDGE_OP_CREATE => {
                        self.create_bridge_raw(caller_euid, cfg.bridge_unit as usize)?;
                        cfg.out_members = 0;
                    }
                    DLIL_BRIDGE_OP_ADD_MEMBER_PORT => {
                        if caller_euid != 0 {
                            return Err(Errno::Eperm);
                        }
                        let count =
                            self.bridge_add_member_raw(cfg.bridge_unit as usize, cfg.port_id)?;
                        cfg.out_members = count as u32;
                    }
                    DLIL_BRIDGE_OP_DESTROY => {
                        self.destroy_bridge_raw(caller_euid, cfg.bridge_unit as usize)?;
                        cfg.out_members = 0;
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &cfg.encode())?;
                Ok(0)
            }
            DLIL_IOC_VLAN_CFG => {
                let raw = Self::read_user(proc, ptr, DLIL_VLAN_CFG_WIRE_LEN)?;
                let cfg = DlilVlanCfgWire::decode(&raw).ok_or(Errno::Einval)?;
                match cfg.op {
                    DLIL_VLAN_OP_ATTACH => {
                        self.attach_vlan_interface_raw(
                            caller_euid,
                            cfg.vlan_unit as usize,
                            cfg.vlan_tag,
                            cfg.pcp,
                            cfg.parent_port_id,
                        )?;
                    }
                    DLIL_VLAN_OP_DETACH => {
                        self.detach_vlan_interface_raw(caller_euid, cfg.vlan_unit as usize)?;
                    }
                    _ => return Err(Errno::Einval),
                }
                Self::write_user(proc, ptr, &cfg.encode())?;
                Ok(0)
            }
            DLIL_IOC_BRIDGE_FWD_TEST => {
                let raw = Self::read_user(proc, ptr, DLIL_BRIDGE_FWD_WIRE_LEN)?;
                let mut fwd = DlilBridgeFwdWire::decode(&raw).ok_or(Errno::Einval)?;
                let mask = self.bridge_forward_frame_raw(
                    fwd.bridge_unit as usize,
                    fwd.ingress_port,
                    fwd.src_mac,
                    fwd.dst_mac,
                    DEFAULT_BRIDGE_FWD_TEST_FRAME_LEN,
                )?;
                fwd.out_egress_mask = mask;
                Self::write_user(proc, ptr, &fwd.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process-exit lifecycle hook (`bridge*`, `vlan*`, and `feth*` interfaces have system lifetime).
    #[inline]
    pub fn on_process_exit(&self, _pid: u32) {}

    /// Number of currently active `bridge0..bridge3` L2 virtual switches.
    #[inline]
    pub fn active_bridges_count(&self) -> usize {
        self.state.read().bridges.iter().filter(|b| b.active).count()
    }

    /// Number of currently active `vlan0..vlan3` IEEE `802.1Q` virtual sub-interfaces.
    #[inline]
    pub fn active_vlans_count(&self) -> usize {
        self.state.read().vlans.iter().filter(|v| v.active).count()
    }

    /// Total currently learned unicast MAC entries across active `bridge0..bridge3` FDB tables.
    #[inline]
    pub fn learned_macs_count(&self) -> usize {
        self.state
            .read()
            .bridges
            .iter()
            .filter(|b| b.active)
            .map(BridgeUnitState::fdb_count)
            .sum()
    }

    /// Cumulative new or port-migrated unicast MAC learning updates across all bridges.
    #[inline]
    pub fn mac_learns_count(&self) -> u64 {
        self.mac_learns.load(Ordering::Relaxed)
    }

    /// Cumulative learned unicast L2 frames switched directly to a single egress port.
    #[inline]
    pub fn unicast_forwards_count(&self) -> u64 {
        self.unicast_forwards.load(Ordering::Relaxed)
    }

    /// Cumulative broadcast, multicast, or unknown-unicast flooded L2 frames.
    #[inline]
    pub fn flood_frames_count(&self) -> u64 {
        self.flood_frames.load(Ordering::Relaxed)
    }

    /// Cumulative L2 payload bytes processed across `bridge_forward_frame_raw`.
    #[inline]
    pub fn bridged_bytes_count(&self) -> u64 {
        self.bridged_bytes.load(Ordering::Relaxed)
    }

    /// Cumulative IEEE `802.1Q` (`0x8100`) VLAN tag push operations.
    #[inline]
    pub fn vlan_encaps_count(&self) -> u64 {
        self.vlan_encaps.load(Ordering::Relaxed)
    }

    /// Cumulative IEEE `802.1Q` (`0x8100`) VLAN tag pop operations.
    #[inline]
    pub fn vlan_decaps_count(&self) -> u64 {
        self.vlan_decaps.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.dlil_bridge_vlan_summary` (`[1, 213]`) telemetry string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_bridges={} active_vlans={} learned_macs={} unicast_fwds={} floods={} vlan_encaps={} vlan_decaps={}",
            self.active_bridges_count(),
            self.active_vlans_count(),
            self.learned_macs_count(),
            self.unicast_forwards_count(),
            self.flood_frames_count(),
            self.vlan_encaps_count(),
            self.vlan_decaps_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase27Hub` telemetry conventions.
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

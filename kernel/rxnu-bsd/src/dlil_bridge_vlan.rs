#![forbid(unsafe_code)]

//! Stage M132 (`v25.2.0`, Phase XXVII) — Darwin `DLIL` Data Link Interface Layer,
//! `if_bridge` (`bridge0..bridge3` `<= 128`-Entry MAC-Learning L2 Virtual Switch),
//! IEEE `802.1Q` `if_vlan` (`vlan0..vlan3` `0x8100` Tag Push/Pop), `feth0..feth3`
//! (`PF_NDRV` / `AF_NDRV = 27`) Paired Virtual Ethernet Plane, `/dev/dlil` Character
//! Device `ioctl` Handler, & `sysctl kern.dlil_bridge_vlan_summary` (`[1, 213]`).

#[path = "dlil_bridge_vlan_ext.rs"]
mod dlil_bridge_vlan_ext;
#[path = "dlil_bridge_vlan_p64.rs"]
mod dlil_bridge_vlan_p64;

pub use crate::dlil_bridge_vlan_consts::*;

use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/dlil` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_DLIL_BRIDGE_VLAN: DlilBridgeVlanSubsystem = DlilBridgeVlanSubsystem::new();

#[derive(Clone, Copy)]
struct BridgeFdbEntry {
    valid: bool,
    mac: [u8; 6],
    port_id: u32,
    seq: u64,
}

impl BridgeFdbEntry {
    const EMPTY: Self = Self {
        valid: false,
        mac: [0u8; 6],
        port_id: 0,
        seq: 0,
    };
}

struct BridgeUnitState {
    active: bool,
    member_mask: u32,
    fdb: [BridgeFdbEntry; MAX_BRIDGE_FDB_ENTRIES],
    fdb_seq: u64,
}

impl BridgeUnitState {
    const fn new() -> Self {
        Self {
            active: false,
            member_mask: 0,
            fdb: [BridgeFdbEntry::EMPTY; MAX_BRIDGE_FDB_ENTRIES],
            fdb_seq: 0,
        }
    }

    fn reset(&mut self) {
        self.active = false;
        self.member_mask = 0;
        self.fdb = [BridgeFdbEntry::EMPTY; MAX_BRIDGE_FDB_ENTRIES];
        self.fdb_seq = 0;
    }

    #[inline]
    fn fdb_count(&self) -> usize {
        self.fdb.iter().filter(|e| e.valid).count()
    }

    /// Learns unicast `src_mac -> ingress_port`; returns `true` when a new MAC entry is
    /// inserted or an existing MAC migrates to a different member `ingress_port`.
    fn learn_unicast_mac(&mut self, src_mac: [u8; 6], ingress_port: u32) -> bool {
        self.fdb_seq = self.fdb_seq.wrapping_add(1);
        let seq = self.fdb_seq;

        for entry in self.fdb.iter_mut() {
            if entry.valid && entry.mac == src_mac {
                entry.seq = seq;
                if entry.port_id != ingress_port {
                    entry.port_id = ingress_port;
                    return true;
                }
                return false;
            }
        }

        if let Some(free_slot) = self.fdb.iter_mut().find(|e| !e.valid) {
            *free_slot = BridgeFdbEntry {
                valid: true,
                mac: src_mac,
                port_id: ingress_port,
                seq,
            };
            return true;
        }

        let mut victim_idx = 0usize;
        let mut oldest_seq = self.fdb[0].seq;
        for (idx, entry) in self.fdb.iter().enumerate().skip(1) {
            if entry.seq < oldest_seq {
                oldest_seq = entry.seq;
                victim_idx = idx;
            }
        }
        self.fdb[victim_idx] = BridgeFdbEntry {
            valid: true,
            mac: src_mac,
            port_id: ingress_port,
            seq,
        };
        true
    }

    #[inline]
    fn lookup_unicast_mac(&self, dst_mac: &[u8; 6]) -> Option<u32> {
        self.fdb
            .iter()
            .find(|e| e.valid && &e.mac == dst_mac)
            .map(|e| e.port_id)
    }
}

#[derive(Clone, Copy)]
struct VlanUnitState {
    active: bool,
    vlan_tag: u16,
    pcp: u8,
    parent_port_id: u32,
}

impl VlanUnitState {
    const fn new() -> Self {
        Self {
            active: false,
            vlan_tag: 0,
            pcp: 0,
            parent_port_id: 0,
        }
    }

    fn reset(&mut self) {
        self.active = false;
        self.vlan_tag = 0;
        self.pcp = 0;
        self.parent_port_id = 0;
    }
}

#[derive(Clone, Copy)]
struct FethUnitState {
    peer_unit: Option<usize>,
}

impl FethUnitState {
    const fn new() -> Self {
        Self { peer_unit: None }
    }
}

struct DlilPlaneState {
    bridges: [BridgeUnitState; MAX_BRIDGE_UNITS],
    vlans: [VlanUnitState; MAX_VLAN_UNITS],
    feth: [FethUnitState; MAX_FETH_UNITS],
}

impl DlilPlaneState {
    const fn new() -> Self {
        Self {
            bridges: [
                BridgeUnitState::new(),
                BridgeUnitState::new(),
                BridgeUnitState::new(),
                BridgeUnitState::new(),
            ],
            vlans: [
                VlanUnitState::new(),
                VlanUnitState::new(),
                VlanUnitState::new(),
                VlanUnitState::new(),
            ],
            feth: [
                FethUnitState::new(),
                FethUnitState::new(),
                FethUnitState::new(),
                FethUnitState::new(),
            ],
        }
    }
}

/// Kernel-wide Stage M132 (`v25.2.0`) Darwin `DLIL` Data Link Interface Layer,
/// `if_bridge` (`bridge0..bridge3`), IEEE `802.1Q` `if_vlan` (`vlan0..vlan3`), &
/// `feth0..feth3` (`PF_NDRV` / `AF_NDRV = 27`) Paired Virtual Ethernet Subsystem.
pub struct DlilBridgeVlanSubsystem {
    state: IrqRwLock<DlilPlaneState>,
    mac_learns: AtomicU64,
    unicast_forwards: AtomicU64,
    flood_frames: AtomicU64,
    bridged_bytes: AtomicU64,
    vlan_encaps: AtomicU64,
    vlan_decaps: AtomicU64,
}

impl Default for DlilBridgeVlanSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl DlilBridgeVlanSubsystem {
    /// Const-constructible Darwin `DLIL` / `if_bridge` / `if_vlan` / `feth` subsystem.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(DlilPlaneState::new()),
            mac_learns: AtomicU64::new(0),
            unicast_forwards: AtomicU64::new(0),
            flood_frames: AtomicU64::new(0),
            bridged_bytes: AtomicU64::new(0),
            vlan_encaps: AtomicU64::new(0),
            vlan_decaps: AtomicU64::new(0),
        }
    }

    /// Creates `bridge{bridge_unit}` (`Eperm` if `caller_euid != 0`, `Einval` if `>= 4`, `Eexist` if active).
    pub fn create_bridge_raw(&self, caller_euid: u32, bridge_unit: usize) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if bridge_unit >= MAX_BRIDGE_UNITS {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        if st.bridges[bridge_unit].active {
            return Err(Errno::Eexist);
        }
        st.bridges[bridge_unit].reset();
        st.bridges[bridge_unit].active = true;
        Ok(())
    }

    /// Destroys `bridge{bridge_unit}` (`Eperm` if `caller_euid != 0`, `Einval` if `>= 4`, `Enoent` if inactive).
    pub fn destroy_bridge_raw(&self, caller_euid: u32, bridge_unit: usize) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if bridge_unit >= MAX_BRIDGE_UNITS {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        if !st.bridges[bridge_unit].active {
            return Err(Errno::Enoent);
        }
        st.bridges[bridge_unit].reset();
        Ok(())
    }

    /// Adds `port_id` (`0..31`) to `bridge{bridge_unit}` (`Enoent` if inactive, `Einval` if `port_id >= 32`),
    /// returning the updated bridge member port count.
    pub fn bridge_add_member_raw(&self, bridge_unit: usize, port_id: u32) -> BsdResult<usize> {
        if bridge_unit >= MAX_BRIDGE_UNITS || port_id >= MAX_BRIDGE_MEMBER_PORTS {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        let br = &mut st.bridges[bridge_unit];
        if !br.active {
            return Err(Errno::Enoent);
        }
        br.member_mask |= 1u32 << port_id;
        Ok(br.member_mask.count_ones() as usize)
    }

    /// Performs MAC learning on `src_mac -> ingress_port` and computes L2 switch `egress_mask`
    /// (`1u32 << port_id`) across `bridge{bridge_unit}`.
    pub fn bridge_forward_frame_raw(
        &self,
        bridge_unit: usize,
        ingress_port: u32,
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        payload_len: usize,
    ) -> BsdResult<u32> {
        if bridge_unit >= MAX_BRIDGE_UNITS || ingress_port >= MAX_BRIDGE_MEMBER_PORTS {
            return Err(Errno::Einval);
        }
        let ingress_bit = 1u32 << ingress_port;
        let (learned_changed, egress_mask, is_flood, is_unicast_fwd) = {
            let mut st = self.state.write();
            let br = &mut st.bridges[bridge_unit];
            if !br.active {
                return Err(Errno::Enoent);
            }
            if (br.member_mask & ingress_bit) == 0 {
                return Err(Errno::Einval);
            }

            let learned = if (src_mac[0] & 1) == 0 {
                br.learn_unicast_mac(src_mac, ingress_port)
            } else {
                false
            };

            let dst_is_group = (dst_mac[0] & 1) != 0;
            let target_port = if dst_is_group {
                None
            } else {
                br.lookup_unicast_mac(&dst_mac)
                    .filter(|&p| (br.member_mask & (1u32 << p)) != 0)
            };

            match target_port {
                None => (learned, br.member_mask & !ingress_bit, true, false),
                Some(tp) if tp == ingress_port => (learned, 0u32, false, false),
                Some(tp) => (learned, 1u32 << tp, false, true),
            }
        };

        if learned_changed {
            self.mac_learns.fetch_add(1, Ordering::Relaxed);
        }
        if is_flood {
            self.flood_frames.fetch_add(1, Ordering::Relaxed);
        } else if is_unicast_fwd {
            self.unicast_forwards.fetch_add(1, Ordering::Relaxed);
        }
        self.bridged_bytes
            .fetch_add(payload_len as u64, Ordering::Relaxed);
        Ok(egress_mask)
    }
}

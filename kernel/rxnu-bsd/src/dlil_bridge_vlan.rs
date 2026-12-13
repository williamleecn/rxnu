#![forbid(unsafe_code)]

//! Stage M132 (`v25.2.0`, Phase XXVII) — Darwin `DLIL` Data Link Interface Layer,
//! `if_bridge` (`bridge0..bridge3` `<= 128`-Entry MAC-Learning L2 Virtual Switch),
//! IEEE `802.1Q` `if_vlan` (`vlan0..vlan3` `0x8100` Tag Push/Pop), `feth0..feth3`
//! (`PF_NDRV` / `AF_NDRV = 27`) Paired Virtual Ethernet Plane, `/dev/dlil` Character
//! Device `ioctl` Handler, & `sysctl kern.dlil_bridge_vlan_summary` (`[1, 213]`).

pub use crate::dlil_bridge_vlan_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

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

    /// Pushes a 4-byte IEEE `802.1Q` (`0x8100`, `((pcp as u16) << 13) | vlan_id`) tag at `[12..16]`.
    pub fn push_vlan_8021q_tag_raw(
        &self,
        untagged_eth: &[u8],
        vlan_id: u16,
        pcp: u8,
    ) -> BsdResult<Vec<u8>> {
        if untagged_eth.len() < ETH_HEADER_LEN
            || !(VLAN_ID_MIN..=VLAN_ID_MAX).contains(&vlan_id)
            || pcp > VLAN_PCP_MAX
        {
            return Err(Errno::Einval);
        }
        let tci: u16 = ((pcp as u16) << 13) | (vlan_id & 0x0FFF);
        let mut tagged = Vec::with_capacity(untagged_eth.len() + VLAN_8021Q_TAG_LEN);
        tagged.extend_from_slice(&untagged_eth[..12]);
        tagged.extend_from_slice(&ETHERTYPE_VLAN_8021Q.to_be_bytes());
        tagged.extend_from_slice(&tci.to_be_bytes());
        tagged.extend_from_slice(&untagged_eth[12..]);
        self.vlan_encaps.fetch_add(1, Ordering::Relaxed);
        Ok(tagged)
    }

    /// Pops a 4-byte IEEE `802.1Q` (`0x8100`) tag from `[12..16]`, returning `(vlan_id, pcp, untagged)`.
    pub fn pop_vlan_8021q_tag_raw(&self, tagged_eth: &[u8]) -> BsdResult<(u16, u8, Vec<u8>)> {
        if tagged_eth.len() < VLAN_TAGGED_ETH_MIN_LEN
            || u16::from_be_bytes([tagged_eth[12], tagged_eth[13]]) != ETHERTYPE_VLAN_8021Q
        {
            return Err(Errno::Einval);
        }
        let tci = u16::from_be_bytes([tagged_eth[14], tagged_eth[15]]);
        let pcp = ((tci >> 13) & 0x07) as u8;
        let vlan_id = tci & 0x0FFF;

        let mut untagged = Vec::with_capacity(tagged_eth.len() - VLAN_8021Q_TAG_LEN);
        untagged.extend_from_slice(&tagged_eth[..12]);
        untagged.extend_from_slice(&tagged_eth[16..]);
        self.vlan_decaps.fetch_add(1, Ordering::Relaxed);
        Ok((vlan_id, pcp, untagged))
    }

    /// Attaches `vlan{vlan_unit}` (`0..=3`) to `parent_port_id` with IEEE 802.1Q `(vlan_tag, pcp)`.
    pub fn attach_vlan_interface_raw(
        &self,
        caller_euid: u32,
        vlan_unit: usize,
        vlan_tag: u16,
        pcp: u8,
        parent_port_id: u32,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if vlan_unit >= MAX_VLAN_UNITS
            || !(VLAN_ID_MIN..=VLAN_ID_MAX).contains(&vlan_tag)
            || pcp > VLAN_PCP_MAX
        {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        if st.vlans[vlan_unit].active {
            return Err(Errno::Eexist);
        }
        st.vlans[vlan_unit] = VlanUnitState {
            active: true,
            vlan_tag,
            pcp,
            parent_port_id,
        };
        Ok(())
    }

    /// Detaches an active `vlan{vlan_unit}` (`0..=3`) virtual sub-interface.
    pub fn detach_vlan_interface_raw(&self, caller_euid: u32, vlan_unit: usize) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if vlan_unit >= MAX_VLAN_UNITS {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        if !st.vlans[vlan_unit].active {
            return Err(Errno::Enoent);
        }
        st.vlans[vlan_unit].reset();
        Ok(())
    }

    /// Queries `(vlan_tag, pcp, parent_port_id)` for an active `vlan{vlan_unit}`.
    pub fn vlan_interface_info(&self, vlan_unit: usize) -> Option<(u16, u8, u32)> {
        if vlan_unit >= MAX_VLAN_UNITS {
            return None;
        }
        let st = self.state.read();
        let v = &st.vlans[vlan_unit];
        if v.active {
            Some((v.vlan_tag, v.pcp, v.parent_port_id))
        } else {
            None
        }
    }

    /// Pairs `feth{unit_a} <-> feth{unit_b}` (`AF_NDRV = 27`), rejecting `unit_a == unit_b` or `>= 4`.
    pub fn pair_feth_peers_raw(&self, unit_a: usize, unit_b: usize) -> BsdResult<()> {
        if unit_a >= MAX_FETH_UNITS || unit_b >= MAX_FETH_UNITS || unit_a == unit_b {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        if let Some(prev_a) = st.feth[unit_a].peer_unit {
            st.feth[prev_a].peer_unit = None;
        }
        if let Some(prev_b) = st.feth[unit_b].peer_unit {
            st.feth[prev_b].peer_unit = None;
        }
        st.feth[unit_a].peer_unit = Some(unit_b);
        st.feth[unit_b].peer_unit = Some(unit_a);
        Ok(())
    }

    /// Returns the paired `feth` peer unit for `feth{unit}`, if paired.
    #[inline]
    pub fn feth_peer_of(&self, unit: usize) -> Option<usize> {
        if unit >= MAX_FETH_UNITS {
            return None;
        }
        self.state.read().feth[unit].peer_unit
    }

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

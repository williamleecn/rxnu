#![forbid(unsafe_code)]

//! IEEE `802.1Q` `if_vlan` (`vlan0..vlan3` `0x8100` Tag Push/Pop) and `feth0..feth3`
//! (`PF_NDRV` / `AF_NDRV = 27`) Paired Virtual Ethernet methods for `DlilBridgeVlanSubsystem`.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{
    DlilBridgeVlanSubsystem, VlanUnitState, ETHERTYPE_VLAN_8021Q, ETH_HEADER_LEN, MAX_FETH_UNITS,
    MAX_VLAN_UNITS, VLAN_8021Q_TAG_LEN, VLAN_ID_MAX, VLAN_ID_MIN, VLAN_PCP_MAX,
    VLAN_TAGGED_ETH_MIN_LEN,
};
use crate::errno::{BsdResult, Errno};

impl DlilBridgeVlanSubsystem {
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
}

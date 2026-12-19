#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — Skywalk nexus/channel syscall dispatch.

use super::*;

impl SkywalkSubsystem {
    pub fn dispatch_nexus_or_channel_syscall(
        &self,
        proc: &BsdProcess,
        num: u32,
        fd_to_handle: Option<u64>,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        match num {
            SYS_NEXUS_OPEN => self.open_nexus_ctl_handle(proc, frame).map(|h| h as i64),
            SYS_CHANNEL_OPEN => self.open_channel_handle(proc, frame).map(|h| h as i64),

            SYS_NEXUS_REGISTER => {
                let ctl_handle = self.require_ctl(fd_to_handle)?;
                let (reg_va, reg_len, out_va, out_len) = (frame.arg1_rsi, frame.arg2_rdx as usize, frame.arg3_r10, frame.arg4_r8 as usize);
                if reg_va == 0 || reg_len < NXPROV_REG_BYTES || out_va == 0 || out_len < SKYWALK_UUID_BYTES {
                    return Err(Errno::Einval);
                }
                let reg = NxprovRegWire::decode(&Self::read_user(proc, reg_va, NXPROV_REG_BYTES)?).ok_or(Errno::Einval)?;
                if reg.nxpreg_version != NXPROV_REG_VERSION_1
                    || !matches!(reg.nxpreg_type, NEXUS_TYPE_USER_PIPE | NEXUS_TYPE_FLOW_SWITCH | NEXUS_TYPE_NET_IF)
                {
                    return Err(Errno::Einval);
                }
                let tx_rings = if reg.nxpreg_tx_rings == 0 { 1 } else { reg.nxpreg_tx_rings.min(SKYWALK_MAX_RINGS) };
                let rx_rings = if reg.nxpreg_rx_rings == 0 { 1 } else { reg.nxpreg_rx_rings.min(SKYWALK_MAX_RINGS) };
                let tx_slots = if reg.nxpreg_tx_slots == 0 { SKYWALK_RING_SLOTS } else { reg.nxpreg_tx_slots.clamp(1, SKYWALK_RING_SLOTS) };
                let rx_slots = if reg.nxpreg_rx_slots == 0 { SKYWALK_RING_SLOTS } else { reg.nxpreg_rx_slots.clamp(1, SKYWALK_RING_SLOTS) };
                let slot_bytes = if reg.nxpreg_slot_size == 0 { SKYWALK_SLOT_BYTES } else { reg.nxpreg_slot_size.clamp(64, SKYWALK_SLOT_BYTES) };
                let name = decode_fixed_name(&reg.nxpreg_name);
                let prov_uuid = {
                    let mut g = self.inner.lock();
                    if !g.controllers.contains_key(&ctl_handle) { return Err(Errno::Ebadf); }
                    g.mint_uuid(0xB1, proc.pid)
                };
                Self::write_user(proc, out_va, &prov_uuid)?;
                let mut g = self.inner.lock();
                if !g.controllers.contains_key(&ctl_handle) { return Err(Errno::Ebadf); }
                g.providers.insert(prov_uuid, NexusProviderRecord {
                    prov_uuid, ctl_handle, owner_pid: proc.pid, name, nexus_type: reg.nxpreg_type,
                    flags: reg.nxpreg_flags, tx_rings, rx_rings, tx_slots, rx_slots, slot_bytes,
                });
                self.telemetry.write(g.snapshot());
                Ok(0)
            }

            SYS_NEXUS_DEREGISTER => {
                let ctl_handle = self.require_ctl(fd_to_handle)?;
                let prov_uuid = Self::read_uuid(proc, frame.arg1_rsi, frame.arg2_rdx as usize)?;
                let mut g = self.inner.lock();
                if !g.controllers.contains_key(&ctl_handle) { return Err(Errno::Ebadf); }
                if !g.providers.contains_key(&prov_uuid) { return Err(Errno::Enoent); }
                if g.nexuses.values().any(|nx| nx.prov_uuid == prov_uuid && g.channels.values().any(|c| c.nx_uuid == nx.nx_uuid)) {
                    return Err(Errno::Ebusy);
                }
                g.nexuses.retain(|_, nx| nx.prov_uuid != prov_uuid);
                g.providers.remove(&prov_uuid);
                self.telemetry.write(g.snapshot());
                Ok(0)
            }

            SYS_NEXUS_CREATE => {
                let ctl_handle = self.require_ctl(fd_to_handle)?;
                let (nx_out_va, nx_out_len) = (frame.arg3_r10, frame.arg4_r8 as usize);
                if nx_out_va == 0 || nx_out_len < SKYWALK_UUID_BYTES { return Err(Errno::Einval); }
                let prov_uuid = Self::read_uuid(proc, frame.arg1_rsi, frame.arg2_rdx as usize)?;
                let (nx_uuid, prov_rec, default_en1) = {
                    let mut g = self.inner.lock();
                    let def_en1 = g.controllers.get(&ctl_handle).ok_or(Errno::Ebadf)?.default_en1_bridge;
                    let prov = g.providers.get(&prov_uuid).cloned().ok_or(Errno::Enoent)?;
                    (g.mint_uuid(0xA2, proc.pid), prov, def_en1)
                };
                Self::write_user(proc, nx_out_va, &nx_uuid)?;
                let mut g = self.inner.lock();
                g.controllers.get_mut(&ctl_handle).ok_or(Errno::Ebadf)?.last_nx_uuid = Some(nx_uuid);
                g.nexuses.insert(nx_uuid, NexusInstanceRecord {
                    nx_uuid, prov_uuid, ctl_handle, owner_pid: proc.pid, nexus_type: prov_rec.nexus_type,
                    tx_rings: prov_rec.tx_rings, rx_rings: prov_rec.rx_rings,
                    tx_slots: prov_rec.tx_slots, rx_slots: prov_rec.rx_slots, slot_bytes: prov_rec.slot_bytes,
                    en1_bridge_enabled: prov_rec.nexus_type == NEXUS_TYPE_NET_IF && default_en1, options: BTreeMap::new(),
                });
                self.telemetry.write(g.snapshot());
                Ok(0)
            }

            SYS_NEXUS_DESTROY => {
                let ctl_handle = self.require_ctl(fd_to_handle)?;
                let nx_uuid = Self::read_uuid(proc, frame.arg1_rsi, frame.arg2_rdx as usize)?;
                let mut g = self.inner.lock();
                if !g.controllers.contains_key(&ctl_handle) { return Err(Errno::Ebadf); }
                if !g.nexuses.contains_key(&nx_uuid) { return Err(Errno::Enoent); }
                if g.channels.values().any(|c| c.nx_uuid == nx_uuid) { return Err(Errno::Ebusy); }
                g.nexuses.remove(&nx_uuid);
                self.telemetry.write(g.snapshot());
                Ok(0)
            }

            SYS_NEXUS_GET_OPT | SYS_NEXUS_SET_OPT => {
                let ctl_handle = self.require_ctl(fd_to_handle)?;
                self.handle_nexus_opt(proc, ctl_handle, num == SYS_NEXUS_SET_OPT, frame)
            }

            SYS_CHANNEL_GET_INFO => {
                let chan_handle = fd_to_handle.ok_or(Errno::Ebadf)?;
                let (cinfo_va, cinfolen) = (frame.arg1_rsi, frame.arg2_rdx as usize);
                if cinfo_va == 0 || cinfolen < CH_INFO_BYTES { return Err(Errno::Einval); }
                let wire = {
                    let g = self.inner.lock();
                    let ch = g.channels.get(&chan_handle).ok_or(Errno::Ebadf)?;
                    ChInfoWire {
                        cinfo_nx_uuid: ch.nx_uuid, cinfo_nx_port: ch.nx_port,
                        cinfo_num_tx_rings: ch.num_tx_rings, cinfo_num_rx_rings: ch.num_rx_rings,
                        cinfo_tx_slots: ch.tx_slots, cinfo_rx_slots: ch.rx_slots, cinfo_slot_bytes: ch.slot_bytes,
                        cinfo_arena_vaddr: ch.arena_vaddr, cinfo_arena_bytes: SKYWALK_ARENA_BYTES as u64,
                        cinfo_tx_synced_pkts: ch.tx_synced_pkts, cinfo_rx_synced_pkts: ch.rx_synced_pkts,
                        cinfo_en1_bridged_pkts: ch.en1_bridged_pkts,
                    }.encode()
                };
                Self::write_user(proc, cinfo_va, &wire)?;
                Ok(0)
            }

            SYS_CHANNEL_SYNC => {
                let chan_handle = fd_to_handle.ok_or(Errno::Ebadf)?;
                let mode_i32 = frame.arg1_rsi as i32;
                if mode_i32 < 0 { return Err(Errno::Einval); }
                match mode_i32 as u32 {
                    CHANNEL_SYNC_TX => self.handle_channel_sync_tx(chan_handle),
                    CHANNEL_SYNC_RX => self.handle_channel_sync_rx(chan_handle),
                    CHANNEL_SYNC_UPP => {
                        let (backing, use_hw, rx_slots, slot_bytes) = {
                            let g = self.inner.lock();
                            let ch = g.channels.get(&chan_handle).ok_or(Errno::Ebadf)?;
                            (Arc::clone(&ch.backing), ch.use_hw, ch.rx_slots, ch.slot_bytes)
                        };
                        let _ = refresh_rx_available(&backing, use_hw, rx_slots, slot_bytes);
                        Ok(0)
                    }
                    _ => Err(Errno::Einval),
                }
            }

            SYS_CHANNEL_GET_OPT => {
                let chan_handle = fd_to_handle.ok_or(Errno::Ebadf)?;
                let (opt, val_va, len_ptr_va) = (frame.arg1_rsi as u32, frame.arg2_rdx, frame.arg3_r10);
                if val_va == 0 || len_ptr_va == 0 || Self::read_u32(proc, len_ptr_va)? < 4 { return Err(Errno::Einval); }
                let val = {
                    let g = self.inner.lock();
                    let ch = g.channels.get(&chan_handle).ok_or(Errno::Ebadf)?;
                    match opt {
                        CHOPT_TX_LOWAT_THRESH => ch.tx_lowat_thresh,
                        CHOPT_RX_LOWAT_THRESH => ch.rx_lowat_thresh,
                        CHOPT_IF_ADV_INTERVAL => ch.if_adv_interval,
                        NXOPT_ENABLE_EN1_BRIDGE => g.nexuses.get(&ch.nx_uuid).map(|n| u32::from(n.en1_bridge_enabled)).unwrap_or(0),
                        _ => return Err(Errno::Enoprotoopt),
                    }
                };
                Self::write_user(proc, val_va, &val.to_le_bytes())?;
                Self::write_user(proc, len_ptr_va, &4u32.to_le_bytes())?;
                Ok(0)
            }

            SYS_CHANNEL_SET_OPT => {
                let chan_handle = fd_to_handle.ok_or(Errno::Ebadf)?;
                let (opt, val_va, optlen) = (frame.arg1_rsi as u32, frame.arg2_rdx, frame.arg3_r10 as usize);
                if val_va == 0 || optlen < 4 { return Err(Errno::Einval); }
                let val = Self::read_u32(proc, val_va)?;
                let mut g = self.inner.lock();
                let nx_uuid = {
                    let ch = g.channels.get_mut(&chan_handle).ok_or(Errno::Ebadf)?;
                    match opt {
                        CHOPT_TX_LOWAT_THRESH => ch.tx_lowat_thresh = val,
                        CHOPT_RX_LOWAT_THRESH => ch.rx_lowat_thresh = val,
                        CHOPT_IF_ADV_INTERVAL => ch.if_adv_interval = val,
                        NXOPT_ENABLE_EN1_BRIDGE => {}
                        _ => return Err(Errno::Enoprotoopt),
                    }
                    ch.nx_uuid
                };
                if opt == NXOPT_ENABLE_EN1_BRIDGE {
                    if let Some(nx) = g.nexuses.get_mut(&nx_uuid) { nx.en1_bridge_enabled = val != 0; }
                }
                Ok(0)
            }

            _ => Err(Errno::Enosys),
        }
    }

    /// Performs a lock-free `SeqLock` read of Skywalk telemetry and its current sequence counter.
    #[inline]
    pub fn snapshot_telemetry(&self) -> (SkywalkTelemetrySnapshot, u64) {
        (self.telemetry.read(), self.telemetry.sequence())
    }

    /// Formats `sysctl kern.skywalk_summary` (`[1, 153]`).
    pub fn telemetry_summary(&self) -> String {
        let (snap, seq) = self.snapshot_telemetry();
        format!(
            "providers={} nexuses={} active_channels={} tx_syncs={} rx_syncs={} ring_tx_pkts={} ring_rx_pkts={} ring_bytes={} en1_bridged_pkts={} seqlock_seq={}",
            snap.providers, snap.nexuses, snap.active_channels, snap.tx_syncs, snap.rx_syncs,
            snap.ring_tx_pkts, snap.ring_rx_pkts, snap.ring_bytes, snap.en1_bridged_pkts, seq,
        )
    }
}

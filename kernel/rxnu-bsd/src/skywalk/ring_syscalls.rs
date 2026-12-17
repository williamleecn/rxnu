#![forbid(unsafe_code)]

//! Skywalk Shared-Ring TX/RX Sync Engine, Nexus Options & `#504..#514` Syscall Dispatcher.

use super::*;

impl SkywalkSubsystem {
    fn handle_channel_sync_tx(&self, chan_handle: u64) -> BsdResult<i64> {
        let (sender_backing, sender_use_hw, tx_slots, rx_slots, slot_bytes, nexus_type, en1_enabled, peers) = {
            let g = self.inner.lock();
            let ch = g.channels.get(&chan_handle).ok_or(Errno::Ebadf)?;
            let nx = g.nexuses.get(&ch.nx_uuid).ok_or(Errno::Enoent)?;
            let peer_list: Vec<PeerEndpointTarget> = g.channels.values()
                .filter(|o| {
                    o.chan_handle != chan_handle && o.nx_uuid == ch.nx_uuid
                        && (nx.nexus_type == NEXUS_TYPE_FLOW_SWITCH || (nx.nexus_type == NEXUS_TYPE_USER_PIPE && o.nx_port == (ch.nx_port ^ 1)))
                })
                .map(|o| PeerEndpointTarget {
                    chan_handle: o.chan_handle, backing: Arc::clone(&o.backing),
                    use_hw: o.use_hw, rx_slots: o.rx_slots, slot_bytes: o.slot_bytes,
                }).collect();
            (
                Arc::clone(&ch.backing), ch.use_hw, ch.tx_slots.clamp(1, SKYWALK_RING_SLOTS),
                ch.rx_slots.clamp(1, SKYWALK_RING_SLOTS), ch.slot_bytes.clamp(64, SKYWALK_SLOT_BYTES),
                nx.nexus_type, nx.en1_bridge_enabled, peer_list,
            )
        };

        let mut raw_hdr = [0u8; SKYWALK_RING_HDR_WIRE_BYTES];
        sender_backing.read_bytes_at(SKYWALK_TX_RING_HDR_OFF, &mut raw_hdr, sender_use_hw)?;
        let mut tx_hdr = TxRingHeaderWire::decode(&raw_hdr).unwrap_or(TxRingHeaderWire {
            head: 0, tail: 0, slot_count: tx_slots, slot_bytes, dropped: 0,
        });
        tx_hdr.slot_count = tx_slots;
        tx_hdr.slot_bytes = slot_bytes;

        let mut meta_raw = [0u8; SKYWALK_SLOT_META_BYTES];
        sender_backing.read_bytes_at(SKYWALK_TX_SLOT_META_OFF, &mut meta_raw, sender_use_hw)?;

        let pending = ring_pending_count(tx_hdr.head, tx_hdr.tail, tx_slots);
        let (mut drained_pkts, mut rx_deposited_total, mut self_rx_deposited) = (0u64, 0u64, 0u64);
        let (mut bytes_total, mut bridged_pkts) = (0u64, 0u64);
        let mut peer_rx_counts: BTreeMap<u64, u64> = BTreeMap::new();

        for k in 0..pending {
            let slot_idx = (tx_hdr.head.wrapping_add(k) % tx_slots) as usize;
            let meta_len = u16::from_le_bytes([meta_raw[slot_idx * 2], meta_raw[slot_idx * 2 + 1]]) as usize;
            let mut slot_buf = [0u8; SKYWALK_SLOT_BYTES as usize];
            let slot_off = SKYWALK_TX_SLOTS_OFF + slot_idx * (SKYWALK_SLOT_BYTES as usize);
            sender_backing.read_bytes_at(slot_off, &mut slot_buf[..slot_bytes as usize], sender_use_hw)?;

            let pkt_len = if meta_len > 0 {
                meta_len.min(slot_bytes as usize)
            } else {
                slot_buf[..slot_bytes as usize].iter().rposition(|&b| b != 0).map(|i| i + 1).unwrap_or(64.min(slot_bytes as usize))
            };
            let pkt = &slot_buf[..pkt_len];
            meta_raw[slot_idx * 2] = 0;
            meta_raw[slot_idx * 2 + 1] = 0;
            drained_pkts += 1;
            bytes_total = bytes_total.saturating_add(pkt_len as u64);

            match nexus_type {
                NEXUS_TYPE_USER_PIPE => {
                    if let Some(peer) = peers.first() {
                        if deposit_packet_into_rx_ring(&peer.backing, peer.use_hw, peer.rx_slots, peer.slot_bytes, pkt) {
                            rx_deposited_total += 1;
                            *peer_rx_counts.entry(peer.chan_handle).or_insert(0) += 1;
                        } else {
                            tx_hdr.dropped = tx_hdr.dropped.saturating_add(1);
                        }
                    } else {
                        tx_hdr.dropped = tx_hdr.dropped.saturating_add(1);
                    }
                }
                NEXUS_TYPE_FLOW_SWITCH => {
                    for peer in &peers {
                        if deposit_packet_into_rx_ring(&peer.backing, peer.use_hw, peer.rx_slots, peer.slot_bytes, pkt) {
                            rx_deposited_total += 1;
                            *peer_rx_counts.entry(peer.chan_handle).or_insert(0) += 1;
                        }
                    }
                }
                NEXUS_TYPE_NET_IF if en1_enabled => {
                    bridged_pkts += 1;
                    let hook_opt = *GLOBAL_SKYWALK_EN1_BRIDGE_HOOK.lock();
                    let mut synth_buf = [0u8; SKYWALK_SLOT_BYTES as usize];
                    let hw_vec = hook_opt.and_then(|cb| cb(pkt));
                    let reply_slice: Option<&[u8]> = if hook_opt.is_some() {
                        hw_vec.as_deref()
                    } else {
                        let n = synthesize_en1_reply_into(pkt, &mut synth_buf);
                        Some(&synth_buf[..n])
                    };
                    if let Some(reply) = reply_slice {
                        if !reply.is_empty() && deposit_packet_into_rx_ring(&sender_backing, sender_use_hw, rx_slots, slot_bytes, reply) {
                            rx_deposited_total += 1;
                            self_rx_deposited += 1;
                            bytes_total = bytes_total.saturating_add(reply.len().min(slot_bytes as usize) as u64);
                        }
                    }
                }
                _ => {}
            }
        }

        tx_hdr.head = tx_hdr.tail;
        sender_backing.write_bytes_at(SKYWALK_TX_SLOT_META_OFF, &meta_raw, sender_use_hw)?;
        sender_backing.write_bytes_at(SKYWALK_TX_RING_HDR_OFF, &tx_hdr.encode(), sender_use_hw)?;

        let mut g = self.inner.lock();
        g.tx_syncs = g.tx_syncs.saturating_add(1);
        g.ring_tx_pkts = g.ring_tx_pkts.saturating_add(drained_pkts);
        g.ring_rx_pkts = g.ring_rx_pkts.saturating_add(rx_deposited_total);
        g.ring_bytes = g.ring_bytes.saturating_add(bytes_total);
        g.en1_bridged_pkts = g.en1_bridged_pkts.saturating_add(bridged_pkts);
        if let Some(ch) = g.channels.get_mut(&chan_handle) {
            ch.tx_synced_pkts = ch.tx_synced_pkts.saturating_add(drained_pkts);
            ch.en1_bridged_pkts = ch.en1_bridged_pkts.saturating_add(bridged_pkts);
            if self_rx_deposited > 0 {
                ch.rx_deposited_pkts = ch.rx_deposited_pkts.saturating_add(self_rx_deposited);
                ch.rx_synced_pkts = ch.rx_deposited_pkts;
            }
        }
        for (peer_id, cnt) in peer_rx_counts {
            if let Some(pch) = g.channels.get_mut(&peer_id) {
                pch.rx_deposited_pkts = pch.rx_deposited_pkts.saturating_add(cnt);
                pch.rx_synced_pkts = pch.rx_deposited_pkts;
            }
        }
        self.telemetry.write(g.snapshot());
        Ok(0)
    }

    fn handle_channel_sync_rx(&self, chan_handle: u64) -> BsdResult<i64> {
        let (backing, use_hw, rx_slots, slot_bytes) = {
            let g = self.inner.lock();
            let ch = g.channels.get(&chan_handle).ok_or(Errno::Ebadf)?;
            (Arc::clone(&ch.backing), ch.use_hw, ch.rx_slots, ch.slot_bytes)
        };
        let avail = refresh_rx_available(&backing, use_hw, rx_slots, slot_bytes);
        let mut g = self.inner.lock();
        g.rx_syncs = g.rx_syncs.saturating_add(1);
        if let Some(ch) = g.channels.get_mut(&chan_handle) { ch.rx_synced_pkts = ch.rx_deposited_pkts; }
        self.telemetry.write(g.snapshot());
        Ok(avail as i64)
    }

    fn handle_nexus_opt(&self, proc: &BsdProcess, ctl_handle: u64, is_set: bool, frame: &SyscallFrame) -> BsdResult<i64> {
        let (target_uuid, opt, val_va, len_arg) = if frame.arg2_rdx == (SKYWALK_UUID_BYTES as u64) && frame.arg4_r8 != 0 {
            (Some(Self::read_uuid(proc, frame.arg1_rsi, frame.arg2_rdx as usize)?), frame.arg3_r10 as u32, frame.arg4_r8, frame.arg5_r9)
        } else {
            (None, frame.arg1_rsi as u32, frame.arg2_rdx, frame.arg3_r10)
        };
        if !matches!(opt, NXOPT_ENABLE_EN1_BRIDGE | CHOPT_TX_LOWAT_THRESH | CHOPT_RX_LOWAT_THRESH | CHOPT_IF_ADV_INTERVAL) {
            return Err(Errno::Enoprotoopt);
        }
        if is_set {
            if val_va == 0 || (len_arg as usize) < 4 { return Err(Errno::Einval); }
            let val = Self::read_u32(proc, val_va)?;
            let mut g = self.inner.lock();
            let resolved_nx = target_uuid.or_else(|| g.controllers.get(&ctl_handle).and_then(|c| c.last_nx_uuid));
            let ctl = g.controllers.get_mut(&ctl_handle).ok_or(Errno::Ebadf)?;
            ctl.options.insert(opt, val);
            if opt == NXOPT_ENABLE_EN1_BRIDGE { ctl.default_en1_bridge = val != 0; }
            if let Some(nx_id) = resolved_nx {
                if let Some(nx) = g.nexuses.get_mut(&nx_id) {
                    nx.options.insert(opt, val);
                    if opt == NXOPT_ENABLE_EN1_BRIDGE { nx.en1_bridge_enabled = val != 0; }
                } else if target_uuid.is_some() {
                    return Err(Errno::Enoent);
                }
            }
            Ok(0)
        } else {
            if val_va == 0 || len_arg == 0 || Self::read_u32(proc, len_arg)? < 4 { return Err(Errno::Einval); }
            let val = {
                let g = self.inner.lock();
                let ctl = g.controllers.get(&ctl_handle).ok_or(Errno::Ebadf)?;
                if let Some(nx_id) = target_uuid.or(ctl.last_nx_uuid) {
                    if let Some(nx) = g.nexuses.get(&nx_id) {
                        if opt == NXOPT_ENABLE_EN1_BRIDGE { u32::from(nx.en1_bridge_enabled) } else { nx.options.get(&opt).copied().unwrap_or(1) }
                    } else if target_uuid.is_some() {
                        return Err(Errno::Enoent);
                    } else {
                        ctl.options.get(&opt).copied().unwrap_or(1)
                    }
                } else if opt == NXOPT_ENABLE_EN1_BRIDGE {
                    u32::from(ctl.default_en1_bridge)
                } else {
                    ctl.options.get(&opt).copied().unwrap_or(1)
                }
            };
            Self::write_user(proc, val_va, &val.to_le_bytes())?;
            Self::write_user(proc, len_arg, &4u32.to_le_bytes())?;
            Ok(0)
        }
    }

    /// Dispatches Skywalk syscalls `#503..=#514` (`xnu/bsd/kern/syscalls.master`).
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

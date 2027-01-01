#![forbid(unsafe_code)]

//! Skywalk Shared-Ring TX/RX Sync Engine, Nexus Options & `#504..#514` Syscall Dispatcher.

use super::*;

impl SkywalkSubsystem {
    fn handle_channel_sync_tx(&self, chan_handle: u64) -> BsdResult<i64> {
        let ch = self.get_channel(chan_handle).ok_or(Errno::Ebadf)?;
        let (nexus_type, en1_enabled, peer_ids) = {
            let m = self.meta.read();
            let nx = m.nexuses.get(&ch.nx_uuid).ok_or(Errno::Enoent)?;
            let ids: Vec<u64> = if nx.nexus_type == NEXUS_TYPE_NET_IF {
                Vec::new()
            } else {
                m.channel_ports
                    .iter()
                    .filter_map(|((u, port), cid)| {
                        if *u == ch.nx_uuid && *cid != chan_handle {
                            if nx.nexus_type == NEXUS_TYPE_FLOW_SWITCH
                                || (nx.nexus_type == NEXUS_TYPE_USER_PIPE && *port == (ch.nx_port ^ 1))
                            {
                                Some(*cid)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    })
                    .collect()
            };
            (nx.nexus_type, nx.en1_bridge_enabled, ids)
        };
        let peers: Vec<PeerEndpointTarget> = peer_ids
            .into_iter()
            .filter_map(|cid| self.get_channel(cid).map(|entry| PeerEndpointTarget { entry }))
            .collect();

        let tx_slots = ch.tx_slots.clamp(1, SKYWALK_RING_SLOTS);
        let rx_slots = ch.rx_slots.clamp(1, SKYWALK_RING_SLOTS);
        let slot_bytes = ch.slot_bytes.clamp(64, SKYWALK_SLOT_BYTES);

        let (mut drained_pkts, mut rx_deposited_total, mut self_rx_deposited) = (0u64, 0u64, 0u64);
        let (mut bytes_total, mut bridged_pkts) = (0u64, 0u64);

        {
            let _sender_lock = ch.ring_lock.write();
            let mut raw_hdr = [0u8; SKYWALK_RING_HDR_WIRE_BYTES];
            ch.backing.read_bytes_at(SKYWALK_TX_RING_HDR_OFF, &mut raw_hdr, ch.use_hw)?;
            let mut tx_hdr = TxRingHeaderWire::decode(&raw_hdr).unwrap_or(TxRingHeaderWire {
                head: 0, tail: 0, slot_count: tx_slots, slot_bytes, dropped: 0,
            });
            tx_hdr.slot_count = tx_slots;
            tx_hdr.slot_bytes = slot_bytes;

            let mut meta_raw = [0u8; SKYWALK_SLOT_META_BYTES];
            ch.backing.read_bytes_at(SKYWALK_TX_SLOT_META_OFF, &mut meta_raw, ch.use_hw)?;

            let pending = ring_pending_count(tx_hdr.head, tx_hdr.tail, tx_slots);
            for k in 0..pending {
                let slot_idx = (tx_hdr.head.wrapping_add(k) % tx_slots) as usize;
                let meta_len = u16::from_le_bytes([meta_raw[slot_idx * 2], meta_raw[slot_idx * 2 + 1]]) as usize;
                let mut slot_buf = [0u8; SKYWALK_SLOT_BYTES as usize];
                let slot_off = SKYWALK_TX_SLOTS_OFF + slot_idx * (SKYWALK_SLOT_BYTES as usize);
                ch.backing.read_bytes_at(slot_off, &mut slot_buf[..slot_bytes as usize], ch.use_hw)?;

                let pkt_len = if meta_len > 0 {
                    meta_len.min(slot_bytes as usize)
                } else {
                    slot_buf[..slot_bytes as usize]
                        .iter()
                        .rposition(|&b| b != 0)
                        .map(|i| i + 1)
                        .unwrap_or(64.min(slot_bytes as usize))
                };
                let pkt = &slot_buf[..pkt_len];
                meta_raw[slot_idx * 2] = 0;
                meta_raw[slot_idx * 2 + 1] = 0;
                drained_pkts += 1;
                bytes_total = bytes_total.saturating_add(pkt_len as u64);

                match nexus_type {
                    NEXUS_TYPE_USER_PIPE => {
                        if let Some(peer) = peers.first() {
                            let _pl = peer.entry.ring_lock.write();
                            if deposit_packet_into_rx_ring(&peer.entry.backing, peer.entry.use_hw, peer.entry.rx_slots, peer.entry.slot_bytes, pkt) {
                                rx_deposited_total += 1;
                                let d = peer.entry.rx_deposited_pkts.fetch_add(1, Ordering::Relaxed) + 1;
                                peer.entry.rx_synced_pkts.store(d, Ordering::Relaxed);
                            } else {
                                tx_hdr.dropped = tx_hdr.dropped.saturating_add(1);
                            }
                        } else {
                            tx_hdr.dropped = tx_hdr.dropped.saturating_add(1);
                        }
                    }
                    NEXUS_TYPE_FLOW_SWITCH => {
                        for peer in &peers {
                            let _pl = peer.entry.ring_lock.write();
                            if deposit_packet_into_rx_ring(&peer.entry.backing, peer.entry.use_hw, peer.entry.rx_slots, peer.entry.slot_bytes, pkt) {
                                rx_deposited_total += 1;
                                let d = peer.entry.rx_deposited_pkts.fetch_add(1, Ordering::Relaxed) + 1;
                                peer.entry.rx_synced_pkts.store(d, Ordering::Relaxed);
                            }
                        }
                    }
                    NEXUS_TYPE_NET_IF if en1_enabled => {
                        bridged_pkts += 1;
                        let mut synth_buf = [0u8; SKYWALK_SLOT_BYTES as usize];
                        let (hook_present, hw_vec) = if HAS_SKYWALK_EN1_BRIDGE_HOOK.load(Ordering::Acquire) {
                            let hook_opt = *GLOBAL_SKYWALK_EN1_BRIDGE_HOOK.read();
                            (hook_opt.is_some(), hook_opt.and_then(|cb| cb(pkt)))
                        } else {
                            (false, None)
                        };
                        let reply_slice: Option<&[u8]> = if hook_present {
                            hw_vec.as_deref()
                        } else {
                            let n = synthesize_en1_reply_into(pkt, &mut synth_buf);
                            Some(&synth_buf[..n])
                        };
                        if let Some(reply) = reply_slice {
                            if !reply.is_empty() && deposit_packet_into_rx_ring(&ch.backing, ch.use_hw, rx_slots, slot_bytes, reply) {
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
            ch.backing.write_bytes_at(SKYWALK_TX_SLOT_META_OFF, &meta_raw, ch.use_hw)?;
            ch.backing.write_bytes_at(SKYWALK_TX_RING_HDR_OFF, &tx_hdr.encode(), ch.use_hw)?;
        }

        ch.tx_synced_pkts.fetch_add(drained_pkts, Ordering::Relaxed);
        ch.en1_bridged_pkts.fetch_add(bridged_pkts, Ordering::Relaxed);
        if self_rx_deposited > 0 {
            let d = ch.rx_deposited_pkts.fetch_add(self_rx_deposited, Ordering::Relaxed) + self_rx_deposited;
            ch.rx_synced_pkts.store(d, Ordering::Relaxed);
        }
        self.tx_syncs.fetch_add(1, Ordering::Relaxed);
        self.ring_tx_pkts.fetch_add(drained_pkts, Ordering::Relaxed);
        self.ring_rx_pkts.fetch_add(rx_deposited_total, Ordering::Relaxed);
        self.ring_bytes.fetch_add(bytes_total, Ordering::Relaxed);
        self.en1_bridged_pkts.fetch_add(bridged_pkts, Ordering::Relaxed);
        self.publish_telemetry();
        Ok(0)
    }

    fn handle_channel_sync_rx(&self, chan_handle: u64) -> BsdResult<i64> {
        let ch = self.get_channel(chan_handle).ok_or(Errno::Ebadf)?;
        let avail = {
            let _rl = ch.ring_lock.write();
            let a = refresh_rx_available(&ch.backing, ch.use_hw, ch.rx_slots, ch.slot_bytes);
            let d = ch.rx_deposited_pkts.load(Ordering::Relaxed);
            ch.rx_synced_pkts.store(d, Ordering::Relaxed);
            a
        };
        self.rx_syncs.fetch_add(1, Ordering::Relaxed);
        self.publish_telemetry();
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
            let mut m = self.meta.write();
            let resolved_nx = target_uuid.or_else(|| m.controllers.get(&ctl_handle).and_then(|c| c.last_nx_uuid));
            let ctl = m.controllers.get_mut(&ctl_handle).ok_or(Errno::Ebadf)?;
            ctl.options.insert(opt, val);
            if opt == NXOPT_ENABLE_EN1_BRIDGE { ctl.default_en1_bridge = val != 0; }
            if let Some(nx_id) = resolved_nx {
                if let Some(nx) = m.nexuses.get_mut(&nx_id) {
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
                let m = self.meta.read();
                let ctl = m.controllers.get(&ctl_handle).ok_or(Errno::Ebadf)?;
                if let Some(nx_id) = target_uuid.or(ctl.last_nx_uuid) {
                    if let Some(nx) = m.nexuses.get(&nx_id) {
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
}

#[path = "ring_dispatch_p65.rs"]
mod ring_dispatch_p65;

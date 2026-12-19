#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — Skywalk channel open/close/RX helpers.

use super::*;

impl SkywalkSubsystem {
    pub fn open_channel_handle(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<u64> {
        let (init_va, init_len) = (frame.arg0_rdi, frame.arg1_rsi as usize);
        if init_va == 0 || init_len < CH_INIT_BYTES { return Err(Errno::Einval); }
        let (raw, use_hw) = {
            let mut vm = proc.task.vm.lock();
            (vm.read_user_bytes(init_va, CH_INIT_BYTES).map_err(Errno::from_kern_return)?, vm.uses_hardware_pmap())
        };
        let ch_init = ChInitWire::decode(&raw).ok_or(Errno::Einval)?;
        if ch_init.ci_version != CH_INIT_VERSION_1 || (ch_init.ci_tx_ring_uaddr_out & 0xFFF) != 0 {
            return Err(Errno::Einval);
        }

        let (chan_id, nx_rec) = {
            let mut g = self.inner.lock();
            let nx = g.nexuses.get(&ch_init.ci_nx_uuid).cloned().ok_or(Errno::Enoent)?;
            if nx.nexus_type == NEXUS_TYPE_USER_PIPE && ch_init.ci_nx_port > 1 { return Err(Errno::Einval); }
            if g.channels.values().any(|c| c.nx_uuid == ch_init.ci_nx_uuid && c.nx_port == ch_init.ci_nx_port) {
                return Err(Errno::Ebusy);
            }
            let cid = g.next_chan_id;
            g.next_chan_id = g.next_chan_id.saturating_add(1);
            (cid, nx)
        };

        let backing = PosixShmObject::new(format!("/skywalk/channel/{}", chan_id), 0o600);
        let (phys_addrs, keep_alive, sim_rw) = backing.prepare_shared_mapping(SKYWALK_ARENA_BYTES, use_hw)?;
        let tx_hdr = TxRingHeaderWire { head: 0, tail: 0, slot_count: nx_rec.tx_slots, slot_bytes: nx_rec.slot_bytes, dropped: 0 };
        let rx_hdr = RxRingHeaderWire { head: 0, tail: 0, slot_count: nx_rec.rx_slots, slot_bytes: nx_rec.slot_bytes, available: 0 };
        backing.write_bytes_at(SKYWALK_TX_RING_HDR_OFF, &tx_hdr.encode(), use_hw)?;
        backing.write_bytes_at(SKYWALK_RX_RING_HDR_OFF, &rx_hdr.encode(), use_hw)?;

        let (addr_hint, fixed) = if ch_init.ci_tx_ring_uaddr_out != 0 {
            (ch_init.ci_tx_ring_uaddr_out, true)
        } else {
            (SKYWALK_ARENA_USER_BASE.saturating_add(chan_id.saturating_mul(SKYWALK_ARENA_STRIDE)), false)
        };

        let arena_vaddr = {
            let mut vm = proc.task.vm.lock();
            let va = vm.map_mmap_shared_shm(addr_hint, fixed, SKYWALK_ARENA_BYTES, VmProt::RW, 0, phys_addrs, keep_alive, sim_rw)
                .map_err(Errno::from_kern_return)?;
            for p in 0..SKYWALK_ARENA_PAGES {
                let _ = vm.read_user_bytes(va + (p as u64) * (PAGE_SIZE as u64), 1);
            }
            let mut out_tail = [0u8; 16];
            out_tail[0..8].copy_from_slice(&va.to_le_bytes());
            out_tail[8..16].copy_from_slice(&(SKYWALK_ARENA_BYTES as u64).to_le_bytes());
            let _ = vm.write_user_bytes(init_va + (CH_INIT_OFF_TX_RING_UADDR_OUT as u64), &out_tail);
            va
        };

        let mut g = self.inner.lock();
        if !g.nexuses.contains_key(&ch_init.ci_nx_uuid) {
            let _ = proc.task.vm.lock().unmap_range(arena_vaddr, SKYWALK_ARENA_BYTES);
            return Err(Errno::Enoent);
        }
        if g.channels.values().any(|c| c.nx_uuid == ch_init.ci_nx_uuid && c.nx_port == ch_init.ci_nx_port) {
            let _ = proc.task.vm.lock().unmap_range(arena_vaddr, SKYWALK_ARENA_BYTES);
            return Err(Errno::Ebusy);
        }
        g.channels.insert(chan_id, SkywalkChannelRecord {
            chan_handle: chan_id, owner_pid: proc.pid, nx_uuid: ch_init.ci_nx_uuid,
            nx_port: ch_init.ci_nx_port, ring_id: ch_init.ci_ring_id, ch_mode: ch_init.ci_ch_mode,
            num_tx_rings: nx_rec.tx_rings, num_rx_rings: nx_rec.rx_rings,
            tx_slots: nx_rec.tx_slots, rx_slots: nx_rec.rx_slots, slot_bytes: nx_rec.slot_bytes,
            arena_vaddr, use_hw, backing, tx_synced_pkts: 0, rx_deposited_pkts: 0,
            rx_synced_pkts: 0, en1_bridged_pkts: 0, tx_lowat_thresh: 1, rx_lowat_thresh: 1, if_adv_interval: 100,
        });
        self.telemetry.write(g.snapshot());
        Ok(chan_id)
    }

    pub fn close_nexus_ctl_handle(&self, ctl_handle: u64) {
        let mut g = self.inner.lock();
        if g.controllers.remove(&ctl_handle).is_some() { self.telemetry.write(g.snapshot()); }
    }

    pub fn close_channel_handle(&self, chan_handle: u64) {
        let mut g = self.inner.lock();
        if g.channels.remove(&chan_handle).is_some() { self.telemetry.write(g.snapshot()); }
    }

    pub fn cleanup_for_pid(&self, pid: u32) {
        let mut g = self.inner.lock();
        let before = (g.controllers.len(), g.providers.len(), g.nexuses.len(), g.channels.len());
        {
            let SkywalkInner { controllers, providers, nexuses, channels, .. } = &mut *g;
            channels.retain(|_, c| c.owner_pid != pid);
            controllers.retain(|_, c| c.owner_pid != pid);
            nexuses.retain(|nx_id, n| n.owner_pid != pid || channels.values().any(|c| &c.nx_uuid == nx_id));
            providers.retain(|p_id, p| p.owner_pid != pid || nexuses.values().any(|n| &n.prov_uuid == p_id));
        }
        if before != (g.controllers.len(), g.providers.len(), g.nexuses.len(), g.channels.len()) {
            self.telemetry.write(g.snapshot());
        }
    }

    /// Deposits an incoming external `en1` `VirtIO-Net` Ethernet frame into all active `NEXUS_TYPE_NET_IF` channels.
    pub fn inject_en1_rx_frame(&self, frame_bytes: &[u8]) -> usize {
        if frame_bytes.is_empty() { return 0; }
        let targets: Vec<PeerEndpointTarget> = {
            let g = self.inner.lock();
            g.channels.values()
                .filter(|c| g.nexuses.get(&c.nx_uuid).map(|n| n.nexus_type == NEXUS_TYPE_NET_IF && n.en1_bridge_enabled).unwrap_or(false))
                .map(|c| PeerEndpointTarget {
                    chan_handle: c.chan_handle, backing: Arc::clone(&c.backing),
                    use_hw: c.use_hw, rx_slots: c.rx_slots, slot_bytes: c.slot_bytes,
                }).collect()
        };
        let mut delivered = Vec::new();
        for t in &targets {
            if deposit_packet_into_rx_ring(&t.backing, t.use_hw, t.rx_slots, t.slot_bytes, frame_bytes) {
                delivered.push(t.chan_handle);
            }
        }
        if !delivered.is_empty() {
            let mut g = self.inner.lock();
            let count = delivered.len() as u64;
            g.ring_rx_pkts = g.ring_rx_pkts.saturating_add(count);
            g.ring_bytes = g.ring_bytes.saturating_add((frame_bytes.len() as u64).saturating_mul(count));
            g.en1_bridged_pkts = g.en1_bridged_pkts.saturating_add(count);
            for cid in &delivered {
                if let Some(ch) = g.channels.get_mut(cid) {
                    ch.rx_deposited_pkts = ch.rx_deposited_pkts.saturating_add(1);
                    ch.rx_synced_pkts = ch.rx_deposited_pkts;
                    ch.en1_bridged_pkts = ch.en1_bridged_pkts.saturating_add(1);
                }
            }
            self.telemetry.write(g.snapshot());
        }
        delivered.len()
    }
}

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
            let m = self.meta.read();
            let nx = m.nexuses.get(&ch_init.ci_nx_uuid).cloned().ok_or(Errno::Enoent)?;
            if nx.nexus_type == NEXUS_TYPE_USER_PIPE && ch_init.ci_nx_port > 1 { return Err(Errno::Einval); }
            if m.channel_ports.contains_key(&(ch_init.ci_nx_uuid, ch_init.ci_nx_port)) {
                return Err(Errno::Ebusy);
            }
            (self.next_chan_id.fetch_add(1, Ordering::Relaxed), nx)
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

        let entry = Arc::new(SkywalkChannelEntry {
            chan_handle: chan_id,
            owner_pid: proc.pid,
            nx_uuid: ch_init.ci_nx_uuid,
            nx_port: ch_init.ci_nx_port,
            num_tx_rings: nx_rec.tx_rings,
            num_rx_rings: nx_rec.rx_rings,
            tx_slots: nx_rec.tx_slots,
            rx_slots: nx_rec.rx_slots,
            slot_bytes: nx_rec.slot_bytes,
            arena_vaddr,
            use_hw,
            backing,
            ring_lock: IrqRwLock::new(()),
            tx_synced_pkts: AtomicU64::new(0),
            rx_deposited_pkts: AtomicU64::new(0),
            rx_synced_pkts: AtomicU64::new(0),
            en1_bridged_pkts: AtomicU64::new(0),
            tx_lowat_thresh: AtomicU32::new(1),
            rx_lowat_thresh: AtomicU32::new(1),
            if_adv_interval: AtomicU32::new(100),
        });

        let port_key = (ch_init.ci_nx_uuid, ch_init.ci_nx_port);
        let insert_res = {
            let mut m = self.meta.write();
            if !m.nexuses.contains_key(&ch_init.ci_nx_uuid) {
                Err(Errno::Enoent)
            } else if m.channel_ports.contains_key(&port_key) {
                Err(Errno::Ebusy)
            } else {
                m.channel_ports.insert(port_key, chan_id);
                self.channel_shard(chan_id).channels.write().insert(chan_id, entry);
                Ok(())
            }
        };
        if let Err(err) = insert_res {
            let _ = proc.task.vm.lock().unmap_range(arena_vaddr, SKYWALK_ARENA_BYTES);
            return Err(err);
        }
        self.active_channels_count.fetch_add(1, Ordering::Relaxed);
        self.publish_telemetry();
        Ok(chan_id)
    }

    pub fn close_nexus_ctl_handle(&self, ctl_handle: u64) {
        let removed = self.meta.write().controllers.remove(&ctl_handle).is_some();
        if removed {
            self.publish_telemetry();
        }
    }

    pub fn close_channel_handle(&self, chan_handle: u64) {
        let removed = self.channel_shard(chan_handle).channels.write().remove(&chan_handle);
        if let Some(ch) = removed {
            let mut m = self.meta.write();
            let port_key = (ch.nx_uuid, ch.nx_port);
            if m.channel_ports.get(&port_key).copied() == Some(chan_handle) {
                m.channel_ports.remove(&port_key);
            }
            drop(m);
            self.active_channels_count.fetch_sub(1, Ordering::Relaxed);
            self.publish_telemetry();
        }
    }

    pub fn cleanup_for_pid(&self, pid: u32) {
        let mut removed_channels: Vec<Arc<SkywalkChannelEntry>> = Vec::new();
        if self.active_channels_count.load(Ordering::Acquire) > 0 {
            for shard in &self.channel_shards {
                if !shard.channels.read().values().any(|c| c.owner_pid == pid) {
                    continue;
                }
                let mut g = shard.channels.write();
                let to_drop: Vec<u64> = g.values().filter(|c| c.owner_pid == pid).map(|c| c.chan_handle).collect();
                for cid in to_drop {
                    if let Some(ch) = g.remove(&cid) {
                        removed_channels.push(ch);
                    }
                }
            }
        }
        let dropped_ch_count = removed_channels.len() as u64;
        let need_meta_write = dropped_ch_count > 0 || {
            let mr = self.meta.read();
            mr.controllers.values().any(|c| c.owner_pid == pid)
                || mr.nexuses.values().any(|n| n.owner_pid == pid)
                || mr.providers.values().any(|p| p.owner_pid == pid)
        };
        let changed = if need_meta_write {
            let mut m = self.meta.write();
            let before = (m.controllers.len(), m.providers.len(), m.nexuses.len());
            for ch in &removed_channels {
                let port_key = (ch.nx_uuid, ch.nx_port);
                if m.channel_ports.get(&port_key).copied() == Some(ch.chan_handle) {
                    m.channel_ports.remove(&port_key);
                }
            }
            m.controllers.retain(|_, c| c.owner_pid != pid);
            let SkywalkMeta { providers, nexuses, channel_ports, .. } = &mut *m;
            nexuses.retain(|nx_id, n| n.owner_pid != pid || channel_ports.keys().any(|(u, _)| u == nx_id));
            providers.retain(|p_id, p| p.owner_pid != pid || nexuses.values().any(|n| &n.prov_uuid == p_id));
            self.providers_count.store(providers.len() as u64, Ordering::Relaxed);
            self.nexuses_count.store(nexuses.len() as u64, Ordering::Relaxed);
            dropped_ch_count > 0 || before != (m.controllers.len(), m.providers.len(), m.nexuses.len())
        } else {
            false
        };
        if dropped_ch_count > 0 {
            self.active_channels_count.fetch_sub(dropped_ch_count, Ordering::Relaxed);
        }
        if changed {
            self.publish_telemetry();
        }
    }

    /// Deposits an incoming external `en1` `VirtIO-Net` Ethernet frame into all active `NEXUS_TYPE_NET_IF` channels.
    pub fn inject_en1_rx_frame(&self, frame_bytes: &[u8]) -> usize {
        if frame_bytes.is_empty() { return 0; }
        let enabled_netifs: Vec<[u8; SKYWALK_UUID_BYTES]> = {
            let m = self.meta.read();
            m.nexuses.values()
                .filter(|n| n.nexus_type == NEXUS_TYPE_NET_IF && n.en1_bridge_enabled)
                .map(|n| n.nx_uuid)
                .collect()
        };
        if enabled_netifs.is_empty() {
            return 0;
        }
        let mut targets: Vec<PeerEndpointTarget> = Vec::new();
        for shard in &self.channel_shards {
            let g = shard.channels.read();
            for ch in g.values() {
                if enabled_netifs.contains(&ch.nx_uuid) {
                    targets.push(PeerEndpointTarget { entry: Arc::clone(ch) });
                }
            }
        }
        let mut delivered = 0u64;
        for t in &targets {
            let _rl = t.entry.ring_lock.write();
            if deposit_packet_into_rx_ring(&t.entry.backing, t.entry.use_hw, t.entry.rx_slots, t.entry.slot_bytes, frame_bytes) {
                let d = t.entry.rx_deposited_pkts.fetch_add(1, Ordering::Relaxed) + 1;
                t.entry.rx_synced_pkts.store(d, Ordering::Relaxed);
                t.entry.en1_bridged_pkts.fetch_add(1, Ordering::Relaxed);
                delivered += 1;
            }
        }
        if delivered > 0 {
            self.ring_rx_pkts.fetch_add(delivered, Ordering::Relaxed);
            self.ring_bytes.fetch_add((frame_bytes.len() as u64).saturating_mul(delivered), Ordering::Relaxed);
            self.en1_bridged_pkts.fetch_add(delivered, Ordering::Relaxed);
            self.publish_telemetry();
        }
        delivered as usize
    }
}

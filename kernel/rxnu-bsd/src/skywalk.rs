//! Stage M72 (`v13.2.0`) — Darwin Skywalk `nexus` & `os_channel` (`#503..#514`) Zero-Copy
//! Shared-Ring Packet Channel Engine & `en1` `VirtIO-Net` Bridge Subsystem.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::{IrqSpinLock, SeqLock};
use rxnu_mach::vm::VmProt;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
pub use crate::skywalk_consts::*;
use crate::vfs::PosixShmObject;

/// Optional bare-metal `en1` `VirtIO-Net` L2 bridge callback forwarding a TX Ethernet frame
/// and returning an immediate RX Ethernet reply frame when available.
pub type HwSkywalkEn1BridgeFn = fn(&[u8]) -> Option<Vec<u8>>;

static GLOBAL_SKYWALK_EN1_BRIDGE_HOOK: IrqSpinLock<Option<HwSkywalkEn1BridgeFn>> = IrqSpinLock::new(None);

/// Registers or clears the hardware `en1` `VirtIO-Net` Skywalk TX/RX bridge hook.
pub fn register_skywalk_en1_bridge_hook(cb: Option<HwSkywalkEn1BridgeFn>) {
    *GLOBAL_SKYWALK_EN1_BRIDGE_HOOK.lock() = cb;
}

#[derive(Debug, Clone)]
pub struct NexusControllerRecord {
    pub ctl_handle: u64,
    pub owner_pid: u32,
    pub flags: u32,
    pub guard_uuid: [u8; SKYWALK_UUID_BYTES],
    pub last_nx_uuid: Option<[u8; SKYWALK_UUID_BYTES]>,
    pub default_en1_bridge: bool,
    pub options: BTreeMap<u32, u32>,
}

#[derive(Debug, Clone)]
pub struct NexusProviderRecord {
    pub prov_uuid: [u8; SKYWALK_UUID_BYTES],
    pub ctl_handle: u64,
    pub owner_pid: u32,
    pub name: String,
    pub nexus_type: u32,
    pub flags: u32,
    pub tx_rings: u32,
    pub rx_rings: u32,
    pub tx_slots: u32,
    pub rx_slots: u32,
    pub slot_bytes: u32,
}

#[derive(Debug, Clone)]
pub struct NexusInstanceRecord {
    pub nx_uuid: [u8; SKYWALK_UUID_BYTES],
    pub prov_uuid: [u8; SKYWALK_UUID_BYTES],
    pub ctl_handle: u64,
    pub owner_pid: u32,
    pub nexus_type: u32,
    pub tx_rings: u32,
    pub rx_rings: u32,
    pub tx_slots: u32,
    pub rx_slots: u32,
    pub slot_bytes: u32,
    pub en1_bridge_enabled: bool,
    pub options: BTreeMap<u32, u32>,
}

pub struct SkywalkChannelRecord {
    pub chan_handle: u64,
    pub owner_pid: u32,
    pub nx_uuid: [u8; SKYWALK_UUID_BYTES],
    pub nx_port: u32,
    pub ring_id: i32,
    pub ch_mode: u32,
    pub num_tx_rings: u32,
    pub num_rx_rings: u32,
    pub tx_slots: u32,
    pub rx_slots: u32,
    pub slot_bytes: u32,
    pub arena_vaddr: u64,
    pub use_hw: bool,
    pub backing: Arc<PosixShmObject>,
    pub tx_synced_pkts: u64,
    pub rx_deposited_pkts: u64,
    pub rx_synced_pkts: u64,
    pub en1_bridged_pkts: u64,
    pub tx_lowat_thresh: u32,
    pub rx_lowat_thresh: u32,
    pub if_adv_interval: u32,
}

#[derive(Clone)]
struct PeerEndpointTarget {
    chan_handle: u64,
    backing: Arc<PosixShmObject>,
    use_hw: bool,
    rx_slots: u32,
    slot_bytes: u32,
}

struct SkywalkInner {
    next_ctl_id: u64,
    next_chan_id: u64,
    next_uuid_seq: u64,
    controllers: BTreeMap<u64, NexusControllerRecord>,
    providers: BTreeMap<[u8; SKYWALK_UUID_BYTES], NexusProviderRecord>,
    nexuses: BTreeMap<[u8; SKYWALK_UUID_BYTES], NexusInstanceRecord>,
    channels: BTreeMap<u64, SkywalkChannelRecord>,
    tx_syncs: u64,
    rx_syncs: u64,
    ring_tx_pkts: u64,
    ring_rx_pkts: u64,
    ring_bytes: u64,
    en1_bridged_pkts: u64,
}

impl SkywalkInner {
    const fn new() -> Self {
        Self {
            next_ctl_id: SKYWALK_CTL_HANDLE_BASE, next_chan_id: SKYWALK_CHAN_HANDLE_BASE, next_uuid_seq: 1,
            controllers: BTreeMap::new(), providers: BTreeMap::new(), nexuses: BTreeMap::new(), channels: BTreeMap::new(),
            tx_syncs: 0, rx_syncs: 0, ring_tx_pkts: 0, ring_rx_pkts: 0, ring_bytes: 0, en1_bridged_pkts: 0,
        }
    }

    fn mint_uuid(&mut self, domain_tag: u8, pid: u32) -> [u8; SKYWALK_UUID_BYTES] {
        let seq = self.next_uuid_seq;
        self.next_uuid_seq = self.next_uuid_seq.wrapping_add(1);
        let mut u = [0u8; SKYWALK_UUID_BYTES];
        u[0..4].copy_from_slice(&[0x53, 0x4B, 0x57, domain_tag]);
        u[4..8].copy_from_slice(&pid.to_be_bytes());
        u[8..16].copy_from_slice(&seq.to_be_bytes());
        u[6] = (u[6] & 0x0F) | 0x40;
        u[8] = (u[8] & 0x3F) | 0x80;
        u
    }

    fn snapshot(&self) -> SkywalkTelemetrySnapshot {
        SkywalkTelemetrySnapshot {
            providers: self.providers.len() as u64, nexuses: self.nexuses.len() as u64,
            active_channels: self.channels.len() as u64, tx_syncs: self.tx_syncs, rx_syncs: self.rx_syncs,
            ring_tx_pkts: self.ring_tx_pkts, ring_rx_pkts: self.ring_rx_pkts,
            ring_bytes: self.ring_bytes, en1_bridged_pkts: self.en1_bridged_pkts,
        }
    }
}

#[inline]
fn decode_fixed_name(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    core::str::from_utf8(&raw[..end]).map(String::from).unwrap_or_else(|_| String::from("skywalk.provider"))
}

fn read_rx_header(backing: &PosixShmObject, use_hw: bool, slots: u32, bytes: u32) -> RxRingHeaderWire {
    let mut raw = [0u8; SKYWALK_RING_HDR_WIRE_BYTES];
    if backing.read_bytes_at(SKYWALK_RX_RING_HDR_OFF, &mut raw, use_hw).is_ok() {
        if let Some(mut hdr) = RxRingHeaderWire::decode(&raw) {
            if hdr.slot_count == 0 { hdr.slot_count = slots; }
            if hdr.slot_bytes == 0 { hdr.slot_bytes = bytes; }
            return hdr;
        }
    }
    RxRingHeaderWire { head: 0, tail: 0, slot_count: slots, slot_bytes: bytes, available: 0 }
}

fn deposit_packet_into_rx_ring(backing: &PosixShmObject, use_hw: bool, rx_slots: u32, slot_bytes: u32, pkt: &[u8]) -> bool {
    let eff_slots = rx_slots.clamp(1, SKYWALK_RING_SLOTS);
    let eff_bytes = (slot_bytes.clamp(64, SKYWALK_SLOT_BYTES)) as usize;
    let mut rx_hdr = read_rx_header(backing, use_hw, eff_slots, eff_bytes as u32);
    rx_hdr.slot_count = eff_slots;
    rx_hdr.slot_bytes = eff_bytes as u32;
    if ring_pending_count(rx_hdr.head, rx_hdr.tail, eff_slots) >= eff_slots {
        return false;
    }
    let slot_idx = (rx_hdr.tail % eff_slots) as usize;
    let copy_len = pkt.len().min(eff_bytes);
    let mut slot_buf = [0u8; SKYWALK_SLOT_BYTES as usize];
    slot_buf[..copy_len].copy_from_slice(&pkt[..copy_len]);
    let slot_off = SKYWALK_RX_SLOTS_OFF + slot_idx * (SKYWALK_SLOT_BYTES as usize);
    if backing.write_bytes_at(slot_off, &slot_buf[..eff_bytes], use_hw).is_err()
        || backing.write_bytes_at(SKYWALK_RX_SLOT_META_OFF + slot_idx * 2, &(copy_len as u16).to_le_bytes(), use_hw).is_err()
    {
        return false;
    }
    rx_hdr.tail = rx_hdr.tail.wrapping_add(1);
    rx_hdr.available = ring_pending_count(rx_hdr.head, rx_hdr.tail, eff_slots) as u64;
    let _ = backing.write_bytes_at(SKYWALK_RX_RING_HDR_OFF, &rx_hdr.encode(), use_hw);
    true
}

fn refresh_rx_available(backing: &PosixShmObject, use_hw: bool, rx_slots: u32, slot_bytes: u32) -> u32 {
    let eff_slots = rx_slots.clamp(1, SKYWALK_RING_SLOTS);
    let eff_bytes = slot_bytes.clamp(64, SKYWALK_SLOT_BYTES);
    let mut rx_hdr = read_rx_header(backing, use_hw, eff_slots, eff_bytes);
    rx_hdr.slot_count = eff_slots;
    rx_hdr.slot_bytes = eff_bytes;
    let avail = ring_pending_count(rx_hdr.head, rx_hdr.tail, eff_slots);
    rx_hdr.available = avail as u64;
    let _ = backing.write_bytes_at(SKYWALK_RX_RING_HDR_OFF, &rx_hdr.encode(), use_hw);
    avail
}

pub struct SkywalkSubsystem {
    inner: IrqSpinLock<SkywalkInner>,
    telemetry: SeqLock<SkywalkTelemetrySnapshot>,
}

impl Default for SkywalkSubsystem {
    fn default() -> Self { Self::new() }
}

impl SkywalkSubsystem {
    pub const fn new() -> Self {
        Self { inner: IrqSpinLock::new(SkywalkInner::new()), telemetry: SeqLock::new(SkywalkTelemetrySnapshot::ZERO) }
    }

    #[inline]
    pub fn is_nexus_ctl_handle(&self, handle: u64) -> bool { self.inner.lock().controllers.contains_key(&handle) }

    #[inline]
    pub fn is_channel_handle(&self, handle: u64) -> bool { self.inner.lock().channels.contains_key(&handle) }

    #[inline]
    pub fn channel_arena_vaddr(&self, chan_handle: u64) -> Option<u64> {
        self.inner.lock().channels.get(&chan_handle).map(|c| c.arena_vaddr)
    }

    fn require_ctl(&self, fd_to_handle: Option<u64>) -> BsdResult<u64> {
        let h = fd_to_handle.ok_or(Errno::Ebadf)?;
        if self.is_nexus_ctl_handle(h) { Ok(h) } else { Err(Errno::Ebadf) }
    }

    fn read_user(proc: &BsdProcess, va: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task.vm.lock().read_user_bytes(va, len).map_err(Errno::from_kern_return)
    }

    fn read_u32(proc: &BsdProcess, va: u64) -> BsdResult<u32> {
        let b = Self::read_user(proc, va, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn write_user(proc: &BsdProcess, va: u64, bytes: &[u8]) -> BsdResult<()> {
        proc.task.vm.lock().write_user_bytes(va, bytes).map_err(Errno::from_kern_return)
    }

    fn read_uuid(proc: &BsdProcess, va: u64, len: usize) -> BsdResult<[u8; SKYWALK_UUID_BYTES]> {
        if va == 0 || len < SKYWALK_UUID_BYTES { return Err(Errno::Einval); }
        let raw = Self::read_user(proc, va, SKYWALK_UUID_BYTES)?;
        let mut uuid = [0u8; SKYWALK_UUID_BYTES];
        uuid.copy_from_slice(&raw);
        Ok(uuid)
    }

    /// Opens a Skywalk nexus controller descriptor (`#503 __nexus_open`).
    pub fn open_nexus_ctl_handle(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<u64> {
        let (init_va, init_len) = (frame.arg0_rdi, frame.arg1_rsi as usize);
        if init_va == 0 || init_len < NXCTL_INIT_BYTES { return Err(Errno::Einval); }
        let init = NxctlInitWire::decode(&Self::read_user(proc, init_va, NXCTL_INIT_BYTES)?).ok_or(Errno::Einval)?;
        if init.ni_version != NXCTL_INIT_VERSION_1 { return Err(Errno::Einval); }
        let (ctl_handle, minted_uuid) = {
            let mut g = self.inner.lock();
            let h = g.next_ctl_id;
            g.next_ctl_id = g.next_ctl_id.saturating_add(1);
            let guard_uuid = if init.ni_guard_or_uuid == [0u8; SKYWALK_UUID_BYTES] { g.mint_uuid(0xC1, proc.pid) } else { init.ni_guard_or_uuid };
            g.controllers.insert(h, NexusControllerRecord {
                ctl_handle: h, owner_pid: proc.pid, flags: init.ni_flags, guard_uuid,
                last_nx_uuid: None, default_en1_bridge: true, options: BTreeMap::new(),
            });
            self.telemetry.write(g.snapshot());
            (h, guard_uuid)
        };
        if init.ni_guard_or_uuid == [0u8; SKYWALK_UUID_BYTES] {
            let _ = Self::write_user(proc, init_va + (NXCTL_INIT_OFF_GUARD_OR_UUID as u64), &minted_uuid);
        }
        Ok(ctl_handle)
    }

    /// Opens a Skywalk packet channel descriptor (`#510 __channel_open`) and maps its 16 KiB
    /// zero-copy shared user-kernel ring arena into `proc.task.vm`.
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

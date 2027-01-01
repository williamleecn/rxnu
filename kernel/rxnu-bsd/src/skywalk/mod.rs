#![forbid(unsafe_code)]

//! Stage M72 (`v13.2.0`) — Darwin Skywalk `nexus` & `os_channel` (`#503..#514`) Zero-Copy
//! Shared-Ring Packet Channel Engine & `en1` `VirtIO-Net` Bridge Subsystem.
//!
//! Wave 8 Track 5:
//! - Lock-free `HAS_SKYWALK_EN1_BRIDGE_HOOK: AtomicBool` + `IrqRwLock` bridge hook.
//! - 16-shard 64B-cache-aligned `IrqRwLock` channel table with per-channel fine-grained
//!   `ring_lock` and `AtomicU64`/`AtomicU32` counters so concurrent syncs on distinct channels
//!   never contend on a global spinlock.

mod ring_syscalls;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::{IrqRwLock, SeqLock};
use rxnu_mach::vm::VmProt;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
pub use crate::skywalk_consts::*;
use crate::vfs::PosixShmObject;

pub const SKYWALK_SHARD_COUNT: usize = 16;
pub const SKYWALK_SHARD_MASK: usize = SKYWALK_SHARD_COUNT - 1;

#[inline]
pub fn skywalk_channel_shard_index(chan_handle: u64) -> usize {
    (chan_handle.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 60) as usize & SKYWALK_SHARD_MASK
}

/// Optional bare-metal `en1` `VirtIO-Net` L2 bridge callback forwarding a TX Ethernet frame
/// and returning an immediate RX Ethernet reply frame when available.
pub type HwSkywalkEn1BridgeFn = fn(&[u8]) -> Option<Vec<u8>>;

static HAS_SKYWALK_EN1_BRIDGE_HOOK: AtomicBool = AtomicBool::new(false);
static GLOBAL_SKYWALK_EN1_BRIDGE_HOOK: IrqRwLock<Option<HwSkywalkEn1BridgeFn>> = IrqRwLock::new(None);

/// Registers or clears the hardware `en1` `VirtIO-Net` Skywalk TX/RX bridge hook.
pub fn register_skywalk_en1_bridge_hook(cb: Option<HwSkywalkEn1BridgeFn>) {
    let mut guard = GLOBAL_SKYWALK_EN1_BRIDGE_HOOK.write();
    *guard = cb;
    HAS_SKYWALK_EN1_BRIDGE_HOOK.store(cb.is_some(), Ordering::Release);
}

/// Lock-free O(1) fast-path check indicating whether a hardware `en1` bridge hook is registered.
#[inline]
pub fn has_skywalk_en1_bridge_hook() -> bool {
    HAS_SKYWALK_EN1_BRIDGE_HOOK.load(Ordering::Acquire)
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

struct SkywalkChannelEntry {
    chan_handle: u64,
    owner_pid: u32,
    nx_uuid: [u8; SKYWALK_UUID_BYTES],
    nx_port: u32,
    num_tx_rings: u32,
    num_rx_rings: u32,
    tx_slots: u32,
    rx_slots: u32,
    slot_bytes: u32,
    arena_vaddr: u64,
    use_hw: bool,
    backing: Arc<PosixShmObject>,
    ring_lock: IrqRwLock<()>,
    tx_synced_pkts: AtomicU64,
    rx_deposited_pkts: AtomicU64,
    rx_synced_pkts: AtomicU64,
    en1_bridged_pkts: AtomicU64,
    tx_lowat_thresh: AtomicU32,
    rx_lowat_thresh: AtomicU32,
    if_adv_interval: AtomicU32,
}

#[repr(align(64))]
pub struct SkywalkChannelShard {
    channels: IrqRwLock<BTreeMap<u64, Arc<SkywalkChannelEntry>>>,
}

impl SkywalkChannelShard {
    const fn new() -> Self {
        Self { channels: IrqRwLock::new(BTreeMap::new()) }
    }
}

pub const fn skywalk_channel_shard_align() -> usize {
    core::mem::align_of::<SkywalkChannelShard>()
}

#[derive(Clone)]
struct PeerEndpointTarget {
    entry: Arc<SkywalkChannelEntry>,
}

struct SkywalkMeta {
    controllers: BTreeMap<u64, NexusControllerRecord>,
    providers: BTreeMap<[u8; SKYWALK_UUID_BYTES], NexusProviderRecord>,
    nexuses: BTreeMap<[u8; SKYWALK_UUID_BYTES], NexusInstanceRecord>,
    channel_ports: BTreeMap<([u8; SKYWALK_UUID_BYTES], u32), u64>,
}

impl SkywalkMeta {
    const fn new() -> Self {
        Self {
            controllers: BTreeMap::new(),
            providers: BTreeMap::new(),
            nexuses: BTreeMap::new(),
            channel_ports: BTreeMap::new(),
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
    next_ctl_id: AtomicU64,
    next_chan_id: AtomicU64,
    next_uuid_seq: AtomicU64,
    meta: IrqRwLock<SkywalkMeta>,
    channel_shards: [SkywalkChannelShard; SKYWALK_SHARD_COUNT],
    providers_count: AtomicU64,
    nexuses_count: AtomicU64,
    active_channels_count: AtomicU64,
    tx_syncs: AtomicU64,
    rx_syncs: AtomicU64,
    ring_tx_pkts: AtomicU64,
    ring_rx_pkts: AtomicU64,
    ring_bytes: AtomicU64,
    en1_bridged_pkts: AtomicU64,
    telemetry_lock: IrqRwLock<()>,
    telemetry: SeqLock<SkywalkTelemetrySnapshot>,
}

impl Default for SkywalkSubsystem {
    fn default() -> Self { Self::new() }
}

impl SkywalkSubsystem {
    pub const fn new() -> Self {
        Self {
            next_ctl_id: AtomicU64::new(SKYWALK_CTL_HANDLE_BASE),
            next_chan_id: AtomicU64::new(SKYWALK_CHAN_HANDLE_BASE),
            next_uuid_seq: AtomicU64::new(1),
            meta: IrqRwLock::new(SkywalkMeta::new()),
            channel_shards: [const { SkywalkChannelShard::new() }; SKYWALK_SHARD_COUNT],
            providers_count: AtomicU64::new(0),
            nexuses_count: AtomicU64::new(0),
            active_channels_count: AtomicU64::new(0),
            tx_syncs: AtomicU64::new(0),
            rx_syncs: AtomicU64::new(0),
            ring_tx_pkts: AtomicU64::new(0),
            ring_rx_pkts: AtomicU64::new(0),
            ring_bytes: AtomicU64::new(0),
            en1_bridged_pkts: AtomicU64::new(0),
            telemetry_lock: IrqRwLock::new(()),
            telemetry: SeqLock::new(SkywalkTelemetrySnapshot::ZERO),
        }
    }

    #[inline]
    fn channel_shard(&self, chan_handle: u64) -> &SkywalkChannelShard {
        &self.channel_shards[skywalk_channel_shard_index(chan_handle)]
    }

    #[inline]
    fn get_channel(&self, chan_handle: u64) -> Option<Arc<SkywalkChannelEntry>> {
        self.channel_shard(chan_handle).channels.read().get(&chan_handle).cloned()
    }

    fn mint_uuid(&self, domain_tag: u8, pid: u32) -> [u8; SKYWALK_UUID_BYTES] {
        let seq = self.next_uuid_seq.fetch_add(1, Ordering::Relaxed);
        let mut u = [0u8; SKYWALK_UUID_BYTES];
        u[0..4].copy_from_slice(&[0x53, 0x4B, 0x57, domain_tag]);
        u[4..8].copy_from_slice(&pid.to_be_bytes());
        u[8..16].copy_from_slice(&seq.to_be_bytes());
        u[6] = (u[6] & 0x0F) | 0x40;
        u[8] = (u[8] & 0x3F) | 0x80;
        u
    }

    fn publish_telemetry(&self) {
        let _gate = self.telemetry_lock.write();
        self.telemetry.write(SkywalkTelemetrySnapshot {
            providers: self.providers_count.load(Ordering::Relaxed),
            nexuses: self.nexuses_count.load(Ordering::Relaxed),
            active_channels: self.active_channels_count.load(Ordering::Relaxed),
            tx_syncs: self.tx_syncs.load(Ordering::Relaxed),
            rx_syncs: self.rx_syncs.load(Ordering::Relaxed),
            ring_tx_pkts: self.ring_tx_pkts.load(Ordering::Relaxed),
            ring_rx_pkts: self.ring_rx_pkts.load(Ordering::Relaxed),
            ring_bytes: self.ring_bytes.load(Ordering::Relaxed),
            en1_bridged_pkts: self.en1_bridged_pkts.load(Ordering::Relaxed),
        });
    }

    #[inline]
    pub fn is_nexus_ctl_handle(&self, handle: u64) -> bool {
        self.meta.read().controllers.contains_key(&handle)
    }

    #[inline]
    pub fn is_channel_handle(&self, handle: u64) -> bool {
        self.channel_shard(handle).channels.read().contains_key(&handle)
    }

    #[inline]
    pub fn channel_arena_vaddr(&self, chan_handle: u64) -> Option<u64> {
        self.channel_shard(chan_handle).channels.read().get(&chan_handle).map(|c| c.arena_vaddr)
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
        let ctl_handle = self.next_ctl_id.fetch_add(1, Ordering::Relaxed);
        let guard_uuid = if init.ni_guard_or_uuid == [0u8; SKYWALK_UUID_BYTES] {
            self.mint_uuid(0xC1, proc.pid)
        } else {
            init.ni_guard_or_uuid
        };
        {
            let mut m = self.meta.write();
            m.controllers.insert(ctl_handle, NexusControllerRecord {
                ctl_handle, owner_pid: proc.pid, flags: init.ni_flags, guard_uuid,
                last_nx_uuid: None, default_en1_bridge: true, options: BTreeMap::new(),
            });
        }
        self.publish_telemetry();
        if init.ni_guard_or_uuid == [0u8; SKYWALK_UUID_BYTES] {
            let _ = Self::write_user(proc, init_va + (NXCTL_INIT_OFF_GUARD_OR_UUID as u64), &guard_uuid);
        }
        Ok(ctl_handle)
    }
}

mod channel_ops_p65;

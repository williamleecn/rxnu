#![forbid(unsafe_code)]

//! Authentic QEMU 7.2.22 `virtio_mem_config` (`56B`), `VirtioMemReqWire` (`24B`),
//! `VirtioMemRespWire` (`10B`) Wire Codecs, `eval_qemu_virtio_mem_req`, and `VirtioMemTelemetry`.

use crate::consts::*;

/// `56`-byte OASIS VirtIO 1.2 §5.15.4 `struct virtio_mem_config` wire codec (`BAR4 + 0x2000`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VirtioMemConfigWire {
    pub block_size: u64,
    pub node_id: u16,
    pub addr: u64,
    pub region_size: u64,
    pub usable_region_size: u64,
    pub plugged_size: u64,
    pub requested_size: u64,
}

impl Default for VirtioMemConfigWire {
    fn default() -> Self {
        Self::qemu_default()
    }
}

impl VirtioMemConfigWire {
    pub const SIZE: usize = VIRTIO_MEM_CONFIG_BYTES;

    #[inline]
    pub const fn qemu_default() -> Self {
        Self {
            block_size: VIRTIO_MEM_DEFAULT_BLOCK_SIZE_BYTES,
            node_id: VIRTIO_MEM_DEFAULT_NODE_ID,
            addr: VIRTIO_MEM_DEFAULT_REGION_BASE_PA,
            region_size: VIRTIO_MEM_DEFAULT_REGION_SIZE_BYTES,
            usable_region_size: VIRTIO_MEM_DEFAULT_USABLE_REGION_SIZE_BYTES,
            plugged_size: VIRTIO_MEM_DEFAULT_PLUGGED_SIZE_BYTES,
            requested_size: VIRTIO_MEM_DEFAULT_REQUESTED_SIZE_BYTES,
        }
    }

    #[inline]
    pub const fn with_geometry(
        region_base_pa: u64,
        region_size_bytes: u64,
        block_size_bytes: u64,
        requested_size_bytes: u64,
        node_id: u16,
    ) -> Self {
        Self {
            block_size: block_size_bytes,
            node_id,
            addr: region_base_pa,
            region_size: region_size_bytes,
            usable_region_size: region_size_bytes,
            plugged_size: 0,
            requested_size: requested_size_bytes,
        }
    }

    #[inline]
    pub const fn is_valid_geometry(&self) -> bool {
        self.block_size >= (VIRTIO_MEM_DMA_PAGE_BYTES as u64)
            && self.block_size.is_power_of_two()
            && self.region_size >= self.block_size
            && (self.region_size % self.block_size) == 0
            && self.usable_region_size <= self.region_size
            && (self.usable_region_size % self.block_size) == 0
            && (self.addr % self.block_size) == 0
            && self.requested_size <= self.usable_region_size
            && (self.requested_size % self.block_size) == 0
    }

    #[inline]
    pub const fn block_size_u32(&self) -> u32 {
        if self.block_size > (u32::MAX as u64) {
            u32::MAX
        } else {
            self.block_size as u32
        }
    }

    #[inline]
    pub const fn plugged_mb(&self) -> u32 {
        let mb = self.plugged_size / VIRTIO_MEM_BYTES_PER_MB;
        if mb > (u32::MAX as u64) { u32::MAX } else { mb as u32 }
    }

    #[inline]
    pub const fn requested_mb(&self) -> u32 {
        let mb = self.requested_size / VIRTIO_MEM_BYTES_PER_MB;
        if mb > (u32::MAX as u64) { u32::MAX } else { mb as u32 }
    }

    #[inline]
    pub const fn region_mb(&self) -> u32 {
        let mb = self.region_size / VIRTIO_MEM_BYTES_PER_MB;
        if mb > (u32::MAX as u64) { u32::MAX } else { mb as u32 }
    }

    #[inline]
    pub const fn usable_blocks(&self) -> u64 {
        if self.block_size == 0 {
            0
        } else {
            self.usable_region_size / self.block_size
        }
    }

    pub fn encode(&self) -> [u8; VIRTIO_MEM_CONFIG_BYTES] {
        let mut out = [0u8; VIRTIO_MEM_CONFIG_BYTES];
        out[0x00..0x08].copy_from_slice(&self.block_size.to_le_bytes());
        out[0x08..0x0A].copy_from_slice(&self.node_id.to_le_bytes());
        out[0x10..0x18].copy_from_slice(&self.addr.to_le_bytes());
        out[0x18..0x20].copy_from_slice(&self.region_size.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&self.usable_region_size.to_le_bytes());
        out[0x28..0x30].copy_from_slice(&self.plugged_size.to_le_bytes());
        out[0x30..0x38].copy_from_slice(&self.requested_size.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let r64 = |s: &[u8]| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
        Some(Self {
            block_size: r64(&raw[0x00..0x08]),
            node_id: u16::from_le_bytes([raw[0x08], raw[0x09]]),
            addr: r64(&raw[0x10..0x18]),
            region_size: r64(&raw[0x18..0x20]),
            usable_region_size: r64(&raw[0x20..0x28]),
            plugged_size: r64(&raw[0x28..0x30]),
            requested_size: r64(&raw[0x30..0x38]),
        })
    }
}

/// `24`-byte OASIS VirtIO 1.2 §5.15.6 `struct virtio_mem_req` wire codec (`guest-request` out).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct VirtioMemReqWire {
    pub req_type: u16,
    pub addr: u64,
    pub nb_blocks: u16,
}

impl VirtioMemReqWire {
    pub const SIZE: usize = VIRTIO_MEM_REQ_BYTES;

    #[inline]
    pub const fn new(req_type: u16, addr: u64, nb_blocks: u16) -> Self {
        Self {
            req_type,
            addr,
            nb_blocks,
        }
    }

    #[inline]
    pub const fn unplug_all() -> Self {
        Self {
            req_type: VIRTIO_MEM_REQ_UNPLUG_ALL,
            addr: 0,
            nb_blocks: 0,
        }
    }

    /// Formats a `VirtioMemReqWire` from `(req_type, block_offset_idx, nb_blocks)`. Per OASIS
    /// VirtIO 1.2 §5.15.6.1, `UNPLUG_ALL` ignores `(block_offset_idx, nb_blocks)` and zeroes `u`.
    #[inline]
    pub fn from_block_offset(
        req_type: u16,
        region_base_pa: u64,
        block_size_bytes: u64,
        block_offset_idx: u32,
        nb_blocks: u16,
    ) -> Option<Self> {
        if req_type > VIRTIO_MEM_REQ_STATE || block_size_bytes == 0 {
            return None;
        }
        if req_type == VIRTIO_MEM_REQ_UNPLUG_ALL {
            return Some(Self::unplug_all());
        }
        if nb_blocks == 0 {
            return None;
        }
        let byte_off = (block_offset_idx as u64).checked_mul(block_size_bytes)?;
        let addr = region_base_pa.checked_add(byte_off)?;
        Some(Self::new(req_type, addr, nb_blocks))
    }

    pub fn encode(&self) -> [u8; VIRTIO_MEM_REQ_BYTES] {
        let mut out = [0u8; VIRTIO_MEM_REQ_BYTES];
        out[0..2].copy_from_slice(&self.req_type.to_le_bytes());
        out[8..16].copy_from_slice(&self.addr.to_le_bytes());
        out[16..18].copy_from_slice(&self.nb_blocks.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            req_type: u16::from_le_bytes([raw[0], raw[1]]),
            addr: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            nb_blocks: u16::from_le_bytes([raw[16], raw[17]]),
        })
    }
}

/// `10`-byte OASIS VirtIO 1.2 §5.15.6 `struct virtio_mem_resp` wire codec (`guest-request` in).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct VirtioMemRespWire {
    pub resp_type: u16,
    pub state: u16,
}

impl VirtioMemRespWire {
    pub const SIZE: usize = VIRTIO_MEM_RESP_BYTES;

    #[inline]
    pub const fn new(resp_type: u16, state: u16) -> Self {
        Self { resp_type, state }
    }
    #[inline]
    pub const fn ack(state: u16) -> Self {
        Self {
            resp_type: VIRTIO_MEM_RESP_ACK,
            state,
        }
    }
    #[inline]
    pub const fn nack() -> Self {
        Self {
            resp_type: VIRTIO_MEM_RESP_NACK,
            state: 0,
        }
    }
    #[inline]
    pub const fn busy() -> Self {
        Self {
            resp_type: VIRTIO_MEM_RESP_BUSY,
            state: 0,
        }
    }
    #[inline]
    pub const fn error() -> Self {
        Self {
            resp_type: VIRTIO_MEM_RESP_ERROR,
            state: 0,
        }
    }

    pub fn encode(&self) -> [u8; VIRTIO_MEM_RESP_BYTES] {
        let mut out = [0u8; VIRTIO_MEM_RESP_BYTES];
        out[0..2].copy_from_slice(&self.resp_type.to_le_bytes());
        out[VIRTIO_MEM_RESP_STATE_OFFSET..VIRTIO_MEM_RESP_STATE_OFFSET + 2]
            .copy_from_slice(&self.state.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let resp_type = u16::from_le_bytes([raw[0], raw[1]]);
        let state_spec = u16::from_le_bytes([
            raw[VIRTIO_MEM_RESP_STATE_OFFSET],
            raw[VIRTIO_MEM_RESP_STATE_OFFSET + 1],
        ]);
        let state_alt = u16::from_le_bytes([raw[4], raw[5]]);
        let state = if state_spec != 0 { state_spec } else { state_alt };
        Some(Self { resp_type, state })
    }
}

#[inline]
fn bitmap_get(bmap: &[u64], idx: usize) -> bool {
    let (word, bit) = (idx / 64, idx % 64);
    word < bmap.len() && ((bmap[word] >> bit) & 1) != 0
}

#[inline]
fn bitmap_set(bmap: &mut [u64], idx: usize, val: bool) {
    let (word, bit) = (idx / 64, idx % 64);
    if word < bmap.len() {
        if val {
            bmap[word] |= 1u64 << bit;
        } else {
            bmap[word] &= !(1u64 << bit);
        }
    }
}

/// Evaluates an authentic QEMU 7.2.22 `hw/virtio/virtio-mem.c` `guest-request` command.
pub fn eval_qemu_virtio_mem_req(
    req: &VirtioMemReqWire,
    cfg: &mut VirtioMemConfigWire,
    plugged_bitmap: &mut [u64],
) -> VirtioMemRespWire {
    if cfg.block_size == 0 {
        return VirtioMemRespWire::error();
    }
    if req.req_type == VIRTIO_MEM_REQ_UNPLUG_ALL {
        if req.addr != 0 || req.nb_blocks != 0 {
            return VirtioMemRespWire::error();
        }
        plugged_bitmap.fill(0);
        cfg.plugged_size = 0;
        return VirtioMemRespWire::ack(0);
    }
    if req.nb_blocks == 0 || req.addr < cfg.addr {
        return VirtioMemRespWire::error();
    }
    let rel = req.addr - cfg.addr;
    let Some(byte_len) = (req.nb_blocks as u64).checked_mul(cfg.block_size) else {
        return VirtioMemRespWire::error();
    };
    let Some(rel_end) = rel.checked_add(byte_len) else {
        return VirtioMemRespWire::error();
    };
    if (rel % cfg.block_size) != 0 || rel_end > cfg.usable_region_size {
        return VirtioMemRespWire::error();
    }
    let start_blk = (rel / cfg.block_size) as usize;
    let end_blk = start_blk + (req.nb_blocks as usize);
    if end_blk > plugged_bitmap.len().saturating_mul(64) {
        return VirtioMemRespWire::error();
    }

    match req.req_type {
        VIRTIO_MEM_REQ_PLUG => {
            if (start_blk..end_blk).any(|b| bitmap_get(plugged_bitmap, b)) {
                return VirtioMemRespWire::error();
            }
            if cfg.plugged_size.saturating_add(byte_len) > cfg.requested_size {
                return VirtioMemRespWire::nack();
            }
            for b in start_blk..end_blk {
                bitmap_set(plugged_bitmap, b, true);
            }
            cfg.plugged_size = cfg.plugged_size.saturating_add(byte_len);
            VirtioMemRespWire::ack(0)
        }
        VIRTIO_MEM_REQ_UNPLUG => {
            if (start_blk..end_blk).any(|b| !bitmap_get(plugged_bitmap, b)) {
                return VirtioMemRespWire::error();
            }
            for b in start_blk..end_blk {
                bitmap_set(plugged_bitmap, b, false);
            }
            cfg.plugged_size = cfg.plugged_size.saturating_sub(byte_len);
            VirtioMemRespWire::ack(0)
        }
        VIRTIO_MEM_REQ_STATE => {
            let (mut any_plugged, mut any_unplugged) = (false, false);
            for b in start_blk..end_blk {
                if bitmap_get(plugged_bitmap, b) {
                    any_plugged = true;
                } else {
                    any_unplugged = true;
                }
            }
            let st = match (any_plugged, any_unplugged) {
                (true, false) => VIRTIO_MEM_STATE_PLUGGED,
                (false, true) => VIRTIO_MEM_STATE_UNPLUGGED,
                _ => VIRTIO_MEM_STATE_MIXED,
            };
            VirtioMemRespWire::ack(st)
        }
        _ => VirtioMemRespWire::error(),
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleVirtIOMemController`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct VirtioMemTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub pci_bus: u8,
    pub node_id: u16,
    pub aer_cap_offset: u16,
    pub ats_cap_offset: u16,
    pub acpi_pxm: bool,
    pub unplugged_inaccessible: bool,
    pub block_size_bytes: u32,
    pub plugged_mb: u32,
    pub requested_mb: u32,
    pub region_base_pa: u64,
    pub region_size_bytes: u64,
    pub usable_region_size_bytes: u64,
    pub plugged_bytes: u64,
    pub requested_bytes: u64,
    pub iova_base: u64,
    pub guest_requests: u64,
    pub plug_ops: u64,
    pub unplug_ops: u64,
    pub state_queries: u64,
    pub last_req_type: u16,
    pub last_resp_type: u32,
    pub last_state: u32,
}

impl VirtioMemTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_VIRTIO_MEM_DOMAIN_ID,
            pci_bus: VIRTIO_MEM_SECONDARY_BUS_DEFAULT,
            node_id: VIRTIO_MEM_DEFAULT_NODE_ID,
            aer_cap_offset: VIRTIO_MEM_QEMU_AER_CAP_OFFSET_DEFAULT,
            ats_cap_offset: VIRTIO_MEM_QEMU_ATS_CAP_OFFSET_DEFAULT,
            acpi_pxm: false,
            unplugged_inaccessible: false,
            block_size_bytes: 0,
            plugged_mb: 0,
            requested_mb: 0,
            region_base_pa: VIRTIO_MEM_DEFAULT_REGION_BASE_PA,
            region_size_bytes: 0,
            usable_region_size_bytes: 0,
            plugged_bytes: 0,
            requested_bytes: 0,
            iova_base: VIRTIO_MEM_DMA_IOVA_BASE,
            guest_requests: 0,
            plug_ops: 0,
            unplug_ops: 0,
            state_queries: 0,
            last_req_type: 0,
            last_resp_type: 0,
            last_state: 0,
        }
    }
}

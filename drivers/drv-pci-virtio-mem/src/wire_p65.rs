#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `wire.rs`.

use super::*;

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

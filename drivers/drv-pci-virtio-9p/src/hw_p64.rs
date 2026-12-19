#![forbid(unsafe_code)]

//! VirtIO-9P split-virtqueue 0 `9P2000.L` PDU execution, VirtIO 1.2 feature negotiation & queue
//! bring-up, and clean `Drop` reset (extracted from `hw.rs`).

use core::sync::atomic::{fence, Ordering};
use rxnu_mach::KernReturn;

use super::Virtio9pHwState;
use crate::consts::*;

impl Virtio9pHwState {
    pub(crate) fn execute_p9_pdu_vq0(
        &mut self,
        req_bytes: &[u8],
        expected_tag: u16,
        resp_out: &mut [u8; VIRTIO_9P_RESP_MAX_BYTES],
    ) -> Result<(P9HeaderWire, usize), KernReturn> {
        if self.qsize < 2
            || req_bytes.len() < P9_HEADER_BYTES
            || req_bytes.len() > VIRTIO_9P_REQ_MAX_BYTES
        {
            return Err(KernReturn::InvalidArgument);
        }
        self.last_used_idx = self.read_dma_u16(VIRTIO_9P_DMA_USED_PAGE_IDX, VRING_USED_IDX_OFF)?;
        let num_pairs = (self.qsize as usize) / 2;
        let pair = self.next_pair_idx % num_pairs;
        self.next_pair_idx = (pair + 1) % num_pairs;
        let (head, resp_slot) = ((pair * 2) as u16, (pair * 2 + 1) as u16);

        self.write_dma_page(
            VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX,
            VIRTIO_9P_REQ_DMA_OFFSET,
            req_bytes,
        )?;
        self.write_dma_page(
            VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX,
            VIRTIO_9P_RESP_DMA_OFFSET,
            &[0u8; 32],
        )?;

        let p3_bus = self.page_bus_addrs[VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX];
        self.write_desc(
            head,
            p3_bus + (VIRTIO_9P_REQ_DMA_OFFSET as u64),
            req_bytes.len() as u32,
            VRING_DESC_F_NEXT,
            resp_slot,
        )?;
        self.write_desc(
            resp_slot,
            p3_bus + (VIRTIO_9P_RESP_DMA_OFFSET as u64),
            VIRTIO_9P_RESP_MAX_BYTES as u32,
            VRING_DESC_F_WRITE,
            0,
        )?;

        let avail_slot = (self.avail_idx % self.qsize) as usize;
        self.write_dma_u16(
            VIRTIO_9P_DMA_AVAIL_PAGE_IDX,
            VRING_AVAIL_RING_OFF + avail_slot * 2,
            head,
        )?;
        fence(Ordering::SeqCst);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.write_dma_u16(
            VIRTIO_9P_DMA_AVAIL_PAGE_IDX,
            VRING_AVAIL_IDX_OFF,
            self.avail_idx,
        )?;
        fence(Ordering::SeqCst);

        self.ring_doorbell_and_emulate()?;

        let mut completed = false;
        for _ in 0..VIRTIO_9P_POLL_MAX_SPINS {
            fence(Ordering::SeqCst);
            let cur_used = self.read_dma_u16(VIRTIO_9P_DMA_USED_PAGE_IDX, VRING_USED_IDX_OFF)?;
            if cur_used != self.last_used_idx {
                self.last_used_idx = cur_used;
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !completed {
            return Err(KernReturn::OperationTimedOut);
        }

        fence(Ordering::SeqCst);
        self.read_dma_page(
            VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX,
            VIRTIO_9P_RESP_DMA_OFFSET,
            &mut resp_out[..P9_HEADER_BYTES],
        )?;
        let hdr = P9HeaderWire::decode(&resp_out[..P9_HEADER_BYTES]).ok_or(KernReturn::Failure)?;
        let total_len = hdr.size as usize;
        if !(P9_HEADER_BYTES..=VIRTIO_9P_RESP_MAX_BYTES).contains(&total_len)
            || hdr.tag != expected_tag
        {
            return Err(KernReturn::Failure);
        }
        if total_len > P9_HEADER_BYTES {
            self.read_dma_page(
                VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX,
                VIRTIO_9P_RESP_DMA_OFFSET + P9_HEADER_BYTES,
                &mut resp_out[P9_HEADER_BYTES..total_len],
            )?;
        }
        Ok((hdr, total_len))
    }

    pub(crate) fn execute_tversion_vq0(
        &mut self,
        wire_msize: u32,
        resp_out: &mut [u8; VIRTIO_9P_RESP_MAX_BYTES],
    ) -> Result<(P9VersionWire, usize), KernReturn> {
        let req = P9VersionWire::new_tversion(wire_msize);
        let (hdr, resp_len) = self.execute_p9_pdu_vq0(&req.encode(), P9_NOTAG, resp_out)?;
        if hdr.ptype != P9_RVERSION {
            return Err(KernReturn::Failure);
        }
        let rver = P9VersionWire::decode(&resp_out[..resp_len]).ok_or(KernReturn::Failure)?;
        if rver.version != P9_VERSION_STR || rver.msize < P9_WIRE_MIN_MSIZE {
            return Err(KernReturn::NotSupported);
        }
        Ok((rver, resp_len))
    }

    pub(crate) fn init_hardware(
        &mut self,
        pci_bus: u8,
        aer_cap_offset: u16,
        ats_cap_offset: u16,
        passthrough_phys_addrs: Option<[u64; VIRTIO_9P_DMA_PAGES]>,
    ) -> Result<bool, KernReturn> {
        for page in 0..VIRTIO_9P_DMA_PAGES {
            self.clear_dma_page(page)?;
        }
        let c_off = self.layout.common_off;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, 0)?;
        self.bar4
            .write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_ACKNOWLEDGE)?;
        self.bar4.write_u8(
            c_off + COMMON_CFG_STATUS,
            VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
        )?;

        self.bar4.write_u32(c_off + COMMON_CFG_DFSELECT, 0)?;
        let feat_lo = self.bar4.read_u32(c_off + COMMON_CFG_DF)?;
        self.bar4.write_u32(c_off + COMMON_CFG_DFSELECT, 1)?;
        let feat_hi = self.bar4.read_u32(c_off + COMMON_CFG_DF)?;
        if (feat_hi & VIRTIO_F_VERSION_1_HI) == 0 {
            self.bar4
                .write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_FAILED)?;
            return Err(KernReturn::NotSupported);
        }

        let neg_lo = feat_lo & VIRTIO_9P_F_MOUNT_TAG;
        let neg_hi = feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
        self.bar4.write_u32(c_off + COMMON_CFG_GFSELECT, 0)?;
        self.bar4.write_u32(c_off + COMMON_CFG_GF, neg_lo)?;
        self.bar4.write_u32(c_off + COMMON_CFG_GFSELECT, 1)?;
        self.bar4.write_u32(c_off + COMMON_CFG_GF, neg_hi)?;

        let st_feat = VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, st_feat)?;
        if (self.bar4.read_u8(c_off + COMMON_CFG_STATUS)? & VIRTIO_STATUS_FEATURES_OK) == 0 {
            self.bar4
                .write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_FAILED)?;
            return Err(KernReturn::Failure);
        }

        let access_platform = (neg_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0;
        if let Some(phys) = passthrough_phys_addrs {
            if !access_platform || self._vtd_domain.is_some() {
                self.page_bus_addrs = phys;
            }
        }

        self.bar4
            .write_u16(c_off + COMMON_CFG_Q_SELECT, VIRTIO_9P_VQ_REQUESTS)?;
        let max_q = self.bar4.read_u16(c_off + COMMON_CFG_Q_SIZE)?;
        if max_q < 2 {
            self.bar4
                .write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_FAILED)?;
            return Err(KernReturn::NotSupported);
        }
        let q_size = max_q.min(VIRTIO_9P_QUEUE_SIZE_DEFAULT);
        self.bar4.write_u16(c_off + COMMON_CFG_Q_SIZE, q_size)?;
        let noff = self.bar4.read_u16(c_off + COMMON_CFG_Q_NOFF)?;

        let [desc_bus, avail_bus, used_bus, _] = self.page_bus_addrs;
        self.bar4
            .write_u32(c_off + COMMON_CFG_Q_DESCLO, desc_bus as u32)?;
        self.bar4
            .write_u32(c_off + COMMON_CFG_Q_DESCHI, (desc_bus >> 32) as u32)?;
        self.bar4
            .write_u32(c_off + COMMON_CFG_Q_AVAILLO, avail_bus as u32)?;
        self.bar4
            .write_u32(c_off + COMMON_CFG_Q_AVAILHI, (avail_bus >> 32) as u32)?;
        self.bar4
            .write_u32(c_off + COMMON_CFG_Q_USEDLO, used_bus as u32)?;
        self.bar4
            .write_u32(c_off + COMMON_CFG_Q_USEDHI, (used_bus >> 32) as u32)?;
        self.bar4.write_u16(c_off + COMMON_CFG_Q_ENABLE, 1)?;
        self.bar4
            .write_u8(c_off + COMMON_CFG_STATUS, st_feat | VIRTIO_STATUS_DRIVER_OK)?;

        self.qsize = q_size;
        self.q_notify_off = noff;
        self.avail_idx = 0;
        self.last_used_idx = 0;
        self.next_pair_idx = 0;
        self.next_rpc_tag = 1;

        let has_tag = (neg_lo & VIRTIO_9P_F_MOUNT_TAG) != 0;
        let cfg = self.read_mount_tag_consistent(has_tag)?;
        let mut resp_buf = [0u8; VIRTIO_9P_RESP_MAX_BYTES];
        let (rver, rver_len) = self.execute_tversion_vq0(P9_DEFAULT_MSIZE, &mut resp_buf)?;
        let boot_digest = compute_p9_rpc_digest(cfg.tag_slice(), &[&resp_buf[..rver_len]], 0);

        let effective_bus = if pci_bus == 0 {
            VIRTIO_9P_SECONDARY_BUS_DEFAULT
        } else {
            pci_bus
        };
        self.snap = Virtio9pTelemetry {
            online: true,
            vtd_domain_id: VTD_VIRTIO_9P_DOMAIN_ID,
            pci_bus: effective_bus,
            aer_cap_offset,
            ats_cap_offset,
            mount_tag_feature: has_tag,
            mount_tag: cfg.mount_tag,
            mount_tag_len: cfg.effective_len(),
            negotiated_msize: rver.msize,
            bar4_len_bytes: self.layout.bar_bytes as u64,
            iova_base: VIRTIO_9P_DMA_IOVA_BASE,
            completed_rpcs: 1,
            last_probe_op: VIRTIO_9P_PROBE_OP_TVERSION,
            last_reply_ptype: P9_RVERSION,
            last_root_qid: P9QidWire::default(),
            last_probe_digest: boot_digest,
        };
        Ok(access_platform)
    }
}

impl Drop for Virtio9pHwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self
                .bar4
                .write_u8(self.layout.common_off + COMMON_CFG_STATUS, 0);
        }
    }
}

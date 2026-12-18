//! `drv-pci-e1000-82545em` internal BAR0 MMIO CSR, `EERD` EEPROM, `MDIC` Marvell PHY, and
//! 64-bit Legacy Tx/Rx Descriptor Ring DMA state (`Em82545HwState`).

use crate::consts::*;
use crate::sim::{
    sanitize_mac, sync_passive_ram_read, sync_passive_ram_write, Em82545Aperture,
    PassiveRamEm82545State, ShadowDmaPages,
};
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_mach::KernReturn;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

pub(crate) struct Em82545HwState {
    pub(crate) bar0: Em82545Aperture,
    pub(crate) bar0_len_bytes: u64,
    pub(crate) _dma_pages: Vec<DmaCoherent<[u8; EM82545_DMA_PAGE_BYTES]>>,
    pub(crate) dma_ios: Option<[IoMem; EM82545_DMA_PAGES]>,
    pub(crate) shadow_dma: Option<Box<ShadowDmaPages>>,
    pub(crate) passive_ram: Option<PassiveRamEm82545State>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) page_bus_addrs: [u64; EM82545_DMA_PAGES],
    pub(crate) tx_tail: usize,
    pub(crate) last_tx_slot: usize,
    pub(crate) rx_cur: usize,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: Em82545Telemetry,
}

impl Em82545HwState {
    fn write_dma_page(&mut self, page: usize, off: usize, src: &[u8]) -> Result<(), KernReturn> {
        if page >= EM82545_DMA_PAGES || off.saturating_add(src.len()) > EM82545_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (i, &b) in src.iter().enumerate() { kfail(ios[page].write_u8(off + i, b))?; }
        } else if let Some(ref mut shadow) = self.shadow_dma {
            shadow[page][off..off + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    pub(crate) fn read_dma_page(&self, page: usize, off: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if page >= EM82545_DMA_PAGES || off.saturating_add(dst.len()) > EM82545_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (i, byte) in dst.iter_mut().enumerate() { *byte = kfail(ios[page].read_u8(off + i))?; }
        } else if let Some(ref shadow) = self.shadow_dma {
            dst.copy_from_slice(&shadow[page][off..off + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }

    fn clear_dma_page(&mut self, page: usize) -> Result<(), KernReturn> {
        let zeros = [0u8; 64];
        for off in (0..EM82545_DMA_PAGE_BYTES).step_by(64) { self.write_dma_page(page, off, &zeros)?; }
        Ok(())
    }

    fn mmio_write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        fence(Ordering::SeqCst);
        self.bar0.write_u32(off, val)?;
        if let (Em82545Aperture::Simulated(ref mut sim), Some(ref mut shadow)) = (&mut self.bar0, &mut self.shadow_dma) {
            if off == REG_TDT { sim.service_pending_dma(shadow, &self.page_bus_addrs)?; }
        } else if let (Some(ref mut pram), Some(ref mut shadow)) = (&mut self.passive_ram, &mut self.shadow_dma) {
            sync_passive_ram_write(&mut self.bar0, pram, shadow, &self.page_bus_addrs, off, val)?;
        }
        Ok(())
    }

    pub(crate) fn mmio_read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        if let Some(ref mut pram) = self.passive_ram {
            return sync_passive_ram_read(&mut self.bar0, pram, off);
        }
        self.bar0.read_u32(off)
    }

    fn read_eeprom_word_eerd(&mut self, word_addr: u8) -> Result<u16, KernReturn> {
        self.mmio_write_u32(REG_EERD, ((word_addr as u32) << EERD_ADDR_SHIFT) | EERD_START)?;
        for _ in 0..EM82545_MMIO_POLL_MAX_SPINS {
            let val = self.mmio_read_u32(REG_EERD)?;
            if (val & EERD_DONE) != 0 { return Ok(((val & EERD_DATA_MASK) >> EERD_DATA_SHIFT) as u16); }
            core::hint::spin_loop();
        }
        Err(KernReturn::OperationTimedOut)
    }

    fn read_mii_phy_reg(&mut self, phy_addr: u8, reg_addr: u8) -> Result<u16, KernReturn> {
        let cmd = MDIC_OP_READ
            | (((phy_addr as u32) & 0x1F) << MDIC_PHY_SHIFT)
            | (((reg_addr as u32) & 0x1F) << MDIC_REG_SHIFT);
        self.mmio_write_u32(REG_MDIC, cmd)?;
        for _ in 0..EM82545_MMIO_POLL_MAX_SPINS {
            let val = self.mmio_read_u32(REG_MDIC)?;
            if (val & MDIC_READY) != 0 {
                if (val & MDIC_ERROR) != 0 { return Err(KernReturn::Failure); }
                return Ok((val & MDIC_DATA_MASK) as u16);
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::OperationTimedOut)
    }

    pub(crate) fn probe_mac_and_phy(&mut self) -> Result<([u8; 6], u16, u16, u16, u16, u32), KernReturn> {
        let w0 = self.read_eeprom_word_eerd(0)?.to_le_bytes();
        let w1 = self.read_eeprom_word_eerd(1)?.to_le_bytes();
        let w2 = self.read_eeprom_word_eerd(2)?.to_le_bytes();
        let csum_w63 = self.read_eeprom_word_eerd(EEPROM_CHECKSUM_WORD_IDX)?;
        let mut raw_mac = [w0[0], w0[1], w1[0], w1[1], w2[0], w2[1]];

        if (raw_mac == [0u8; 6] || raw_mac == [0xFFu8; 6])
            && self.bar0_len_bytes >= (EM82545_RAL0_MIN_BAR_BYTES as u64)
        {
            let ral = self.mmio_read_u32(REG_RAL0)?.to_le_bytes();
            let rah = (self.mmio_read_u32(REG_RAH0)? as u16).to_le_bytes();
            raw_mac = [ral[0], ral[1], ral[2], ral[3], rah[0], rah[1]];
        }
        let mac = sanitize_mac(raw_mac);
        let bmsr = self.read_mii_phy_reg(MDIC_PHY_ADDR_MARVELL, MII_REG_BMSR)?;
        let phy_id1 = self.read_mii_phy_reg(MDIC_PHY_ADDR_MARVELL, MII_REG_PHYID1)?;
        let phy_id2 = self.read_mii_phy_reg(MDIC_PHY_ADDR_MARVELL, MII_REG_PHYID2)?;
        let status_reg = self.mmio_read_u32(REG_STATUS)?;
        Ok((mac, bmsr, phy_id1, phy_id2, csum_w63, status_reg))
    }

    fn arm_rx_ring(&mut self) -> Result<(), KernReturn> {
        let rx_ring_bus = self.page_bus_addrs[EM82545_DMA_RX_RING_PAGE_IDX];
        let rx_buf_bus = self.page_bus_addrs[EM82545_DMA_RX_BUF_PAGE_IDX];
        for slot in 0..EM82545_RING_SLOTS {
            let buf_off = ((slot % EM82545_BUF_SLOTS_PER_PAGE) * EM82545_FRAME_SLOT_BYTES) as u64;
            let rx_desc = E1000RxDescWire::new_armed(rx_buf_bus + buf_off);
            self.write_dma_page(EM82545_DMA_RX_RING_PAGE_IDX, slot * E1000RxDescWire::SIZE, &rx_desc.encode())?;
        }
        self.rx_cur = 0;
        self.mmio_write_u32(REG_RDBAL, rx_ring_bus as u32)?;
        self.mmio_write_u32(REG_RDBAH, (rx_ring_bus >> 32) as u32)?;
        self.mmio_write_u32(REG_RDLEN, EM82545_RING_BYTES as u32)?;
        self.mmio_write_u32(REG_RDH, 0)?;
        self.mmio_write_u32(REG_RDT, (EM82545_RING_SLOTS - 1) as u32)?;
        self.mmio_write_u32(REG_RCTL, RCTL_DEFAULT_2048)
    }

    fn arm_tx_ring(&mut self) -> Result<(), KernReturn> {
        let tx_ring_bus = self.page_bus_addrs[EM82545_DMA_TX_RING_PAGE_IDX];
        self.tx_tail = 0;
        self.last_tx_slot = 0;
        self.mmio_write_u32(REG_TDBAL, tx_ring_bus as u32)?;
        self.mmio_write_u32(REG_TDBAH, (tx_ring_bus >> 32) as u32)?;
        self.mmio_write_u32(REG_TDLEN, EM82545_RING_BYTES as u32)?;
        self.mmio_write_u32(REG_TDH, 0)?;
        self.mmio_write_u32(REG_TDT, 0)?;
        self.mmio_write_u32(REG_TIPG, TIPG_IEEE_802_3_DEFAULT)?;
        self.mmio_write_u32(REG_TCTL, TCTL_DEFAULT_1000FD)
    }

    pub(crate) fn init_hardware(&mut self, pci_bus: u8) -> Result<(), KernReturn> {
        for page in 0..EM82545_DMA_PAGES { self.clear_dma_page(page)?; }
        self.mmio_write_u32(REG_IMC, IMC_DISABLE_ALL)?;
        let ctrl0 = self.mmio_read_u32(REG_CTRL)?;
        self.mmio_write_u32(REG_CTRL, ctrl0 | CTRL_RST)?;
        let mut reset_cleared = false;
        for _ in 0..EM82545_MMIO_POLL_MAX_SPINS {
            if (self.mmio_read_u32(REG_CTRL)? & CTRL_RST) == 0 {
                reset_cleared = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !reset_cleared { return Err(KernReturn::OperationTimedOut); }

        self.mmio_write_u32(REG_IMC, IMC_DISABLE_ALL)?;
        let _ = self.mmio_read_u32(REG_ICR)?;

        let ctrl1 = self.mmio_read_u32(REG_CTRL)?;
        self.mmio_write_u32(REG_CTRL, (ctrl1 | CTRL_SLU | CTRL_ASDE | CTRL_FD) & !CTRL_LRST)?;

        let (mac, bmsr, phy_id1, phy_id2, csum_w63, status_reg) = self.probe_mac_and_phy()?;
        if self.bar0_len_bytes >= (EM82545_RAL0_MIN_BAR_BYTES as u64) {
            for mta_off in (REG_MTA_BASE..REG_MTA_END).step_by(4) { self.mmio_write_u32(mta_off, 0)?; }
            let ral = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
            let rah = RAH_AV | (u16::from_le_bytes([mac[4], mac[5]]) as u32);
            self.mmio_write_u32(REG_RAL0, ral)?;
            self.mmio_write_u32(REG_RAH0, rah)?;
        }

        self.arm_rx_ring()?;
        self.arm_tx_ring()?;

        let live_status = self.mmio_read_u32(REG_STATUS).unwrap_or(status_reg);
        let link_up = (live_status & STATUS_LU) != 0 || (bmsr & MII_BMSR_LINK_STATUS) != 0;
        let speed_mbps = decode_status_speed_mbps(live_status);
        let effective_bus = if pci_bus == 0 { EM82545_SECONDARY_BUS_DEFAULT } else { pci_bus };

        self.snap = Em82545Telemetry {
            online: true, vtd_domain_id: VTD_E1000_82545EM_DOMAIN_ID, pci_bus: effective_bus,
            link_up, link_speed_mbps: speed_mbps, mac_addr: mac, bar0_len_bytes: self.bar0_len_bytes,
            iova_base: EM82545_DMA_IOVA_BASE, status_reg: live_status, phy_id1, phy_id2,
            mdi_bmsr: bmsr, eeprom_checksum: csum_w63, dma_ops_completed: 1,
            tx_packets: 0, tx_bytes: 0, rx_packets: 0, last_probe_op: 0,
            last_probe_result: pack_phy_mac_sig(phy_id1, phy_id2, mac),
        };
        Ok(())
    }

    pub(crate) fn execute_tx_dma_frame(&mut self, frame: &[u8]) -> Result<(usize, usize), KernReturn> {
        let frame_len = frame.len();
        if !(EM82545_ETH_HDR_MIN_BYTES..=EM82545_ETH_RAW_MAX_BYTES).contains(&frame_len) {
            return Err(KernReturn::InvalidArgument);
        }
        let wire_len = frame_len.max(EM82545_ETH_MIN_WIRE_BYTES);
        let slot = self.tx_tail;
        let buf_off = (slot % EM82545_BUF_SLOTS_PER_PAGE) * EM82545_FRAME_SLOT_BYTES;
        let desc_off = slot * E1000TxDescWire::SIZE;

        self.write_dma_page(EM82545_DMA_TX_BUF_PAGE_IDX, buf_off, frame)?;
        if wire_len > frame_len {
            let pad = [0u8; EM82545_ETH_MIN_WIRE_BYTES];
            self.write_dma_page(EM82545_DMA_TX_BUF_PAGE_IDX, buf_off + frame_len, &pad[..wire_len - frame_len])?;
        }

        let buf_iova = self.page_bus_addrs[EM82545_DMA_TX_BUF_PAGE_IDX] + (buf_off as u64);
        let tx_desc = E1000TxDescWire::new_legacy_eop(buf_iova, wire_len as u16);
        self.write_dma_page(EM82545_DMA_TX_RING_PAGE_IDX, desc_off, &tx_desc.encode())?;

        let next_tail = (slot + 1) % EM82545_RING_SLOTS;
        self.tx_tail = next_tail;
        self.last_tx_slot = slot;
        self.mmio_write_u32(REG_TDT, next_tail as u32)?;

        let mut dd_seen = false;
        for _ in 0..EM82545_DMA_POLL_MAX_SPINS {
            fence(Ordering::SeqCst);
            let mut raw = [0u8; E1000TxDescWire::SIZE];
            self.read_dma_page(EM82545_DMA_TX_RING_PAGE_IDX, desc_off, &mut raw)?;
            if E1000TxDescWire::decode(&raw).is_some_and(|wb| wb.is_done()) {
                dd_seen = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !dd_seen { return Err(KernReturn::OperationTimedOut); }
        let _ = self.mmio_read_u32(REG_ICR)?;
        Ok((slot, wire_len))
    }

    pub(crate) fn poll_rx_ring(&mut self) -> Option<Vec<u8>> {
        let slot = self.rx_cur;
        let desc_off = slot * E1000RxDescWire::SIZE;
        let mut raw = [0u8; E1000RxDescWire::SIZE];
        self.read_dma_page(EM82545_DMA_RX_RING_PAGE_IDX, desc_off, &mut raw).ok()?;
        let desc = E1000RxDescWire::decode(&raw)?;
        if !desc.is_done() { return None; }

        let pkt_len = (desc.length as usize).min(EM82545_FRAME_SLOT_BYTES);
        let buf_off = (slot % EM82545_BUF_SLOTS_PER_PAGE) * EM82545_FRAME_SLOT_BYTES;
        let mut out = vec![0u8; pkt_len];
        self.read_dma_page(EM82545_DMA_RX_BUF_PAGE_IDX, buf_off, &mut out).ok()?;

        let rearmed = E1000RxDescWire::new_armed(self.page_bus_addrs[EM82545_DMA_RX_BUF_PAGE_IDX] + (buf_off as u64));
        self.write_dma_page(EM82545_DMA_RX_RING_PAGE_IDX, desc_off, &rearmed.encode()).ok()?;
        self.rx_cur = (slot + 1) % EM82545_RING_SLOTS;
        let _ = self.mmio_write_u32(REG_RDT, slot as u32);
        let _ = self.mmio_read_u32(REG_ICR);
        Some(out)
    }
}

impl Drop for Em82545HwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar0.write_u32(REG_IMC, IMC_DISABLE_ALL);
            let _ = self.bar0.write_u32(REG_RCTL, 0);
            let _ = self.bar0.write_u32(REG_TCTL, 0);
        }
    }
}

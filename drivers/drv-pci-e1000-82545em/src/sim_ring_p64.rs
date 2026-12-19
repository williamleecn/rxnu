#![forbid(unsafe_code)]

//! MMIO write dispatch and Bus-Master TX/RX descriptor ring engines for `Em82545EngineCore`.

use rxnu_mach::KernReturn;

use super::{Em82545EngineCore, ShadowDmaPages};
use crate::consts::*;

fn resolve_shadow_iova(
    page_bus_addrs: &[u64; EM82545_DMA_PAGES],
    iova: u64,
    needed_bytes: usize,
) -> Option<(usize, usize)> {
    for (idx, &base) in page_bus_addrs.iter().enumerate() {
        if iova >= base && iova < base + (EM82545_DMA_PAGE_BYTES as u64) {
            let off = (iova - base) as usize;
            if off.saturating_add(needed_bytes) <= EM82545_DMA_PAGE_BYTES {
                return Some((idx, off));
            }
        }
    }
    None
}

impl Em82545EngineCore {
    pub fn handle_mmio_write(&mut self, off: usize, val: u32) {
        match off {
            REG_CTRL => {
                if (val & CTRL_RST) != 0 {
                    self.reset_mac_and_phy();
                } else {
                    self.ctrl = val & !CTRL_RST;
                    if (val & CTRL_SLU) != 0 && self.cfg_link_up {
                        self.status |= STATUS_LU;
                    }
                }
            }
            REG_EERD => {
                let addr = ((val >> EERD_ADDR_SHIFT) & 0xFF) as usize;
                if (val & EERD_START) != 0 {
                    let data = if addr < EEPROM_93C46_WORDS { self.eeprom[addr] } else { 0 };
                    self.eerd = ((addr as u32) << EERD_ADDR_SHIFT)
                        | EERD_DONE
                        | ((data as u32) << EERD_DATA_SHIFT);
                } else {
                    self.eerd = val;
                }
            }
            REG_CTRL_EXT => self.ctrl_ext = val,
            REG_MDIC => {
                let phy = ((val >> MDIC_PHY_SHIFT) & 0x1F) as u8;
                let reg = ((val >> MDIC_REG_SHIFT) & 0x1F) as usize;
                let op = val & (0x3 << 26);
                if phy != MDIC_PHY_ADDR_MARVELL {
                    self.mdic = (val & !MDIC_DATA_MASK) | MDIC_READY | MDIC_ERROR;
                } else if op == MDIC_OP_READ {
                    let data = self.phy_regs[reg] as u32;
                    self.mdic = (val & !(MDIC_DATA_MASK | MDIC_ERROR)) | MDIC_READY | data;
                } else if op == MDIC_OP_WRITE {
                    let data = (val & MDIC_DATA_MASK) as u16;
                    if reg != (MII_REG_BMSR as usize)
                        && reg != (MII_REG_PHYID1 as usize)
                        && reg != (MII_REG_PHYID2 as usize)
                    {
                        self.phy_regs[reg] = data;
                    }
                    self.mdic = (val & !MDIC_ERROR) | MDIC_READY;
                } else {
                    self.mdic = val | MDIC_READY;
                }
            }
            REG_VET => self.vet = val,
            REG_ICR => self.icr &= !val,
            REG_ITR => self.itr = val & 0xFFFF,
            REG_ICS => self.icr |= val,
            REG_IMS => self.ims |= val,
            REG_IMC => self.ims &= !val,
            REG_RCTL => self.rctl = val,
            REG_TCTL => self.tctl = val,
            REG_TIPG => self.tipg = val,
            REG_PBA => self.pba = val,
            REG_RDBAL => self.rdbal = val & !0xF,
            REG_RDBAH => self.rdbah = val,
            REG_RDLEN => self.rdlen = val & 0x000F_FF80,
            REG_RDH => self.rdh = val & 0xFFFF,
            REG_RDT => self.rdt = val & 0xFFFF,
            REG_TDBAL => self.tdbal = val & !0xF,
            REG_TDBAH => self.tdbah = val,
            REG_TDLEN => self.tdlen = val & 0x000F_FF80,
            REG_TDH => self.tdh = val & 0xFFFF,
            REG_TDT => {
                self.tdt = val & 0xFFFF;
                self.pending_tx_kick = true;
            }
            REG_RAL0 => {
                self.ral0 = val;
                let b = val.to_le_bytes();
                self.active_mac[0..4].copy_from_slice(&b);
            }
            REG_RAH0 => {
                self.rah0 = val;
                let b = (val as u16).to_le_bytes();
                self.active_mac[4..6].copy_from_slice(&b);
            }
            _ => {}
        }
    }

    pub fn service_tx_ring(
        &mut self,
        shadow_dma: &mut ShadowDmaPages,
        page_bus_addrs: &[u64; EM82545_DMA_PAGES],
    ) -> Result<(), KernReturn> {
        if !self.pending_tx_kick {
            return Ok(());
        }
        self.pending_tx_kick = false;
        if (self.tctl & TCTL_EN) == 0 || self.tdlen < (E1000TxDescWire::SIZE as u32) {
            return Ok(());
        }
        let num_slots = self.tdlen / (E1000TxDescWire::SIZE as u32);
        if num_slots == 0 || self.tdt >= num_slots {
            return Err(KernReturn::InvalidArgument);
        }
        let ring_base = ((self.tdbah as u64) << 32) | (self.tdbal as u64);

        for _ in 0..(num_slots as usize) {
            if self.tdh == self.tdt {
                break;
            }
            let desc_iova = ring_base + (self.tdh as u64) * (E1000TxDescWire::SIZE as u64);
            let (d_pg, d_off) =
                resolve_shadow_iova(page_bus_addrs, desc_iova, E1000TxDescWire::SIZE)
                    .ok_or(KernReturn::Failure)?;
            let mut desc =
                E1000TxDescWire::decode(&shadow_dma[d_pg][d_off..d_off + E1000TxDescWire::SIZE])
                    .ok_or(KernReturn::Failure)?;
            let pkt_len = desc.length as usize;
            if pkt_len == 0 || pkt_len > EM82545_FRAME_SLOT_BYTES {
                return Err(KernReturn::InvalidArgument);
            }
            let _ = resolve_shadow_iova(page_bus_addrs, desc.buffer_addr, pkt_len)
                .ok_or(KernReturn::Failure)?;

            if (desc.cmd & TX_CMD_RS) != 0 {
                desc.status |= TX_STA_DD;
            }
            shadow_dma[d_pg][d_off..d_off + E1000TxDescWire::SIZE].copy_from_slice(&desc.encode());
            self.tdh = (self.tdh + 1) % num_slots;
            self.tpt = self.tpt.wrapping_add(1);
            self.gptc = self.gptc.wrapping_add(1);
            let next_bytes = (((self.gotch as u64) << 32) | (self.gotcl as u64))
                .wrapping_add(pkt_len as u64);
            self.gotcl = next_bytes as u32;
            self.gotch = (next_bytes >> 32) as u32;
            self.icr |= ICR_TXDW | ICR_TXQE;
        }
        Ok(())
    }

    pub fn inject_rx_frame(
        &mut self,
        shadow_dma: &mut ShadowDmaPages,
        page_bus_addrs: &[u64; EM82545_DMA_PAGES],
        frame: &[u8],
    ) -> Result<(), KernReturn> {
        if frame.is_empty() || frame.len() > EM82545_FRAME_SLOT_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if (self.rctl & RCTL_EN) == 0 || self.rdlen < (E1000RxDescWire::SIZE as u32) {
            return Err(KernReturn::NotSupported);
        }
        let num_slots = self.rdlen / (E1000RxDescWire::SIZE as u32);
        if num_slots == 0 || self.rdh == self.rdt {
            return Err(KernReturn::NoSpace);
        }
        let ring_base = ((self.rdbah as u64) << 32) | (self.rdbal as u64);
        let desc_iova = ring_base + (self.rdh as u64) * (E1000RxDescWire::SIZE as u64);
        let (d_pg, d_off) = resolve_shadow_iova(page_bus_addrs, desc_iova, E1000RxDescWire::SIZE)
            .ok_or(KernReturn::Failure)?;
        let mut desc =
            E1000RxDescWire::decode(&shadow_dma[d_pg][d_off..d_off + E1000RxDescWire::SIZE])
                .ok_or(KernReturn::Failure)?;
        let (b_pg, b_off) = resolve_shadow_iova(page_bus_addrs, desc.buffer_addr, frame.len())
            .ok_or(KernReturn::Failure)?;
        shadow_dma[b_pg][b_off..b_off + frame.len()].copy_from_slice(frame);
        desc.length = frame.len() as u16;
        desc.status = RX_STA_DD | RX_STA_EOP | RX_STA_IXSM;
        desc.errors = 0;
        shadow_dma[d_pg][d_off..d_off + E1000RxDescWire::SIZE].copy_from_slice(&desc.encode());
        self.rdh = (self.rdh + 1) % num_slots;
        self.tpr = self.tpr.wrapping_add(1);
        self.icr |= ICR_RXT0;
        Ok(())
    }
}

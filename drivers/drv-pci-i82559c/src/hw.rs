//! `drv-pci-i82559c` internal SCB CSR, `93C46` EEPROM, MII PHY, `PORT_SELFTEST`, and
//! `CU`/`RU` Bus-Master DMA hardware state (`I82559cHwState`).

use crate::consts::*;
use crate::sim::{
    sanitize_mac, service_passive_ram_scb_op, I82559cAperture, PassiveRamI82559cState,
    ShadowDmaPages,
};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

pub(crate) struct I82559cHwState {
    pub(crate) bar0: I82559cAperture,
    pub(crate) _bar2_flash: Option<Revocable<IoMem>>,
    pub(crate) bar0_len_bytes: u64,
    pub(crate) bar2_flash_len_bytes: u64,
    pub(crate) _dma_pages: Vec<DmaCoherent<[u8; I82559C_DMA_PAGE_BYTES]>>,
    pub(crate) dma_ios: Option<[IoMem; I82559C_DMA_PAGES]>,
    pub(crate) shadow_dma: Option<Box<ShadowDmaPages>>,
    pub(crate) passive_ram: Option<PassiveRamI82559cState>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) page_bus_addrs: [u64; I82559C_DMA_PAGES],
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: I82559cTelemetry,
}

impl I82559cHwState {
    pub(crate) fn write_dma_page(&mut self, page: usize, off: usize, src: &[u8]) -> Result<(), KernReturn> {
        if page >= I82559C_DMA_PAGES || off.saturating_add(src.len()) > I82559C_DMA_PAGE_BYTES {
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
        if page >= I82559C_DMA_PAGES || off.saturating_add(dst.len()) > I82559C_DMA_PAGE_BYTES {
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

    fn read_dma_u16(&self, page: usize, off: usize) -> Result<u16, KernReturn> {
        let mut b = [0u8; 2];
        self.read_dma_page(page, off, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }

    pub(crate) fn read_dma_u32(&self, page: usize, off: usize) -> Result<u32, KernReturn> {
        let mut b = [0u8; 4];
        self.read_dma_page(page, off, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn clear_dma_page(&mut self, page: usize) -> Result<(), KernReturn> {
        let zeros = [0u8; 64];
        for off in (0..I82559C_DMA_PAGE_BYTES).step_by(64) { self.write_dma_page(page, off, &zeros)?; }
        Ok(())
    }

    fn sync_emulator_after_mmio(&mut self, port_w: Option<u32>, cmd_w: Option<u8>, mdi_w: Option<u32>) -> Result<(), KernReturn> {
        if let (I82559cAperture::Simulated(ref mut sim), Some(ref mut shadow)) = (&mut self.bar0, &mut self.shadow_dma) {
            sim.service_pending_dma(shadow, &self.page_bus_addrs)?;
        } else if let (Some(ref mut pram), Some(ref mut shadow)) = (&mut self.passive_ram, &mut self.shadow_dma) {
            service_passive_ram_scb_op(&mut self.bar0, pram, shadow, &self.page_bus_addrs, port_w, cmd_w, mdi_w)?;
        }
        Ok(())
    }

    fn write_port(&mut self, port_val: u32) -> Result<(), KernReturn> {
        fence(Ordering::SeqCst);
        self.bar0.write_u32(SCB_PORT, port_val)?;
        let _ = self.bar0.read_u16(SCB_STATUS)?;
        self.sync_emulator_after_mmio(Some(port_val), None, None)
    }

    fn wait_scb_cmd_ready(&self) -> Result<(), KernReturn> {
        for _ in 0..I82559C_SCB_POLL_MAX_SPINS {
            if self.bar0.read_u8(SCB_CMD)? == 0 { return Ok(()); }
            core::hint::spin_loop();
        }
        Err(KernReturn::OperationTimedOut)
    }

    fn issue_scb_cmd(&mut self, pointer: u32, cmd: u8) -> Result<(), KernReturn> {
        self.wait_scb_cmd_ready()?;
        self.bar0.write_u32(SCB_POINTER, pointer)?;
        fence(Ordering::SeqCst);
        self.bar0.write_u8(SCB_CMD, cmd)?;
        self.sync_emulator_after_mmio(None, Some(cmd), None)?;
        self.wait_scb_cmd_ready()
    }

    fn read_mii_reg(&mut self, phy: u8, reg: u8) -> Result<u16, KernReturn> {
        let ctrl = MDI_OP_READ | (((phy as u32) & 0x1F) << MDI_PHY_SHIFT) | (((reg as u32) & 0x1F) << MDI_REG_SHIFT);
        self.bar0.write_u32(SCB_MDI_CTRL, ctrl)?;
        self.sync_emulator_after_mmio(None, None, Some(ctrl))?;
        for _ in 0..I82559C_SCB_POLL_MAX_SPINS {
            let v = self.bar0.read_u32(SCB_MDI_CTRL)?;
            if (v & MDI_READY) != 0 { return Ok((v & MDI_DATA_MASK) as u16); }
            core::hint::spin_loop();
        }
        Err(KernReturn::OperationTimedOut)
    }

    fn read_eeprom_word_93c46(&mut self, word_addr: u16) -> Result<u16, KernReturn> {
        self.bar0.write_u16(SCB_EEPROM_CTRL, EEPROM_EECS)?;
        let cmd_bits = (EEPROM_READ_OPCODE << EEPROM_93C46_ADDR_BITS) | (word_addr & 0x3F);
        for shift in (0..(3 + EEPROM_93C46_ADDR_BITS)).rev() {
            let di = if ((cmd_bits >> shift) & 1) != 0 { EEPROM_EEDI } else { 0 };
            self.bar0.write_u16(SCB_EEPROM_CTRL, EEPROM_EECS | di)?;
            self.bar0.write_u16(SCB_EEPROM_CTRL, EEPROM_EECS | di | EEPROM_EESK)?;
            self.bar0.write_u16(SCB_EEPROM_CTRL, EEPROM_EECS | di)?;
        }
        let mut out_word = 0u16;
        for _ in 0..16 {
            self.bar0.write_u16(SCB_EEPROM_CTRL, EEPROM_EECS | EEPROM_EESK)?;
            let ctrl = self.bar0.read_u16(SCB_EEPROM_CTRL)?;
            out_word = (out_word << 1) | u16::from((ctrl & EEPROM_EEDO) != 0);
            self.bar0.write_u16(SCB_EEPROM_CTRL, EEPROM_EECS)?;
        }
        self.bar0.write_u16(SCB_EEPROM_CTRL, 0)?;
        Ok(out_word)
    }

    fn probe_station_mac(&mut self) -> Result<[u8; 6], KernReturn> {
        let w0 = self.read_eeprom_word_93c46(0)?.to_le_bytes();
        let w1 = self.read_eeprom_word_93c46(1)?.to_le_bytes();
        let w2 = self.read_eeprom_word_93c46(2)?.to_le_bytes();
        Ok(sanitize_mac([w0[0], w0[1], w1[0], w1[1], w2[0], w2[1]]))
    }

    fn poll_cb_done_ok(&self, cbl_off: usize) -> Result<u16, KernReturn> {
        for _ in 0..I82559C_DMA_POLL_MAX_SPINS {
            fence(Ordering::SeqCst);
            let st = self.read_dma_u16(I82559C_DMA_CBL_PAGE_IDX, cbl_off)?;
            if (st & CB_STATUS_C) != 0 {
                return if (st & CB_STATUS_OK) != 0 { Ok(st) } else { Err(KernReturn::Failure) };
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::OperationTimedOut)
    }

    fn ack_scb_interrupt_status(&mut self) -> Result<u16, KernReturn> {
        let st = self.bar0.read_u16(SCB_STATUS)?;
        if (st & SCB_STAT_ACK_MASK) != 0 { self.bar0.write_u16(SCB_STATUS, st & SCB_STAT_ACK_MASK)?; }
        self.bar0.read_u16(SCB_STATUS)
    }

    pub(crate) fn execute_selftest_and_cu_setup(&mut self, mac: [u8; 6]) -> Result<(SelfTestWire, u32), KernReturn> {
        self.write_dma_page(I82559C_DMA_SELFTEST_PAGE_IDX, SELFTEST_BLOCK_OFFSET, &SelfTestWire::pending().encode())?;
        let st_bus_u32 = (self.page_bus_addrs[I82559C_DMA_SELFTEST_PAGE_IDX] & 0xFFFF_FFF0) as u32;
        self.write_port(st_bus_u32 | PORT_SELFTEST)?;

        let mut st_res = SelfTestWire::pending();
        for _ in 0..I82559C_DMA_POLL_MAX_SPINS {
            fence(Ordering::SeqCst);
            let mut raw = [0u8; SelfTestWire::SIZE];
            self.read_dma_page(I82559C_DMA_SELFTEST_PAGE_IDX, SELFTEST_BLOCK_OFFSET, &mut raw)?;
            if let Some(decoded) = SelfTestWire::decode(&raw) {
                if decoded.results != SELFTEST_PENDING_RESULTS {
                    st_res = decoded;
                    break;
                }
            }
            core::hint::spin_loop();
        }
        if !st_res.is_passed() { return Err(KernReturn::Failure); }

        self.write_port(PORT_SELECTIVE_RESET)?;
        self.bar0.write_u8(SCB_INT_MASK, SCB_INT_MASK_M)?;
        self.issue_scb_cmd(0, CU_LOAD_BASE)?;
        self.issue_scb_cmd(0, RU_LOAD_BASE)?;

        let cbl_page_bus = (self.page_bus_addrs[I82559C_DMA_CBL_PAGE_IDX] & 0xFFFF_FFFF) as u32;
        let dump_page_bus = (self.page_bus_addrs[I82559C_DMA_DUMP_PAGE_IDX] & 0xFFFF_FFFF) as u32;

        self.write_dma_page(I82559C_DMA_CBL_PAGE_IDX, CBL_IA_SETUP_OFFSET, &CmdIASetupWire::new_el(mac).encode())?;
        self.issue_scb_cmd(cbl_page_bus + (CBL_IA_SETUP_OFFSET as u32), CU_START)?;
        self.poll_cb_done_ok(CBL_IA_SETUP_OFFSET)?;

        self.write_dma_page(I82559C_DMA_CBL_PAGE_IDX, CBL_CONFIGURE_OFFSET, &CmdConfigureWire::new_default_el().encode())?;
        self.issue_scb_cmd(cbl_page_bus + (CBL_CONFIGURE_OFFSET as u32), CU_START)?;
        self.poll_cb_done_ok(CBL_CONFIGURE_OFFSET)?;

        let mut dump_cb = CmdDumpWire::new_el(dump_page_bus);
        dump_cb.status = CB_STATUS_DONE_OK;
        self.write_dma_page(I82559C_DMA_CBL_PAGE_IDX, CBL_DUMP_OFFSET, &dump_cb.encode())?;
        self.clear_dma_page(I82559C_DMA_DUMP_PAGE_IDX)?;
        self.issue_scb_cmd(dump_page_bus, CU_LOAD_DUMP_ADDR)?;
        self.issue_scb_cmd(0, CU_DUMP_STATS)?;

        let mut dump_ok = false;
        for _ in 0..I82559C_DMA_POLL_MAX_SPINS {
            fence(Ordering::SeqCst);
            let m64 = self.read_dma_u32(I82559C_DMA_DUMP_PAGE_IDX, I82559C_STATS_DUMP_MARKER_OFFSET)?;
            let m596 = self.read_dma_u32(I82559C_DMA_DUMP_PAGE_IDX, I82559C_CMD_DUMP_MARKER_OFFSET)?;
            if m64 == I82559C_DUMP_COMPLETE_MARKER || m596 == I82559C_DUMP_COMPLETE_MARKER {
                dump_ok = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !dump_ok { return Err(KernReturn::OperationTimedOut); }

        let rxfd = RxFdWire::new_simplified_el(RFA_RXFD_BUF_BYTES as u16);
        self.write_dma_page(I82559C_DMA_RFA_TX_PAGE_IDX, RFA_RXFD_OFFSET, &rxfd.encode())?;
        let rfa_bus = (self.page_bus_addrs[I82559C_DMA_RFA_TX_PAGE_IDX] & 0xFFFF_FFFF) as u32;
        self.issue_scb_cmd(rfa_bus + (RFA_RXFD_OFFSET as u32), RU_START)?;
        let _ = self.ack_scb_interrupt_status()?;
        Ok((st_res, 3))
    }

    pub(crate) fn execute_tx_simplified(&mut self, frame_bytes: &[u8]) -> Result<usize, KernReturn> {
        let frame_len = frame_bytes.len();
        if !(I82559C_ETH_MIN_FRAME_BYTES..=I82559C_ETH_MAX_FRAME_BYTES).contains(&frame_len) {
            return Err(KernReturn::InvalidArgument);
        }
        let wire_len = frame_len.max(I82559C_ETH_MIN_WIRE_BYTES);

        self.write_dma_page(I82559C_DMA_RFA_TX_PAGE_IDX, TX_PAYLOAD_BUF_OFFSET, frame_bytes)?;
        self.write_dma_page(I82559C_DMA_CBL_PAGE_IDX, CBL_TXCB_INLINE_FRAME_OFFSET, frame_bytes)?;
        if wire_len > frame_len {
            let pad = [0u8; I82559C_ETH_MIN_WIRE_BYTES];
            let pad_slice = &pad[..wire_len - frame_len];
            self.write_dma_page(I82559C_DMA_RFA_TX_PAGE_IDX, TX_PAYLOAD_BUF_OFFSET + frame_len, pad_slice)?;
            self.write_dma_page(I82559C_DMA_CBL_PAGE_IDX, CBL_TXCB_INLINE_FRAME_OFFSET + frame_len, pad_slice)?;
        }

        let txcb = TxCbWire::new_simplified_el(wire_len as u16);
        self.write_dma_page(I82559C_DMA_CBL_PAGE_IDX, CBL_TXCB_OFFSET, &txcb.encode())?;
        let txcb_bus = ((self.page_bus_addrs[I82559C_DMA_CBL_PAGE_IDX] & 0xFFFF_FFFF) as u32) + (CBL_TXCB_OFFSET as u32);
        self.issue_scb_cmd(txcb_bus, CU_START)?;
        self.poll_cb_done_ok(CBL_TXCB_OFFSET)?;
        self.snap.scb_status = self.ack_scb_interrupt_status()?;
        Ok(wire_len)
    }

    pub(crate) fn init_hardware(&mut self, pci_bus: u8) -> Result<(), KernReturn> {
        for page in 0..I82559C_DMA_PAGES { self.clear_dma_page(page)?; }
        self.write_port(PORT_SOFTWARE_RESET)?;
        let mac = self.probe_station_mac()?;
        let bmsr = self.read_mii_reg(MDI_PHY_ADDR_DEFAULT, MII_REG_BMSR)?;
        let link_up = bmsr != u16::MAX && (bmsr & MII_BMSR_LINK_STATUS) != 0;
        let speed_mbps = if bmsr != u16::MAX && (bmsr & (MII_BMSR_100TX_FD | MII_BMSR_100TX_HD)) == 0 && bmsr != 0 {
            I82559C_SPEED_10M_MBPS
        } else {
            I82559C_SPEED_100M_MBPS
        };
        let (selftest, cu_done) = self.execute_selftest_and_cu_setup(mac)?;
        let scb_st = self.bar0.read_u16(SCB_STATUS)?;
        let effective_bus = if pci_bus == 0 { I82559C_SECONDARY_BUS_DEFAULT } else { pci_bus };

        self.snap = I82559cTelemetry {
            online: true, vtd_domain_id: VTD_I82559C_DOMAIN_ID, pci_bus: effective_bus,
            link_up, link_speed_mbps: speed_mbps, mac_addr: mac,
            bar0_len_bytes: self.bar0_len_bytes, bar2_flash_len_bytes: self.bar2_flash_len_bytes,
            iova_base: I82559C_DMA_IOVA_BASE, selftest_signature: selftest.signature,
            selftest_status: selftest.results, scb_status: scb_st, mdi_bmsr: bmsr,
            cu_cmds_completed: cu_done, tx_packets: 0, tx_bytes: 0, last_probe_op: 0, last_echo_cookie: 0,
        };
        Ok(())
    }
}

impl Drop for I82559cHwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar0.write_u8(SCB_INT_MASK, SCB_INT_MASK_M);
            let _ = self.bar0.write_u32(SCB_PORT, PORT_SOFTWARE_RESET);
        }
    }
}

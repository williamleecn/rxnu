#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-e1000-82545em` — Secondary PCIe `Bus 7` (`07:00.0` behind `00:1e.6` `pcie-root-port`
//! `rp7` `1b36:000c`, completing the entire 8-bus `Bus 0..=7` ECAM window) Intel `82545EM` Copper
//! Gigabit Ethernet Controller / Darwin `AppleIntel8254XEthernet` (`e1000-82545em` `8086:100f`
//! `en6`, pure `128 KiB` `BAR0` 32-bit MMIO CSR + `EERD` `93C46` EEPROM + `MDIC` Marvell `88E1011`
//! MII PHY + 64-bit Tx/Rx Descriptor Rings under Intel VT-d Domain `40`, `SID = 0x0700`,
//! `IOVA = 0x5100_0000`, Stage M199 `v38.4.0`).

extern crate alloc;

pub mod consts;
pub mod sim;
pub use consts::*;
pub use sim::{
    seed_ram_backed_bar0_window, Em82545Aperture, Em82545EngineCore, PassiveRamEm82545State,
    ShadowDmaPages, SimulatedEm82545Bar0,
};

use crate::sim::{map_em82545_bar0, sanitize_mac, sync_passive_ram_read, sync_passive_ram_write};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use core::sync::atomic::{fence, Ordering};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Exact PCI match rule table binding ONLY Intel `82545EM` Copper GbE (`8086:100f`).
pub static E1000_82545EM_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(PCI_VENDOR_ID_INTEL, E1000_82545EM_DEVICE_ID)];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> { res.map_err(|_| KernReturn::Failure) }

struct Em82545HwState {
    bar0: Em82545Aperture,
    bar0_len_bytes: u64,
    _dma_pages: Vec<DmaCoherent<[u8; EM82545_DMA_PAGE_BYTES]>>,
    dma_ios: Option<[IoMem; EM82545_DMA_PAGES]>,
    shadow_dma: Option<Box<ShadowDmaPages>>,
    passive_ram: Option<PassiveRamEm82545State>,
    _vtd_domain: Option<VtdDomain>,
    page_bus_addrs: [u64; EM82545_DMA_PAGES],
    tx_tail: usize,
    last_tx_slot: usize,
    rx_cur: usize,
    last_vtd_fsts: u32,
    snap: Em82545Telemetry,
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

    fn read_dma_page(&self, page: usize, off: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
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

    fn mmio_read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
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

    fn probe_mac_and_phy(&mut self) -> Result<([u8; 6], u16, u16, u16, u16, u32), KernReturn> {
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

    fn init_hardware(&mut self, pci_bus: u8) -> Result<(), KernReturn> {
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

    fn execute_tx_dma_frame(&mut self, frame: &[u8]) -> Result<(usize, usize), KernReturn> {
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

    fn poll_rx_ring(&mut self) -> Option<Vec<u8>> {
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

/// Hardware controller for Secondary PCIe `Bus 7` (`07:00.0` behind `00:1e.6` `pcie-root-port` `rp7`,
/// completing the 8-bus `Bus 0..=7` ECAM window) Intel `82545EM` Copper Gigabit Ethernet (`8086:100f`,
/// `en6`) isolated in Intel VT-d Domain `40` (`SID = 0x0700`, `IOVA = 0x5100_0000`) and published as
/// Darwin `AppleIntel8254XEthernet`.
pub struct PciE100082545emController {
    pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    bar_index: usize,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<Em82545Telemetry>,
    state: IrqSpinLock<Em82545HwState>,
}

pub type Em82545Controller = PciE100082545emController;
pub type E100082545emController = PciE100082545emController;

impl PciE100082545emController {
    #[inline]
    pub const fn default_vtd_bus_addrs() -> [u64; EM82545_DMA_PAGES] {
        [EM82545_TX_RING_IOVA, EM82545_RX_RING_IOVA, EM82545_TX_BUF_IOVA, EM82545_RX_BUF_IOVA]
    }

    fn from_test_aperture(
        pci_bus: u8, bar0: Em82545Aperture, bar0_len_bytes: u64,
        passive_ram: Option<PassiveRamEm82545State>,
    ) -> Result<Arc<Self>, KernReturn> {
        let effective_bus = if pci_bus == 0 { EM82545_SECONDARY_BUS_DEFAULT } else { pci_bus };
        let shadow = Box::new([[0u8; EM82545_DMA_PAGE_BYTES]; EM82545_DMA_PAGES]);
        let mut hw = Em82545HwState {
            bar0, bar0_len_bytes, _dma_pages: Vec::new(), dma_ios: None, shadow_dma: Some(shadow),
            passive_ram, _vtd_domain: None, page_bus_addrs: Self::default_vtd_bus_addrs(),
            tx_tail: 0, last_tx_slot: 0, rx_cur: 0, last_vtd_fsts: 0, snap: Em82545Telemetry::zeroed(),
        };
        hw.init_hardware(effective_bus)?;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            pci_dev: None, vtd: None, bdf: PciBdf { bus: effective_bus, device: 0, function: 0 },
            bar_index: EM82545_BAR0_MMIO_INDEX, vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    pub fn probe_on_pci_bus(pci_mgr: &BusManager<PciBus>, vtd: Arc<IntelVtdEngine>) -> Option<Arc<Self>> {
        let drv = PciE100082545emDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    pub fn probe_and_init_e1000_82545em(
        dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>,
    ) -> Result<Arc<Self>, KernReturn> {
        if dev.vendor_id != PCI_VENDOR_ID_INTEL || dev.device_id != E1000_82545EM_DEVICE_ID {
            return Err(KernReturn::NotSupported);
        }
        kfail(dev.enable_bus_master_and_mem())?;
        let (bar_index, bar0_mmio, bar0_len_bytes) = map_em82545_bar0(dev)?;

        let mut dma_pages = Vec::with_capacity(EM82545_DMA_PAGES);
        for _ in 0..EM82545_DMA_PAGES {
            dma_pages.push(
                DmaCoherent::<[u8; EM82545_DMA_PAGE_BYTES]>::alloc_zeroed()
                    .map_err(|_| KernReturn::NoSpace)?,
            );
        }
        let dma_ios = [
            kfail(IoMem::from_phys_range(dma_pages[0].iova(), EM82545_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[1].iova(), EM82545_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[2].iova(), EM82545_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[3].iova(), EM82545_DMA_PAGE_BYTES))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_E1000_82545EM_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let page_iova = EM82545_DMA_IOVA_BASE + (idx as u64) * (EM82545_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(page_iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 { return Err(KernReturn::Failure); }

        let vtd_iova_active = !vtd.is_passthrough() && (0..EM82545_DMA_PAGES).all(|idx| {
            domain.translate_iova(EM82545_DMA_IOVA_BASE + (idx as u64) * (EM82545_DMA_PAGE_BYTES as u64))
                == Some(dma_pages[idx].iova())
        });
        let page_bus_addrs = if vtd.is_passthrough() {
            [dma_pages[0].iova(), dma_pages[1].iova(), dma_pages[2].iova(), dma_pages[3].iova()]
        } else {
            Self::default_vtd_bus_addrs()
        };

        let mut hw = Em82545HwState {
            bar0: Em82545Aperture::Mmio(bar0_mmio), bar0_len_bytes, _dma_pages: dma_pages,
            dma_ios: Some(dma_ios), shadow_dma: None, passive_ram: None, _vtd_domain: Some(domain),
            page_bus_addrs, tx_tail: 0, last_tx_slot: 0, rx_cur: 0, last_vtd_fsts: 0,
            snap: Em82545Telemetry::zeroed(),
        };
        hw.init_hardware(dev.bdf.bus)?;
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 {
            let _ = hw.bar0.write_u32(REG_IMC, IMC_DISABLE_ALL);
            let _ = hw.bar0.write_u32(REG_TCTL, 0);
            let _ = hw.bar0.write_u32(REG_RCTL, 0);
            return Err(KernReturn::Failure);
        }
        hw.last_vtd_fsts = post_fsts;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            pci_dev: Some(Arc::clone(dev)), vtd: Some(Arc::clone(vtd)), bdf: dev.bdf, bar_index,
            vtd_iova_active, telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    #[inline]
    pub fn probe_pci_device(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        Self::probe_and_init_e1000_82545em(dev, vtd)
    }

    pub fn from_mmio_for_test(bar0: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar0.len() < EM82545_MIN_MMIO_BYTES { return Err(KernReturn::NotSupported); }
        let bar_len = bar0.len() as u64;
        if kfail(bar0.read_u32(REG_STATUS))? == 0 { seed_ram_backed_bar0_window(&bar0)?; }
        Self::from_test_aperture(
            EM82545_SECONDARY_BUS_DEFAULT, Em82545Aperture::Mmio(Revocable::new(bar0)),
            bar_len, Some(PassiveRamEm82545State::new()),
        )
    }

    pub fn from_simulated_for_test(pci_bus: u8) -> Result<Arc<Self>, KernReturn> {
        Self::from_simulated_with_config_for_test(pci_bus, EM82545_DEFAULT_MAC, EM82545_LINK_SPEED_MBPS, true)
    }

    pub fn from_simulated_with_config_for_test(
        pci_bus: u8, mac: [u8; 6], link_speed_mbps: u32, link_up: bool,
    ) -> Result<Arc<Self>, KernReturn> {
        let sim = SimulatedEm82545Bar0::new(mac, link_speed_mbps, link_up);
        Self::from_test_aperture(
            pci_bus, Em82545Aperture::Simulated(sim), EM82545_BAR0_MMIO_BYTES as u64, None,
        )
    }

    #[inline] pub fn pci_device(&self) -> Option<&Arc<PciDevice>> { self.pci_dev.as_ref() }
    #[inline] pub fn bdf(&self) -> PciBdf { self.bdf }
    #[inline] pub fn pci_bus(&self) -> u8 { self.telemetry_seqlock.read().pci_bus }
    #[inline] pub fn pci_source_id(&self) -> u16 { ((self.bdf.bus as u16) << 8) | ((self.bdf.device as u16) << 3) | (self.bdf.function as u16) }
    #[inline] pub fn mac_address(&self) -> [u8; 6] { self.telemetry_seqlock.read().mac_addr }
    #[inline] pub fn mac_addr(&self) -> [u8; 6] { self.mac_address() }
    #[inline] pub fn link_speed_mbps(&self) -> u32 { self.telemetry_seqlock.read().link_speed_mbps }
    #[inline] pub fn bar0_len_bytes(&self) -> u64 { self.telemetry_seqlock.read().bar0_len_bytes }
    #[inline] pub fn dma_iova_base(&self) -> u64 { self.telemetry_seqlock.read().iova_base }
    #[inline] pub fn vtd_domain_id(&self) -> u16 { self.telemetry_seqlock.read().vtd_domain_id }
    #[inline] pub fn is_link_up(&self) -> bool { self.telemetry_seqlock.read().link_up }
    #[inline] pub fn status_reg(&self) -> u32 { self.telemetry_seqlock.read().status_reg }
    #[inline] pub fn phy_id1(&self) -> u16 { self.telemetry_seqlock.read().phy_id1 }
    #[inline] pub fn phy_id2(&self) -> u16 { self.telemetry_seqlock.read().phy_id2 }
    #[inline] pub fn mdi_bmsr(&self) -> u16 { self.telemetry_seqlock.read().mdi_bmsr }
    #[inline] pub fn eeprom_checksum(&self) -> u16 { self.telemetry_seqlock.read().eeprom_checksum }
    #[inline] pub fn dma_ops_completed(&self) -> u32 { self.telemetry_seqlock.read().dma_ops_completed }
    #[inline] pub fn tx_packets(&self) -> u64 { self.telemetry_seqlock.read().tx_packets }
    #[inline] pub fn tx_bytes(&self) -> u64 { self.telemetry_seqlock.read().tx_bytes }
    #[inline] pub fn rx_packets(&self) -> u64 { self.telemetry_seqlock.read().rx_packets }
    #[inline] pub fn mapped_bar_index(&self) -> usize { self.bar_index }
    #[inline] pub fn is_vtd_iova_active(&self) -> bool { self.vtd_iova_active }
    #[inline] pub fn last_vtd_fsts(&self) -> u32 { self.state.lock().last_vtd_fsts }
    #[inline] pub fn page_bus_addrs(&self) -> [u64; EM82545_DMA_PAGES] { self.state.lock().page_bus_addrs }
    #[inline] pub fn telemetry_snapshot(&self) -> Em82545Telemetry { self.telemetry_seqlock.read() }
    #[inline] pub fn telemetry_sequence(&self) -> u64 { self.telemetry_seqlock.sequence() }

    /// Returns `(pci_bus, mac, speed_mbps, bar0_len_bytes, dma_iova_base)`.
    #[inline]
    pub fn controller_info(&self) -> (u8, [u8; 6], u32, u64, u64) {
        let t = self.telemetry_seqlock.read();
        (t.pci_bus, t.mac_addr, t.link_speed_mbps, t.bar0_len_bytes, t.iova_base)
    }

    pub fn read_pci_cfg_u32(&self, offset: usize) -> Result<u32, KernReturn> {
        kfail(self.pci_dev.as_ref().ok_or(KernReturn::NotSupported)?.read_cfg_u32(offset))
    }

    pub fn read_csr_u32(&self, off: usize) -> Result<u32, KernReturn> { self.state.lock().mmio_read_u32(off) }

    pub fn read_tx_desc_dma(&self, slot: usize) -> Result<E1000TxDescWire, KernReturn> {
        if slot >= EM82545_RING_SLOTS { return Err(KernReturn::InvalidArgument); }
        let mut raw = [0u8; E1000TxDescWire::SIZE];
        self.state.lock().read_dma_page(EM82545_DMA_TX_RING_PAGE_IDX, slot * E1000TxDescWire::SIZE, &mut raw)?;
        E1000TxDescWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_rx_desc_dma(&self, slot: usize) -> Result<E1000RxDescWire, KernReturn> {
        if slot >= EM82545_RING_SLOTS { return Err(KernReturn::InvalidArgument); }
        let mut raw = [0u8; E1000RxDescWire::SIZE];
        self.state.lock().read_dma_page(EM82545_DMA_RX_RING_PAGE_IDX, slot * E1000RxDescWire::SIZE, &mut raw)?;
        E1000RxDescWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_last_tx_frame_dma(&self, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if dst.is_empty() { return Ok(0); }
        let st = self.state.lock();
        let take = dst.len().min(EM82545_FRAME_SLOT_BYTES);
        let buf_off = (st.last_tx_slot % EM82545_BUF_SLOTS_PER_PAGE) * EM82545_FRAME_SLOT_BYTES;
        st.read_dma_page(EM82545_DMA_TX_BUF_PAGE_IDX, buf_off, &mut dst[..take])?;
        Ok(take)
    }

    fn audit_vtd_clean(&self, st: &mut Em82545HwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 { return Err(KernReturn::Failure); }
        }
        Ok(())
    }

    /// Transmits a raw IEEE 802.3 Ethernet II frame (`14..=1518` bytes, padded to `60B` wire min).
    pub fn transmit_ethernet_frame(&self, frame: &[u8]) -> Result<usize, KernReturn> {
        let mut st = self.state.lock();
        let (_slot, _wire_len) = st.execute_tx_dma_frame(frame)?;
        self.audit_vtd_clean(&mut st)?;
        st.snap.dma_ops_completed = st.snap.dma_ops_completed.saturating_add(1);
        st.snap.tx_packets = st.snap.tx_packets.saturating_add(1);
        st.snap.tx_bytes = st.snap.tx_bytes.saturating_add(frame.len() as u64);
        self.telemetry_seqlock.write(st.snap);
        Ok(frame.len())
    }

    /// Polls the 16-slot Rx Descriptor Ring (`Page 1`, `0x5100_1000`) for a received Ethernet frame.
    pub fn poll_receive_frame(&self) -> Option<Vec<u8>> {
        let mut st = self.state.lock();
        let pkt = st.poll_rx_ring()?;
        st.snap.dma_ops_completed = st.snap.dma_ops_completed.saturating_add(1);
        st.snap.rx_packets = st.snap.rx_packets.saturating_add(1);
        self.telemetry_seqlock.write(st.snap);
        Some(pkt)
    }

    /// Injects an incoming Ethernet frame into the simulated/RAM-backed `RxDesc` ring for host tests.
    pub fn inject_simulated_rx_frame(&self, frame: &[u8]) -> Result<(), KernReturn> {
        let mut st = self.state.lock();
        let Em82545HwState { ref mut bar0, ref mut shadow_dma, ref mut passive_ram, ref page_bus_addrs, .. } = *st;
        let shadow = shadow_dma.as_mut().ok_or(KernReturn::NotSupported)?;
        if let Em82545Aperture::Simulated(ref mut sim) = bar0 {
            sim.core.inject_rx_frame(shadow, page_bus_addrs, frame)?;
            sim.sync_mirror_regs();
            Ok(())
        } else if let Some(ref mut pram) = passive_ram {
            pram.core.inject_rx_frame(shadow, page_bus_addrs, frame)?;
            bar0.write_u32(REG_ICR, pram.core.icr)
        } else {
            Err(KernReturn::NotSupported)
        }
    }

    /// Runs live Intel `82545EM` verification under VT-d Domain `40` (`0x5100_0000..0x5100_4000`).
    pub fn submit_dma_probe(&self, op: u32, frame_len: u32, probe_tag: u64) -> Result<(u32, u32, u64), KernReturn> {
        match op {
            EM82545_PROBE_OP_IDENTIFY_PHY_EEPROM => {
                if (frame_len as usize) > EM82545_DMA_PAGE_BYTES { return Err(KernReturn::InvalidArgument); }
                let mut st = self.state.lock();
                let (mac, bmsr, phy_id1, phy_id2, csum_w63, status_reg) = st.probe_mac_and_phy()?;
                self.audit_vtd_clean(&mut st)?;
                if phy_id1 == 0 || phy_id1 == u16::MAX { return Err(KernReturn::Failure); }
                let phy_mac_sig = pack_phy_mac_sig(phy_id1, phy_id2, mac);
                st.snap.mac_addr = mac;
                st.snap.mdi_bmsr = bmsr;
                st.snap.phy_id1 = phy_id1;
                st.snap.phy_id2 = phy_id2;
                st.snap.eeprom_checksum = csum_w63;
                st.snap.status_reg = status_reg;
                st.snap.link_up = (status_reg & STATUS_LU) != 0 || (bmsr & MII_BMSR_LINK_STATUS) != 0;
                st.snap.link_speed_mbps = decode_status_speed_mbps(status_reg);
                st.snap.dma_ops_completed = st.snap.dma_ops_completed.saturating_add(1);
                st.snap.last_probe_op = op;
                st.snap.last_probe_result = phy_mac_sig;
                self.telemetry_seqlock.write(st.snap);
                Ok((0, st.snap.dma_ops_completed, phy_mac_sig))
            }
            EM82545_PROBE_OP_TX_DMA_FRAME => {
                let mut frame_buf = [0u8; EM82545_ETH_MAX_FRAME_BYTES];
                let actual_len = build_em82545_probe_frame(self.mac_address(), frame_len as usize, probe_tag, &mut frame_buf)
                    .ok_or(KernReturn::InvalidArgument)?;
                let mut st = self.state.lock();
                let (slot, wire_len) = st.execute_tx_dma_frame(&frame_buf[..actual_len])?;
                self.audit_vtd_clean(&mut st)?;
                let buf_off = (slot % EM82545_BUF_SLOTS_PER_PAGE) * EM82545_FRAME_SLOT_BYTES;
                let mut verify_buf = [0u8; EM82545_ETH_MAX_FRAME_BYTES];
                st.read_dma_page(EM82545_DMA_TX_BUF_PAGE_IDX, buf_off, &mut verify_buf[..actual_len])?;
                if extract_em82545_probe_tag(&verify_buf[..actual_len]) != Some(probe_tag) {
                    return Err(KernReturn::Failure);
                }
                let digest = fnv1a64_digest(&verify_buf[..actual_len]);
                st.snap.dma_ops_completed = st.snap.dma_ops_completed.saturating_add(1);
                st.snap.tx_packets = st.snap.tx_packets.saturating_add(1);
                st.snap.tx_bytes = st.snap.tx_bytes.saturating_add(wire_len as u64);
                st.snap.last_probe_op = op;
                st.snap.last_probe_result = digest;
                self.telemetry_seqlock.write(st.snap);
                Ok((0, st.snap.dma_ops_completed, digest))
            }
            _ => Err(KernReturn::InvalidArgument),
        }
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        let m = t.mac_addr;
        format!(
            "online={} ifname={} vtd_domain={} sid=0x{:04x} iova_active={} pci_bus={} iova_base=0x{:x} bar0_bytes={} link_up={} speed_mbps={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} phy=0x{:04x}:0x{:04x} status=0x{:08x} dma_ops={} tx_packets={} tx_bytes={} rx_packets={} seqlock_seq={}",
            u8::from(t.online), EM82545_IFNAME, t.vtd_domain_id, self.pci_source_id(),
            u8::from(self.vtd_iova_active), t.pci_bus, t.iova_base, t.bar0_len_bytes,
            u8::from(t.link_up), t.link_speed_mbps, m[0], m[1], m[2], m[3], m[4], m[5],
            t.phy_id1, t.phy_id2, t.status_reg, t.dma_ops_completed, t.tx_packets, t.tx_bytes,
            t.rx_packets, self.telemetry_sequence(),
        )
    }
}

#[inline]
pub fn probe_and_init_e1000_82545em(
    dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>,
) -> Result<Arc<PciE100082545emController>, KernReturn> {
    PciE100082545emController::probe_and_init_e1000_82545em(dev, vtd)
}

impl ServiceInstance for PciE100082545emController {
    fn class_name(&self) -> &'static str { IOREG_EM82545_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_EM82545_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_EM82545_CLASS));
        out.insert("BSD Name", OsValue::string(EM82545_IFNAME));
        out.insert("IONetworkBSDName", OsValue::string(EM82545_IFNAME));
        out.insert("Transport", OsValue::string(IOREG_EM82545_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("PciSecondaryBus", OsValue::u64(t.pci_bus as u64));
        out.insert("PciSourceId", OsValue::u64(self.pci_source_id() as u64));
        out.insert("Bar0LenBytes", OsValue::u64(t.bar0_len_bytes));
        out.insert("LinkUp", OsValue::Bool(t.link_up));
        out.insert("LinkSpeedMbps", OsValue::u64(t.link_speed_mbps as u64));
        out.insert("IOMACAddress", OsValue::Data(t.mac_addr.to_vec()));
        out.insert("PhyId1", OsValue::u64(t.phy_id1 as u64));
        out.insert("PhyId2", OsValue::u64(t.phy_id2 as u64));
        out.insert("MdiBmsr", OsValue::u64(t.mdi_bmsr as u64));
        out.insert("StatusReg", OsValue::u64(t.status_reg as u64));
        out.insert("DmaOpsCompleted", OsValue::u64(t.dma_ops_completed as u64));
        out.insert("TxPackets", OsValue::u64(t.tx_packets));
        out.insert("TxBytes", OsValue::u64(t.tx_bytes));
        out.insert("RxPackets", OsValue::u64(t.rx_packets));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding Intel `82545EM` Copper GbE (`8086:100f`).
pub struct PciE100082545emDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciE100082545emController>>>,
}

pub type Em82545Driver = PciE100082545emDriver;
pub type E100082545emDriver = PciE100082545emDriver;

impl PciE100082545emDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self { vtd, bound_ctrl: IrqSpinLock::new(None) })
    }

    pub fn controller(&self) -> Option<Arc<PciE100082545emController>> { self.bound_ctrl.lock().clone() }
}

impl Driver<PciBus> for PciE100082545emDriver {
    fn driver_name(&self) -> &'static str { IOREG_EM82545_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_EM82545_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &E1000_82545EM_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciE100082545emController::probe_and_init_e1000_82545em(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}

#![forbid(unsafe_code)]

//! Stage M199 (`v38.4.0`, Phase XL) — PCI `BAR0` (`128 KiB` 32-bit MMIO CSR) Mapper,
//! Heap-Allocated `128 KiB` QEMU 7.2.22 `hw/net/e1000.c` (`e1000-82545em` `8086:100f`) Device
//! Model (`EERD` `93C46` Serial EEPROM + `MDIC` Marvell `88E1011` MII PHY + 16-Slot `E1000TxDescWire`
//! & `E1000RxDescWire` Bus-Master DMA Rings), `Em82545Aperture`, and `4096`-Byte Host `IoMem`
//! Companion State.

use crate::consts::*;
use alloc::boxed::Box;
use alloc::vec;
use bus_pcie::PciDevice;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

pub type ShadowDmaPages = [[u8; EM82545_DMA_PAGE_BYTES]; EM82545_DMA_PAGES];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

#[inline]
pub(crate) fn sanitize_mac(mac: [u8; 6]) -> [u8; 6] {
    if mac == [0u8; 6] || mac == [0xFFu8; 6] {
        EM82545_DEFAULT_MAC
    } else {
        mac
    }
}

/// Maps `BAR0` (`128 KiB` 32-bit MMIO CSR on QEMU `07:00.0`, accepting `>= 4096B` host test BARs).
pub(crate) fn map_em82545_bar0(dev: &PciDevice) -> Result<(usize, Revocable<IoMem>, u64), KernReturn> {
    for bar_idx in [EM82545_BAR0_MMIO_INDEX, 1, 2, 3, 4, 5] {
        if let Ok(mmio) = dev.map_bar_mmio(bar_idx) {
            let len = mmio.try_access().map(|io| io.len()).unwrap_or(0);
            if len >= EM82545_MIN_MMIO_BYTES {
                return Ok((bar_idx, mmio, len as u64));
            }
        }
    }
    Err(KernReturn::NotSupported)
}

/// Seeds a `4096`-byte `IoMem::alloc_ram_backed_test_window(4096)` with QEMU 7.2.22 reset defaults.
pub fn seed_ram_backed_bar0_window(io: &IoMem) -> Result<(), KernReturn> {
    if io.len() < EM82545_MIN_MMIO_BYTES {
        return Err(KernReturn::NotSupported);
    }
    let w0 = u16::from_le_bytes([EM82545_DEFAULT_MAC[0], EM82545_DEFAULT_MAC[1]]);
    let eerd0 = EERD_DONE | ((w0 as u32) << EERD_DATA_SHIFT);
    let mdic0 = MDIC_READY
        | ((MDIC_PHY_ADDR_MARVELL as u32) << MDIC_PHY_SHIFT)
        | ((MII_REG_PHYID1 as u32) << MDIC_REG_SHIFT)
        | (MARVELL_88E1011_PHY_ID1 as u32);
    kfail(io.write_u32(REG_CTRL, CTRL_QEMU_DEFAULT))?;
    kfail(io.write_u32(REG_STATUS, STATUS_QEMU_DEFAULT))?;
    kfail(io.write_u32(REG_EERD, eerd0))?;
    kfail(io.write_u32(REG_MDIC, mdic0))?;
    kfail(io.write_u32(REG_VET, VET_IEEE_802_1Q))
}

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

/// Core QEMU 7.2.22 `hw/net/e1000.c` (`e1000-82545em` `8086:100f`) CSR, EEPROM, PHY & DMA engine.
pub struct Em82545EngineCore {
    pub eeprom: [u16; EEPROM_93C46_WORDS],
    pub phy_regs: [u16; 32],
    pub cfg_mac: [u8; 6],
    pub active_mac: [u8; 6],
    pub cfg_speed_mbps: u32,
    pub cfg_link_up: bool,
    pub ctrl: u32,
    pub status: u32,
    pub eecd: u32,
    pub eerd: u32,
    pub ctrl_ext: u32,
    pub mdic: u32,
    pub vet: u32,
    pub icr: u32,
    pub itr: u32,
    pub ims: u32,
    pub rctl: u32,
    pub tctl: u32,
    pub tipg: u32,
    pub pba: u32,
    pub rdbal: u32,
    pub rdbah: u32,
    pub rdlen: u32,
    pub rdh: u32,
    pub rdt: u32,
    pub tdbal: u32,
    pub tdbah: u32,
    pub tdlen: u32,
    pub tdh: u32,
    pub tdt: u32,
    pub gptc: u32,
    pub gotcl: u32,
    pub gotch: u32,
    pub tpr: u32,
    pub tpt: u32,
    pub ral0: u32,
    pub rah0: u32,
    pub pending_tx_kick: bool,
}

impl Em82545EngineCore {
    pub fn new(mac: [u8; 6], speed_mbps: u32, link_up: bool) -> Self {
        let clean_mac = sanitize_mac(mac);
        let clean_speed = match speed_mbps {
            EM82545_SPEED_10M_MBPS => EM82545_SPEED_10M_MBPS,
            EM82545_SPEED_100M_MBPS => EM82545_SPEED_100M_MBPS,
            _ => EM82545_LINK_SPEED_MBPS,
        };
        let mut eeprom = [0u16; EEPROM_93C46_WORDS];
        eeprom[0] = u16::from_le_bytes([clean_mac[0], clean_mac[1]]);
        eeprom[1] = u16::from_le_bytes([clean_mac[2], clean_mac[3]]);
        eeprom[2] = u16::from_le_bytes([clean_mac[4], clean_mac[5]]);
        eeprom[0x0A] = 0x0420;
        eeprom[0x0B] = EM82545_PCI_SUBSYSTEM_ID;
        eeprom[0x0C] = EM82545_PCI_SUBSYSTEM_VENDOR_ID;
        eeprom[0x0D] = E1000_82545EM_DEVICE_ID;
        let mut sum = 0u16;
        let mut idx = 0usize;
        while idx < EEPROM_93C46_WORDS - 1 {
            sum = sum.wrapping_add(eeprom[idx]);
            idx += 1;
        }
        eeprom[EEPROM_93C46_WORDS - 1] = EEPROM_CHECKSUM_TARGET.wrapping_sub(sum);

        let mut core = Self {
            eeprom,
            phy_regs: [0u16; 32],
            cfg_mac: clean_mac,
            active_mac: clean_mac,
            cfg_speed_mbps: clean_speed,
            cfg_link_up: link_up,
            ctrl: CTRL_QEMU_DEFAULT,
            status: STATUS_QEMU_DEFAULT,
            eecd: 0x0000_0140,
            eerd: 0,
            ctrl_ext: 0,
            mdic: 0,
            vet: VET_IEEE_802_1Q,
            icr: 0,
            itr: 0,
            ims: 0,
            rctl: 0,
            tctl: 0,
            tipg: 0,
            pba: PBA_DEFAULT_48K_RX_16K_TX,
            rdbal: 0,
            rdbah: 0,
            rdlen: 0,
            rdh: 0,
            rdt: 0,
            tdbal: 0,
            tdbah: 0,
            tdlen: 0,
            tdh: 0,
            tdt: 0,
            gptc: 0,
            gotcl: 0,
            gotch: 0,
            tpr: 0,
            tpt: 0,
            ral0: 0,
            rah0: 0,
            pending_tx_kick: false,
        };
        core.reset_mac_and_phy();
        core
    }

    pub fn reset_mac_and_phy(&mut self) {
        self.active_mac = self.cfg_mac;
        self.ctrl = CTRL_QEMU_DEFAULT;
        let speed_bits = match self.cfg_speed_mbps {
            EM82545_SPEED_10M_MBPS => STATUS_SPEED_10,
            EM82545_SPEED_100M_MBPS => STATUS_SPEED_100,
            _ => STATUS_SPEED_1000,
        };
        let lu_bit = if self.cfg_link_up { STATUS_LU } else { 0 };
        self.status = 0x8008_0700 | speed_bits | lu_bit | STATUS_FD;
        self.eerd = EERD_DONE | ((self.eeprom[0] as u32) << EERD_DATA_SHIFT);
        self.ctrl_ext = 0;
        self.vet = VET_IEEE_802_1Q;
        self.icr = 0;
        self.itr = 0;
        self.ims = 0;
        self.rctl = 0;
        self.tctl = 0;
        self.tipg = 0;
        self.pba = PBA_DEFAULT_48K_RX_16K_TX;
        self.rdbal = 0;
        self.rdbah = 0;
        self.rdlen = 0;
        self.rdh = 0;
        self.rdt = 0;
        self.tdbal = 0;
        self.tdbah = 0;
        self.tdlen = 0;
        self.tdh = 0;
        self.tdt = 0;
        self.pending_tx_kick = false;

        let m = self.cfg_mac;
        self.ral0 = u32::from_le_bytes([m[0], m[1], m[2], m[3]]);
        self.rah0 = RAH_AV | (u16::from_le_bytes([m[4], m[5]]) as u32);

        self.phy_regs.fill(0);
        self.phy_regs[MII_REG_BMCR as usize] = MARVELL_88E1011_BMCR_DEFAULT;
        self.phy_regs[MII_REG_BMSR as usize] = if self.cfg_link_up {
            MARVELL_88E1011_BMSR_DEFAULT
        } else {
            MARVELL_88E1011_BMSR_DEFAULT & !(MII_BMSR_LINK_STATUS | MII_BMSR_AUTONEG_COMPLETE)
        };
        self.phy_regs[MII_REG_PHYID1 as usize] = MARVELL_88E1011_PHY_ID1;
        self.phy_regs[MII_REG_PHYID2 as usize] = MARVELL_88E1011_PHY_ID2;
        self.phy_regs[MII_REG_AUTONEG_ADV as usize] = 0x01E1;
        self.phy_regs[MII_REG_1000BT_CTRL as usize] = 0x0300;
        self.phy_regs[MII_REG_1000BT_STAT as usize] = 0x3C00;
        self.phy_regs[MII_REG_PSSR as usize] = MARVELL_88E1011_PSSR_1000FD_UP;
        self.mdic = MDIC_READY
            | ((MDIC_PHY_ADDR_MARVELL as u32) << MDIC_PHY_SHIFT)
            | ((MII_REG_PHYID1 as u32) << MDIC_REG_SHIFT)
            | (MARVELL_88E1011_PHY_ID1 as u32);
    }

    pub fn read_reg(&mut self, off: usize) -> Option<u32> {
        let v = match off {
            REG_CTRL => self.ctrl,
            REG_STATUS => self.status,
            REG_EECD => self.eecd,
            REG_EERD => self.eerd,
            REG_CTRL_EXT => self.ctrl_ext,
            REG_MDIC => self.mdic,
            REG_VET => self.vet,
            REG_ICR => {
                let cur = self.icr;
                self.icr = 0;
                cur
            }
            REG_ITR => self.itr,
            REG_IMS => self.ims,
            REG_RCTL => self.rctl,
            REG_TCTL => self.tctl,
            REG_TIPG => self.tipg,
            REG_PBA => self.pba,
            REG_RDBAL => self.rdbal,
            REG_RDBAH => self.rdbah,
            REG_RDLEN => self.rdlen,
            REG_RDH => self.rdh,
            REG_RDT => self.rdt,
            REG_TDBAL => self.tdbal,
            REG_TDBAH => self.tdbah,
            REG_TDLEN => self.tdlen,
            REG_TDH => self.tdh,
            REG_TDT => self.tdt,
            REG_GPTC => self.gptc,
            REG_GOTCL => self.gotcl,
            REG_GOTCH => self.gotch,
            REG_TPR => self.tpr,
            REG_TPT => self.tpt,
            REG_RAL0 => self.ral0,
            REG_RAH0 => self.rah0,
            _ => return None,
        };
        Some(v)
    }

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

/// Heap-allocated `128 KiB` simulated QEMU 7.2.22 `e1000-82545em` (`8086:100f`) `BAR0` model.
pub struct SimulatedEm82545Bar0 {
    pub regs: Box<[u8]>,
    pub core: Em82545EngineCore,
}

impl SimulatedEm82545Bar0 {
    pub fn new(mac: [u8; 6], speed_mbps: u32, link_up: bool) -> Box<Self> {
        let mut sim = Box::new(Self {
            regs: vec![0u8; EM82545_BAR0_MMIO_BYTES].into_boxed_slice(),
            core: Em82545EngineCore::new(mac, speed_mbps, link_up),
        });
        sim.sync_mirror_regs();
        sim
    }

    fn write_mirror_u32(&mut self, off: usize, val: u32) {
        self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    pub fn sync_mirror_regs(&mut self) {
        self.write_mirror_u32(REG_CTRL, self.core.ctrl);
        self.write_mirror_u32(REG_STATUS, self.core.status);
        self.write_mirror_u32(REG_EECD, self.core.eecd);
        self.write_mirror_u32(REG_EERD, self.core.eerd);
        self.write_mirror_u32(REG_CTRL_EXT, self.core.ctrl_ext);
        self.write_mirror_u32(REG_MDIC, self.core.mdic);
        self.write_mirror_u32(REG_VET, self.core.vet);
        self.write_mirror_u32(REG_ICR, self.core.icr);
        self.write_mirror_u32(REG_IMS, self.core.ims);
        self.write_mirror_u32(REG_RCTL, self.core.rctl);
        self.write_mirror_u32(REG_TCTL, self.core.tctl);
        self.write_mirror_u32(REG_TIPG, self.core.tipg);
        self.write_mirror_u32(REG_PBA, self.core.pba);
        self.write_mirror_u32(REG_RDBAL, self.core.rdbal);
        self.write_mirror_u32(REG_RDBAH, self.core.rdbah);
        self.write_mirror_u32(REG_RDLEN, self.core.rdlen);
        self.write_mirror_u32(REG_RDH, self.core.rdh);
        self.write_mirror_u32(REG_RDT, self.core.rdt);
        self.write_mirror_u32(REG_TDBAL, self.core.tdbal);
        self.write_mirror_u32(REG_TDBAH, self.core.tdbah);
        self.write_mirror_u32(REG_TDLEN, self.core.tdlen);
        self.write_mirror_u32(REG_TDH, self.core.tdh);
        self.write_mirror_u32(REG_TDT, self.core.tdt);
        self.write_mirror_u32(REG_GPTC, self.core.gptc);
        self.write_mirror_u32(REG_GOTCL, self.core.gotcl);
        self.write_mirror_u32(REG_GOTCH, self.core.gotch);
        self.write_mirror_u32(REG_TPR, self.core.tpr);
        self.write_mirror_u32(REG_TPT, self.core.tpt);
        self.write_mirror_u32(REG_RAL0, self.core.ral0);
        self.write_mirror_u32(REG_RAH0, self.core.rah0);
    }

    pub fn read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(val) = self.core.read_reg(off) {
            if off == REG_ICR {
                self.write_mirror_u32(REG_ICR, self.core.icr);
            }
            return Ok(val);
        }
        let s = &self.regs[off..off + 4];
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() {
            return Err(KernReturn::InvalidArgument);
        }
        self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
        self.core.handle_mmio_write(off, val);
        self.sync_mirror_regs();
        Ok(())
    }

    pub fn service_pending_dma(
        &mut self,
        shadow_dma: &mut ShadowDmaPages,
        page_bus_addrs: &[u64; EM82545_DMA_PAGES],
    ) -> Result<(), KernReturn> {
        let res = self.core.service_tx_ring(shadow_dma, page_bus_addrs);
        self.sync_mirror_regs();
        res
    }
}

/// Companion hardware emulator state for `from_mmio_for_test` (`4096B` RAM-backed `IoMem`).
pub struct PassiveRamEm82545State {
    pub core: Em82545EngineCore,
}

impl Default for PassiveRamEm82545State {
    fn default() -> Self {
        Self::new()
    }
}

impl PassiveRamEm82545State {
    #[inline]
    pub fn new() -> Self {
        Self { core: Em82545EngineCore::new(EM82545_DEFAULT_MAC, EM82545_LINK_SPEED_MBPS, true) }
    }
}

/// Hardware (`128 KiB` `BAR0` MMIO or `4096B` RAM-backed test `IoMem`) or simulated `BAR0` aperture.
pub enum Em82545Aperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedEm82545Bar0>),
}

impl Em82545Aperture {
    pub fn len(&self) -> Result<usize, KernReturn> {
        match self {
            Self::Mmio(b) => Ok(b.try_access().ok_or(KernReturn::Failure)?.len()),
            Self::Simulated(s) => Ok(s.regs.len()),
        }
    }

    pub fn read_u32(&mut self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > EM82545_BAR0_MMIO_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= EM82545_MIN_MMIO_BYTES && off + 4 > io.len() {
                    return Ok(0);
                }
                kfail(io.read_u32(off))
            }
            Self::Simulated(s) => s.read_u32(off),
        }
    }

    pub fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > EM82545_BAR0_MMIO_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= EM82545_MIN_MMIO_BYTES && off + 4 > io.len() {
                    return Ok(());
                }
                kfail(io.write_u32(off, val))
            }
            Self::Simulated(s) => s.write_u32(off, val),
        }
    }
}

/// Synchronizes `PassiveRamEm82545State` with a `4096B` RAM-backed `IoMem` window on MMIO writes.
pub fn sync_passive_ram_write(
    bar0: &mut Em82545Aperture,
    pram: &mut PassiveRamEm82545State,
    shadow_dma: &mut ShadowDmaPages,
    page_bus_addrs: &[u64; EM82545_DMA_PAGES],
    off: usize,
    val: u32,
) -> Result<(), KernReturn> {
    pram.core.handle_mmio_write(off, val);
    if off == REG_TDT {
        pram.core.service_tx_ring(shadow_dma, page_bus_addrs)?;
    }
    bar0.write_u32(REG_CTRL, pram.core.ctrl)?;
    bar0.write_u32(REG_STATUS, pram.core.status)?;
    bar0.write_u32(REG_EERD, pram.core.eerd)?;
    bar0.write_u32(REG_MDIC, pram.core.mdic)?;
    bar0.write_u32(REG_ICR, pram.core.icr)?;
    bar0.write_u32(REG_IMS, pram.core.ims)
}

/// Synchronizes `PassiveRamEm82545State` with a `4096B` RAM-backed `IoMem` window on MMIO reads.
pub fn sync_passive_ram_read(
    bar0: &mut Em82545Aperture,
    pram: &mut PassiveRamEm82545State,
    off: usize,
) -> Result<u32, KernReturn> {
    if let Some(val) = pram.core.read_reg(off) {
        if off == REG_ICR {
            bar0.write_u32(REG_ICR, pram.core.icr)?;
        }
        return Ok(val);
    }
    bar0.read_u32(off)
}

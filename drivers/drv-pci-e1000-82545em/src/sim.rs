#![forbid(unsafe_code)]

//! Stage M199 (`v38.4.0`, Phase XL) — PCI `BAR0` (`128 KiB` 32-bit MMIO CSR) Mapper,
//! Heap-Allocated `128 KiB` QEMU 7.2.22 `hw/net/e1000.c` (`e1000-82545em` `8086:100f`) Device
//! Model (`EERD` `93C46` Serial EEPROM + `MDIC` Marvell `88E1011` MII PHY + 16-Slot `E1000TxDescWire`
//! & `E1000RxDescWire` Bus-Master DMA Rings), `Em82545Aperture`, and `4096`-Byte Host `IoMem`
//! Companion State.

use crate::consts::*;
use bus_pcie::PciDevice;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

#[path = "sim_ext.rs"]
mod sim_ext;
pub use sim_ext::*;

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
}

#[path = "sim_ring_p64.rs"]
mod sim_ring_p64;

#![forbid(unsafe_code)]

//! Stage M189 (`v36.4.0`, Phase XXXVIII) — PCI `BAR0` (`4 KiB` SCB CSR) & `BAR2` (`128 KiB` Flash)
//! Mapper, Heap-Allocated `4 KiB` (`Box<[u8; 0x1000]>`) QEMU 7.2.22 `hw/net/eepro100.c` (`i82559c`
//! `8086:1229`) Device Model (`93C46` Serial EEPROM + MII PHY `1` + `PORT_SELFTEST` + `CU` `CBL` +
//! `CU_DUMP_STATS` + `RU` `RFA`), `I82559cAperture`, and `4096`-Byte Host `IoMem` Companion State.

#[path = "sim_bar0.rs"]
mod sim_bar0;
pub use sim_bar0::*;

use crate::consts::*;
use alloc::boxed::Box;
use bus_pcie::PciDevice;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

pub type ShadowDmaPages = [[u8; I82559C_DMA_PAGE_BYTES]; I82559C_DMA_PAGES];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

#[inline]
pub(crate) fn sanitize_mac(mac: [u8; 6]) -> [u8; 6] {
    if mac == [0u8; 6] || mac == [0xFFu8; 6] {
        I82559C_DEFAULT_MAC
    } else {
        mac
    }
}

/// Maps `BAR0` (`4 KiB` 32-bit SCB CSR MMIO) and checks `BAR2` (`128 KiB` Flash MMIO) on `8086:1229`.
pub(crate) fn map_i82559c_bars(
    dev: &PciDevice,
) -> Result<(usize, Revocable<IoMem>, u64, Option<Revocable<IoMem>>, u64), KernReturn> {
    let mut chosen = None;
    for bar_idx in [I82559C_BAR0_MMIO_INDEX, 1, 2, 3, 4, 5] {
        if let Ok(mmio) = dev.map_bar_mmio(bar_idx) {
            let len = mmio.try_access().map(|io| io.len()).unwrap_or(0);
            if len >= I82559C_BAR0_MMIO_BYTES {
                chosen = Some((bar_idx, mmio, len as u64));
                break;
            }
        }
    }
    let (bar0_idx, bar0_mmio, bar0_len) = chosen.ok_or(KernReturn::NotSupported)?;

    let mut bar2_len = dev
        .bars
        .get(I82559C_BAR2_FLASH_INDEX)
        .and_then(|b| *b)
        .map(|b| b.size_bytes)
        .unwrap_or(0);
    let bar2_mmio = if bar0_idx != I82559C_BAR2_FLASH_INDEX {
        match dev.map_bar_mmio(I82559C_BAR2_FLASH_INDEX) {
            Ok(mmio) => {
                if bar2_len == 0 {
                    bar2_len = mmio.try_access().map(|io| io.len() as u64).unwrap_or(0);
                }
                Some(mmio)
            }
            Err(_) => None,
        }
    } else {
        None
    };
    Ok((bar0_idx, bar0_mmio, bar0_len, bar2_mmio, bar2_len))
}

/// Seeds a `4096`-byte `IoMem::alloc_ram_backed_test_window(4096)` with QEMU 7.2.22 reset defaults.
pub fn seed_ram_backed_bar0_window(io: &IoMem) -> Result<(), KernReturn> {
    if io.len() < I82559C_BAR0_MMIO_BYTES {
        return Err(KernReturn::NotSupported);
    }
    let mdi_init =
        MDI_READY | ((MDI_PHY_ADDR_DEFAULT as u32) << MDI_PHY_SHIFT) | (MII_BMSR_QEMU_DEFAULT as u32);
    kfail(io.write_u32(SCB_MDI_CTRL, mdi_init))?;
    kfail(io.write_u8(SCB_GEN_STATUS, 0x07))
}

pub(super) fn resolve_shadow_iova(
    page_bus_addrs: &[u64; I82559C_DMA_PAGES],
    bus_addr_u32: u32,
    needed_bytes: usize,
) -> Option<(usize, usize)> {
    let addr = bus_addr_u32 as u64;
    for (idx, &base) in page_bus_addrs.iter().enumerate() {
        let base32 = base & 0xFFFF_FFFF;
        if addr >= base32 && addr < base32 + (I82559C_DMA_PAGE_BYTES as u64) {
            let off = (addr - base32) as usize;
            if off.saturating_add(needed_bytes) <= I82559C_DMA_PAGE_BYTES {
                return Some((idx, off));
            }
        }
    }
    None
}

pub(super) fn write_dump_stats_image(
    shadow_dma: &mut ShadowDmaPages,
    page_idx: usize,
    off: usize,
    tx_good_frames: u32,
    rx_good_frames: u32,
) {
    let clear_len = I82559C_DMA_PAGE_BYTES
        .saturating_sub(off)
        .min(I82559C_DUMP_BUFFER_BYTES);
    shadow_dma[page_idx][off..off + clear_len].fill(0);
    if clear_len >= 4 {
        shadow_dma[page_idx][off..off + 4].copy_from_slice(&tx_good_frames.to_le_bytes());
    }
    if clear_len >= 0x28 {
        shadow_dma[page_idx][off + 0x24..off + 0x28]
            .copy_from_slice(&rx_good_frames.to_le_bytes());
    }
    if clear_len >= I82559C_STATS_DUMP_MARKER_OFFSET + 4 {
        let m0 = off + I82559C_STATS_DUMP_MARKER_OFFSET;
        shadow_dma[page_idx][m0..m0 + 4]
            .copy_from_slice(&I82559C_DUMP_COMPLETE_MARKER.to_le_bytes());
    }
    if clear_len >= I82559C_CMD_DUMP_MARKER_OFFSET + 4 {
        let m1 = off + I82559C_CMD_DUMP_MARKER_OFFSET;
        shadow_dma[page_idx][m1..m1 + 4]
            .copy_from_slice(&I82559C_DUMP_COMPLETE_MARKER.to_le_bytes());
    }
}

/// Executes a CBL chain starting at `start_addr` in `shadow_dma`, matching QEMU `eepro100.c`.
pub fn execute_shadow_cbl_chain(
    shadow_dma: &mut ShadowDmaPages,
    page_bus_addrs: &[u64; I82559C_DMA_PAGES],
    cu_base: u32,
    start_addr: u32,
    active_mac: &mut [u8; 6],
    tx_good_frames: &mut u32,
    tx_wire_bytes: &mut u64,
) -> Result<u16, KernReturn> {
    let mut cur_addr = start_addr;
    for _ in 0..16 {
        let (pg, off) =
            resolve_shadow_iova(page_bus_addrs, cur_addr, 8).ok_or(KernReturn::Failure)?;
        let cmd = u16::from_le_bytes([shadow_dma[pg][off + 2], shadow_dma[pg][off + 3]]);
        let link = u32::from_le_bytes([
            shadow_dma[pg][off + 4],
            shadow_dma[pg][off + 5],
            shadow_dma[pg][off + 6],
            shadow_dma[pg][off + 7],
        ]);
        match cmd & CB_CMD_OP_MASK {
            CB_OP_IA_SETUP => {
                if off + CmdIASetupWire::SIZE > I82559C_DMA_PAGE_BYTES {
                    return Err(KernReturn::Failure);
                }
                active_mac.copy_from_slice(&shadow_dma[pg][off + 8..off + 14]);
            }
            CB_OP_CONFIGURE => {
                if off + CmdConfigureWire::SIZE > I82559C_DMA_PAGE_BYTES {
                    return Err(KernReturn::Failure);
                }
            }
            CB_OP_TRANSMIT => {
                if off + TxCbWire::SIZE > I82559C_DMA_PAGE_BYTES {
                    return Err(KernReturn::Failure);
                }
                let txcb = TxCbWire::decode(&shadow_dma[pg][off..off + TxCbWire::SIZE])
                    .ok_or(KernReturn::Failure)?;
                let inline_len = txcb.inline_byte_len() as usize;
                if (cmd & CB_CMD_SF) == 0 {
                    if off + TxCbWire::SIZE + inline_len > I82559C_DMA_PAGE_BYTES {
                        return Err(KernReturn::Failure);
                    }
                    *tx_good_frames = tx_good_frames.saturating_add(1);
                    *tx_wire_bytes = tx_wire_bytes.saturating_add(inline_len as u64);
                }
            }
            CB_OP_DUMP => {
                if off + CmdDumpWire::SIZE > I82559C_DMA_PAGE_BYTES {
                    return Err(KernReturn::Failure);
                }
                let dump_cb = CmdDumpWire::decode(&shadow_dma[pg][off..off + CmdDumpWire::SIZE])
                    .ok_or(KernReturn::Failure)?;
                let (d_pg, d_off) = resolve_shadow_iova(
                    page_bus_addrs,
                    cu_base.wrapping_add(dump_cb.buffer_addr),
                    68,
                )
                .ok_or(KernReturn::Failure)?;
                write_dump_stats_image(shadow_dma, d_pg, d_off, *tx_good_frames, 0);
            }
            _ => {}
        }
        shadow_dma[pg][off..off + 2].copy_from_slice(&CB_STATUS_DONE_OK.to_le_bytes());
        if (cmd & CB_CMD_EL) != 0 {
            return Ok(SCB_STAT_CNA | SCB_CUS_IDLE);
        }
        if (cmd & CB_CMD_S) != 0 {
            return Ok(SCB_STAT_CNA | SCB_CUS_SUSPENDED);
        }
        if link == CB_NULL_LINK {
            return Ok(SCB_STAT_CNA | SCB_CUS_IDLE);
        }
        cur_addr = cu_base.wrapping_add(link);
    }
    Ok(SCB_STAT_CNA | SCB_CUS_IDLE)
}

/// Companion hardware emulator state for `from_mmio_for_test` (`4096B` RAM-backed `IoMem`).
pub struct PassiveRamI82559cState {
    pub cu_base: u32,
    pub ru_base: u32,
    pub dump_stats_addr: u32,
    pub active_mac: [u8; 6],
    pub tx_good_frames: u32,
    pub tx_wire_bytes: u64,
}

impl Default for PassiveRamI82559cState {
    fn default() -> Self {
        Self::new()
    }
}

impl PassiveRamI82559cState {
    #[inline]
    pub const fn new() -> Self {
        Self {
            cu_base: 0,
            ru_base: 0,
            dump_stats_addr: 0,
            active_mac: I82559C_DEFAULT_MAC,
            tx_good_frames: 0,
            tx_wire_bytes: 0,
        }
    }
}

/// Hardware (`4 KiB` `BAR0` MMIO) or simulated QEMU 7.2.22 `i82559c` `BAR0` SCB CSR aperture.
pub enum I82559cAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Box<SimulatedI82559cBar0>),
}

impl I82559cAperture {
    pub fn len(&self) -> Result<usize, KernReturn> {
        match self {
            Self::Mmio(b) => Ok(b.try_access().ok_or(KernReturn::Failure)?.len()),
            Self::Simulated(s) => Ok(s.regs.len()),
        }
    }

    pub fn read_u8(&self, off: usize) -> Result<u8, KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.read_u8(off))
            }
            Self::Simulated(s) => s.read_u8(off),
        }
    }

    pub fn write_u8(&mut self, off: usize, val: u8) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.write_u8(off, val))
            }
            Self::Simulated(s) => s.write_u8(off, val),
        }
    }

    pub fn read_u16(&self, off: usize) -> Result<u16, KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 1) != 0 || off + 2 > io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.read_u16(off))
            }
            Self::Simulated(s) => s.read_u16(off),
        }
    }

    pub fn write_u16(&mut self, off: usize, val: u16) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 1) != 0 || off + 2 > io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.write_u16(off, val))
            }
            Self::Simulated(s) => s.write_u16(off, val),
        }
    }

    pub fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 3) != 0 || off + 4 > io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.read_u32(off))
            }
            Self::Simulated(s) => s.read_u32(off),
        }
    }

    pub fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 3) != 0 || off + 4 > io.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                kfail(io.write_u32(off, val))
            }
            Self::Simulated(s) => s.write_u32(off, val),
        }
    }
}

#![forbid(unsafe_code)]

//! Stage M189 (`v36.4.0`, Phase XXXVIII) — PCI `BAR0` (`4 KiB` SCB CSR) & `BAR2` (`128 KiB` Flash)
//! Mapper, Heap-Allocated `4 KiB` (`Box<[u8; 0x1000]>`) QEMU 7.2.22 `hw/net/eepro100.c` (`i82559c`
//! `8086:1229`) Device Model (`93C46` Serial EEPROM + MII PHY `1` + `PORT_SELFTEST` + `CU` `CBL` +
//! `CU_DUMP_STATS` + `RU` `RFA`), `I82559cAperture`, and `4096`-Byte Host `IoMem` Companion State.

use crate::consts::*;
use alloc::boxed::Box;
use bus_pcie::PciDevice;
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

pub type ShadowDmaPages = [[u8; I82559C_DMA_PAGE_BYTES]; I82559C_DMA_PAGES];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> { res.map_err(|_| KernReturn::Failure) }

#[inline]
pub(crate) fn sanitize_mac(mac: [u8; 6]) -> [u8; 6] {
    if mac == [0u8; 6] || mac == [0xFFu8; 6] { I82559C_DEFAULT_MAC } else { mac }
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

    let mut bar2_len = dev.bars.get(I82559C_BAR2_FLASH_INDEX).and_then(|b| *b).map(|b| b.size_bytes).unwrap_or(0);
    let bar2_mmio = if bar0_idx != I82559C_BAR2_FLASH_INDEX {
        match dev.map_bar_mmio(I82559C_BAR2_FLASH_INDEX) {
            Ok(mmio) => {
                if bar2_len == 0 { bar2_len = mmio.try_access().map(|io| io.len() as u64).unwrap_or(0); }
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
    if io.len() < I82559C_BAR0_MMIO_BYTES { return Err(KernReturn::NotSupported); }
    let mdi_init = MDI_READY | ((MDI_PHY_ADDR_DEFAULT as u32) << MDI_PHY_SHIFT) | (MII_BMSR_QEMU_DEFAULT as u32);
    kfail(io.write_u32(SCB_MDI_CTRL, mdi_init))?;
    kfail(io.write_u8(SCB_GEN_STATUS, 0x07))
}

fn resolve_shadow_iova(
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

fn write_dump_stats_image(
    shadow_dma: &mut ShadowDmaPages,
    page_idx: usize,
    off: usize,
    tx_good_frames: u32,
    rx_good_frames: u32,
) {
    let clear_len = I82559C_DMA_PAGE_BYTES.saturating_sub(off).min(I82559C_DUMP_BUFFER_BYTES);
    shadow_dma[page_idx][off..off + clear_len].fill(0);
    if clear_len >= 4 {
        shadow_dma[page_idx][off..off + 4].copy_from_slice(&tx_good_frames.to_le_bytes());
    }
    if clear_len >= 0x28 {
        shadow_dma[page_idx][off + 0x24..off + 0x28].copy_from_slice(&rx_good_frames.to_le_bytes());
    }
    if clear_len >= I82559C_STATS_DUMP_MARKER_OFFSET + 4 {
        let m0 = off + I82559C_STATS_DUMP_MARKER_OFFSET;
        shadow_dma[page_idx][m0..m0 + 4].copy_from_slice(&I82559C_DUMP_COMPLETE_MARKER.to_le_bytes());
    }
    if clear_len >= I82559C_CMD_DUMP_MARKER_OFFSET + 4 {
        let m1 = off + I82559C_CMD_DUMP_MARKER_OFFSET;
        shadow_dma[page_idx][m1..m1 + 4].copy_from_slice(&I82559C_DUMP_COMPLETE_MARKER.to_le_bytes());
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
        let (pg, off) = resolve_shadow_iova(page_bus_addrs, cur_addr, 8).ok_or(KernReturn::Failure)?;
        let cmd = u16::from_le_bytes([shadow_dma[pg][off + 2], shadow_dma[pg][off + 3]]);
        let link = u32::from_le_bytes([
            shadow_dma[pg][off + 4], shadow_dma[pg][off + 5], shadow_dma[pg][off + 6], shadow_dma[pg][off + 7],
        ]);
        match cmd & CB_CMD_OP_MASK {
            CB_OP_IA_SETUP => {
                if off + CmdIASetupWire::SIZE > I82559C_DMA_PAGE_BYTES { return Err(KernReturn::Failure); }
                active_mac.copy_from_slice(&shadow_dma[pg][off + 8..off + 14]);
            }
            CB_OP_CONFIGURE => {
                if off + CmdConfigureWire::SIZE > I82559C_DMA_PAGE_BYTES { return Err(KernReturn::Failure); }
            }
            CB_OP_TRANSMIT => {
                if off + TxCbWire::SIZE > I82559C_DMA_PAGE_BYTES { return Err(KernReturn::Failure); }
                let txcb = TxCbWire::decode(&shadow_dma[pg][off..off + TxCbWire::SIZE]).ok_or(KernReturn::Failure)?;
                let inline_len = txcb.inline_byte_len() as usize;
                if (cmd & CB_CMD_SF) == 0 {
                    if off + TxCbWire::SIZE + inline_len > I82559C_DMA_PAGE_BYTES { return Err(KernReturn::Failure); }
                    *tx_good_frames = tx_good_frames.saturating_add(1);
                    *tx_wire_bytes = tx_wire_bytes.saturating_add(inline_len as u64);
                }
            }
            CB_OP_DUMP => {
                if off + CmdDumpWire::SIZE > I82559C_DMA_PAGE_BYTES { return Err(KernReturn::Failure); }
                let dump_cb = CmdDumpWire::decode(&shadow_dma[pg][off..off + CmdDumpWire::SIZE]).ok_or(KernReturn::Failure)?;
                let (d_pg, d_off) = resolve_shadow_iova(page_bus_addrs, cu_base.wrapping_add(dump_cb.buffer_addr), 68)
                    .ok_or(KernReturn::Failure)?;
                write_dump_stats_image(shadow_dma, d_pg, d_off, *tx_good_frames, 0);
            }
            _ => {}
        }
        shadow_dma[pg][off..off + 2].copy_from_slice(&CB_STATUS_DONE_OK.to_le_bytes());
        if (cmd & CB_CMD_EL) != 0 { return Ok(SCB_STAT_CNA | SCB_CUS_IDLE); }
        if (cmd & CB_CMD_S) != 0 { return Ok(SCB_STAT_CNA | SCB_CUS_SUSPENDED); }
        if link == CB_NULL_LINK { return Ok(SCB_STAT_CNA | SCB_CUS_IDLE); }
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
    fn default() -> Self { Self::new() }
}

impl PassiveRamI82559cState {
    #[inline]
    pub const fn new() -> Self {
        Self { cu_base: 0, ru_base: 0, dump_stats_addr: 0, active_mac: I82559C_DEFAULT_MAC, tx_good_frames: 0, tx_wire_bytes: 0 }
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
                if off >= io.len() { return Err(KernReturn::InvalidArgument); }
                kfail(io.read_u8(off))
            }
            Self::Simulated(s) => s.read_u8(off),
        }
    }

    pub fn write_u8(&mut self, off: usize, val: u8) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if off >= io.len() { return Err(KernReturn::InvalidArgument); }
                kfail(io.write_u8(off, val))
            }
            Self::Simulated(s) => s.write_u8(off, val),
        }
    }

    pub fn read_u16(&self, off: usize) -> Result<u16, KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 1) != 0 || off + 2 > io.len() { return Err(KernReturn::InvalidArgument); }
                kfail(io.read_u16(off))
            }
            Self::Simulated(s) => s.read_u16(off),
        }
    }

    pub fn write_u16(&mut self, off: usize, val: u16) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 1) != 0 || off + 2 > io.len() { return Err(KernReturn::InvalidArgument); }
                kfail(io.write_u16(off, val))
            }
            Self::Simulated(s) => s.write_u16(off, val),
        }
    }

    pub fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 3) != 0 || off + 4 > io.len() { return Err(KernReturn::InvalidArgument); }
                kfail(io.read_u32(off))
            }
            Self::Simulated(s) => s.read_u32(off),
        }
    }

    pub fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(b) => {
                let io = b.try_access().ok_or(KernReturn::Failure)?;
                if (off & 3) != 0 || off + 4 > io.len() { return Err(KernReturn::InvalidArgument); }
                kfail(io.write_u32(off, val))
            }
            Self::Simulated(s) => s.write_u32(off, val),
        }
    }
}

/// Heap-allocated `4 KiB` (`Box<[u8; 0x1000]>`) simulated QEMU 7.2.22 `i82559c` (`8086:1229`) `BAR0` model.
pub struct SimulatedI82559cBar0 {
    pub regs: Box<[u8; I82559C_BAR0_MMIO_BYTES]>,
    pub eeprom: [u16; EEPROM_93C46_WORDS],
    pub cfg_mac: [u8; 6],
    pub active_mac: [u8; 6],
    pub cfg_speed_mbps: u16,
    pub cu_base: u32,
    pub ru_base: u32,
    pub dump_stats_addr: u32,
    pub tx_good_frames: u32,
    pub tx_wire_bytes: u64,
    pub selftest_runs: u32,
    pub cu_doorbells: u32,
    pub ru_doorbells: u32,
    pub pending_selftest_iova: Option<u32>,
    pub pending_cu_cbl: Option<u32>,
    pub pending_dump_stats: Option<(u32, bool)>,
    pub pending_ru_rfa: Option<u32>,
    ee_last_ctrl: u16,
    ee_shift_in: u16,
    ee_bits_in: u8,
    ee_shift_out: u16,
    ee_reading: bool,
}

impl SimulatedI82559cBar0 {
    pub fn new(mac: [u8; 6], speed_mbps: u16) -> Box<Self> {
        let clean_mac = sanitize_mac(mac);
        let clean_speed = if speed_mbps == I82559C_SPEED_10M_MBPS {
            I82559C_SPEED_10M_MBPS
        } else {
            I82559C_SPEED_100M_MBPS
        };
        let mut eeprom = [0u16; EEPROM_93C46_WORDS];
        eeprom[0] = u16::from_le_bytes([clean_mac[0], clean_mac[1]]);
        eeprom[1] = u16::from_le_bytes([clean_mac[2], clean_mac[3]]);
        eeprom[2] = u16::from_le_bytes([clean_mac[4], clean_mac[5]]);
        let mut sum: u16 = 0;
        let mut idx = 0usize;
        while idx < EEPROM_93C46_WORDS - 1 {
            sum = sum.wrapping_add(eeprom[idx]);
            idx += 1;
        }
        eeprom[EEPROM_93C46_WORDS - 1] = 0xBABAu16.wrapping_sub(sum);

        let mut sim = Box::new(Self {
            regs: Box::new([0u8; I82559C_BAR0_MMIO_BYTES]),
            eeprom, cfg_mac: clean_mac, active_mac: clean_mac, cfg_speed_mbps: clean_speed,
            cu_base: 0, ru_base: 0, dump_stats_addr: 0, tx_good_frames: 0, tx_wire_bytes: 0,
            selftest_runs: 0, cu_doorbells: 0, ru_doorbells: 0,
            pending_selftest_iova: None, pending_cu_cbl: None, pending_dump_stats: None, pending_ru_rfa: None,
            ee_last_ctrl: 0, ee_shift_in: 0, ee_bits_in: 0, ee_shift_out: 0, ee_reading: false,
        });
        sim.reset_scb_regs(true);
        sim
    }

    fn phy_bmsr(&self) -> u16 {
        if self.cfg_speed_mbps == I82559C_SPEED_10M_MBPS { 0x182D } else { MII_BMSR_QEMU_DEFAULT }
    }

    fn reset_scb_regs(&mut self, full_reset: bool) {
        if full_reset {
            self.regs.fill(0);
            self.cu_base = 0;
            self.ru_base = 0;
            self.dump_stats_addr = 0;
        } else {
            self.regs[SCB_STATUS] = 0;
            self.regs[SCB_CMD] = 0;
        }
        let mdi_init = MDI_READY | ((MDI_PHY_ADDR_DEFAULT as u32) << MDI_PHY_SHIFT);
        self.regs[SCB_MDI_CTRL..SCB_MDI_CTRL + 4].copy_from_slice(&mdi_init.to_le_bytes());
        self.regs[SCB_GEN_STATUS] = if self.cfg_speed_mbps == I82559C_SPEED_100M_MBPS { 0x07 } else { 0x05 };
    }

    fn step_eeprom_ctrl(&mut self, val: u16) {
        if (val & EEPROM_EECS) == 0 {
            self.ee_last_ctrl = 0;
            self.ee_shift_in = 0;
            self.ee_bits_in = 0;
            self.ee_shift_out = 0;
            self.ee_reading = false;
            self.regs[SCB_EEPROM_CTRL..SCB_EEPROM_CTRL + 2].copy_from_slice(&0u16.to_le_bytes());
            return;
        }
        let rising_sk = (self.ee_last_ctrl & EEPROM_EESK) == 0 && (val & EEPROM_EESK) != 0;
        let mut out_ctrl = val & (EEPROM_EESK | EEPROM_EECS | EEPROM_EEDI);
        if rising_sk {
            if !self.ee_reading {
                let bit = u16::from((val & EEPROM_EEDI) != 0);
                if !(self.ee_bits_in == 0 && bit == 0) {
                    self.ee_shift_in = (self.ee_shift_in << 1) | bit;
                    self.ee_bits_in = self.ee_bits_in.saturating_add(1);
                    if self.ee_bits_in == (3 + EEPROM_93C46_ADDR_BITS as u8) {
                        let op = (self.ee_shift_in >> EEPROM_93C46_ADDR_BITS) & 0x7;
                        let addr = (self.ee_shift_in as usize) & (EEPROM_93C46_WORDS - 1);
                        if op == EEPROM_READ_OPCODE {
                            self.ee_shift_out = self.eeprom[addr];
                            self.ee_reading = true;
                        }
                    }
                }
            } else {
                if (self.ee_shift_out & 0x8000) != 0 { out_ctrl |= EEPROM_EEDO; }
                self.ee_shift_out <<= 1;
            }
        } else if (self.ee_last_ctrl & EEPROM_EEDO) != 0 {
            out_ctrl |= EEPROM_EEDO;
        }
        self.ee_last_ctrl = out_ctrl;
        self.regs[SCB_EEPROM_CTRL..SCB_EEPROM_CTRL + 2].copy_from_slice(&out_ctrl.to_le_bytes());
    }

    fn handle_scb_cmd(&mut self, val: u8) {
        let ptr = u32::from_le_bytes([
            self.regs[SCB_POINTER], self.regs[SCB_POINTER + 1], self.regs[SCB_POINTER + 2], self.regs[SCB_POINTER + 3],
        ]);
        let cu_op = val & SCB_CMD_CU_MASK;
        match cu_op {
            CU_LOAD_BASE => self.cu_base = ptr,
            CU_LOAD_DUMP_ADDR => self.dump_stats_addr = ptr,
            CU_DUMP_STATS | CU_DUMP_RESET_STATS => {
                self.cu_doorbells = self.cu_doorbells.saturating_add(1);
                self.pending_dump_stats = Some((self.dump_stats_addr, cu_op == CU_DUMP_RESET_STATS));
            }
            CU_START | CU_RESUME => {
                self.cu_doorbells = self.cu_doorbells.saturating_add(1);
                self.pending_cu_cbl = Some(self.cu_base.wrapping_add(ptr));
            }
            _ => {}
        }
        match val & SCB_CMD_RU_MASK {
            RU_LOAD_BASE => self.ru_base = ptr,
            RU_START | RU_RESUME => {
                self.ru_doorbells = self.ru_doorbells.saturating_add(1);
                self.pending_ru_rfa = Some(self.ru_base.wrapping_add(ptr));
            }
            RU_ABORT => {
                let next = (u16::from_le_bytes([self.regs[0], self.regs[1]]) & !SCB_RUS_MASK) | SCB_RUS_IDLE | SCB_STAT_RNR;
                self.regs[0..2].copy_from_slice(&next.to_le_bytes());
            }
            _ => {}
        }
        self.regs[SCB_CMD] = 0;
    }

    pub fn service_pending_dma(
        &mut self,
        shadow_dma: &mut ShadowDmaPages,
        page_bus_addrs: &[u64; I82559C_DMA_PAGES],
    ) -> Result<(), KernReturn> {
        if let Some(st_iova) = self.pending_selftest_iova.take() {
            let (pg, off) = resolve_shadow_iova(page_bus_addrs, st_iova, SelfTestWire::SIZE).ok_or(KernReturn::Failure)?;
            shadow_dma[pg][off..off + SelfTestWire::SIZE]
                .copy_from_slice(&SelfTestWire::passed(SELFTEST_QEMU_ROM_SIGNATURE).encode());
            self.selftest_runs = self.selftest_runs.saturating_add(1);
        }
        if let Some(cbl_addr) = self.pending_cu_cbl.take() {
            let cus_stat = execute_shadow_cbl_chain(
                shadow_dma, page_bus_addrs, self.cu_base, cbl_addr,
                &mut self.active_mac, &mut self.tx_good_frames, &mut self.tx_wire_bytes,
            )?;
            let next = (u16::from_le_bytes([self.regs[0], self.regs[1]]) & !SCB_CUS_MASK) | cus_stat;
            self.regs[0..2].copy_from_slice(&next.to_le_bytes());
        }
        if let Some((dump_addr, reset_after)) = self.pending_dump_stats.take() {
            let (pg, off) = resolve_shadow_iova(page_bus_addrs, dump_addr, 68).ok_or(KernReturn::Failure)?;
            write_dump_stats_image(shadow_dma, pg, off, self.tx_good_frames, 0);
            if reset_after { self.tx_good_frames = 0; }
        }
        if let Some(rfa_addr) = self.pending_ru_rfa.take() {
            let (pg, off) = resolve_shadow_iova(page_bus_addrs, rfa_addr, RxFdWire::SIZE).ok_or(KernReturn::Failure)?;
            let _ = RxFdWire::decode(&shadow_dma[pg][off..off + RxFdWire::SIZE]).ok_or(KernReturn::Failure)?;
            let next = (u16::from_le_bytes([self.regs[0], self.regs[1]]) & !SCB_RUS_MASK) | SCB_RUS_READY;
            self.regs[0..2].copy_from_slice(&next.to_le_bytes());
        }
        Ok(())
    }

    pub fn read_u8(&self, off: usize) -> Result<u8, KernReturn> {
        if off >= self.regs.len() { return Err(KernReturn::InvalidArgument); }
        Ok(self.regs[off])
    }

    pub fn write_u8(&mut self, off: usize, val: u8) -> Result<(), KernReturn> {
        if off >= self.regs.len() { return Err(KernReturn::InvalidArgument); }
        match off {
            SCB_ACK => self.regs[SCB_ACK] &= !val,
            SCB_CMD => self.handle_scb_cmd(val),
            _ => self.regs[off] = val,
        }
        Ok(())
    }

    pub fn read_u16(&self, off: usize) -> Result<u16, KernReturn> {
        if (off & 1) != 0 || off + 2 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        Ok(u16::from_le_bytes([self.regs[off], self.regs[off + 1]]))
    }

    pub fn write_u16(&mut self, off: usize, val: u16) -> Result<(), KernReturn> {
        if (off & 1) != 0 || off + 2 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        match off {
            SCB_STATUS => {
                let cur = self.read_u16(SCB_STATUS)?;
                let next = (cur & !SCB_STAT_ACK_MASK) | ((cur & SCB_STAT_ACK_MASK) & !val);
                self.regs[0..2].copy_from_slice(&next.to_le_bytes());
            }
            SCB_CMD => {
                let b = val.to_le_bytes();
                self.regs[SCB_INT_MASK] = b[1];
                self.handle_scb_cmd(b[0]);
            }
            SCB_EEPROM_CTRL => self.step_eeprom_ctrl(val),
            _ => self.regs[off..off + 2].copy_from_slice(&val.to_le_bytes()),
        }
        Ok(())
    }

    pub fn read_u32(&self, off: usize) -> Result<u32, KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        let s = &self.regs[off..off + 4];
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn write_u32(&mut self, off: usize, val: u32) -> Result<(), KernReturn> {
        if (off & 3) != 0 || off + 4 > self.regs.len() { return Err(KernReturn::InvalidArgument); }
        match off {
            SCB_PORT => {
                self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
                match val & PORT_OPCODE_MASK {
                    PORT_SOFTWARE_RESET => self.reset_scb_regs(true),
                    PORT_SELECTIVE_RESET => self.reset_scb_regs(false),
                    PORT_SELFTEST => self.pending_selftest_iova = Some(val & PORT_ADDR_MASK),
                    _ => {}
                }
            }
            SCB_MDI_CTRL => {
                let phy = ((val >> MDI_PHY_SHIFT) & 0x1F) as u8;
                let reg = ((val >> MDI_REG_SHIFT) & 0x1F) as u8;
                let data = if (val & (0x3 << 26)) == MDI_OP_READ && phy == MDI_PHY_ADDR_DEFAULT {
                    match reg {
                        MII_REG_BMCR => MII_BMCR_QEMU_DEFAULT,
                        MII_REG_BMSR => self.phy_bmsr(),
                        2 => 0x02A8,
                        3 => 0x0154,
                        _ => 0,
                    }
                } else {
                    (val & MDI_DATA_MASK) as u16
                };
                self.regs[off..off + 4].copy_from_slice(&((val & !MDI_DATA_MASK) | MDI_READY | (data as u32)).to_le_bytes());
            }
            _ => self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes()),
        }
        Ok(())
    }
}

/// Services `SCB_PORT`, `SCB_MDI_CTRL`, or `SCB_CMD` operations on a `4096B` RAM-backed `IoMem`.
pub fn service_passive_ram_scb_op(
    bar0: &mut I82559cAperture,
    pram: &mut PassiveRamI82559cState,
    shadow_dma: &mut ShadowDmaPages,
    page_bus_addrs: &[u64; I82559C_DMA_PAGES],
    port_write: Option<u32>,
    cmd_write: Option<u8>,
    mdi_write: Option<u32>,
) -> Result<(), KernReturn> {
    if let Some(pval) = port_write {
        match pval & PORT_OPCODE_MASK {
            PORT_SOFTWARE_RESET => {
                pram.cu_base = 0;
                pram.ru_base = 0;
                pram.dump_stats_addr = 0;
                bar0.write_u16(SCB_STATUS, 0)?;
                bar0.write_u8(SCB_CMD, 0)?;
            }
            PORT_SELECTIVE_RESET => {
                let st = bar0.read_u16(SCB_STATUS)? & SCB_STAT_ACK_MASK;
                bar0.write_u16(SCB_STATUS, st)?;
                bar0.write_u8(SCB_CMD, 0)?;
            }
            PORT_SELFTEST => {
                let (pg, off) = resolve_shadow_iova(page_bus_addrs, pval & PORT_ADDR_MASK, SelfTestWire::SIZE)
                    .ok_or(KernReturn::Failure)?;
                shadow_dma[pg][off..off + SelfTestWire::SIZE]
                    .copy_from_slice(&SelfTestWire::passed(SELFTEST_QEMU_ROM_SIGNATURE).encode());
            }
            _ => {}
        }
    }
    if let Some(mval) = mdi_write {
        let phy = ((mval >> MDI_PHY_SHIFT) & 0x1F) as u8;
        let reg = ((mval >> MDI_REG_SHIFT) & 0x1F) as u8;
        let data = if (mval & (0x3 << 26)) == MDI_OP_READ && phy == MDI_PHY_ADDR_DEFAULT {
            if reg == MII_REG_BMSR { MII_BMSR_QEMU_DEFAULT } else { MII_BMCR_QEMU_DEFAULT }
        } else {
            (mval & MDI_DATA_MASK) as u16
        };
        bar0.write_u32(SCB_MDI_CTRL, (mval & !MDI_DATA_MASK) | MDI_READY | (data as u32))?;
    }
    if let Some(cval) = cmd_write {
        let ptr = bar0.read_u32(SCB_POINTER)?;
        match cval & SCB_CMD_CU_MASK {
            CU_LOAD_BASE => pram.cu_base = ptr,
            CU_LOAD_DUMP_ADDR => pram.dump_stats_addr = ptr,
            CU_DUMP_STATS | CU_DUMP_RESET_STATS => {
                let (pg, off) = resolve_shadow_iova(page_bus_addrs, pram.dump_stats_addr, 68).ok_or(KernReturn::Failure)?;
                write_dump_stats_image(shadow_dma, pg, off, pram.tx_good_frames, 0);
                if (cval & SCB_CMD_CU_MASK) == CU_DUMP_RESET_STATS { pram.tx_good_frames = 0; }
            }
            CU_START | CU_RESUME => {
                let cus_stat = execute_shadow_cbl_chain(
                    shadow_dma, page_bus_addrs, pram.cu_base, pram.cu_base.wrapping_add(ptr),
                    &mut pram.active_mac, &mut pram.tx_good_frames, &mut pram.tx_wire_bytes,
                )?;
                let cur = bar0.read_u16(SCB_STATUS)?;
                bar0.write_u16(SCB_STATUS, (cur & !SCB_CUS_MASK) | cus_stat)?;
            }
            _ => {}
        }
        match cval & SCB_CMD_RU_MASK {
            RU_LOAD_BASE => pram.ru_base = ptr,
            RU_START | RU_RESUME => {
                let (pg, off) = resolve_shadow_iova(page_bus_addrs, pram.ru_base.wrapping_add(ptr), RxFdWire::SIZE)
                    .ok_or(KernReturn::Failure)?;
                let _ = RxFdWire::decode(&shadow_dma[pg][off..off + RxFdWire::SIZE]).ok_or(KernReturn::Failure)?;
                let cur = bar0.read_u16(SCB_STATUS)?;
                bar0.write_u16(SCB_STATUS, (cur & !SCB_RUS_MASK) | SCB_RUS_READY)?;
            }
            _ => {}
        }
        bar0.write_u8(SCB_CMD, 0)?;
    }
    Ok(())
}

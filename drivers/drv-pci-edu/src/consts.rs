#![forbid(unsafe_code)]

//! Stage M119 (`v22.4.0`) — QEMU PCIe `edu` Bus-Master DMA & Hardware Factorial Accelerator
//! (`-device edu,id=edu0,dma_mask=0xffffffffffffffff`, PCI `1234:11e8`), Intel VT-d IOMMU
//! Domain `24` (`IOVA = 0x4100_0000`), BAR0 `1 MiB` MMIO Register Layout (`hw/misc/edu.c`),
//! 4 KiB Internal SRAM DMA Window (`0x40000..0x40FFF`), and Lock-Free `EduTelemetry` Snapshot.

/// QEMU PCIe `edu` educational accelerator Vendor ID (`1234:11e8`).
pub const EDU_PCI_VENDOR_ID: u16 = 0x1234;

/// QEMU PCIe `edu` educational accelerator Device ID (`1234:11e8`).
pub const EDU_PCI_DEVICE_ID: u16 = 0x11E8;

/// PCI Base Class Code published by QEMU `edu` (`PCI_CLASS_OTHERS = 0x00ff`, base `0x00`).
pub const EDU_PCI_CLASS: u8 = 0x00;

/// PCI Subclass Code published by QEMU `edu` (`0xFF`).
pub const EDU_PCI_SUBCLASS: u8 = 0xFF;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `drv-pci-edu` (`Domain 24`).
pub const VTD_EDU_DOMAIN_ID: u16 = 24;

/// Non-identity Intel VT-d IOVA (`0x4100_0000`) mapped in Domain `24` for the 4 KiB DMA bounce page.
pub const EDU_DMA_IOVA_BASE: u64 = 0x0000_0000_4100_0000;

/// Byte size of the 4 KiB `DmaCoherent` page mapped at `EDU_DMA_IOVA_BASE`.
pub const EDU_DMA_PAGE_BYTES: usize = 4096;

/// PCI BAR index (`BAR0`) exposing the `1 MiB` QEMU `edu` MMIO aperture.
pub const EDU_BAR0_INDEX: usize = 0;

/// Minimum required BAR0 MMIO aperture size on real QEMU `edu` hardware (`1 MiB` in `hw/misc/edu.c`).
pub const EDU_BAR0_MIN_BYTES: usize = 0x10_0000;

/// Minimum MMIO register window bytes (`256` bytes covering `0x00..=0x9F`) required by `from_mmio_for_test`.
pub const EDU_MMIO_REG_MIN_BYTES: usize = 0x0100;

/// Device-internal DMA buffer base address (`0x40000..0x40FFF`) inside QEMU `hw/misc/edu.c`.
pub const EDU_SRAM_BASE_OFFSET: usize = 0x4_0000;

/// Byte capacity of the QEMU `edu` internal 4 KiB DMA SRAM window (`0x40000..0x40FFF`).
pub const EDU_SRAM_WINDOW_BYTES: usize = 4096;

// ---------------------------------------------------------------------------
// Authentic QEMU `hw/misc/edu.c` BAR0 MMIO Register Offsets
// ---------------------------------------------------------------------------

/// BAR0 `0x00` (`RO u32`): Hardware identification (`(major << 24) | (minor << 16) | 0x00ed`).
pub const EDU_REG_IDENT: usize = 0x00;

/// BAR0 `0x04` (`RW u32`): Card liveness check register (returns bitwise NOT `!val` on readback).
pub const EDU_REG_LIVENESS: usize = 0x04;

/// BAR0 `0x08` (`RW u32`): Hardware factorial computation input (`n`) and result (`n!`) register.
pub const EDU_REG_FACTORIAL: usize = 0x08;

/// BAR0 `0x20` (`RW u32`): Accelerator status/control register (`COMPUTING = 0x01`, `IRQFACT = 0x80`).
pub const EDU_REG_STATUS: usize = 0x20;

/// BAR0 `0x24` (`RO u32`): Interrupt status register (`0x01` factorial IRQ, `0x100` DMA IRQ).
pub const EDU_REG_INTR_STATUS: usize = 0x24;

/// BAR0 `0x60` (`WO u32`): Interrupt raise register (ORs written mask into `INTR_STATUS`).
pub const EDU_REG_INTR_RAISE: usize = 0x60;

/// BAR0 `0x64` (`WO u32`): Interrupt acknowledge register (clears written mask bits from `INTR_STATUS`).
pub const EDU_REG_INTR_ACK: usize = 0x64;

/// BAR0 `0x80` (`RW u64`, 8-byte MMIO access): DMA source address (IOVA or `0x40000 + off`).
pub const EDU_REG_DMA_SRC: usize = 0x80;

/// BAR0 `0x88` (`RW u64`, 8-byte MMIO access): DMA destination address (`0x40000 + off` or IOVA).
pub const EDU_REG_DMA_DST: usize = 0x88;

/// BAR0 `0x90` (`RW u64`, 8-byte MMIO access): DMA transfer byte count (`<= 4096`).
pub const EDU_REG_DMA_CNT: usize = 0x90;

/// BAR0 `0x98` (`RW u64`, 8-byte MMIO access): DMA command/status register.
pub const EDU_REG_DMA_CMD: usize = 0x98;

// ---------------------------------------------------------------------------
// QEMU `edu` Status, Interrupt, Factorial, Poll & DMA Command Constants
// ---------------------------------------------------------------------------

/// `EDU_REG_STATUS` bit `0`: hardware factorial thread is actively computing `n!`.
pub const EDU_STATUS_COMPUTING: u32 = 0x01;

/// `EDU_REG_STATUS` bit `7`: raise interrupt (`0x01`) upon factorial completion.
pub const EDU_STATUS_IRQFACT: u32 = 0x80;

/// `EDU_REG_INTR_STATUS` bit raised when `EDU_STATUS_IRQFACT` is enabled and factorial finishes.
pub const EDU_INTR_FACTORIAL: u32 = 0x0000_0001;

/// `EDU_REG_INTR_STATUS` bit (`DMA_IRQ = 0x100` in QEMU `edu.c`) raised on `EDU_DMA_CMD_IRQ` completion.
pub const EDU_INTR_DMA: u32 = 0x0000_0100;

/// `EDU_REG_DMA_CMD` bit `0`: start DMA transfer (cleared by hardware when transfer finishes).
pub const EDU_DMA_CMD_START: u64 = 0x01;

/// `EDU_REG_DMA_CMD` bit `1`: direction (`0` = RAM/PCI -> EDU SRAM, `1` = EDU SRAM -> RAM/PCI).
pub const EDU_DMA_CMD_DIR_TO_RAM: u64 = 0x02;

/// `EDU_REG_DMA_CMD` bit `2`: raise `EDU_INTR_DMA (0x100)` when DMA transfer completes.
pub const EDU_DMA_CMD_IRQ: u64 = 0x04;

/// Canonical QEMU `hw/misc/edu.c` v1.0 identification word (`0x0100_00ED`).
pub const EDU_DEFAULT_HW_IDENT: u32 = 0x0100_00ED;

/// Expected low-byte signature (`0xED`) in `EDU_REG_IDENT`.
pub const EDU_IDENT_MAGIC_ED: u8 = 0xED;

/// Default bit-alternating probe word written to `EDU_REG_LIVENESS (0x04)` during attach.
pub const EDU_LIVENESS_PROBE_DEFAULT: u32 = 0xA55A_0FF0;

/// Maximum `n` whose factorial fits without overflow in a 32-bit unsigned integer (`12! = 479_001_600`).
pub const EDU_FACTORIAL_MAX_N: u32 = 12;

/// Bounded polling spin ceiling (`4096` iterations) while waiting for `EDU_STATUS_COMPUTING == 0`.
pub const EDU_FACTORIAL_POLL_LIMIT: usize = 4096;

/// Bounded polling spin ceiling (`8192` iterations) while waiting for `(EDU_REG_DMA_CMD & 1) == 0`.
pub const EDU_DMA_POLL_LIMIT: usize = 8192;

// ---------------------------------------------------------------------------
// IORegistry Metadata Constants
// ---------------------------------------------------------------------------

pub const IOREG_EDU_CLASS: &str = "AppleQemuEduAccelerator";
pub const IOREG_EDU_DRIVER_NAME: &str = "drv-pci-edu";
pub const IOREG_EDU_BUNDLE_ID: &str = "com.rxnu.driver.AppleQemuEduAccelerator";
pub const IOREG_EDU_TRANSPORT: &str = "PCIe-MMIO-DMA-EDU";

/// Decodes `(major, minor, magic)` from `EDU_REG_IDENT` (`0x00`).
#[inline]
pub const fn decode_edu_ident(ident: u32) -> (u8, u8, u8) {
    (
        ((ident >> 24) & 0xFF) as u8,
        ((ident >> 16) & 0xFF) as u8,
        (ident & 0xFF) as u8,
    )
}

/// Computes exact 32-bit `n!` in `const fn` for `n <= 12`, returning `None` for `n > 12`.
#[inline]
pub const fn reference_factorial_u32(n: u32) -> Option<u32> {
    if n > EDU_FACTORIAL_MAX_N {
        return None;
    }
    let mut acc = 1u32;
    let mut i = 2u32;
    while i <= n {
        acc *= i;
        i += 1;
    }
    Some(acc)
}

/// Validates `[sram_off, sram_off + len)` within `0..=4096` and returns `EDU_SRAM_BASE_OFFSET + sram_off`.
#[inline]
pub const fn encode_edu_sram_addr(sram_off: usize, len: usize) -> Option<u64> {
    if len > EDU_SRAM_WINDOW_BYTES || sram_off > EDU_SRAM_WINDOW_BYTES - len {
        None
    } else {
        Some((EDU_SRAM_BASE_OFFSET + sram_off) as u64)
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleQemuEduAccelerator`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EduTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub iova_base: u64,
    pub hw_ident: u32,
    pub liveness_ok: bool,
    pub factorial_ops: u64,
    pub dma_transfers: u64,
    pub dma_bytes: u64,
}

impl Default for EduTelemetry {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl EduTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_EDU_DOMAIN_ID,
            iova_base: EDU_DMA_IOVA_BASE,
            hw_ident: 0,
            liveness_ok: false,
            factorial_ops: 0,
            dma_transfers: 0,
            dma_bytes: 0,
        }
    }
}

// === WAVE 28 TRACK 3 (PHASE 170) SPEC PARITY ===
/// `EDU_REG_DMA_CMD` direction flag: transfer from RAM/PCI host to EDU internal DMA buffer (`0x00`).
pub const EDU_DMA_CMD_DIR_TO_DEV: u64 = 0x00;

/// `EDU_REG_DMA_CMD` direction flag: transfer from EDU internal DMA buffer to RAM/PCI host (`0x02`).
pub const EDU_DMA_CMD_DIR_FROM_DEV: u64 = EDU_DMA_CMD_DIR_TO_RAM;

/// Internal 4 KiB DMA RAM buffer base offset inside QEMU `edu` (`0x40000`).
pub const EDU_DMA_BUF_OFFSET: usize = EDU_SRAM_BASE_OFFSET;

/// Internal 4 KiB DMA RAM buffer byte size inside QEMU `edu` (`4096`).
pub const EDU_DMA_BUF_SIZE: usize = EDU_SRAM_WINDOW_BYTES;

/// Returns the expected readback value from `EDU_REG_LIVENESS` (`0x04`): bitwise complement `!val`.
#[inline]
pub const fn edu_liveness_expected(val: u32) -> u32 {
    !val
}

/// Validates that `[dev_addr, dev_addr + count)` is non-empty and lies strictly within the
/// 4 KiB QEMU `edu` internal DMA SRAM window (`0x40000..0x41000`).
#[inline]
pub const fn validate_edu_internal_dma_window(dev_addr: u64, count: u64) -> bool {
    if count == 0 || count > (EDU_SRAM_WINDOW_BYTES as u64) {
        return false;
    }
    let base = EDU_SRAM_BASE_OFFSET as u64;
    if dev_addr < base {
        return false;
    }
    let rel = dev_addr - base;
    rel <= (EDU_SRAM_WINDOW_BYTES as u64) - count
}

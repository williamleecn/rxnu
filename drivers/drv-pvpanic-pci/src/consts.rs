#![forbid(unsafe_code)]

//! Stage M104 (`v19.4.0`) — PCIe QEMU `pvpanic-pci` (`-device pvpanic-pci`, PCI `1b36:0011`),
//! Intel VT-d IOMMU Domain `21` (`IOVA = 0x3E00_0000`) Constants, 1-Byte BAR0 `PVPANIC_REG_EVENTS`
//! Bitmasks, Non-Fatal `PVPANIC_CRASH_LOADED` Sanitizer, and `PvPanicDmaScratchRecord` Wire Codec.

/// Red Hat / QEMU PCI Vendor ID (`1b36:0011`).
pub const REDHAT_QEMU_VENDOR_ID: u16 = 0x1b36;

/// QEMU `pvpanic-pci` Hardware Crash/Panic Telemetry Controller PCI Device ID (`1b36:0011`).
pub const PVPANIC_PCI_DEV_ID: u16 = 0x0011;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `pvpanic-pci` (`Domain 21`).
pub const VTD_PVPANIC_DOMAIN_ID: u16 = 21;

/// Non-identity Intel VT-d IOVA (`0x3E00_0000`) mapped in Domain `21` for the 4 KiB diagnostic scratch page.
pub const PVPANIC_DMA_IOVA_BASE: u64 = 0x3E00_0000;

/// Byte length of the 4 KiB `DmaCoherent` diagnostic scratch page mapped at `PVPANIC_DMA_IOVA_BASE`.
pub const PVPANIC_DMA_SCRATCH_BYTES: usize = 4096;

/// PCI BAR index (`BAR0`) exposing the 1-byte `pvpanic-pci` MMIO event aperture.
pub const PVPANIC_BAR0_INDEX: usize = 0;

/// Minimum required BAR0 MMIO aperture length in bytes (`1` byte at offset `0x00`).
pub const PVPANIC_BAR0_MIN_BYTES: usize = 1;

/// BAR0 MMIO offset `0x00` (`u8` R/W): host capability readback & guest event trigger register.
pub const PVPANIC_REG_EVENTS: usize = 0x00;

/// Terminal guest panic bit (`0x01`): writing this bit IMMEDIATELY pauses/halts the QEMU VM!
/// NEVER written by `probe()`, `arm_crash_loaded()`, selftests, `/dev/pvpanic0`, or `pvpanicctl`.
pub const PVPANIC_PANICKED: u8 = 0x01;

/// Non-fatal crash-kernel loaded bit (`0x02`): emits QEMU `GUEST_PVPANIC_CRASHLOADED` QMP event
/// WITHOUT pausing or halting the VM.
pub const PVPANIC_CRASH_LOADED: u8 = 0x02;

/// Mask of all defined QEMU `pvpanic-pci` event capability bits (`0x01 | 0x02 = 0x03`).
pub const PVPANIC_KNOWN_EVENTS_MASK: u8 = 0x03;

/// `IORegistry` service class name published by `PvPanicPciController`.
pub const IOREG_PVPANIC_CLASS: &str = "AppleQemuPvPanicController";

/// `rio-kit` PCIe driver class name for `PvPanicPciDriver`.
pub const IOREG_PVPANIC_DRIVER_NAME: &str = "AppleQemuPvPanicDriver";

/// `CFBundleIdentifier` published on `AppleQemuPvPanicController` `IORegistry` nodes.
pub const IOREG_PVPANIC_BUNDLE_ID: &str = "org.rxnu.driver.QemuPvPanic";

/// `Transport` property string exported on `AppleQemuPvPanicController`.
pub const IOREG_PVPANIC_TRANSPORT: &str = "PCIe-MMIO-PvPanic";

/// 64-bit ASCII signature (`"PVPANIC1"`) written at offset `0` of the VT-d Domain `21` DMA scratch page.
pub const PVPANIC_DMA_SCRATCH_MAGIC: u64 = 0x5056_5041_4E49_4331;

/// Strictly strips `PVPANIC_PANICKED (0x01)` and unknown upper bits from any non-fatal BAR0 write
/// candidate (`(val & PVPANIC_KNOWN_EVENTS_MASK) & !PVPANIC_PANICKED`), guaranteeing non-fatal paths
/// can ONLY ever emit `PVPANIC_CRASH_LOADED (0x02)` or `0x00`.
#[inline]
pub const fn sanitize_nonfatal_pvpanic_write(val: u8) -> u8 {
    (val & PVPANIC_KNOWN_EVENTS_MASK) & !PVPANIC_PANICKED
}

/// 40-byte little-endian diagnostic telemetry frame mirrored into the VT-d Domain `21` DMA scratch page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PvPanicDmaScratchRecord {
    pub magic: u64,
    pub vtd_domain_id: u16,
    pub host_caps: u8,
    pub online: u8,
    pub last_vtd_fsts: u32,
    pub iova_base: u64,
    pub crash_loaded_handshakes: u64,
    pub fatal_panics_signaled: u64,
}

impl PvPanicDmaScratchRecord {
    pub const SIZE: usize = 40;

    #[inline]
    pub const fn new(
        vtd_domain_id: u16,
        host_caps: u8,
        online: bool,
        last_vtd_fsts: u32,
        iova_base: u64,
        crash_loaded_handshakes: u64,
        fatal_panics_signaled: u64,
    ) -> Self {
        Self {
            magic: PVPANIC_DMA_SCRATCH_MAGIC,
            vtd_domain_id,
            host_caps,
            online: if online { 1 } else { 0 },
            last_vtd_fsts,
            iova_base,
            crash_loaded_handshakes,
            fatal_panics_signaled,
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.magic.to_le_bytes());
        out[8..10].copy_from_slice(&self.vtd_domain_id.to_le_bytes());
        out[10] = self.host_caps;
        out[11] = self.online;
        out[12..16].copy_from_slice(&self.last_vtd_fsts.to_le_bytes());
        out[16..24].copy_from_slice(&self.iova_base.to_le_bytes());
        out[24..32].copy_from_slice(&self.crash_loaded_handshakes.to_le_bytes());
        out[32..40].copy_from_slice(&self.fatal_panics_signaled.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let magic = u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        if magic != PVPANIC_DMA_SCRATCH_MAGIC {
            return None;
        }
        Some(Self {
            magic,
            vtd_domain_id: u16::from_le_bytes([raw[8], raw[9]]),
            host_caps: raw[10],
            online: raw[11],
            last_vtd_fsts: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            iova_base: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            crash_loaded_handshakes: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            fatal_panics_signaled: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
        })
    }
}

// === WAVE 28 TRACK 3 (PHASE 170) SPEC PARITY ===
/// Canonical QEMU PVPanic PCI Vendor ID alias (`0x1B36`).
pub const PVPANIC_PCI_VENDOR_ID: u16 = REDHAT_QEMU_VENDOR_ID;

/// QEMU PVPanic ACPI Hardware ID (`QEMU0001`).
pub const PVPANIC_ACPI_HID: &str = "QEMU0001";

/// Alias for `PVPANIC_CRASH_LOADED` (`1 << 1`, QEMU `GUEST_PVPANIC_CRASHLOADED`).
pub const PVPANIC_CRASHLOADED: u8 = PVPANIC_CRASH_LOADED;

/// Guest pause/shutdown event bit (`1 << 2 = 0x04`).
pub const PVPANIC_SHUTDOWN: u8 = 1 << 2;

/// Mask of all extended PVPanic event bits (`PANICKED | CRASHLOADED | SHUTDOWN = 0x07`).
pub const PVPANIC_EXTENDED_EVENTS_MASK: u8 =
    PVPANIC_PANICKED | PVPANIC_CRASHLOADED | PVPANIC_SHUTDOWN;

/// Computes the negotiated PVPanic event bitmask supported by both host and guest.
#[inline]
pub const fn negotiate_pvpanic_events(supported: u8, requested: u8) -> u8 {
    supported & requested & PVPANIC_EXTENDED_EVENTS_MASK
}

/// Computes the negotiated non-fatal PVPanic event bitmask (never enables `PVPANIC_PANICKED`).
#[inline]
pub const fn negotiate_nonfatal_pvpanic_events(supported: u8, requested: u8) -> u8 {
    negotiate_pvpanic_events(supported, requested) & !PVPANIC_PANICKED
}

#![forbid(unsafe_code)]

//! Stage M109 (`v20.4.0`) — PCIe QEMU Inter-VM Shared Memory Controller (`ivshmem-plain`,
//! PCI `1af4:1110`), Intel VT-d IOMMU Domain `22` (`IOVA = 0x3F00_0000`) Constants,
//! BAR0 Control/Doorbell MMIO Register Offsets, BAR2 Shared Memory Aperture Limits,
//! Doorbell `(peer_id, vector)` Codec, Lock-Free `IvshmemTelemetry` Snapshot, and
//! `IvshmemDmaScratchRecord` Wire Codec.

/// Red Hat / VirtIO / QEMU Inter-VM Shared Memory PCI Vendor ID (`1af4:1110`).
pub const IVSHMEM_PCI_VENDOR_ID: u16 = 0x1AF4;

/// QEMU `ivshmem-plain` / `ivshmem` Inter-VM Shared Memory Controller PCI Device ID (`1af4:1110`).
pub const IVSHMEM_PCI_DEVICE_ID: u16 = 0x1110;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `drv-ivshmem-pci` (`Domain 22`).
pub const VTD_IVSHMEM_DOMAIN_ID: u16 = 22;

/// Non-identity Intel VT-d IOVA (`0x3F00_0000`) mapped in Domain `22` for the 4 KiB control/scratch page.
pub const IVSHMEM_DMA_IOVA_BASE: u64 = 0x0000_0000_3F00_0000;

/// Byte length of the 4 KiB `DmaCoherent` control/scratch page mapped at `IVSHMEM_DMA_IOVA_BASE`.
pub const IVSHMEM_DMA_SCRATCH_BYTES: usize = 4096;

/// PCI BAR index (`BAR0`) exposing the 32-bit little-endian `ivshmem` MMIO control/doorbell registers.
pub const IVSHMEM_BAR0_INDEX: usize = 0;

/// Minimum required BAR0 MMIO aperture length in bytes (`16` bytes covering `0x00..0x10`).
pub const IVSHMEM_BAR0_MIN_BYTES: usize = 16;

/// Default BAR0 MMIO aperture length allocated by QEMU `ivshmem-plain` (`256` bytes).
pub const IVSHMEM_BAR0_QEMU_BYTES: usize = 256;

/// PCI BAR index (`BAR2`, 64-bit prefetchable MMIO) exposing the shared memory RAM aperture.
pub const IVSHMEM_BAR2_INDEX: usize = 2;

/// Minimum required BAR2 shared memory aperture size in bytes (`4096` bytes / 1 page).
pub const IVSHMEM_SHM_MIN_BYTES: usize = 4096;

/// Maximum BAR2 shared memory MMIO window size mapped into kernel virtual space (`1 MiB`).
pub const IVSHMEM_SHM_MAX_MAP_BYTES: usize = 1024 * 1024;

/// BAR0 offset `0x00` (`u32` LE R/W): legacy interrupt mask register (`IntrMask`).
pub const IVSHMEM_REG_INTRMASK: usize = 0x00;

/// BAR0 offset `0x04` (`u32` LE R/W): legacy interrupt status register (`IntrStatus`).
pub const IVSHMEM_REG_INTRSTATUS: usize = 0x04;

/// BAR0 offset `0x08` (`u32` LE RO): local VM peer ID (`IVPosition`; `0` on `ivshmem-plain`).
pub const IVSHMEM_REG_IVPOSITION: usize = 0x08;

/// BAR0 offset `0x0C` (`u32` LE WO): peer interrupt trigger (`Doorbell`, `((peer_id << 16) | vector)`).
pub const IVSHMEM_REG_DOORBELL: usize = 0x0C;

/// `IORegistry` service class name published by `IvshmemPciController`.
pub const IOREG_IVSHMEM_CLASS: &str = "AppleQemuIvshmem";

/// `rio-kit` PCIe driver name for `IvshmemPciDriver`.
pub const IOREG_IVSHMEM_DRIVER_NAME: &str = "drv-ivshmem-pci";

/// `CFBundleIdentifier` published on `AppleQemuIvshmem` `IORegistry` nodes.
pub const IOREG_IVSHMEM_BUNDLE_ID: &str = "com.rxnu.driver.AppleQemuIvshmem";

/// `Transport` property string exported on `AppleQemuIvshmem`.
pub const IOREG_IVSHMEM_TRANSPORT: &str = "PCIe-MMIO-Ivshmem";

/// 64-bit ASCII magic (`"IVSHMEM1"`) stored at offset `0` of the VT-d Domain `22` DMA scratch page.
pub const IVSHMEM_DMA_SCRATCH_MAGIC: u64 = 0x4956_5348_4D45_4D31;

/// Encodes `(peer_id, vector)` into the 32-bit `IVSHMEM_REG_DOORBELL` register value
/// per QEMU `docs/specs/ivshmem-spec.txt` (`((peer_id as u32) << 16) | (vector as u32)`).
#[inline]
pub const fn encode_doorbell_reg(peer_id: u16, vector: u16) -> u32 {
    ((peer_id as u32) << 16) | (vector as u32)
}

/// Decodes a 32-bit `IVSHMEM_REG_DOORBELL` register word back into `(peer_id, vector)`.
#[inline]
pub const fn decode_doorbell_reg(reg: u32) -> (u16, u16) {
    (((reg >> 16) & 0xFFFF) as u16, (reg & 0xFFFF) as u16)
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleQemuIvshmem`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IvshmemTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub iova_base: u64,
    pub ivposition: u32,
    pub shm_size_bytes: u64,
    pub doorbells_rung: u64,
    pub shm_reads: u64,
    pub shm_writes: u64,
    pub bytes_transferred: u64,
}

impl Default for IvshmemTelemetry {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl IvshmemTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_IVSHMEM_DOMAIN_ID,
            iova_base: IVSHMEM_DMA_IOVA_BASE,
            ivposition: 0,
            shm_size_bytes: 0,
            doorbells_rung: 0,
            shm_reads: 0,
            shm_writes: 0,
            bytes_transferred: 0,
        }
    }
}

/// 64-byte little-endian diagnostic control/telemetry frame mirrored into the VT-d Domain `22` DMA scratch page.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IvshmemDmaScratchRecord {
    pub magic: u64,
    pub vtd_domain_id: u16,
    pub online: u8,
    pub reserved0: u8,
    pub ivposition: u32,
    pub iova_base: u64,
    pub shm_size_bytes: u64,
    pub doorbells_rung: u64,
    pub shm_reads: u64,
    pub shm_writes: u64,
    pub bytes_transferred: u64,
}

impl IvshmemDmaScratchRecord {
    pub const SIZE: usize = 64;

    #[inline]
    pub const fn from_telemetry(snap: IvshmemTelemetry) -> Self {
        Self {
            magic: IVSHMEM_DMA_SCRATCH_MAGIC,
            vtd_domain_id: snap.vtd_domain_id,
            online: if snap.online { 1 } else { 0 },
            reserved0: 0,
            ivposition: snap.ivposition,
            iova_base: snap.iova_base,
            shm_size_bytes: snap.shm_size_bytes,
            doorbells_rung: snap.doorbells_rung,
            shm_reads: snap.shm_reads,
            shm_writes: snap.shm_writes,
            bytes_transferred: snap.bytes_transferred,
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.magic.to_le_bytes());
        out[8..10].copy_from_slice(&self.vtd_domain_id.to_le_bytes());
        out[10] = self.online;
        out[11] = self.reserved0;
        out[12..16].copy_from_slice(&self.ivposition.to_le_bytes());
        out[16..24].copy_from_slice(&self.iova_base.to_le_bytes());
        out[24..32].copy_from_slice(&self.shm_size_bytes.to_le_bytes());
        out[32..40].copy_from_slice(&self.doorbells_rung.to_le_bytes());
        out[40..48].copy_from_slice(&self.shm_reads.to_le_bytes());
        out[48..56].copy_from_slice(&self.shm_writes.to_le_bytes());
        out[56..64].copy_from_slice(&self.bytes_transferred.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let magic = u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        if magic != IVSHMEM_DMA_SCRATCH_MAGIC {
            return None;
        }
        Some(Self {
            magic,
            vtd_domain_id: u16::from_le_bytes([raw[8], raw[9]]),
            online: raw[10],
            reserved0: raw[11],
            ivposition: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            iova_base: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            shm_size_bytes: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            doorbells_rung: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            shm_reads: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
            shm_writes: u64::from_le_bytes([
                raw[48], raw[49], raw[50], raw[51], raw[52], raw[53], raw[54], raw[55],
            ]),
            bytes_transferred: u64::from_le_bytes([
                raw[56], raw[57], raw[58], raw[59], raw[60], raw[61], raw[62], raw[63],
            ]),
        })
    }
}

// === WAVE 28 TRACK 3 (PHASE 170) SPEC PARITY ===
/// QEMU `ivshmem` specification Revision 1 identifier.
pub const IVSHMEM_PCI_REVISION_ID: u8 = 0x01;

/// PCI BAR index (`BAR1`) exposing the MSI-X table and Pending Bit Array (PBA).
pub const IVSHMEM_BAR1_INDEX: usize = 1;

/// BAR1 offset `0x0000`: MSI-X table start offset.
pub const IVSHMEM_MSIX_TABLE_OFFSET: usize = 0x0000;

/// Byte size of a single PCIe MSI-X table entry (`16` bytes).
pub const IVSHMEM_MSIX_TABLE_ENTRY_BYTES: usize = 16;

/// BAR1 offset `0x0800`: MSI-X Pending Bit Array (PBA) default offset.
pub const IVSHMEM_MSIX_PBA_OFFSET: usize = 0x0800;

/// Minimum BAR1 MSI-X aperture length (`4096` bytes / 1 page).
pub const IVSHMEM_BAR1_MIN_BYTES: usize = 4096;

/// BAR2 shared memory region starting offset (`0x0000`).
pub const IVSHMEM_BAR2_SHM_OFFSET: usize = 0x0000;

/// Encodes `(peer_id, vector)` into the 32-bit `IVSHMEM_REG_DOORBELL` (`0x0C`) word.
#[inline]
pub const fn encode_ivshmem_doorbell(peer_id: u16, vector: u16) -> u32 {
    encode_doorbell_reg(peer_id, vector)
}

/// Decodes a 32-bit `IVSHMEM_REG_DOORBELL` (`0x0C`) word into `(peer_id, vector)`.
#[inline]
pub const fn decode_ivshmem_doorbell(val: u32) -> (u16, u16) {
    decode_doorbell_reg(val)
}

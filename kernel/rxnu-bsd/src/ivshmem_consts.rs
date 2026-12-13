#![forbid(unsafe_code)]

//! Stage M109 (`v20.4.0`) — BSD `/dev/ivshmem0` QEMU Inter-VM Shared Memory (`ivshmem-plain` /
//! `ivshmem-doorbell`, PCI `1af4:1110`, Intel VT-d Domain `22`, `IOVA = 0x3F00_0000`) Character
//! Device `ioctl` Constants (`0x4010_5601`..`0x8048_5604`), `IvshmemInfoWire` (`16B`) &
//! `IvshmemSlotIoWire` (`72B`) Codecs, BAR0/BAR2 Bridge Selectors, and `sysctl kern.ivshmem_summary`
//! (`[1, 190]`) Lock-Free `SeqLock` Telemetry Snapshot.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the QEMU PCIe Inter-VM Shared Memory device `/dev/ivshmem0`.
pub const DEV_IVSHMEM0_PATH: &str = "/dev/ivshmem0";

/// `sysctl` MIB leaf OID for `kern.ivshmem_summary` (`[CTL_KERN = 1, 190]`).
pub const KERN_IVSHMEM_SUMMARY_OID: i32 = 190;
pub const CTL_KERN_IVSHMEM_SUMMARY: i32 = KERN_IVSHMEM_SUMMARY_OID;

/// QEMU `ivshmem` PCI identifiers & Intel VT-d IOMMU Domain `22` parameters.
pub const IVSHMEM_PCI_VENDOR_ID: u16 = 0x1af4;
pub const IVSHMEM_PCI_DEVICE_ID: u16 = 0x1110;
pub const IVSHMEM_VTD_DOMAIN_ID: u16 = 22;
pub const IVSHMEM_DMA_IOVA_BASE: u64 = 0x3F00_0000;

/// Live QEMU `ivshmem-plain` BAR2 shared memory region default size (`1 MiB`).
pub const IVSHMEM_DEFAULT_HW_SHM_BYTES: u64 = 1_048_576;

/// Deterministic `64 KiB` fallback shared-memory RAM buffer when PCIe BAR2 is offline.
pub const IVSHMEM_FALLBACK_SHM_BYTES: usize = 65536;

/// Maximum inline byte payload transferred per `IVSHMEM_IOC_READ_SLOT` / `IVSHMEM_IOC_WRITE_SLOT`.
pub const IVSHMEM_SLOT_DATA_MAX: usize = 64;

/// Wire payload byte lengths for `/dev/ivshmem0` `ioctl` commands.
pub const IVSHMEM_INFO_WIRE_LEN: usize = 16;
pub const IVSHMEM_DOORBELL_WIRE_LEN: usize = 4;
pub const IVSHMEM_SLOT_IO_WIRE_LEN: usize = 72;

/// QEMU `ivshmem` BAR0 MMIO control register byte offsets (`IntrMask`, `IntrStatus`, `IVPosition`, `Doorbell`).
pub const IVSHMEM_REG_INTRMASK_OFFSET: usize = 0x00;
pub const IVSHMEM_REG_INTRSTATUS_OFFSET: usize = 0x04;
pub const IVSHMEM_REG_IVPOSITION_OFFSET: usize = 0x08;
pub const IVSHMEM_REG_DOORBELL_OFFSET: usize = 0x0C;

/// Hardware bridge command selectors for `/dev/ivshmem0` BAR0 doorbell & BAR2 shared-memory hooks.
pub const IVSHMEM_HW_CMD_RING_DOORBELL: u32 = 1;
pub const IVSHMEM_HW_CMD_READ_SHM: u32 = 2;
pub const IVSHMEM_HW_CMD_WRITE_SHM: u32 = 3;

/// Darwin `ioctl` `_IOR('V', 1, IvshmemInfoWire)` (`16` bytes): queries BAR0 `IVPosition`, VT-d domain, and BAR2 size.
pub const IVSHMEM_IOC_GET_INFO: u64 = 0x4010_5601;

/// Darwin `ioctl` `_IOW('V', 2, u32)` (`4` bytes): rings BAR0 `Doorbell` `((peer_id as u32) << 16) | (vector as u32)`.
pub const IVSHMEM_IOC_RING_DOORBELL: u64 = 0x8004_5602;

/// Darwin `ioctl` `_IOWR('V', 3, IvshmemSlotIoWire)` (`72` bytes): reads up to `64` bytes from BAR2 at `offset`.
pub const IVSHMEM_IOC_READ_SLOT: u64 = 0xC048_5603;

/// Darwin `ioctl` `_IOW('V', 4, IvshmemSlotIoWire)` (`72` bytes): writes up to `64` bytes to BAR2 at `offset`.
pub const IVSHMEM_IOC_WRITE_SLOT: u64 = 0x8048_5604;

/// Packs `(peer_id, vector)` into the 32-bit `ivshmem` BAR0 `Doorbell` register format.
#[inline]
pub const fn pack_ivshmem_doorbell(peer_id: u16, vector: u16) -> u32 {
    ((peer_id as u32) << 16) | (vector as u32)
}

/// Unpacks a 32-bit `ivshmem` BAR0 `Doorbell` register word into `(peer_id, vector)`.
#[inline]
pub const fn unpack_ivshmem_doorbell(raw: u32) -> (u16, u16) {
    ((raw >> 16) as u16, (raw & 0xFFFF) as u16)
}

/// 16-byte wire payload returned by `ioctl(fd, IVSHMEM_IOC_GET_INFO, &mut info)` (`0x4010_5601`):
/// - `[0..4]`  `ivposition: u32` (little-endian)
/// - `[4..6]`  `vtd_domain: u16` (little-endian, `22`)
/// - `[6..8]`  `hw_online: u16`  (little-endian, `0` or `1`)
/// - `[8..16]` `shm_size: u64`   (little-endian, BAR2 or `64 KiB` fallback size in bytes)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IvshmemInfoWire {
    pub ivposition: u32,
    pub vtd_domain: u16,
    pub hw_online: u16,
    pub shm_size: u64,
}

impl Default for IvshmemInfoWire {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl IvshmemInfoWire {
    pub const SIZE: usize = IVSHMEM_INFO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            ivposition: 0,
            vtd_domain: 0,
            hw_online: 0,
            shm_size: 0,
        }
    }

    #[inline]
    pub const fn new(ivposition: u32, vtd_domain: u16, hw_online: u16, shm_size: u64) -> Self {
        Self {
            ivposition,
            vtd_domain,
            hw_online,
            shm_size,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IVSHMEM_INFO_WIRE_LEN] {
        let mut out = [0u8; IVSHMEM_INFO_WIRE_LEN];
        out[0..4].copy_from_slice(&self.ivposition.to_le_bytes());
        out[4..6].copy_from_slice(&self.vtd_domain.to_le_bytes());
        out[6..8].copy_from_slice(&self.hw_online.to_le_bytes());
        out[8..16].copy_from_slice(&self.shm_size.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IVSHMEM_INFO_WIRE_LEN {
            return None;
        }
        let ivposition = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let vtd_domain = u16::from_le_bytes([raw[4], raw[5]]);
        let hw_online = u16::from_le_bytes([raw[6], raw[7]]);
        let shm_size = u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        Some(Self {
            ivposition,
            vtd_domain,
            hw_online,
            shm_size,
        })
    }
}

/// 72-byte wire payload transferred by `IVSHMEM_IOC_READ_SLOT` (`0xC048_5603`) and
/// `IVSHMEM_IOC_WRITE_SLOT` (`0x8048_5604`):
/// - `[0..4]`  `offset: u32` (little-endian BAR2 byte offset)
/// - `[4..8]`  `len: u32`    (little-endian byte count, `0..=64`)
/// - `[8..72]` `data: [u8; 64]`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IvshmemSlotIoWire {
    pub offset: u32,
    pub len: u32,
    pub data: [u8; IVSHMEM_SLOT_DATA_MAX],
}

impl Default for IvshmemSlotIoWire {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl IvshmemSlotIoWire {
    pub const SIZE: usize = IVSHMEM_SLOT_IO_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            offset: 0,
            len: 0,
            data: [0u8; IVSHMEM_SLOT_DATA_MAX],
        }
    }

    #[inline]
    pub const fn new_read(offset: u32, len: u32) -> Self {
        Self {
            offset,
            len,
            data: [0u8; IVSHMEM_SLOT_DATA_MAX],
        }
    }

    pub fn new_write(offset: u32, payload: &[u8]) -> Option<Self> {
        if payload.len() > IVSHMEM_SLOT_DATA_MAX {
            return None;
        }
        let mut data = [0u8; IVSHMEM_SLOT_DATA_MAX];
        data[..payload.len()].copy_from_slice(payload);
        Some(Self {
            offset,
            len: payload.len() as u32,
            data,
        })
    }

    #[inline]
    pub fn payload_slice(&self) -> &[u8] {
        let bounded = (self.len as usize).min(IVSHMEM_SLOT_DATA_MAX);
        &self.data[..bounded]
    }

    #[inline]
    pub fn encode(&self) -> [u8; IVSHMEM_SLOT_IO_WIRE_LEN] {
        let mut out = [0u8; IVSHMEM_SLOT_IO_WIRE_LEN];
        out[0..4].copy_from_slice(&self.offset.to_le_bytes());
        out[4..8].copy_from_slice(&self.len.to_le_bytes());
        out[8..72].copy_from_slice(&self.data);
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IVSHMEM_SLOT_IO_WIRE_LEN {
            return None;
        }
        let offset = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let len = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if (len as usize) > IVSHMEM_SLOT_DATA_MAX {
            return None;
        }
        let mut data = [0u8; IVSHMEM_SLOT_DATA_MAX];
        data.copy_from_slice(&raw[8..72]);
        Some(Self { offset, len, data })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 190]` (`kern.ivshmem_summary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IvshmemBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub ivpos: u32,
    pub shm_bytes: u64,
    pub doorbells: u64,
    pub shm_reads: u64,
    pub shm_writes: u64,
}

impl Default for IvshmemBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl IvshmemBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: IVSHMEM_VTD_DOMAIN_ID,
            ivpos: 0,
            shm_bytes: IVSHMEM_FALLBACK_SHM_BYTES as u64,
            doorbells: 0,
            shm_reads: 0,
            shm_writes: 0,
        }
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} ivpos={} shm_bytes={} doorbells={} shm_reads={} shm_writes={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.ivpos,
            self.shm_bytes,
            self.doorbells,
            self.shm_reads,
            self.shm_writes,
            seqlock_seq,
        )
    }
}

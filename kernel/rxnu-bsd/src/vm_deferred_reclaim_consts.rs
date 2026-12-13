#![forbid(unsafe_code)]

//! Stage M163 (`v31.3.0`) of Phase XXXIII — Darwin Mach `#551 mach_vm_deferred_reclamation`
//! Syscall-Free Shared Ring Batch Virtual Memory Reclamation Engine (`/dev/vmreclaim`),
//! Canonical User-VA & Guarded-Region Sanitizer, `sysctl kern.vm_deferred_reclaim_summary`
//! (`[1, 244]`), and Fixed-Size Little-Endian `/dev/vmreclaim` `ioctl` Wire Codecs.

/// VFS character device path for the Mach deferred VM reclamation engine (`/dev/vmreclaim`).
pub const DEV_VMRECLAIM_PATH: &str = "/dev/vmreclaim";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.vm_deferred_reclaim_summary` (`[1, 244]`).
pub const KERN_VM_DEFERRED_RECLAIM_SUMMARY_OID: i32 = 244;

/// Alias for `KERN_VM_DEFERRED_RECLAIM_SUMMARY_OID` (`244`).
pub const CTL_KERN_VM_DEFERRED_RECLAIM_SUMMARY: i32 = KERN_VM_DEFERRED_RECLAIM_SUMMARY_OID;

/// Darwin BSD/Mach `#551 mach_vm_deferred_reclamation` syscall number.
pub const SYS_MACH_VM_DEFERRED_RECLAMATION_NR: u32 = 551;

/// Mach x86_64 4 KiB virtual memory page size in bytes (`4096`).
pub const VM_RECLAIM_PAGE_SIZE: u64 = 4096;

/// Low 12-bit page offset mask (`0xFFF`) for 4 KiB alignment checks.
pub const VM_RECLAIM_PAGE_OFFSET_MASK: u64 = VM_RECLAIM_PAGE_SIZE - 1;

/// Exclusive canonical x86_64 lower-half user virtual address ceiling (`0x0000_8000_0000_0000`).
pub const VM_RECLAIM_MAX_USER_VA: u64 = 0x0000_8000_0000_0000;

/// Minimum power-of-two capacity (in entries) for a deferred reclamation ring (`8`).
pub const VM_RECLAIM_RING_MIN_ENTRIES: u32 = 8;

/// Maximum power-of-two capacity (in entries) for a deferred reclamation ring (`512`).
pub const VM_RECLAIM_RING_MAX_ENTRIES: u32 = 512;

/// Alias for `VM_RECLAIM_RING_MIN_ENTRIES` (`8`).
pub const VM_RECLAIM_RING_MIN_CAP: u32 = VM_RECLAIM_RING_MIN_ENTRIES;

/// Alias for `VM_RECLAIM_RING_MAX_ENTRIES` (`512`).
pub const VM_RECLAIM_RING_MAX_CAP: u32 = VM_RECLAIM_RING_MAX_ENTRIES;

/// Reclamation behavior `0`: eagerly deallocate virtual address pages (`VM_RECLAIM_DEALLOCATE`).
pub const VM_RECLAIM_BEHAVIOR_DEALLOCATE: u8 = 0;

/// Reclamation behavior `1`: mark pages reusable (`MADV_FREE_REUSABLE` / `VM_RECLAIM_REUSABLE`).
pub const VM_RECLAIM_BEHAVIOR_REUSABLE: u8 = 1;

/// `VmReclaimEntryFlushWire::op` (`1`): stage/enqueue a deferred user-VA reclamation entry.
pub const VM_RECLAIM_OP_ENQUEUE_ENTRY: u32 = 1;

/// `VmReclaimEntryFlushWire::op` (`2`): synchronously flush/drain staged entries in batch.
pub const VM_RECLAIM_OP_FLUSH_DRAIN: u32 = 2;

/// Fixed byte length for `VmReclaimRingInitWire` (`24` bytes).
pub const VM_RECLAIM_RING_INIT_WIRE_LEN: usize = 24;

/// Fixed byte length for `VmReclaimEntryFlushWire` (`32` bytes).
pub const VM_RECLAIM_ENTRY_FLUSH_WIRE_LEN: usize = 32;

/// Darwin `ioctl` `_IOWR('V', 1, VmReclaimRingInitWire)` (`24` bytes): initialize per-PID ring.
pub const VMRECLAIM_IOC_INIT_RING: u64 = 0xC018_5601;

/// Darwin `ioctl` `_IOWR('V', 2, VmReclaimEntryFlushWire)` (`32` bytes): stage entry or flush ring.
pub const VMRECLAIM_IOC_ENQUEUE_FLUSH: u64 = 0xC020_5602;

/// Returns `true` iff `[region_va, region_va + region_bytes)` is non-zero, 4 KiB page-aligned,
/// overflow-free, and strictly contained within canonical user VA `[0x1000, VM_RECLAIM_MAX_USER_VA]`.
#[inline]
pub const fn is_valid_user_reclaim_range(region_va: u64, region_bytes: u64) -> bool {
    if region_va == 0
        || (region_va & VM_RECLAIM_PAGE_OFFSET_MASK) != 0
        || region_bytes == 0
        || (region_bytes & VM_RECLAIM_PAGE_OFFSET_MASK) != 0
    {
        return false;
    }
    match region_va.checked_add(region_bytes) {
        Some(end_va) => end_va <= VM_RECLAIM_MAX_USER_VA,
        None => false,
    }
}

/// 24-byte wire payload for `VMRECLAIM_IOC_INIT_RING` (`0xC018_5601`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmReclaimRingInitWire {
    /// Page-aligned canonical user virtual address of the shared ring buffer (`< VM_RECLAIM_MAX_USER_VA`).
    pub ring_va: u64,
    /// Initial ring entry capacity (`8..=512`, power of two).
    pub capacity: u32,
    /// Optional upper capacity bound (`0` or `>= capacity`).
    pub max_capacity: u32,
    /// Kernel-assigned monotonic ring identifier (`>= 1`).
    pub out_ring_id: u32,
    /// Initial consumer head index (`0`).
    pub out_head_idx: u32,
}

impl VmReclaimRingInitWire {
    pub const SIZE: usize = VM_RECLAIM_RING_INIT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            ring_va: 0,
            capacity: 0,
            max_capacity: 0,
            out_ring_id: 0,
            out_head_idx: 0,
        }
    }

    #[inline]
    pub const fn new(ring_va: u64, capacity: u32, max_capacity: u32) -> Self {
        Self {
            ring_va,
            capacity,
            max_capacity,
            out_ring_id: 0,
            out_head_idx: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; VM_RECLAIM_RING_INIT_WIRE_LEN] {
        let mut out = [0u8; VM_RECLAIM_RING_INIT_WIRE_LEN];
        out[0..8].copy_from_slice(&self.ring_va.to_le_bytes());
        out[8..12].copy_from_slice(&self.capacity.to_le_bytes());
        out[12..16].copy_from_slice(&self.max_capacity.to_le_bytes());
        out[16..20].copy_from_slice(&self.out_ring_id.to_le_bytes());
        out[20..24].copy_from_slice(&self.out_head_idx.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VM_RECLAIM_RING_INIT_WIRE_LEN {
            return None;
        }
        Some(Self {
            ring_va: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            capacity: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            max_capacity: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_ring_id: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            out_head_idx: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}

/// 32-byte wire payload for `VMRECLAIM_IOC_ENQUEUE_FLUSH` (`0xC020_5602`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmReclaimEntryFlushWire {
    /// Operation selector (`1` = `enqueue_entry`, `2` = `flush_drain`).
    pub op: u32,
    /// Target deferred reclamation ring identifier (`>= 1`).
    pub ring_id: u32,
    /// Page-aligned canonical user virtual address to stage (`op == 1`).
    pub region_va: u64,
    /// Page-aligned byte length to stage (`op == 1`) or optional max entries to drain (`op == 2`, `0` = all).
    pub region_bytes: u64,
    /// Reclamation disposition (`0` = `DEALLOCATE`, `1` = `REUSABLE`).
    pub behavior: u32,
    /// Number of 4 KiB pages reclaimed during `op == 2` (`flush_drain`).
    pub out_reclaimed_pages: u32,
}

impl VmReclaimEntryFlushWire {
    pub const SIZE: usize = VM_RECLAIM_ENTRY_FLUSH_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            ring_id: 0,
            region_va: 0,
            region_bytes: 0,
            behavior: 0,
            out_reclaimed_pages: 0,
        }
    }

    #[inline]
    pub const fn new(
        op: u32,
        ring_id: u32,
        region_va: u64,
        region_bytes: u64,
        behavior: u32,
    ) -> Self {
        Self {
            op,
            ring_id,
            region_va,
            region_bytes,
            behavior,
            out_reclaimed_pages: 0,
        }
    }

    #[inline]
    pub const fn new_enqueue(
        ring_id: u32,
        region_va: u64,
        region_bytes: u64,
        behavior: u32,
    ) -> Self {
        Self::new(
            VM_RECLAIM_OP_ENQUEUE_ENTRY,
            ring_id,
            region_va,
            region_bytes,
            behavior,
        )
    }

    #[inline]
    pub const fn new_flush(ring_id: u32, max_entries: u64) -> Self {
        Self::new(VM_RECLAIM_OP_FLUSH_DRAIN, ring_id, 0, max_entries, 0)
    }

    #[inline]
    pub fn encode(&self) -> [u8; VM_RECLAIM_ENTRY_FLUSH_WIRE_LEN] {
        let mut out = [0u8; VM_RECLAIM_ENTRY_FLUSH_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.ring_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.region_va.to_le_bytes());
        out[16..24].copy_from_slice(&self.region_bytes.to_le_bytes());
        out[24..28].copy_from_slice(&self.behavior.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_reclaimed_pages.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VM_RECLAIM_ENTRY_FLUSH_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            ring_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            region_va: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            region_bytes: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            behavior: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_reclaimed_pages: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}

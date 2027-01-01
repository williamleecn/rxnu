#![forbid(unsafe_code)]

//! Stage M138 (`v26.3.0`, Phase XXVIII) — Darwin `dyld` Cross-Process Image Load Notification
//! (`MIG 3434` `task_register_dyld_image_infos`, `Trap #90` `_kernelrpc_mach_port_dyld_process_info_notify_get`),
//! Mach Named Memory Entries (`IKOT_NAMED_ENTRY`, `MIG 4815` `mach_make_memory_entry_64`,
//! `MAP_MEM_NAMED_CREATE` Zero-Copy Cross-Task W^X Sharing), `MIG 4813` `mach_vm_region_recurse`
//! (`vm_region_submap_info_64_t`), and `sysctl kern.dyld_named_entry_summary` (`[1, 219]`)
//! ABI Constants & Wire Structures.

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.dyld_named_entry_summary` (`[1, 219]`).
pub const KERN_DYLD_NAMED_ENTRY_SUMMARY_OID: i32 = 219;

/// Alias for `sysctl [1, 219]` (`CTL_KERN` leaf OID `219`).
pub const CTL_KERN_DYLD_NAMED_ENTRY_SUMMARY: i32 = KERN_DYLD_NAMED_ENTRY_SUMMARY_OID;

/// Legacy Stage M138 alias (`3434`) retained for `m138_dyld_named_entry_tests`.
/// Canonical XNU `osfmk/mach/task.defs` routine ID is `MIG_TASK_REGISTER_DYLD_IMAGE_INFOS_XNU` (`3444`).
pub const MIG_TASK_REGISTER_DYLD_IMAGE_INFOS: u32 = 3434;

/// Canonical XNU `osfmk/mach/task.defs` routine `3444` (`task_register_dyld_image_infos`).
pub const MIG_TASK_REGISTER_DYLD_IMAGE_INFOS_XNU: u32 = 3444;

/// `osfmk/mach/mach_vm.defs`: MIG routine `4811` (`mach_vm_map_kernel` / `mach_vm_map`).
pub const MIG_MACH_VM_MAP_KERNEL: u32 = 4811;

/// `osfmk/mach/mach_vm.defs`: MIG routine `4815` (`mach_vm_region_recurse`).
pub const MIG_MACH_VM_REGION_RECURSE: u32 = 4815;

/// `osfmk/mach/mach_vm.defs`: MIG routine `4817` (`mach_make_memory_entry_64`).
pub const MIG_MACH_MAKE_MEMORY_ENTRY_64: u32 = 4817;

/// `osfmk/kern/syscall_sw.c`: Mach trap `#90` (`dyld_process_info_notify_get`).
pub const TRAP_DYLD_PROCESS_INFO_NOTIFY_GET: u32 = 90;

/// `osfmk/kern/ipc_kobject.h`: IPC kobject type `IKOT_NAMED_ENTRY` (`25`).
pub const IKOT_NAMED_ENTRY: u32 = 25;

/// `osfmk/mach/memory_object_types.h`: `MAP_MEM_NAMED_CREATE` (`0x0200_0000`) anonymous named entry creation flag.
pub const MAP_MEM_NAMED_CREATE: i32 = 0x0200_0000;

/// `osfmk/mach/vm_prot.h`: no virtual memory access permission (`0`).
pub const VM_PROT_NONE: i32 = 0;

/// `osfmk/mach/vm_prot.h`: read virtual memory permission (`1`).
pub const VM_PROT_READ: i32 = 1;

/// `osfmk/mach/vm_prot.h`: write virtual memory permission (`2`).
pub const VM_PROT_WRITE: i32 = 2;

/// `osfmk/mach/vm_prot.h`: execute virtual memory permission (`4`).
pub const VM_PROT_EXECUTE: i32 = 4;

/// `osfmk/mach/vm_prot.h`: default read/write virtual memory permission (`VM_PROT_READ | VM_PROT_WRITE`).
pub const VM_PROT_DEFAULT: i32 = VM_PROT_READ | VM_PROT_WRITE;

/// `osfmk/mach/vm_prot.h`: bitmask of all basic r/w/x protection flags (`0x7`).
pub const VM_PROT_ALL: i32 = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;

/// `osfmk/mach/vm_region.h`: copy-on-write region share mode (`SM_COW = 1`).
pub const SM_COW: u8 = 1;

/// `osfmk/mach/vm_region.h`: private anonymous region share mode (`SM_PRIVATE = 2`).
pub const SM_PRIVATE: u8 = 2;

/// `osfmk/mach/vm_region.h`: empty/unbacked region share mode (`SM_EMPTY = 3`).
pub const SM_EMPTY: u8 = 3;

/// `osfmk/mach/vm_region.h`: shared `IKOT_NAMED_ENTRY` memory object share mode (`SM_SHARED = 4`).
pub const SM_SHARED: u8 = 4;

/// `osfmk/mach/vm_region.h`: true-shared submap share mode (`SM_TRUESHARED = 5`).
pub const SM_TRUESHARED: u8 = 5;

/// Minimum canonical user virtual address accepted for `dyld_all_image_infos` (`0x1000`).
pub const DYLD_IMAGE_INFOS_MIN_VA: u64 = 0x1000;

/// Exclusive upper user virtual address bound for `dyld_all_image_infos` (`0x0000_7FFF_FFFF_F000`).
pub const DYLD_IMAGE_INFOS_MAX_VA_EXCL: u64 = 0x0000_7FFF_FFFF_F000;

/// Minimum byte length of `dyld_all_image_infos` (`32` bytes).
pub const DYLD_IMAGE_INFOS_MIN_SIZE: u64 = 32;

/// Maximum byte length of `dyld_all_image_infos` (`65536` bytes).
pub const DYLD_IMAGE_INFOS_MAX_SIZE: u64 = 65536;

/// 4 KiB page offset alignment mask (`0xFFF`) for `IKOT_NAMED_ENTRY` regions.
pub const NAMED_ENTRY_PAGE_MASK: u64 = 0xFFF;

/// Maximum byte size permitted per `mach_make_memory_entry_64` handle (`64 MiB`).
pub const NAMED_ENTRY_MAX_BYTES: u64 = 64 << 20;

/// Deterministic canonical user base VA for cross-task `IKOT_NAMED_ENTRY` mappings (`0x0000_0003_0000_0000`).
pub const NAMED_ENTRY_MAP_BASE_VA: u64 = 0x0000_0003_0000_0000;

/// Per-`entry_id` virtual address stride (`1 MiB` = `0x0010_0000`) for cross-task named entry mappings.
pub const NAMED_ENTRY_MAP_STRIDE: u64 = 0x0010_0000;

/// Exclusive upper canonical user-space `x86_64` probe address limit (`0x0000_8000_0000_0000`).
pub const USER_CANONICAL_VA_LIMIT: u64 = 0x0000_8000_0000_0000;

/// Exact byte length (`24` bytes) of `DyldNamedCtlWire` submitted via `sysctl [1, 219]`.
pub const DYLD_NAMED_CTL_WIRE_LEN: usize = 24;

/// `DyldNamedCtlWire::op` (`1`): register task `dyld_all_image_infos` (`MIG 3434`).
pub const DYLDMEM_OP_REGISTER_IMAGE_INFOS: u32 = 1;

/// `DyldNamedCtlWire::op` (`2`): allocate an `IKOT_NAMED_ENTRY` memory object (`MIG 4815`).
pub const DYLDMEM_OP_CREATE_NAMED_ENTRY: u32 = 2;

/// `DyldNamedCtlWire::op` (`3`): verify Framekernel W^X `EACCES` guard, map valid `R|W` named entry
/// (`MIG 4811`), and inspect via `mach_vm_region_recurse` (`MIG 4813`).
pub const DYLDMEM_OP_MAP_AND_WX_CHECK: u32 = 3;

/// `DyldNamedCtlWire::op` (`4`): release an active `IKOT_NAMED_ENTRY` handle.
pub const DYLDMEM_OP_RELEASE_ENTRY: u32 = 4;

/// 24-byte Ring-3 -> Ring-0 control wire submitted via `sysctl kern.dyld_named_entry_summary`
/// (`[1, 219]`) `newp`/`newlen` by `/usr/bin/dyldsharedctl`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct DyldNamedCtlWire {
    pub op: u32,
    pub entry_id: u32,
    pub prot_flags: i32,
    pub pad: u32,
    pub size_or_va: u64,
}

impl DyldNamedCtlWire {
    /// Wire byte length (`24` bytes).
    pub const WIRE_LEN: usize = DYLD_NAMED_CTL_WIRE_LEN;

    /// Constructs a 24-byte `DyldNamedCtlWire` packet.
    #[inline]
    pub const fn new(
        op: u32,
        entry_id: u32,
        prot_flags: i32,
        pad: u32,
        size_or_va: u64,
    ) -> Self {
        Self {
            op,
            entry_id,
            prot_flags,
            pad,
            size_or_va,
        }
    }

    /// Encodes `self` into a 24-byte little-endian `[u8; 24]` array.
    #[inline]
    pub fn encode(&self) -> [u8; DYLD_NAMED_CTL_WIRE_LEN] {
        let mut out = [0u8; DYLD_NAMED_CTL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.entry_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.prot_flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.pad.to_le_bytes());
        out[16..24].copy_from_slice(&self.size_or_va.to_le_bytes());
        out
    }

    /// Decodes a `>= 24`-byte little-endian slice into `DyldNamedCtlWire`.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < DYLD_NAMED_CTL_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            entry_id: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            prot_flags: i32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            pad: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            size_or_va: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
        })
    }
}

/// Compact Darwin `vm_region_submap_info_64_t` summary tuple returned by `MIG 4813`
/// (`mach_vm_region_recurse`).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct VmSubmapInfo64Tuple {
    pub address: u64,
    pub size: u64,
    pub protection: i32,
    pub share_mode: u8,
    pub nesting_depth: u32,
}

impl VmSubmapInfo64Tuple {
    /// Constructs a `VmSubmapInfo64Tuple` descriptor.
    #[inline]
    pub const fn new(
        address: u64,
        size: u64,
        protection: i32,
        share_mode: u8,
        nesting_depth: u32,
    ) -> Self {
        Self {
            address,
            size,
            protection,
            share_mode,
            nesting_depth,
        }
    }
}

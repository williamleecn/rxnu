#![forbid(unsafe_code)]

//! Stage M121 (`v23.1.0`) — Darwin XNU Mach VM `4800` Extended Subsystem (`osfmk/mach/mach_vm.defs`
//! `4800..=4820`), Stateful 4-State `Trap #11` (`_kernelrpc_mach_vm_purgable_control_trap` /
//! `MIG 4818 mach_vm_purgable_control`) Purgeable Memory Constants (`osfmk/mach/vm_purgable.h`,
//! `vm_behavior.h`, `vm_sync.h`, `vm_statistics.h`, `kern_return.h`), Volatile Group Ledger,
//! and `sysctl kern.mach_vm_mig_summary` (`[1, 202]`) OID Definitions.

/// Raw `x86_64` Mach `SYSCALL` number for `Trap -10` (`_kernelrpc_mach_vm_allocate_trap`).
pub const MACH_TRAP_VM_ALLOCATE_RAW: u64 = 0x0100_000A;
/// Raw `x86_64` Mach `SYSCALL` number for `Trap -11` (`_kernelrpc_mach_vm_purgable_control_trap`).
pub const MACH_TRAP_VM_PURGABLE_CONTROL_RAW: u64 = 0x0100_000B;
/// Raw `x86_64` Mach `SYSCALL` number for `Trap -12` (`_kernelrpc_mach_vm_deallocate_trap`).
pub const MACH_TRAP_VM_DEALLOCATE_RAW: u64 = 0x0100_000C;
/// Raw `x86_64` Mach `SYSCALL` number for `Trap -14` (`_kernelrpc_mach_vm_protect_trap`).
pub const MACH_TRAP_VM_PROTECT_RAW: u64 = 0x0100_000E;
/// Raw `x86_64` Mach `SYSCALL` number for `Trap -15` (`_kernelrpc_mach_vm_map_trap`).
pub const MACH_TRAP_VM_MAP_RAW: u64 = 0x0100_000F;
/// Raw `x86_64` Mach `SYSCALL` number for `Trap -28` (`task_self_trap`).
pub const MACH_TRAP_TASK_SELF_RAW: u64 = 0x0100_001C;

/// Decoded Mach trap index for `_kernelrpc_mach_vm_allocate_trap` (`10`).
pub const MACH_TRAP_NUM_VM_ALLOCATE: u32 = 10;
/// Decoded Mach trap index for `_kernelrpc_mach_vm_purgable_control_trap` (`11`).
pub const MACH_TRAP_NUM_VM_PURGABLE_CONTROL: u32 = 11;
/// Decoded Mach trap index for `_kernelrpc_mach_vm_deallocate_trap` (`12`).
pub const MACH_TRAP_NUM_VM_DEALLOCATE: u32 = 12;

/// `CTL_KERN` (`1`) top-level sysctl MIB namespace selector.
pub const CTL_KERN: i32 = 1;
/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mach_vm_mig_summary` (`[1, 202]`).
pub const KERN_MACH_VM_MIG_SUMMARY_OID: i32 = 202;

/// Canonical 4 KiB Darwin `x86_64` virtual memory page size in bytes.
pub const MACH_VM_PAGE_SIZE: u64 = 4096;
/// Canonical 4 KiB page offset alignment mask (`MACH_VM_PAGE_SIZE - 1`).
pub const MACH_VM_PAGE_MASK: u64 = 0xFFF;
/// Maximum byte length permitted for a single `MIG 4807 mach_vm_copy` transfer (`16 MiB`).
pub const MACH_VM_COPY_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Maximum 4 KiB pages walked in a single `MIG 4820 mach_vm_page_range_query` call (`256 MiB`).
pub const MACH_VM_RANGE_QUERY_MAX_PAGES: u64 = 65536;
/// Wire width in bytes of an in/out `vm_purgable_stat_t` / `int *state` parameter (`4` bytes).
pub const MACH_VM_STATE_WORD_BYTES: usize = 4;
/// Wire width in bytes of a single `MIG 4820` page disposition `int` word (`4` bytes).
pub const MACH_VM_DISP_WORD_BYTES: usize = 4;

// --- Authentic XNU `osfmk/mach/vm_purgable.h` Actions (`vm_purgable_t`) ---

/// Set purgeable state of target region and return previous state (`osfmk/mach/vm_purgable.h`).
pub const VM_PURGABLE_SET_STATE: i32 = 0;
/// Query current purgeable state of target region without mutation (`osfmk/mach/vm_purgable.h`).
pub const VM_PURGABLE_GET_STATE: i32 = 1;
/// Purge all volatile regions system-wide across all priority groups (`osfmk/mach/vm_purgable.h`).
pub const VM_PURGABLE_PURGE_ALL: i32 = 2;
/// Set purgeable state on behalf of kernel caller (`osfmk/mach/vm_purgable.h`).
pub const VM_PURGABLE_SET_STATE_FROM_KERNEL: i32 = 3;

// --- Authentic XNU `osfmk/mach/vm_purgable.h` 4-State Machine Base States ---

/// Region is non-volatile and cannot be discarded under memory pressure (`0`).
pub const VM_PURGABLE_NONVOLATILE: i32 = 0;
/// Region is volatile and eligible for kernel reclamation without writeback (`1`).
pub const VM_PURGABLE_VOLATILE: i32 = 1;
/// Region contents were purged by the kernel; userland must regenerate data (`2`).
pub const VM_PURGABLE_EMPTY: i32 = 2;
/// Region permanently denies future purgeable transitions (`3`).
pub const VM_PURGABLE_DENY: i32 = 3;
/// Minimum valid purgeable base state (`0`).
pub const VM_PURGABLE_STATE_MIN: i32 = 0;
/// Maximum valid purgeable base state (`3`).
pub const VM_PURGABLE_STATE_MAX: i32 = 3;
/// Low 2-bit mask extracting base purgeable state (`0x3`).
pub const VM_PURGABLE_STATE_MASK: i32 = 0x3;

// --- Authentic XNU `osfmk/mach/vm_purgable.h` Volatile Priority Groups & Ordering ---

/// Number of XNU volatile purge priority groups (`0..=7`).
pub const VM_VOLATILE_GROUP_COUNT: usize = 8;
/// Bit shift of the 3-bit volatile priority group selector (`8`).
pub const VM_VOLATILE_GROUP_SHIFT: u32 = 8;
/// Bitmask extracting the 3-bit volatile priority group (`7 << 8`).
pub const VM_VOLATILE_GROUP_MASK: i32 = 7 << 8;
/// Volatile priority group `0` (`0 << 8`, highest purge priority / earliest reclaimed).
pub const VM_VOLATILE_GROUP_0: i32 = 0;
/// Volatile priority group `1` (`1 << 8`).
pub const VM_VOLATILE_GROUP_1: i32 = 1 << 8;
/// Volatile priority group `2` (`2 << 8`).
pub const VM_VOLATILE_GROUP_2: i32 = 2 << 8;
/// Volatile priority group `3` (`3 << 8`).
pub const VM_VOLATILE_GROUP_3: i32 = 3 << 8;
/// Volatile priority group `4` (`4 << 8`).
pub const VM_VOLATILE_GROUP_4: i32 = 4 << 8;
/// Volatile priority group `5` (`5 << 8`).
pub const VM_VOLATILE_GROUP_5: i32 = 5 << 8;
/// Volatile priority group `6` (`6 << 8`).
pub const VM_VOLATILE_GROUP_6: i32 = 6 << 8;
/// Volatile priority group `7` (`7 << 8`, lowest purge priority / latest reclaimed).
pub const VM_VOLATILE_GROUP_7: i32 = 7 << 8;
/// Default volatile priority group (`VM_VOLATILE_GROUP_0`).
pub const VM_VOLATILE_GROUP_DEFAULT: i32 = VM_VOLATILE_GROUP_0;

/// Bit shift of the volatile queue ordering flag (`5`).
pub const VM_PURGABLE_ORDERING_SHIFT: u32 = 5;
/// Bitmask of the volatile queue ordering flag (`1 << 5`).
pub const VM_PURGABLE_ORDERING_MASK: i32 = 1 << 5;
/// FIFO (obsolete) reclamation ordering within a volatile group (`1 << 5`).
pub const VM_PURGABLE_ORDERING_OBSOLETE: i32 = 1 << 5;
/// Normal LIFO reclamation ordering within a volatile group (`0`).
pub const VM_PURGABLE_ORDERING_NORMAL: i32 = 0;

/// Bit shift of the volatile queue behavior flag (`6`).
pub const VM_PURGABLE_BEHAVIOR_SHIFT: u32 = 6;
/// Bitmask of the volatile queue behavior flag (`1 << 6`).
pub const VM_PURGABLE_BEHAVIOR_MASK: i32 = 1 << 6;
/// FIFO behavior selector (`0`).
pub const VM_PURGABLE_BEHAVIOR_FIFO: i32 = 0;
/// LIFO behavior selector (`1 << 6`).
pub const VM_PURGABLE_BEHAVIOR_LIFO: i32 = 1 << 6;

/// Bit shift of debug flags in `vm_purgable_t` state words (`12`).
pub const VM_PURGABLE_DEBUG_SHIFT: u32 = 12;
/// Bitmask of debug flags in `vm_purgable_t` state words (`0x3 << 12`).
pub const VM_PURGABLE_DEBUG_MASK: i32 = 0x3 << 12;
/// Debug flag forcing immediate empty transition (`1 << 12`).
pub const VM_PURGABLE_DEBUG_EMPTY: i32 = 1 << 12;
/// Debug flag forcing fault diagnostics on volatile access (`2 << 12`).
pub const VM_PURGABLE_DEBUG_FAULT: i32 = 2 << 12;

/// Bit shift of the `VM_PURGABLE_NO_AGING` flag (`16`).
pub const VM_PURGABLE_NO_AGING_SHIFT: u32 = 16;
/// Bitmask of the `VM_PURGABLE_NO_AGING` flag (`1 << 16`).
pub const VM_PURGABLE_NO_AGING_MASK: i32 = 1 << 16;
/// Prevents automatic aging across volatile priority groups (`1 << 16`).
pub const VM_PURGABLE_NO_AGING: i32 = 1 << 16;

/// Combined bitmask of volatile modifier flags preserved alongside `VM_PURGABLE_VOLATILE`.
pub const VM_PURGABLE_VOLATILE_MODIFIERS_MASK: i32 = VM_VOLATILE_GROUP_MASK
    | VM_PURGABLE_ORDERING_MASK
    | VM_PURGABLE_BEHAVIOR_MASK
    | VM_PURGABLE_DEBUG_MASK
    | VM_PURGABLE_NO_AGING_MASK;

/// Combined bitmask of all recognized XNU `vm_purgable_t` state and modifier bits.
pub const VM_PURGABLE_ALL_MASKS: i32 =
    VM_PURGABLE_STATE_MASK | VM_PURGABLE_VOLATILE_MODIFIERS_MASK;

// --- Authentic XNU `osfmk/mach/mach_vm.defs` (`subsystem mach_vm 4800`) Routine IDs ---

/// MIG subsystem base ID for `mach_vm` (`4800`).
pub const MIG_MACH_VM_SUBSYSTEM_BASE: u32 = 4800;
/// `MIG 4800`: `mach_vm_allocate`.
pub const MIG_MACH_VM_ALLOCATE: u32 = 4800;
/// `MIG 4801`: `mach_vm_deallocate`.
pub const MIG_MACH_VM_DEALLOCATE: u32 = 4801;
/// `MIG 4802`: `mach_vm_protect`.
pub const MIG_MACH_VM_PROTECT: u32 = 4802;
/// `MIG 4803`: `mach_vm_inherit`.
pub const MIG_MACH_VM_INHERIT: u32 = 4803;
/// `MIG 4804`: `mach_vm_read`.
pub const MIG_MACH_VM_READ: u32 = 4804;
/// `MIG 4805`: `mach_vm_read_list`.
pub const MIG_MACH_VM_READ_LIST: u32 = 4805;
/// `MIG 4806`: `mach_vm_write`.
pub const MIG_MACH_VM_WRITE: u32 = 4806;
/// `MIG 4807`: `mach_vm_copy`.
pub const MIG_MACH_VM_COPY: u32 = 4807;
/// `MIG 4808`: `mach_vm_read_overwrite`.
pub const MIG_MACH_VM_READ_OVERWRITE: u32 = 4808;
/// `MIG 4809`: `mach_vm_msync`.
pub const MIG_MACH_VM_MSYNC: u32 = 4809;
/// `MIG 4810`: `mach_vm_behavior_set`.
pub const MIG_MACH_VM_BEHAVIOR_SET: u32 = 4810;
/// `MIG 4811`: `mach_vm_map`.
pub const MIG_MACH_VM_MAP: u32 = 4811;
/// `MIG 4812`: `mach_vm_machine_attribute`.
pub const MIG_MACH_VM_MACHINE_ATTRIBUTE: u32 = 4812;
/// `MIG 4813`: `mach_vm_remap`.
pub const MIG_MACH_VM_REMAP: u32 = 4813;
/// `MIG 4814`: `mach_vm_page_query`.
pub const MIG_MACH_VM_PAGE_QUERY: u32 = 4814;
/// `MIG 4815`: `mach_vm_region_recurse`.
pub const MIG_MACH_VM_REGION_RECURSE: u32 = 4815;
/// `MIG 4816`: `mach_vm_region`.
pub const MIG_MACH_VM_REGION: u32 = 4816;
/// `MIG 4817`: `_mach_make_memory_entry` / `mach_make_memory_entry_64`.
pub const MIG_MACH_VM_MAKE_MEMORY_ENTRY: u32 = 4817;
/// `MIG 4818`: `mach_vm_purgable_control`.
pub const MIG_MACH_VM_PURGABLE_CONTROL: u32 = 4818;
/// `MIG 4819`: `mach_vm_page_info`.
pub const MIG_MACH_VM_PAGE_INFO: u32 = 4819;
/// `MIG 4820`: `mach_vm_page_range_query`.
pub const MIG_MACH_VM_PAGE_RANGE_QUERY: u32 = 4820;
/// `MIG 4821`: `mach_vm_remap_new`.
pub const MIG_MACH_VM_REMAP_NEW: u32 = 4821;
/// `MIG 4829`: `mach_vm_reallocate`.
pub const MIG_MACH_VM_REALLOCATE: u32 = 4829;

// --- Authentic XNU `osfmk/mach/vm_statistics.h` Page Query Dispositions ---

/// Page is mapped / resident (`VM_PAGE_QUERY_PAGE_PRESENT`).
pub const VM_PAGE_QUERY_PAGE_PRESENT: u32 = 0x01;
/// Page is backed by a fictitious physical frame (`VM_PAGE_QUERY_PAGE_FICTITIOUS`).
pub const VM_PAGE_QUERY_PAGE_FICTITIOUS: u32 = 0x02;
/// Page has been referenced (`VM_PAGE_QUERY_PAGE_REF`).
pub const VM_PAGE_QUERY_PAGE_REF: u32 = 0x04;
/// Page has been modified / dirtied (`VM_PAGE_QUERY_PAGE_DIRTY`).
pub const VM_PAGE_QUERY_PAGE_DIRTY: u32 = 0x08;
/// Page has been paged out to external pager (`VM_PAGE_QUERY_PAGE_PAGED_OUT`).
pub const VM_PAGE_QUERY_PAGE_PAGED_OUT: u32 = 0x10;
/// Page was faulted in speculatively (`VM_PAGE_QUERY_PAGE_SPECULATIVE`).
pub const VM_PAGE_QUERY_PAGE_SPECULATIVE: u32 = 0x20;
/// Page belongs to an external (file/vnode) memory object (`VM_PAGE_QUERY_PAGE_EXTERNAL`).
pub const VM_PAGE_QUERY_PAGE_EXTERNAL: u32 = 0x40;
/// Page code signature has been validated (`VM_PAGE_QUERY_PAGE_CS_VALIDATED`).
pub const VM_PAGE_QUERY_PAGE_CS_VALIDATED: u32 = 0x80;
/// Page code signature was tainted (`VM_PAGE_QUERY_PAGE_CS_TAINTED`).
pub const VM_PAGE_QUERY_PAGE_CS_TAINTED: u32 = 0x100;
/// Page enforces code-signing NX (`VM_PAGE_QUERY_PAGE_CS_NX`).
pub const VM_PAGE_QUERY_PAGE_CS_NX: u32 = 0x200;
/// Page is marked reusable (`VM_PAGE_QUERY_PAGE_REUSABLE`).
pub const VM_PAGE_QUERY_PAGE_REUSABLE: u32 = 0x400;

// --- Authentic XNU `osfmk/mach/vm_behavior.h` (`MIG 4810 mach_vm_behavior_set`) ---

/// Default paging reference behavior (`osfmk/mach/vm_behavior.h`).
pub const VM_BEHAVIOR_DEFAULT: i32 = 0;
/// Expect random page references (`osfmk/mach/vm_behavior.h`).
pub const VM_BEHAVIOR_RANDOM: i32 = 1;
/// Expect forward sequential page references (`osfmk/mach/vm_behavior.h`).
pub const VM_BEHAVIOR_SEQUENTIAL: i32 = 2;
/// Expect reverse sequential page references (`osfmk/mach/vm_behavior.h`).
pub const VM_BEHAVIOR_RSEQNTL: i32 = 3;
/// Will need pages shortly (`osfmk/mach/vm_behavior.h`).
pub const VM_BEHAVIOR_WILLNEED: i32 = 4;
/// Do not need pages (`osfmk/mach/vm_behavior.h`).
pub const VM_BEHAVIOR_DONTNEED: i32 = 5;
/// Discard dirty anonymous pages without writeback (`osfmk/mach/vm_behavior.h`).
pub const VM_BEHAVIOR_FREE: i32 = 6;
/// Zero wired pages when unwired (`osfmk/mach/vm_behavior.h`).
pub const VM_BEHAVIOR_ZERO_WIRED_PAGES: i32 = 7;
/// Mark anonymous pages reusable (`osfmk/mach/vm_behavior.h`).
pub const VM_BEHAVIOR_REUSABLE: i32 = 8;
/// Reclaim previously reusable pages (`osfmk/mach/vm_behavior.h`).
pub const VM_BEHAVIOR_REUSE: i32 = 9;
/// Query whether range can be marked reusable (`osfmk/mach/vm_behavior.h`).
pub const VM_BEHAVIOR_CAN_REUSE: i32 = 10;
/// Request immediate pageout (`osfmk/mach/vm_behavior.h`).
pub const VM_BEHAVIOR_PAGEOUT: i32 = 11;
/// Zero-fill mapped range (`osfmk/mach/vm_behavior.h`).
pub const VM_BEHAVIOR_ZERO: i32 = 12;

// --- Authentic XNU `osfmk/mach/vm_sync.h` (`MIG 4812 mach_vm_msync`) ---

/// Asynchronous flush of dirty pages (`osfmk/mach/vm_sync.h`).
pub const VM_SYNC_ASYNCHRONOUS: u32 = 0x01;
/// Synchronous flush of dirty pages (`osfmk/mach/vm_sync.h`).
pub const VM_SYNC_SYNCHRONOUS: u32 = 0x02;
/// Invalidate cached pages (`osfmk/mach/vm_sync.h`).
pub const VM_SYNC_INVALIDATE: u32 = 0x04;
/// Discard pages without flushing (`osfmk/mach/vm_sync.h`).
pub const VM_SYNC_KILLPAGES: u32 = 0x08;
/// Deactivate pages in pageout queues (`osfmk/mach/vm_sync.h`).
pub const VM_SYNC_DEACTIVATE: u32 = 0x10;
/// Enforce contiguous backing validation (`osfmk/mach/vm_sync.h`).
pub const VM_SYNC_CONTIGUOUS: u32 = 0x20;
/// Reclaim reusable pages during sync (`osfmk/mach/vm_sync.h`).
pub const VM_SYNC_REUSABLEPAGES: u32 = 0x40;

// --- Authentic XNU `osfmk/mach/kern_return.h` Return Codes ---

/// Operation completed successfully (`0`).
pub const KERN_SUCCESS: i32 = 0;
/// Specified address is not currently valid (`1`).
pub const KERN_INVALID_ADDRESS: i32 = 1;
/// Specified memory is valid, but does not permit the required forms of access (`2`).
pub const KERN_PROTECTION_FAILURE: i32 = 2;
/// Address range specified is already in use, or no address range of the size could be found (`3`).
pub const KERN_NO_SPACE: i32 = 3;
/// Function requested was not applicable to this type of argument, or an argument is invalid (`4`).
pub const KERN_INVALID_ARGUMENT: i32 = 4;
/// Catch-all kernel failure (`5`).
pub const KERN_FAILURE: i32 = 5;
/// Insufficient kernel resource to satisfy request (`6`).
pub const KERN_RESOURCE_SHORTAGE: i32 = 6;
/// Caller lacks privilege / access rights for operation (`8`).
pub const KERN_NO_ACCESS: i32 = 8;
/// Name does not denote a valid right in task's IPC space (`15`).
pub const KERN_INVALID_NAME: i32 = 15;
/// Target task is invalid (`16`).
pub const KERN_INVALID_TASK: i32 = 16;
/// Port name denotes a right, but not an appropriate right (`17`).
pub const KERN_INVALID_RIGHT: i32 = 17;
/// Value supplied falls outside valid domain (`18`).
pub const KERN_INVALID_VALUE: i32 = 18;
/// Operation is not supported (`46`).
pub const KERN_NOT_SUPPORTED: i32 = 46;

/// Per-process or system-wide XNU 8-group (`VM_VOLATILE_GROUP_0..7`) FIFO/LIFO volatile page ledger.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct PurgableGroupLedger {
    /// Volatile 4 KiB page counts queued with `VM_PURGABLE_ORDERING_OBSOLETE` (FIFO) per group `0..=7`.
    pub fifo_pages: [u64; 8],
    /// Volatile 4 KiB page counts queued with `VM_PURGABLE_ORDERING_NORMAL` (LIFO) per group `0..=7`.
    pub lifo_pages: [u64; 8],
}

impl PurgableGroupLedger {
    /// Constructs a zeroed 8-group FIFO/LIFO volatile page ledger.
    #[inline]
    pub const fn new() -> Self {
        Self {
            fifo_pages: [0; 8],
            lifo_pages: [0; 8],
        }
    }

    /// Returns the total count of volatile 4 KiB pages summed across all 8 FIFO and 8 LIFO priority queues.
    #[inline]
    pub const fn total_volatile_pages(&self) -> u64 {
        let mut total = 0u64;
        let mut idx = 0usize;
        while idx < VM_VOLATILE_GROUP_COUNT {
            total = total
                .saturating_add(self.fifo_pages[idx])
                .saturating_add(self.lifo_pages[idx]);
            idx += 1;
        }
        total
    }
}

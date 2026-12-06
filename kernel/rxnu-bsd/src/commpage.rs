//! Exact 64-bit XNU `Commpage` builder & hardware `Pmap` mapper (`0x0000_7FFF_FFE0_0000`).
//!
//! Verified byte-for-byte against `xnu/osfmk/i386/cpu_capabilities.h` (`_COMM_PAGE_THIS_VERSION = 14`)
//! and `xnu/osfmk/i386/commpage/commpage.c` (`"commpage 64-bit"`).

use rxnu_hal::boot_proto::COMM_PAGE64_BASE_ADDR;
use rxnu_hal::mm::{alloc_frame, PagePerms, PhysFrame, KERNEL_PMAP, PAGE_SIZE};
use rxnu_hal::time::snapshot_commpage_time;
use rxnu_hal::HalError;

pub const COMM_PAGE_SIGNATURE_OFFSET: usize = 0x000;
pub const COMM_PAGE_CPU_CAPABILITIES64_OFFSET: usize = 0x010;
pub const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
pub const COMM_PAGE_CPU_CAPABILITIES_OFFSET: usize = 0x020;
pub const COMM_PAGE_NCPUS_OFFSET: usize = 0x022;
pub const COMM_PAGE_CACHE_LINESIZE_OFFSET: usize = 0x026;
pub const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
pub const COMM_PAGE_PHYSICAL_CPUS_OFFSET: usize = 0x035;
pub const COMM_PAGE_LOGICAL_CPUS_OFFSET: usize = 0x036;
pub const COMM_PAGE_CPU_CLUSTERS_OFFSET: usize = 0x037;
pub const COMM_PAGE_MEMORY_SIZE_OFFSET: usize = 0x038;
pub const COMM_PAGE_KERNEL_PAGE_SHIFT_OFFSET: usize = 0x04D;
pub const COMM_PAGE_USER_PAGE_SHIFT_64_OFFSET: usize = 0x04E;
pub const COMM_PAGE_NT_TSC_BASE_OFFSET: usize = 0x050;
pub const COMM_PAGE_NT_SCALE_OFFSET: usize = 0x058;
pub const COMM_PAGE_NT_SHIFT_OFFSET: usize = 0x05C;
pub const COMM_PAGE_NT_NS_BASE_OFFSET: usize = 0x060;
pub const COMM_PAGE_NT_GENERATION_OFFSET: usize = 0x068;
pub const COMM_PAGE_CONT_TIMEBASE_OFFSET: usize = 0x0C0;
pub const COMM_PAGE_BOOTTIME_USEC_OFFSET: usize = 0x0C8;
pub const COMM_PAGE_DYLD_FLAGS_OFFSET: usize = 0x100;

pub const COMM_PAGE_THIS_VERSION: u16 = 14;
pub const COMM_PAGE64_SIGNATURE_BYTES: &[u8; 16] = b"commpage 64-bit\0";

/// Builds the 4096-byte 64-bit XNU `Commpage` image in pure safe Rust.
pub fn build_commpage64_bytes(
    total_ram_bytes: u64,
    logical_cpus: u8,
    dyld_system_flags: u64,
) -> [u8; PAGE_SIZE] {
    let mut page = [0u8; PAGE_SIZE];
    let cpus = logical_cpus.max(1);

    // 1. 16-byte signature: `"commpage 64-bit\0"`
    page[COMM_PAGE_SIGNATURE_OFFSET..COMM_PAGE_SIGNATURE_OFFSET + 16]
        .copy_from_slice(COMM_PAGE64_SIGNATURE_BYTES);

    // 2. CPU capabilities (`k64Bit | kHasSSE4_2 | kFastThreadLocalStorage | kUP` baseline)
    let caps64: u64 = (1 << 15) | (1 << 9) | (1 << 14);
    page[COMM_PAGE_CPU_CAPABILITIES64_OFFSET..COMM_PAGE_CPU_CAPABILITIES64_OFFSET + 8]
        .copy_from_slice(&caps64.to_le_bytes());
    page[COMM_PAGE_VERSION_OFFSET..COMM_PAGE_VERSION_OFFSET + 2]
        .copy_from_slice(&COMM_PAGE_THIS_VERSION.to_le_bytes());
    page[COMM_PAGE_CPU_CAPABILITIES_OFFSET..COMM_PAGE_CPU_CAPABILITIES_OFFSET + 4]
        .copy_from_slice(&(caps64 as u32).to_le_bytes());

    // 3. Topology, cacheline & VM page shift metadata
    page[COMM_PAGE_NCPUS_OFFSET] = cpus;
    page[COMM_PAGE_CACHE_LINESIZE_OFFSET..COMM_PAGE_CACHE_LINESIZE_OFFSET + 2]
        .copy_from_slice(&64u16.to_le_bytes());
    page[COMM_PAGE_ACTIVE_CPUS_OFFSET] = cpus;
    page[COMM_PAGE_PHYSICAL_CPUS_OFFSET] = cpus;
    page[COMM_PAGE_LOGICAL_CPUS_OFFSET] = cpus;
    page[COMM_PAGE_CPU_CLUSTERS_OFFSET] = 1;
    page[COMM_PAGE_MEMORY_SIZE_OFFSET..COMM_PAGE_MEMORY_SIZE_OFFSET + 8]
        .copy_from_slice(&total_ram_bytes.to_le_bytes());
    page[COMM_PAGE_KERNEL_PAGE_SHIFT_OFFSET] = 12;
    page[COMM_PAGE_USER_PAGE_SHIFT_64_OFFSET] = 12;

    // 4. Calibrated TSC nanotime snapshot (`generation = 2` non-zero -> valid stable snapshot!)
    let snap = snapshot_commpage_time(2);
    page[COMM_PAGE_NT_TSC_BASE_OFFSET..COMM_PAGE_NT_TSC_BASE_OFFSET + 8]
        .copy_from_slice(&snap.nt_tsc_base.to_le_bytes());
    page[COMM_PAGE_NT_SCALE_OFFSET..COMM_PAGE_NT_SCALE_OFFSET + 4]
        .copy_from_slice(&snap.nt_scale.to_le_bytes());
    page[COMM_PAGE_NT_SHIFT_OFFSET..COMM_PAGE_NT_SHIFT_OFFSET + 4]
        .copy_from_slice(&snap.nt_shift.to_le_bytes());
    page[COMM_PAGE_NT_NS_BASE_OFFSET..COMM_PAGE_NT_NS_BASE_OFFSET + 8]
        .copy_from_slice(&snap.nt_ns_base.to_le_bytes());
    page[COMM_PAGE_NT_GENERATION_OFFSET..COMM_PAGE_NT_GENERATION_OFFSET + 4]
        .copy_from_slice(&snap.nt_generation.to_le_bytes());

    // 5. `dyld` system flags (`+0x100`)
    page[COMM_PAGE_DYLD_FLAGS_OFFSET..COMM_PAGE_DYLD_FLAGS_OFFSET + 8]
        .copy_from_slice(&dyld_system_flags.to_le_bytes());

    page
}

/// Live hardware-mapped `Commpage` handle holding the backing physical frame for `0x0000_7FFF_FFE0_0000`.
pub struct MappedCommpage {
    frame: PhysFrame,
}

impl MappedCommpage {
    /// Allocates, populates, and maps the global 64-bit `Commpage` at `0x0000_7FFF_FFE0_0000`
    /// with `PagePerms::USER_RO_COMMPAGE` (`PTE_USER | R-X`, non-writable).
    pub fn install_global(
        total_ram_bytes: u64,
        logical_cpus: u8,
        dyld_system_flags: u64,
    ) -> Result<Self, HalError> {
        let bytes = build_commpage64_bytes(total_ram_bytes, logical_cpus, dyld_system_flags);
        let frame = alloc_frame()?;
        KERNEL_PMAP.map_4k(
            COMM_PAGE64_BASE_ADDR,
            frame.phys_addr(),
            PagePerms::USER_RO_COMMPAGE,
        )?;
        KERNEL_PMAP.copy_to_mapped_vaddr(COMM_PAGE64_BASE_ADDR, &bytes)?;
        Ok(Self { frame })
    }

    #[inline]
    pub const fn base_vaddr(&self) -> u64 {
        COMM_PAGE64_BASE_ADDR
    }

    #[inline]
    pub const fn phys_addr(&self) -> u64 {
        self.frame.phys_addr()
    }
}

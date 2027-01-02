#![no_std]
#![forbid(unsafe_code)]

//! Unified `#[repr(C)]` boot handoff contract (`RustBootInfo`) between
//! `rxnu-boot-uefi` / `rxnu-boot-oc-shim` and `rxnu-hal`.

pub mod boot_splash;
pub use boot_splash::*;

pub mod acpi_tables;
pub use self::acpi_tables::*;

pub mod apple_nvram_efi_guid_spec;
pub mod bless_esp_bootpicker_spec;
pub mod smbios3_apple_mac_spec;
pub mod uefi_memmap_bootargs_parser;
pub mod acpi_fpdt_bert_boot_perf;

/// `"RXNUBOOT"` in big-endian ASCII (`0x5258_4E55_424F_4F54`).
pub const RXNU_BOOT_MAGIC: u64 = 0x5258_4E55_424F_4F54;
pub const RXNU_BOOT_PROTO_VERSION: u32 = 1;

/// Maximum physical memory regions carried inline in `RustBootInfo`.
pub const MAX_PHYS_MEM_REGIONS: usize = 256;
/// Maximum command-line byte length (aligned with XNU `BOOT_LINE_LENGTH = 1024`).
pub const MAX_CMDLINE_BYTES: usize = 1024;

/// High-half linear direct mapping base (`127 TiB` window starting at `-128 TiB`).
pub const PHYS_DIRECT_MAP_BASE: u64 = 0xFFFF_8000_0000_0000;
/// `.rkext` dynamic module mapping window (`VM_MIN_KERNEL_AND_KEXT_ADDRESS`).
pub const RKEXT_LOAD_BASE: u64 = 0xFFFF_FF7F_8000_0000;
/// XNU `VM_MIN_KERNEL_ADDRESS` (`-512 GiB`).
pub const KERNEL_VM_BASE: u64 = 0xFFFF_FF80_0000_0000;
/// Default linked virtual base of `rxnu-kernel` (`VM_MIN_KERNEL_LOADED_ADDRESS + 2 MiB`).
pub const KERNEL_LINK_VADDR: u64 = 0xFFFF_FF80_0020_0000;
/// macOS 64-bit user-space read-only `Commpage` base (`_COMM_PAGE64_BASE_ADDRESS`).
pub const COMM_PAGE64_BASE_ADDR: u64 = 0x0000_7FFF_FFE0_0000;

/// Identifies which bootloader populated `RustBootInfo`.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootSource {
    NativeUefi = 1,
    OpenCoreBootArgs = 2,
}

/// Normalized physical memory classification.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhysMemKind {
    Usable = 1,
    BootloaderReclaimable = 2,
    KernelAndModules = 3,
    PageTables = 4,
    AcpiReclaimable = 5,
    AcpiNvs = 6,
    Mmio = 7,
    Reserved = 8,
}

/// Single contiguous physical address range (`[phys_start, phys_start + size_bytes)`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysMemRegion {
    pub phys_start: u64,
    pub size_bytes: u64,
    pub kind: PhysMemKind,
    pub reserved: u32,
}

impl PhysMemRegion {
    pub const EMPTY: Self = Self {
        phys_start: 0,
        size_bytes: 0,
        kind: PhysMemKind::Reserved,
        reserved: 0,
    };

    #[inline]
    pub const fn phys_end(&self) -> u64 {
        self.phys_start.saturating_add(self.size_bytes)
    }
}

/// GOP / linear framebuffer pixel layout.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    None = 0,
    Rgbx8888 = 1,
    Bgrx8888 = 2,
}

/// Early linear framebuffer descriptor (`Boot_VideoV1` / UEFI GOP).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramebufferInfo {
    pub phys_addr: u64,
    pub size_bytes: u64,
    pub width: u32,
    pub height: u32,
    pub pixels_per_scanline: u32,
    pub format: PixelFormat,
}

impl FramebufferInfo {
    pub const NONE: Self = Self {
        phys_addr: 0,
        size_bytes: 0,
        width: 0,
        height: 0,
        pixels_per_scanline: 0,
        format: PixelFormat::None,
    };

    #[inline]
    pub const fn is_present(&self) -> bool {
        self.phys_addr != 0 && self.width > 0 && self.height > 0
    }
}

/// Hardware firmware & bus discovery tables passed from firmware.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformTables {
    pub acpi_rsdp_phys: u64,
    pub smbios_phys: u64,
    pub efi_system_table_phys: u64,
    pub apple_device_tree_phys: u64,
    pub apple_device_tree_size: u32,
    pub pcie_ecam_start_bus: u8,
    pub pcie_ecam_end_bus: u8,
    pub reserved: u16,
    pub pcie_ecam_phys: u64,
}

impl PlatformTables {
    pub const EMPTY: Self = Self {
        acpi_rsdp_phys: 0,
        smbios_phys: 0,
        efi_system_table_phys: 0,
        apple_device_tree_phys: 0,
        apple_device_tree_size: 0,
        pcie_ecam_start_bus: 0,
        pcie_ecam_end_bus: 0,
        reserved: 0,
        pcie_ecam_phys: 0,
    };
}

/// Preloaded initial `.rkext` module archive or ramdisk in physical memory.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootArchiveSlice {
    pub phys_addr: u64,
    pub size_bytes: u64,
}

impl BootArchiveSlice {
    pub const EMPTY: Self = Self {
        phys_addr: 0,
        size_bytes: 0,
    };
}

/// Canonical boot handoff structure passed in `%rdi` to `_start(&'static RustBootInfo) -> !`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RustBootInfo {
    pub magic: u64,
    pub version: u32,
    pub source: BootSource,

    /// Direct physical-to-virtual linear mapping offset (`0xFFFF_8000_0000_0000`).
    pub phys_direct_map_offset: u64,
    /// Highest physical address mapped into the linear direct map during boot.
    pub phys_direct_map_limit: u64,

    /// Physical & virtual base of the loaded kernel image, plus KASLR slide.
    pub kernel_phys_base: u64,
    pub kernel_virt_base: u64,
    pub kernel_size_bytes: u64,
    pub kaslr_slide: u64,

    /// Physical address of the active 4-level PML4 page table loaded into `CR3`.
    pub pml4_phys_addr: u64,

    pub framebuffer: FramebufferInfo,
    pub platform: PlatformTables,
    pub boot_archive: BootArchiveSlice,

    /// SIP / CSR configuration flags (mirrors XNU `csrActiveConfig` for compatibility).
    pub csr_active_config: u32,
    pub cmdline_len: u32,
    pub cmdline: [u8; MAX_CMDLINE_BYTES],

    pub mem_region_count: u32,
    pub reserved_pad: u32,
    pub mem_regions: [PhysMemRegion; MAX_PHYS_MEM_REGIONS],
}

impl RustBootInfo {
    pub const fn empty(source: BootSource) -> Self {
        Self {
            magic: RXNU_BOOT_MAGIC,
            version: RXNU_BOOT_PROTO_VERSION,
            source,
            phys_direct_map_offset: PHYS_DIRECT_MAP_BASE,
            phys_direct_map_limit: 0,
            kernel_phys_base: 0,
            kernel_virt_base: KERNEL_LINK_VADDR,
            kernel_size_bytes: 0,
            kaslr_slide: 0,
            pml4_phys_addr: 0,
            framebuffer: FramebufferInfo::NONE,
            platform: PlatformTables::EMPTY,
            boot_archive: BootArchiveSlice::EMPTY,
            csr_active_config: 0,
            cmdline_len: 0,
            cmdline: [0u8; MAX_CMDLINE_BYTES],
            mem_region_count: 0,
            reserved_pad: 0,
            mem_regions: [PhysMemRegion::EMPTY; MAX_PHYS_MEM_REGIONS],
        }
    }

    #[inline]
    pub fn is_valid(&self) -> bool {
        self.magic == RXNU_BOOT_MAGIC && self.version == RXNU_BOOT_PROTO_VERSION
    }

    #[inline]
    pub fn mem_regions(&self) -> &[PhysMemRegion] {
        let count = (self.mem_region_count as usize).min(MAX_PHYS_MEM_REGIONS);
        &self.mem_regions[..count]
    }

    #[inline]
    pub fn cmdline_str(&self) -> &str {
        let len = (self.cmdline_len as usize).min(MAX_CMDLINE_BYTES);
        core::str::from_utf8(&self.cmdline[..len]).unwrap_or("")
    }

    pub fn total_usable_ram_bytes(&self) -> u64 {
        self.mem_regions()
            .iter()
            .filter(|r| matches!(r.kind, PhysMemKind::Usable | PhysMemKind::BootloaderReclaimable))
            .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes))
    }

    pub fn push_mem_region(&mut self, region: PhysMemRegion) -> bool {
        if region.size_bytes == 0 {
            return true;
        }
        let idx = self.mem_region_count as usize;
        if idx > 0 {
            let prev = &mut self.mem_regions[idx - 1];
            if prev.kind == region.kind && prev.phys_end() == region.phys_start {
                prev.size_bytes = prev.size_bytes.saturating_add(region.size_bytes);
                return true;
            }
        }
        if idx >= MAX_PHYS_MEM_REGIONS {
            return false;
        }
        self.mem_regions[idx] = region;
        self.mem_region_count += 1;
        true
    }
}

/// Entry signature expected by `rxnu-kernel`.
pub type KernelEntryFn = extern "sysv64" fn(&'static RustBootInfo) -> !;

static BOOT_KASLR_SLIDE_BYTES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static BOOT_EDID_PRESENT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static BOOT_EDID_128: [core::sync::atomic::AtomicU8; 128] =
    [const { core::sync::atomic::AtomicU8::new(0) }; 128];

/// Computes the effective KASLR slide in bytes from `RustBootInfo` without altering `#[repr(C)]` layout.
#[inline]
pub const fn compute_kaslr_slide_bytes(info: &RustBootInfo) -> u64 {
    if info.kaslr_slide != 0 {
        info.kaslr_slide
    } else {
        info.kernel_virt_base.saturating_sub(KERNEL_LINK_VADDR)
    }
}

/// Latches boot-time KASLR slide and optional 128-byte EDID block into lock-free global telemetry.
pub fn latch_boot_handoff_telemetry(info: &RustBootInfo, edid_128: Option<&[u8; 128]>) {
    use core::sync::atomic::Ordering;
    BOOT_KASLR_SLIDE_BYTES.store(compute_kaslr_slide_bytes(info), Ordering::Release);
    if let Some(edid) = edid_128 {
        for (slot, &b) in BOOT_EDID_128.iter().zip(edid.iter()) {
            slot.store(b, Ordering::Relaxed);
        }
        BOOT_EDID_PRESENT.store(true, Ordering::Release);
    } else {
        BOOT_EDID_PRESENT.store(false, Ordering::Release);
    }
}

/// Returns the latched boot-time KASLR slide in bytes.
#[inline]
pub fn boot_kaslr_slide_bytes() -> u64 {
    BOOT_KASLR_SLIDE_BYTES.load(core::sync::atomic::Ordering::Acquire)
}

/// Returns the latched 128-byte boot EDID block, if provided during handoff.
pub fn boot_handoff_edid_128() -> Option<[u8; 128]> {
    use core::sync::atomic::Ordering;
    if !BOOT_EDID_PRESENT.load(Ordering::Acquire) {
        return None;
    }
    let mut out = [0u8; 128];
    for (dst, slot) in out.iter_mut().zip(BOOT_EDID_128.iter()) {
        *dst = slot.load(Ordering::Relaxed);
    }
    Some(out)
}

/// XNU `BOOT_LINE_LENGTH` (`pexpert/pexpert/i386/boot.h`).
pub const BOOT_LINE_LENGTH: usize = 1024;
/// XNU `kBootArgsRevision` (`boot_args.Revision`).
pub const K_BOOT_ARGS_REVISION: u16 = 0;
pub const K_BOOT_ARGS_REVISION0: u16 = K_BOOT_ARGS_REVISION;
pub const K_BOOT_ARGS_REVISION1: u16 = 1;
pub const K_BOOT_ARGS_REVISION2_0: u16 = 0;
/// XNU `kBootArgsVersion` / `kBootArgsVersion1` / `kBootArgsVersion2`.
pub const K_BOOT_ARGS_VERSION: u16 = 2;
pub const K_BOOT_ARGS_VERSION1: u16 = 1;
pub const K_BOOT_ARGS_VERSION2: u16 = 2;
/// XNU `kBootArgsEfiMode32` / `kBootArgsEfiMode64`.
pub const K_BOOT_ARGS_EFI_MODE32: u8 = 32;
pub const K_BOOT_ARGS_EFI_MODE64: u8 = 64;

/// XNU `kBootArgsFlag*` bitfields for `boot_args.flags` (`pexpert/pexpert/i386/boot.h`).
pub const K_BOOT_ARGS_FLAG_REBOOT_ON_PANIC: u16 = 1 << 0;
pub const K_BOOT_ARGS_FLAG_HI_DPI: u16 = 1 << 1;
pub const K_BOOT_ARGS_FLAG_BLACK: u16 = 1 << 2;
pub const K_BOOT_ARGS_FLAG_CSR_ACTIVE_CONFIG: u16 = 1 << 3;
pub const K_BOOT_ARGS_FLAG_CSR_CONFIG_MODE: u16 = 1 << 4;
pub const K_BOOT_ARGS_FLAG_CSR_BOOT: u16 = 1 << 5;
pub const K_BOOT_ARGS_FLAG_BLACK_BG: u16 = 1 << 6;
pub const K_BOOT_ARGS_FLAG_LOGIN_UI: u16 = 1 << 7;
pub const K_BOOT_ARGS_FLAG_INSTALL_UI: u16 = 1 << 8;
pub const K_BOOT_ARGS_FLAG_RECOVERY_BOOT: u16 = 1 << 10;

/// XNU `Boot_Video.v_display` mode constants.
pub const GRAPHICS_MODE: u32 = 1;
pub const FB_TEXT_MODE: u32 = 2;

/// Complete XNU `kEfi*MemoryType` enum values (`0..=14`) from `pexpert/pexpert/i386/boot.h`.
pub const K_EFI_RESERVED_MEMORY_TYPE: u32 = 0;
pub const K_EFI_LOADER_CODE: u32 = 1;
pub const K_EFI_LOADER_DATA: u32 = 2;
pub const K_EFI_BOOT_SERVICES_CODE: u32 = 3;
pub const K_EFI_BOOT_SERVICES_DATA: u32 = 4;
pub const K_EFI_RUNTIME_SERVICES_CODE: u32 = 5;
pub const K_EFI_RUNTIME_SERVICES_DATA: u32 = 6;
pub const K_EFI_CONVENTIONAL_MEMORY: u32 = 7;
pub const K_EFI_UNUSABLE_MEMORY: u32 = 8;
pub const K_EFI_ACPI_RECLAIM_MEMORY: u32 = 9;
pub const K_EFI_ACPI_MEMORY_NVS: u32 = 10;
pub const K_EFI_MEMORY_MAPPED_IO: u32 = 11;
pub const K_EFI_MEMORY_MAPPED_IO_PORT_SPACE: u32 = 12;
pub const K_EFI_PAL_CODE: u32 = 13;
/// UEFI 2.x `EfiPersistentMemory` (`14`); XNU `boot.h` defines `kEfiMaxMemoryType = 14`.
pub const K_EFI_PERSISTENT_MEMORY: u32 = 14;
pub const K_EFI_MAX_MEMORY_TYPE: u32 = 14;

/// UEFI memory descriptor `EFI_MEMORY_RUNTIME` attribute bit.
pub const EFI_MEMORY_RUNTIME: u64 = 0x8000_0000_0000_0000;

/// Returns `true` if `ty` represents memory usable as general-purpose RAM after `ExitBootServices`.
#[inline]
pub const fn is_efi_conventional_usable_memory_type(ty: u32) -> bool {
    matches!(
        ty,
        K_EFI_LOADER_CODE
            | K_EFI_LOADER_DATA
            | K_EFI_BOOT_SERVICES_CODE
            | K_EFI_BOOT_SERVICES_DATA
            | K_EFI_CONVENTIONAL_MEMORY
    )
}


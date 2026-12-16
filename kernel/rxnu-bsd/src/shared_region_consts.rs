//! Stage M60 (`v11.0.0` GA) — Authoritative Apple XNU `dyld` Shared Region & Slide v2/v3 ABI Constants
//! (`xnu/osfmk/mach/shared_region.h`, `xnu/osfmk/vm/vm_shared_region_xnu.h`, `dyld_cache_format.h`).

/// Base virtual address of the `x86_64` `dyld` Shared Region (`SHARED_REGION_BASE_X86_64`).
pub const SHARED_REGION_BASE_X86_64: u64 = 0x0000_7FF8_0000_0000;

/// Size in bytes of the `x86_64` `dyld` Shared Region (`SHARED_REGION_SIZE_X86_64`).
pub const SHARED_REGION_SIZE_X86_64: u64 = 0x0000_0007_FE00_0000;

/// Minimum pmap nesting granularity on `x86_64` (`SHARED_REGION_NESTING_MIN_X86_64`).
pub const SHARED_REGION_NESTING_MIN_X86_64: u64 = 0x0000_0000_0020_0000;

/// 4 KiB page size used by XNU `vm_shared_region_slide_page_v2` & `v3` (`PAGE_SIZE_FOR_SR_SLIDE`).
pub const PAGE_SIZE_FOR_SR_SLIDE: usize = 4096;

/// `shared_file_mapping_slide_np` `sms_max_prot` extension flags (`osfmk/mach/shared_region.h`).
pub const VM_PROT_COW: i32 = 0x08;
pub const VM_PROT_ZF: i32 = 0x10;
pub const VM_PROT_SLIDE: i32 = 0x20;
pub const VM_PROT_NOAUTH: i32 = 0x40;
pub const VM_PROT_TRANSLATED_ALLOW_EXECUTE: i32 = 0x80;
pub const VM_PROT_TPRO: i32 = 0x0200;
pub const VM_PROT_SFM_EXTENSIONS_MASK: i32 =
    VM_PROT_COW | VM_PROT_ZF | VM_PROT_SLIDE | VM_PROT_NOAUTH | VM_PROT_TRANSLATED_ALLOW_EXECUTE | VM_PROT_TPRO;

/// `dyld4` `mapSplitCacheSystemWide` sentinel `sf_fd == -1` for the read-only `DynamicRegion` config page.
pub const SF_FD_DYNAMIC_CONFIG: i32 = -1;

/// 16-byte `dyld_cache_header.magic` identifiers on `x86_64` / `x86_64h` (`Haswell`).
pub const DYLD_CACHE_MAGIC_X86_64: &[u8; 16] = b"dyld_v1  x86_64\0";
pub const DYLD_CACHE_MAGIC_X86_64H: &[u8; 16] = b"dyld_v1  x86_64h";
/// Real macOS 15/26 `x86_64h` Haswell cache header magic (1 space + NUL terminator).
pub const DYLD_CACHE_MAGIC_X86_64H_NUL: &[u8; 16] = b"dyld_v1 x86_64h\0";

/// Minimum header size covering `magic[16]` through `uuid[16]` (`offset 80..96`) in `dyld_cache_header`.
pub const DYLD_CACHE_HEADER_MIN_SIZE: usize = 96;
pub const DYLD_CACHE_HEADER_MAPPING_OFFSET_POS: usize = 16;
pub const DYLD_CACHE_HEADER_MAPPING_COUNT_POS: usize = 20;
pub const DYLD_CACHE_HEADER_UUID_POS: usize = 80;

/// Slide Info v2 (`struct vm_shared_region_slide_info_entry_v2`, 40 bytes).
pub const SLIDE_INFO_VERSION_2: u32 = 2;
pub const SLIDE_INFO_V2_HEADER_SIZE: usize = 40;
pub const DYLD_CACHE_SLIDE_PAGE_ATTRS: u16 = 0xC000;
pub const DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA: u16 = 0x8000;
pub const DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE: u16 = 0x4000;
pub const DYLD_CACHE_SLIDE_PAGE_ATTR_END: u16 = 0x8000;
pub const DYLD_CACHE_SLIDE_PAGE_VALUE: u16 = 0x3FFF;
pub const DYLD_CACHE_SLIDE_PAGE_OFFSET_SHIFT: u32 = 2;

/// Slide Info v3 (`struct vm_shared_region_slide_info_entry_v3`, 24 bytes before `page_starts[]`).
pub const SLIDE_INFO_VERSION_3: u32 = 3;
pub const SLIDE_INFO_V3_HEADER_SIZE: usize = 24;
pub const DYLD_CACHE_SLIDE_V3_PAGE_ATTR_NO_REBASE: u16 = 0xFFFF;
pub const SLIDE_V3_DELTA_MASK: u64 = 0x3FF8_0000_0000_0000;
pub const SLIDE_V3_DELTA_SHIFT: u32 = 51;
pub const SLIDE_V3_BIND_BIT: u64 = 1u64 << 62;
pub const SLIDE_V3_AUTH_BIT: u64 = 1u64 << 63;
pub const SLIDE_V3_TOP8_MASK: u64 = 0x0007_F800_0000_0000;
pub const SLIDE_V3_BOT43_MASK: u64 = 0x0000_07FF_FFFF_FFFF;

/// Safety limits for `#536 shared_region_map_and_slide_2_np`.
pub const MAX_SHARED_REGION_FILES: u32 = 16;
pub const MAX_SHARED_REGION_MAPPINGS: u32 = 256;
pub const MAX_SLIDE_INFO_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_LEGACY_SLIDE_BYTES: usize = 65536;
pub const MAX_DYNAMIC_CONFIG_BYTES: usize = 256 * 1024;

//! Stage M61 (`v11.1.0`) — Apple `IODTNVRAM` (`IODeviceTree:/options`) & `RXNV` Binary Persistence
//! Constants (`xnu/iokit/Kernel/IONVRAM.cpp`, `xnu/iokit/IOKit/IOKitKeys.h`).

pub const RXNV_MAGIC: [u8; 4] = *b"RXNV";
pub const RXNV_VERSION: u32 = 1;
pub const RXNV_HEADER_SIZE: usize = 20;

/// Persistent cold-disk NVRAM slot on `VirtIO-Blk` (`disk2`, LBA `32704..32719` = `8 KiB`,
/// located in the unallocated gap after `disk2s1` `64..=32703` and before secondary GPT `32735..=32767`).
pub const RXNV_DISK_LBA: u64 = 32_704;
pub const RXNV_DISK_SECTORS: usize = 16;
pub const RXNV_DISK_BYTES: usize = RXNV_DISK_SECTORS * 512;

pub const RXNV_TYPE_DATA: u8 = 0;
pub const RXNV_TYPE_STRING: u8 = 1;
pub const RXNV_TYPE_BOOL: u8 = 2;
pub const RXNV_TYPE_NUM64: u8 = 3;

/// Apple Common NVRAM GUID (`gAppleNVRAMGuid`, `7C436110-AB2A-4BBB-A880-FE41995C9F82`).
/// Variables under this GUID are stored and serialized unprefixed in `IODeviceTree:/options`.
pub const APPLE_NVRAM_COMMON_GUID: &str = "7C436110-AB2A-4BBB-A880-FE41995C9F82";
pub const APPLE_NVRAM_SYSTEM_GUID: &str = "40A0DDD2-77F8-4392-B4A3-1E7304206516";
pub const EFI_GLOBAL_VARIABLE_GUID: &str = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C";

/// Special `IODTNVRAM::setProperties` control keys (`xnu/iokit/IOKit/IOKitKeys.h`).
pub const IONVRAM_DELETE_PROPERTY_KEY: &str = "IONVRAM-DELETE-PROPERTY";
pub const IONVRAM_DELETEWRET_PROPERTY_KEY: &str = "IONVRAM-DELETEWRET-PROPERTY";
pub const IONVRAM_SYNCNOW_PROPERTY_KEY: &str = "IONVRAM-SYNCNOW-PROPERTY";
pub const IONVRAM_FORCESYNCNOW_PROPERTY_KEY: &str = "IONVRAM-FORCESYNCNOW-PROPERTY";

/// Kernel-only variable prefix (`xnu/iokit/Kernel/IONVRAM.cpp`: `"krn."` rejects user writes/deletes).
pub const NVRAM_KERNEL_ONLY_PREFIX: &str = "krn.";

pub const NVRAM_MAX_VARIABLES: usize = 128;
pub const NVRAM_MAX_KEY_LEN: usize = 255;
pub const NVRAM_MAX_VALUE_LEN: usize = 2048;
/// XNU `BOOT_LINE_LENGTH` (`1024` including NUL terminator => max `1023` payload bytes).
pub const NVRAM_BOOT_ARGS_MAX_LEN: usize = 1023;

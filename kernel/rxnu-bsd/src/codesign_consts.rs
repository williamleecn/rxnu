#![forbid(unsafe_code)]

//! Apple Darwin 25 Mach-O `LC_CODE_SIGNATURE` (`0x1D`), `codesign_allocate`, & `#169/#170 csops` ABI Constants
//! (`Stage M40` — `v7.0.0` GA, `Stage M46` — `v8.1.0` & `Phase LXII` — `M306` `v61.0.0` GA).
//! Reference: `xnu/osfmk/kern/cs_blobs.h`, `xnu/bsd/sys/codesign.h`, & `Security/.../codesign_alloc.cpp`.

pub const LC_CODE_SIGNATURE: u32 = 0x0000_001D;

// Mach-O Fat & CPU type constants (`<mach/machine.h>`, `<mach-o/fat.h>`)
pub const FAT_MAGIC_BE: u32 = 0xCAFE_BABE;
pub const CPU_TYPE_I386: u32 = 0x0000_0007;
pub const CPU_TYPE_X86_64_CS: u32 = 0x0100_0007;
pub const CPU_TYPE_ARM64_CS: u32 = 0x0100_000C;
pub const CPU_SUBTYPE_X86_64_ALL: u32 = 3;
pub const CPU_SUBTYPE_X86_64_H: u32 = 8;
pub const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
pub const CPU_SUBTYPE_ARM64E: u32 = 2;
pub const CODESIGN_ALLOC_SUPERBLOB_ALIGN: usize = 16;
pub const CODESIGN_ALLOC_LINKEDIT_VM_ALIGN: u64 = 0x4000;
pub const CODESIGN_ALLOC_FAT_SLICE_ALIGN_POW2: u32 = 14; // 16 KiB (`1 << 14`)

// Big-endian SuperBlob & Blob magic numbers (`xnu/osfmk/kern/cs_blobs.h`)
pub const CSMAGIC_REQUIREMENT: u32 = 0xFADE_0C00;
pub const CSMAGIC_REQUIREMENTS: u32 = 0xFADE_0C01;
pub const CSMAGIC_CODEDIRECTORY: u32 = 0xFADE_0C02;
pub const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xFADE_0CC0;
pub const CSMAGIC_DETACHED_SIGNATURE: u32 = 0xFADE_0CC1;
pub const CSMAGIC_BLOBWRAPPER: u32 = 0xFADE_0B01;
pub const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xFADE_7171;
pub const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xFADE_7172;

// `CS_SuperBlob` slot types
pub const CSSLOT_CODEDIRECTORY: u32 = 0;
pub const CSSLOT_INFOSLOT: u32 = 1;
pub const CSSLOT_REQUIREMENTS: u32 = 2;
pub const CSSLOT_RESOURCEDIR: u32 = 3;
pub const CSSLOT_APPLICATION: u32 = 4;
pub const CSSLOT_ENTITLEMENTS: u32 = 5;
pub const CSSLOT_DER_ENTITLEMENTS: u32 = 7;
pub const CSSLOT_ALTERNATE_CODEDIRECTORIES: u32 = 0x1000;
pub const CSSLOT_SIGNATURESLOT: u32 = 0x10000;

// Hash types in `CS_CodeDirectory.hashType`
pub const CS_HASHTYPE_SHA1: u8 = 1;
pub const CS_HASHTYPE_SHA256: u8 = 2;
pub const CS_HASHTYPE_SHA256_TRUNCATED: u8 = 3;
pub const CS_HASHTYPE_SHA384: u8 = 4;

pub const CS_CDHASH_LEN: usize = 20;
pub const CS_SHA256_DIGEST_LEN: usize = 32;

// `csops` (`#169`) / `csops_audittoken` (`#170`) operations (`xnu/bsd/sys/codesign.h`)
pub const CS_OPS_STATUS: u32 = 0;
pub const CS_OPS_MARKINVALID: u32 = 1;
pub const CS_OPS_MARKHARD: u32 = 2;
pub const CS_OPS_MARKKILL: u32 = 3;
pub const CS_OPS_CDHASH: u32 = 5;
pub const CS_OPS_PIDOFFSET: u32 = 6;
pub const CS_OPS_ENTITLEMENTS_BLOB: u32 = 7;
pub const CS_OPS_MARKRESTRICT: u32 = 8;
pub const CS_OPS_SET_STATUS: u32 = 9;
pub const CS_OPS_BLOB: u32 = 10;
pub const CS_OPS_IDENTITY: u32 = 11;
pub const CS_OPS_CLEARINSTALLER: u32 = 12;
pub const CS_OPS_CLEARPLATFORM: u32 = 13;
pub const CS_OPS_TEAMID: u32 = 14;
pub const CS_OPS_CLEAR_LV: u32 = 15;
pub const CS_OPS_DER_ENTITLEMENTS_BLOB: u32 = 16;
pub const CS_OPS_VALIDATION_CATEGORY: u32 = 17;
pub const CS_OPS_CDHASH_WITH_INFO: u32 = 18;

pub const CS_MAX_TEAMID_LEN: usize = 64;

// `csops` status flags (`xnu/osfmk/kern/cs_blobs.h` — Darwin 25 / `xnu-12377.121.6`)
pub const CS_VALID: u32 = 0x0000_0001;
pub const CS_ADHOC: u32 = 0x0000_0002;
pub const CS_GET_TASK_ALLOW: u32 = 0x0000_0004;
pub const CS_INSTALLER: u32 = 0x0000_0008;
pub const CS_FORCED_LV: u32 = 0x0000_0010;
pub const CS_INVALID_ALLOWED: u32 = 0x0000_0020;
pub const CS_HARD: u32 = 0x0000_0100;
pub const CS_KILL: u32 = 0x0000_0200;
pub const CS_CHECK_EXPIRATION: u32 = 0x0000_0400;
pub const CS_RESTRICT: u32 = 0x0000_0800;
pub const CS_ENFORCEMENT: u32 = 0x0000_1000;
pub const CS_REQUIRE_LV: u32 = 0x0000_2000;
pub const CS_ENTITLEMENTS_VALIDATED: u32 = 0x0000_4000;
pub const CS_NVRAM_UNRESTRICTED: u32 = 0x0000_8000;
pub const CS_RUNTIME: u32 = 0x0001_0000;
pub const CS_LINKER_SIGNED: u32 = 0x0002_0000;
pub const CS_ALLOWED_MACHO: u32 = CS_ADHOC
    | CS_HARD
    | CS_KILL
    | CS_CHECK_EXPIRATION
    | CS_RESTRICT
    | CS_ENFORCEMENT
    | CS_REQUIRE_LV
    | CS_RUNTIME
    | CS_LINKER_SIGNED;
pub const CS_EXEC_SET_HARD: u32 = 0x0010_0000;
pub const CS_EXEC_SET_KILL: u32 = 0x0020_0000;
pub const CS_EXEC_SET_ENFORCEMENT: u32 = 0x0040_0000;
pub const CS_EXEC_INHERIT_SIP: u32 = 0x0080_0000;
pub const CS_KILLED: u32 = 0x0100_0000;
pub const CS_NO_UNTRUSTED_HELPERS: u32 = 0x0200_0000;
pub const CS_DYLD_PLATFORM: u32 = CS_NO_UNTRUSTED_HELPERS;
pub const CS_PLATFORM_BINARY: u32 = 0x0400_0000;
pub const CS_PLATFORM_PATH: u32 = 0x0800_0000;
pub const CS_DEBUGGED: u32 = 0x1000_0000;
pub const CS_SIGNED: u32 = 0x2000_0000;
pub const CS_DEV_CODE: u32 = 0x4000_0000;
pub const CS_DATAVAULT_CONTROLLER: u32 = 0x8000_0000;
pub const CS_ENTITLEMENT_FLAGS: u32 =
    CS_GET_TASK_ALLOW | CS_INSTALLER | CS_DATAVAULT_CONTROLLER | CS_NVRAM_UNRESTRICTED;

// Executable segment flags (`xnu/osfmk/kern/cs_blobs.h`)
pub const CS_EXECSEG_MAIN_BINARY: u64 = 0x1;
pub const CS_EXECSEG_ALLOW_UNSIGNED: u64 = 0x10;
pub const CS_EXECSEG_DEBUGGER: u64 = 0x20;
pub const CS_EXECSEG_JIT: u64 = 0x40;
pub const CS_EXECSEG_SKIP_LV: u64 = 0x80;
pub const CS_EXECSEG_CAN_LOAD_CDHASH: u64 = 0x100;
pub const CS_EXECSEG_CAN_EXEC_CDHASH: u64 = 0x200;

// Signer type constants (`xnu/osfmk/kern/cs_blobs.h`)
pub const CS_SIGNER_TYPE_UNKNOWN: u32 = 0;
pub const CS_SIGNER_TYPE_LEGACYVPN: u32 = 5;
pub const CS_SIGNER_TYPE_MAC_APP_STORE: u32 = 6;
pub const CS_SUPPL_SIGNER_TYPE_UNKNOWN: u32 = 0;
pub const CS_SUPPL_SIGNER_TYPE_TRUSTCACHE: u32 = 7;
pub const CS_SUPPL_SIGNER_TYPE_LOCAL: u32 = 8;
pub const CS_SIGNER_TYPE_OOPJIT: u32 = 9;

// Darwin 25 `CS_OPS_VALIDATION_CATEGORY` (`17`) values (`xnu/bsd/sys/codesign.h`)
pub const CS_VALIDATION_CATEGORY_INVALID: u32 = 0;
pub const CS_VALIDATION_CATEGORY_PLATFORM: u32 = 1;
pub const CS_VALIDATION_CATEGORY_TESTFLIGHT: u32 = 2;
pub const CS_VALIDATION_CATEGORY_DEVELOPMENT: u32 = 3;
pub const CS_VALIDATION_CATEGORY_APP_STORE: u32 = 4;
pub const CS_VALIDATION_CATEGORY_ENTERPRISE: u32 = 5;
pub const CS_VALIDATION_CATEGORY_DEVELOPER_ID: u32 = 6;
pub const CS_VALIDATION_CATEGORY_LOCAL_SIGNING: u32 = 7;
pub const CS_VALIDATION_CATEGORY_ROSETTA: u32 = 8;
pub const CS_VALIDATION_CATEGORY_OOPJIT: u32 = 9;
pub const CS_VALIDATION_CATEGORY_NONE: u32 = 10;

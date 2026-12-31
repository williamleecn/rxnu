//! Stage M51 (`v9.1.0`), Wave 13 (`M244`) & Wave 14 (`M249`) — System-Wide Pre-Warmed Shared Dylib,
//! Cryptex/Application Source, `VfsStatInfo`, & Negative `ENOENT` Accelerator Constants.

/// Page size (`4 KiB`) used by `GLOBAL_DYLIB_PREAD_CACHE`.
pub const DYLIB_CACHE_PAGE_BYTES: usize = 4096;

/// Maximum 4 KiB slices retained in `GLOBAL_DYLIB_PREAD_CACHE` (`16,384` pages = `64 MiB` of Mach-O
/// headers & `__LINKEDIT`), rebalanced in Wave 14 (`M249`) from `65,536` (`256 MiB`) to free `192 MiB`
/// of guest RAM for `IMMUTABLE_RO_HW_POOL`'s `384 MiB` (`98,304` zero-copy physical frames).
pub const MAX_CACHED_DYLIB_PREAD_PAGES: usize = 16_384;

/// Maximum single `pread`/`read` request size served through `GLOBAL_DYLIB_PREAD_CACHE` (`64 KiB`).
pub const MAX_DYLIB_PREAD_CACHE_REQ_BYTES: usize = 64 * 1024;

/// Maximum canonical HFS+/APFS `VfsEntry` file-source descriptors retained in `GLOBAL_HFS_SOURCE_CACHE`.
pub const MAX_CACHED_HFS_SOURCES: usize = 32_768;

/// Maximum immutable HFS+/APFS `VfsStatInfo` records retained in `GLOBAL_HFS_STAT_CACHE`.
pub const MAX_CACHED_HFS_STATS: usize = 65_536;

/// Maximum immutable HFS+/APFS negative (`ENOENT`) canonical paths retained in `GLOBAL_HFS_NEGATIVE_CACHE`.
pub const MAX_CACHED_HFS_NEGATIVE_PATHS: usize = 65_536;

/// Maximum immutable HFS+/APFS `(follow_leaf, raw_path) -> resolved_norm_path` miss entries retained in `GLOBAL_HFS_RESOLVE_MISS_CACHE`.
pub const MAX_CACHED_HFS_RESOLVE_MISSES: usize = 32_768;

/// Number of initial 4 KiB pages pre-warmed into `GLOBAL_FILE_PAGE_CACHE` per core system dylib (`32` pages = `128 KiB`).
pub const PREWARM_PAGES_PER_CORE_DYLIB: usize = 32;

/// Canonical immutable HFS+ / BaseSystem / RecoveryOS path prefixes eligible for zero-copy
/// `GLOBAL_HFS_SOURCE_CACHE`, `GLOBAL_HFS_STAT_CACHE`, negative `ENOENT` short-circuiting,
/// and `GLOBAL_DYLIB_PREAD_CACHE` / `IMMUTABLE_RO_HW_POOL` page sharing (including
/// `/Install macOS Sequoia.app/` for `InstallAssistant`, `IA.bundle`, and `OSInstallerSetup.framework`).
pub const IMMUTABLE_DYLIB_PREFIXES: &[&str] = &[
    "/System/",
    "/usr/lib/",
    "/Applications/",
    "/Library/Apple/",
    "/Install macOS Sequoia.app/",
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/libexec/",
    "/usr/local/",
];

/// Canonical Darwin 24 / macOS 15.2 `BaseSystem` core dylibs & linkers pre-warmed at boot.
pub const CORE_PREWARM_DYLIB_PATHS: &[&str] = &[
    "/usr/lib/dyld",
    "/usr/lib/libSystem.B.dylib",
    "/usr/lib/libobjc.A.dylib",
    "/usr/lib/system/libcache.dylib",
    "/usr/lib/system/libcommonCrypto.dylib",
    "/usr/lib/system/libcompiler_rt.dylib",
    "/usr/lib/system/libcopyfile.dylib",
    "/usr/lib/system/libcorecrypto.dylib",
    "/usr/lib/system/libdispatch.dylib",
    "/usr/lib/system/libdyld.dylib",
    "/usr/lib/system/liblaunch.dylib",
    "/usr/lib/system/libmacho.dylib",
    "/usr/lib/system/libquarantine.dylib",
    "/usr/lib/system/libremovefile.dylib",
    "/usr/lib/system/libsystem_asl.dylib",
    "/usr/lib/system/libsystem_blocks.dylib",
    "/usr/lib/system/libsystem_c.dylib",
    "/usr/lib/system/libsystem_collections.dylib",
    "/usr/lib/system/libsystem_configuration.dylib",
    "/usr/lib/system/libsystem_containermanager.dylib",
    "/usr/lib/system/libsystem_coreservices.dylib",
    "/usr/lib/system/libsystem_darwin.dylib",
    "/usr/lib/system/libsystem_dnssd.dylib",
    "/usr/lib/system/libsystem_featureflags.dylib",
    "/usr/lib/system/libsystem_info.dylib",
    "/usr/lib/system/libsystem_kernel.dylib",
    "/usr/lib/system/libsystem_m.dylib",
    "/usr/lib/system/libsystem_malloc.dylib",
    "/usr/lib/system/libsystem_networkextension.dylib",
    "/usr/lib/system/libsystem_notify.dylib",
    "/usr/lib/system/libsystem_platform.dylib",
    "/usr/lib/system/libsystem_pthread.dylib",
    "/usr/lib/system/libsystem_sandbox.dylib",
    "/usr/lib/system/libsystem_secinit.dylib",
    "/usr/lib/system/libsystem_symptoms.dylib",
    "/usr/lib/system/libsystem_trace.dylib",
    "/usr/lib/system/libunwind.dylib",
    "/usr/lib/system/libxpc.dylib",
    "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
    "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit",
    "/System/Library/Frameworks/Security.framework/Versions/A/Security",
];

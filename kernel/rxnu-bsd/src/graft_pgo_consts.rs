#![forbid(unsafe_code)]

//! Stage M95 (`v18.0.0` GA) — macOS 15 Sequoia `#549 graftdmg` / `#555 ungraftdmg` Cryptex/Image
//! Overlay Graft Mounts (`RamFs`-native, zero APFS coupling), `#553 mkfifoat` / `#554 mknodat`
//! Relative Special-Node Creation, `#493 grab_pgo_data` Binary LLVM Raw PGO Profile Exporter, &
//! `sysctl kern.graft_pgo_summary` (`[1, 176]`) Protocol/ABI Constants & Wire Codecs.

/// Darwin BSD syscall `#493 grab_pgo_data(uuid_t *uuid, int flags, unsigned char *buffer, ssize_t size)`.
pub const SYS_GRAB_PGO_DATA_NUM: u32 = 493;

/// Darwin BSD syscall `#549 graftdmg(int dmg_fd, const char *mountdir, uint32_t graft_type, const void *gda)`.
pub const SYS_GRAFTDMG_NUM: u32 = 549;

/// Darwin BSD syscall `#553 mkfifoat(int dirfd, const char *path, mode_t mode)`.
pub const SYS_MKFIFOAT_NUM: u32 = 553;

/// Darwin BSD syscall `#554 mknodat(int dirfd, const char *path, mode_t mode, dev_t dev)`.
pub const SYS_MKNODAT_NUM: u32 = 554;

/// Darwin BSD syscall `#555 ungraftdmg(const char *mountdir, uint64_t flags)`.
pub const SYS_UNGRAFTDMG_NUM: u32 = 555;

/// `CTL_KERN` leaf OID for `sysctl kern.graft_pgo_summary` (`[1, 176]`).
pub const KERN_GRAFT_PGO_SUMMARY_OID: i32 = 176;
pub const CTL_KERN_GRAFT_PGO_SUMMARY: i32 = KERN_GRAFT_PGO_SUMMARY_OID;

/// Darwin `AT_FDCWD` sentinel (`xnu/bsd/sys/fcntl.h`: `#define AT_FDCWD -2`).
pub const AT_FDCWD_DARWIN: i32 = -2;

/// `#549 graftdmg` graft type: signed Cryptex payload overlay (`1`).
pub const GRAFTDMG_TYPE_CRYPTEX_PAYLOAD: u32 = 1;

/// `#549 graftdmg` graft type: system content / asset catalog overlay (`2`).
pub const GRAFTDMG_TYPE_SYSTEM_CONTENT: u32 = 2;

/// Maximum concurrent active `RamFs` graft mounts tracked by `GraftPgoSubsystem` (`32`).
pub const GRAFTDMG_MAX_MOUNTS: usize = 32;

/// `#555 ungraftdmg` flag: force detach of an active graft overlay (`0x1`).
pub const UNGRAFTDMG_FLAG_FORCE: u64 = 0x1;

/// Synthetic `RamFs` marker filename staged inside an active `graftdmg` directory.
pub const GRAFT_MANIFEST_FILENAME: &str = ".graft_manifest";

/// Maximum user C-string pathname length accepted by `graftdmg`, `ungraftdmg`, `mkfifoat`, and `mknodat`.
pub const GRAFT_PATH_MAX_LEN: usize = 1024;

/// Default `RamFs` file mode (`0o100644`) applied to staged `.graft_manifest` marker files.
pub const GRAFT_MANIFEST_FILE_MODE: u16 = 0o100644;

/// POSIX `st_mode` file-type bitmask (`S_IFMT = 0o170000`).
pub const S_IFMT_MASK: u32 = 0o170000;

/// POSIX named pipe / FIFO file-type bits (`S_IFIFO = 0o010000`).
pub const S_IFIFO_MODE: u32 = 0o010000;

/// POSIX character special device file-type bits (`S_IFCHR = 0o020000`).
pub const S_IFCHR_MODE: u32 = 0o020000;

/// POSIX block special device file-type bits (`S_IFBLK = 0o060000`).
pub const S_IFBLK_MODE: u32 = 0o060000;

/// POSIX permission & special mode bits mask (`0o7777`).
pub const S_PERMS_MASK: u32 = 0o7777;

/// 64-bit LLVM raw instrumentation profile magic (`\xfflprofr\x81` -> `0xFF6C_7072_6F66_7281`).
pub const LLVM_INSTR_PROF_RAW_MAGIC_64: u64 = 0xFF6C_7072_6F66_7281;

/// LLVM raw instrumentation profile format version (`8`).
pub const LLVM_INSTR_PROF_RAW_VERSION: u64 = 8;

/// Embedded Mach-O `LC_UUID` binary ID payload byte length (`16`).
pub const LLVM_INSTR_PROF_BINARY_IDS_SIZE: u64 = 16;

/// Number of 64-bit execution counters exported in each 64-byte `PgoSampleWire` (`2`).
pub const LLVM_INSTR_PROF_NUM_COUNTERS: u64 = 2;

/// Canonical wire length in bytes of a 16-byte Darwin `uuid_t`.
pub const PGO_UUID_WIRE_LEN: usize = 16;

/// Canonical wire length in bytes exported by `#493 grab_pgo_data` (`64` bytes).
pub const PGO_EXPORT_WIRE_LEN: usize = 64;

/// Default 16-byte RXNU kernel Mach-O UUID (`"RXNU..."`) used when `#493 grab_pgo_data` `uuid_va == 0`.
pub const DEFAULT_KERNEL_PGO_UUID: [u8; PGO_UUID_WIRE_LEN] = [
    0x52, 0x58, 0x4E, 0x55, 0x00, 0x18, 0x00, 0x00, 0x4D, 0x39, 0x35, 0x50, 0x47, 0x4F, 0x36, 0x34,
];

/// Returns `true` when `graft_type` is a supported Darwin `#549 graftdmg` payload type (`1..=2`).
#[inline]
pub const fn is_valid_graftdmg_type(graft_type: u32) -> bool {
    matches!(
        graft_type,
        GRAFTDMG_TYPE_CRYPTEX_PAYLOAD | GRAFTDMG_TYPE_SYSTEM_CONTENT
    )
}

/// Returns `true` when `mode & S_IFMT_MASK` is a supported `#554 mknodat` special file type.
#[inline]
pub const fn is_valid_mknod_type(mode: u32) -> bool {
    matches!(
        mode & S_IFMT_MASK,
        S_IFIFO_MODE | S_IFCHR_MODE | S_IFBLK_MODE
    )
}

// ---------------------------------------------------------------------------
// Wave 17 Track 2: Darwin 25 `xnu-12377.121.6/bsd/sys/fsctl.h` parity
// ---------------------------------------------------------------------------

/// `FSCTL_SYNC_FULLSYNC` (`1 << 0`): Flush data fully to disk if supported by filesystem.
pub const FSCTL_SYNC_FULLSYNC: u32 = 1 << 0;
/// `FSCTL_SYNC_WAIT` (`1 << 1`): Wait for volume sync to complete.
pub const FSCTL_SYNC_WAIT: u32 = 1 << 1;
/// Mask of all defined `FSIOC_SYNC_VOLUME` flags (`FSCTL_SYNC_FULLSYNC | FSCTL_SYNC_WAIT`).
pub const FSCTL_SYNC_VALID_FLAGS: u32 = FSCTL_SYNC_FULLSYNC | FSCTL_SYNC_WAIT;

/// `_IOW('A', 1, uint32_t)` — Sync volume command with parameter size.
pub const FSIOC_SYNC_VOLUME: u64 = 0x8004_4101;
/// `IOCBASECMD(FSIOC_SYNC_VOLUME)`.
pub const FSCTL_SYNC_VOLUME: u64 = 0x8000_4101;

/// `_IOW('A', 2, struct package_ext_info)` (16 bytes on 64-bit).
pub const FSIOC_SET_PACKAGE_EXTS: u64 = 0x8010_4102;
/// `IOCBASECMD(FSIOC_SET_PACKAGE_EXTS)`.
pub const FSCTL_SET_PACKAGE_EXTS: u64 = 0x8000_4102;

/// `_IOW('A', 10, fstypename_t)` (`MFSTYPENAMELEN = 16` bytes).
pub const FSIOC_SET_FSTYPENAME_OVERRIDE: u64 = 0x8010_410A;
/// `IOCBASECMD(FSIOC_SET_FSTYPENAME_OVERRIDE)`.
pub const FSCTL_SET_FSTYPENAME_OVERRIDE: u64 = 0x8000_410A;

/// `_IO('A', 15)`.
pub const FSIOC_ROUTEFS_SETROUTEID: u64 = 0x2000_410F;
/// `IOCBASECMD(FSIOC_ROUTEFS_SETROUTEID)`.
pub const FSCTL_ROUTEFS_SETROUTEID: u64 = 0x2000_410F;

/// `_IOWR('A', 16, off_t)` (8 bytes) — `SEEK_HOLE` via `fsctl`/`ffsctl`.
pub const FSIOC_FIOSEEKHOLE: u64 = 0xC008_4110;
/// `IOCBASECMD(FSIOC_FIOSEEKHOLE)`.
pub const FSCTL_FIOSEEKHOLE: u64 = 0xC000_4110;

/// `_IOWR('A', 17, off_t)` (8 bytes) — `SEEK_DATA` via `fsctl`/`ffsctl`.
pub const FSIOC_FIOSEEKDATA: u64 = 0xC008_4111;
/// `IOCBASECMD(FSIOC_FIOSEEKDATA)`.
pub const FSCTL_FIOSEEKDATA: u64 = 0xC000_4111;

/// `_IO('h', 20)` — Mark file's extents as frozen.
pub const FSIOC_FREEZE_EXTENTS: u64 = 0x2000_6814;
/// `IOCBASECMD(FSIOC_FREEZE_EXTENTS)`.
pub const FSCTL_FREEZE_EXTENTS: u64 = 0x2000_6814;

/// `_IO('h', 21)` — Clear frozen status of file's extents.
pub const FSIOC_THAW_EXTENTS: u64 = 0x2000_6815;
/// `IOCBASECMD(FSIOC_THAW_EXTENTS)`.
pub const FSCTL_THAW_EXTENTS: u64 = 0x2000_6815;

/// `FSIOC_GRAFT_VERSION` (`2`).
pub const FSIOC_GRAFT_VERSION: u32 = 2;

/// Preserve underlying mount until shutdown (`0x01`).
pub const FSCTL_GRAFT_PRESERVE_MOUNT: u64 = 0x0000_0000_0000_0001;
/// Binaries within should use alternate shared region (`0x02`).
pub const FSCTL_GRAFT_ALTERNATE_SHARED_REGION: u64 = 0x0000_0000_0000_0002;
/// Cryptex contains system content (`0x04`).
pub const FSCTL_GRAFT_SYSTEM_CONTENT: u64 = 0x0000_0000_0000_0004;
/// On failure to authenticate, panic (`0x08`).
pub const FSCTL_GRAFT_PANIC_ON_AUTHFAIL: u64 = 0x0000_0000_0000_0008;
/// Strict authentication mode (`0x10`).
pub const FSCTL_GRAFT_STRICT_AUTH: u64 = 0x0000_0000_0000_0010;
/// Preserve graft itself until unmount (`0x20`).
pub const FSCTL_GRAFT_PRESERVE_GRAFT: u64 = 0x0000_0000_0000_0020;
/// Mask of all valid `FSCTL_GRAFT_*` flags (`0x3F`).
pub const FSCTL_GRAFT_VALID_FLAGS: u64 = FSCTL_GRAFT_PRESERVE_MOUNT
    | FSCTL_GRAFT_ALTERNATE_SHARED_REGION
    | FSCTL_GRAFT_SYSTEM_CONTENT
    | FSCTL_GRAFT_PANIC_ON_AUTHFAIL
    | FSCTL_GRAFT_STRICT_AUTH
    | FSCTL_GRAFT_PRESERVE_GRAFT;

/// Ungraft all currently grafted filesystems (`0x01`).
pub const FSCTL_UNGRAFT_UNGRAFTALL: u64 = 0x0000_0000_0000_0001;
/// Disallow ungraft if a non-dir vnode inside the graft is in use (`0x02`).
pub const FSCTL_UNGRAFT_NOFORCE: u64 = 0x0000_0000_0000_0002;
/// Mask of all valid `FSCTL_UNGRAFT_*` flags (`0x03`).
pub const FSCTL_UNGRAFT_VALID_FLAGS: u64 = FSCTL_UNGRAFT_UNGRAFTALL | FSCTL_UNGRAFT_NOFORCE;

/// Returns `true` when `flags` contains only valid `FSCTL_SYNC_*` bits.
#[inline]
pub const fn is_valid_fsctl_sync_flags(flags: u32) -> bool {
    (flags & !FSCTL_SYNC_VALID_FLAGS) == 0
}

/// Returns `true` when `flags` contains only valid `FSCTL_GRAFT_*` bits.
#[inline]
pub const fn is_valid_fsctl_graft_flags(flags: u64) -> bool {
    (flags & !FSCTL_GRAFT_VALID_FLAGS) == 0
}

/// Returns `true` when `flags` contains only valid `FSCTL_UNGRAFT_*` bits.
#[inline]
pub const fn is_valid_fsctl_ungraft_flags(flags: u64) -> bool {
    (flags & !FSCTL_UNGRAFT_VALID_FLAGS) == 0
}

/// 64-byte binary LLVM raw PGO profile snapshot exported by `#493 grab_pgo_data`:
/// - `[0..8]`   `magic`: `LLVM_INSTR_PROF_RAW_MAGIC_64` (`0xFF6C_7072_6F66_7281`)
/// - `[8..16]`  `version`: `8`
/// - `[16..24]` `binary_ids_size`: `16`
/// - `[24..32]` `num_counters`: `2`
/// - `[32..48]` `uuid`: 16-byte target Mach-O `uuid_t`
/// - `[48..56]` `counter0`: 64-bit kernel VFS/graft instrumentation counter
/// - `[56..64]` `counter1`: 64-bit PGO export generation counter
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PgoSampleWire {
    pub magic: u64,
    pub version: u64,
    pub binary_ids_size: u64,
    pub num_counters: u64,
    pub uuid: [u8; PGO_UUID_WIRE_LEN],
    pub counter0: u64,
    pub counter1: u64,
}

const _: () = assert!(core::mem::size_of::<PgoSampleWire>() == PGO_EXPORT_WIRE_LEN);

impl Default for PgoSampleWire {
    fn default() -> Self {
        Self::new(DEFAULT_KERNEL_PGO_UUID, 0, 0)
    }
}

impl PgoSampleWire {
    pub const SIZE: usize = PGO_EXPORT_WIRE_LEN;

    /// Constructs a canonical 64-byte `PgoSampleWire` with LLVM raw PGO v8 header fields.
    #[inline]
    pub const fn new(uuid: [u8; PGO_UUID_WIRE_LEN], counter0: u64, counter1: u64) -> Self {
        Self {
            magic: LLVM_INSTR_PROF_RAW_MAGIC_64,
            version: LLVM_INSTR_PROF_RAW_VERSION,
            binary_ids_size: LLVM_INSTR_PROF_BINARY_IDS_SIZE,
            num_counters: LLVM_INSTR_PROF_NUM_COUNTERS,
            uuid,
            counter0,
            counter1,
        }
    }

    /// Returns `true` when the LLVM raw PGO header magic, version, binary ID size, and counter count match.
    #[inline]
    pub const fn has_valid_header(&self) -> bool {
        self.magic == LLVM_INSTR_PROF_RAW_MAGIC_64
            && self.version == LLVM_INSTR_PROF_RAW_VERSION
            && self.binary_ids_size == LLVM_INSTR_PROF_BINARY_IDS_SIZE
            && self.num_counters == LLVM_INSTR_PROF_NUM_COUNTERS
    }

    /// Encodes `self` into a 64-byte little-endian LLVM raw PGO wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; PGO_EXPORT_WIRE_LEN] {
        let mut out = [0u8; PGO_EXPORT_WIRE_LEN];
        out[0..8].copy_from_slice(&self.magic.to_le_bytes());
        out[8..16].copy_from_slice(&self.version.to_le_bytes());
        out[16..24].copy_from_slice(&self.binary_ids_size.to_le_bytes());
        out[24..32].copy_from_slice(&self.num_counters.to_le_bytes());
        out[32..48].copy_from_slice(&self.uuid);
        out[48..56].copy_from_slice(&self.counter0.to_le_bytes());
        out[56..64].copy_from_slice(&self.counter1.to_le_bytes());
        out
    }

    /// Decodes a 64-byte little-endian `PgoSampleWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < PGO_EXPORT_WIRE_LEN {
            return None;
        }
        let mut uuid = [0u8; PGO_UUID_WIRE_LEN];
        uuid.copy_from_slice(&raw[32..48]);
        Some(Self {
            magic: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            version: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            binary_ids_size: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            num_counters: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            uuid,
            counter0: u64::from_le_bytes([
                raw[48], raw[49], raw[50], raw[51], raw[52], raw[53], raw[54], raw[55],
            ]),
            counter1: u64::from_le_bytes([
                raw[56], raw[57], raw[58], raw[59], raw[60], raw[61], raw[62], raw[63],
            ]),
        })
    }
}

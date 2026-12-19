#![forbid(unsafe_code)]

//! Stage M48 (`v8.3.0`), Phase LIII (`M261`), & Phase LXIV (`M316`, `v63.0.0` GA) —
//! Darwin 25 `fsctl` (`#242`) & `ffsctl` (`#245`) Command Constants for macOS 26.7.3 Tahoe
//! (`25G342` / Darwin `25.6.0`: `xnu/bsd/sys/fsctl.h`, `xnu/bsd/sys/mount.h`, `apfs/apfs_fsctl.h`).

/// `fsctl` option bit: do not follow leaf symbolic link (`xnu/bsd/sys/fsctl.h`).
pub const FSOPT_NOFOLLOW: u32 = 0x0000_0001;

/// `_IOW('A', 1, uint32_t)` — Flush volume data & metadata fully to physical storage.
pub const FSIOC_SYNC_VOLUME: u64 = 0x8004_4101;
/// `_IOWR('A', 16, off_t)` — `SEEK_HOLE` via `fsctl`.
pub const FSIOC_FIOSEEKHOLE: u64 = 0xC008_4110;
/// `_IOWR('A', 17, off_t)` — `SEEK_DATA` via `fsctl`.
pub const FSIOC_FIOSEEKDATA: u64 = 0xC008_4111;
/// `_IOWR('A', 20, struct fsioc_cas_bsdflags)` (12 bytes).
pub const FSIOC_CAS_BSDFLAGS: u64 = 0xC00C_4114;
/// `_IOWR('A', 21, uint32_t)` — Check if file descriptor is open only once.
pub const FSIOC_FD_ONLY_OPEN_ONCE: u64 = 0xC004_4115;

/// `_IOR('h', 18, uint32_t)` — Spotlight / `fseventsd` volume mount timestamp.
pub const SPOTLIGHT_IOC_GET_MOUNT_TIME: u64 = 0x4004_6812;
/// `_IOR('h', 19, uint32_t)` — Spotlight / `fseventsd` volume last mtime.
pub const SPOTLIGHT_IOC_GET_LAST_MTIME: u64 = 0x4004_6813;
/// `_IOR('h', 24, uint32_t)` (`4` bytes) — `HFSIOC_VOLUME_STATUS` (`VQ_LOWDISK` / `VQ_VERYLOWDISK`).
pub const HFSIOC_VOLUME_STATUS: u64 = 0x4004_6818;
/// `VQ_LOWDISK` (`xnu/bsd/sys/mount.h`) — free space below volume near-low-disk watermark.
pub const VQ_LOWDISK: u32 = 0x0002;
/// `VQ_VERYLOWDISK` (`xnu/bsd/sys/mount.h`) — free space critically low (`< watermark / 4`).
pub const VQ_VERYLOWDISK: u32 = 0x0200;

/// `_IOR('J', 18, uint64_t)` (`8` bytes) — `APFSIOC_GET_NEAR_LOW_DISK` watermark query.
pub const APFSIOC_GET_NEAR_LOW_DISK: u64 = 0x4008_4A12;
/// `_IOW('J', 19, uint64_t)` (`8` bytes) — `APFSIOC_SET_NEAR_LOW_DISK` per-mount watermark update.
pub const APFSIOC_SET_NEAR_LOW_DISK: u64 = 0x8008_4A13;
/// Default Darwin 25 APFS near-low-disk watermark (`512 MiB`).
pub const DEFAULT_APFS_NEAR_LOW_DISK_BYTES: u64 = 536_870_912;

/// `_IOR('J', 26, uint32_t)` (`4` bytes) — `APFSIOC_IS_SPARSE` (`1` if sparse/punched-hole extents, else `0`).
pub const APFSIOC_IS_SPARSE: u64 = 0x4004_4A1A;

/// `_IOWR('J', 55, apfs_dir_stats_t)` (`32` bytes) — `APFSIOC_GET_DIR_STATS_EXT` / `APFSIOC_MAINTAIN_DIR_STATS`.
pub const APFSIOC_GET_DIR_STATS_EXT: u64 = 0xC020_4A37;
/// Alias matching Apple `APFS.framework` `APFSIOC_MAINTAIN_DIR_STATS` (`_IOWR('J', 55, apfs_dir_stats_t)`).
pub const APFSIOC_MAINTAIN_DIR_STATS: u64 = APFSIOC_GET_DIR_STATS_EXT;

/// `_IOWR('J', 60, generic_firmlink_t)` (`1032` bytes) — `APFSIOC_FIRMLINK_CTL`.
pub const APFSIOC_FIRMLINK_CTL: u64 = 0xC408_4A3C;
/// `_IOR('J', 61, apfs_clone_info_t)` (`16` bytes: `[private_id: u64, clone_flags: u64]`).
pub const APFSIOC_GET_CLONE_INFO: u64 = 0x4010_4A3D;
/// `apfs_clone_info_t.clone_flags` bit `0` — file created via `clonefile` or shares CoW blocks.
pub const APFS_CLONE_INFO_FLAG_CLONED: u64 = 0x0000_0001;

/// `_IOWR('J', 69, apfs_dev_by_role_t)` (`68` / `72` bytes) — `APFSIOC_GET_DEV_BY_ROLE`.
pub const APFSIOC_GET_DEV_BY_ROLE: u64 = 0xC044_4A45;
pub const APFSIOC_GET_DEV_BY_ROLE_72: u64 = 0xC048_4A45;
/// Selector byte (`cmd & 0xFFFF`) for `'J'` (`0x4A`) + `69` (`0x45`) role-device lookup across SDK struct revisions.
pub const APFSIOC_GET_DEV_BY_ROLE_BASECMD: u64 = 0x4A45;

/// `_IOR('J', 70, [u64; 4])` (`32` bytes) — Live APFS CoW transaction & capacity query (`[xid, used_blocks, total_blocks, role]`).
pub const APFSIOC_GET_VOLUME_INFO: u64 = 0x4020_4A46;
/// `_IOR('J', 71, uint64_t)` — `APFSIOC_GET_PURGEABLE_FILE_FLAGS`.
pub const APFSIOC_GET_PURGEABLE_FILE_FLAGS: u64 = 0x4008_4A47;
/// `_IOWR('J', 102, fsioc_get_graft_info_t)` (`16` bytes) — `FSIOC_GET_GRAFT_INFO`.
pub const FSIOC_GET_GRAFT_INFO: u64 = 0xC010_4A66;

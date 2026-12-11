//! Stage M48 (`v8.3.0`) — Darwin `fsctl` (`#242`) & `ffsctl` (`#245`) Command Constants
//! (`xnu/bsd/sys/fsctl.h`, `apfs/apfs_fsctl.h`, `APFS.framework/Headers/APFSConstants.h`).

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

/// `_IOWR('J', 60, generic_firmlink_t)` (`1032` bytes) — `APFSIOC_FIRMLINK_CTL`.
pub const APFSIOC_FIRMLINK_CTL: u64 = 0xC408_4A3C;
/// `_IOWR('J', 69, apfs_dev_by_role_t)` (`68` / `72` bytes) — `APFSIOC_GET_DEV_BY_ROLE`
/// (`role: u16` at `+0`, `flags: u16` at `+2`, NUL-terminated `/dev/diskXsY` output buffer at `+4`).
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

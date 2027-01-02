//! POSIX / Darwin VFS Open Flags, Descriptor Flags, Guarded-FD Flags, Seek Modes & Symlink Limits.

pub const O_RDONLY: i32 = 0x0000;
pub const O_WRONLY: i32 = 0x0001;
pub const O_RDWR: i32 = 0x0002;
pub const O_NONBLOCK: i32 = 0x0004;
pub const O_APPEND: i32 = 0x0008;
pub const O_NOFOLLOW: i32 = 0x0100;
pub const O_CREAT: i32 = 0x0200;
pub const O_TRUNC: i32 = 0x0400;
pub const O_EXCL: i32 = 0x0800;
pub const O_EVTONLY: i32 = 0x0000_8000;
pub const O_DIRECTORY: i32 = 0x0010_0000;
pub const O_SYMLINK: i32 = 0x0020_0000;
pub const O_CLOEXEC: i32 = 0x0100_0000; // Darwin `sys/fcntl.h`: `#define O_CLOEXEC 0x01000000`
pub const O_CLOFORK: i32 = 0x0400_0000; // Darwin 25 / POSIX.1-2024 `O_CLOFORK`
pub const O_NOFOLLOW_ANY: i32 = 0x2000_0000; // Darwin `sys/fcntl.h`: `#define O_NOFOLLOW_ANY 0x20000000`

pub const FD_CLOEXEC: u32 = 0x0000_0001;
pub const FD_CLOFORK: u32 = 0x0000_0002;

// Darwin `bsd/sys/guarded.h` (`launchd` guarded descriptors):
pub const GUARD_CLOSE: u32 = 0x0000_0001;
pub const GUARD_DUP: u32 = 0x0000_0002;
pub const GUARD_SOCKET_IPC: u32 = 0x0000_0004;
pub const GUARD_FILEPORT: u32 = 0x0000_0008;
pub const GUARD_WRITE: u32 = 0x0000_0010;

pub const SEEK_SET: i32 = 0;
pub const SEEK_CUR: i32 = 1;
pub const SEEK_END: i32 = 2;
pub const SEEK_HOLE: i32 = 3;
pub const SEEK_DATA: i32 = 4;

pub const MAX_SYMLINK_HOPS: usize = 32;
pub const MAX_RAMFS_FILE_BYTES: usize = 1024 * 1024 * 1024;

// Darwin `sys/stdio.h` (`renameatx_np`) & `sys/stat.h` (`chflags`):
pub const RENAME_SECLUDE_DARWIN: u32 = 0x0000_0001;
pub const RENAME_SWAP_DARWIN: u32 = 0x0000_0002;
pub const RENAME_EXCL_DARWIN: u32 = 0x0000_0004;
pub const RENAME_RESERVED1_DARWIN: u32 = 0x0000_0008;
pub const RENAME_NOFOLLOW_ANY_DARWIN: u32 = 0x0000_0010;
pub const RENAME_RESOLVE_BENEATH_DARWIN: u32 = 0x0000_0020;

// Darwin 25 `bsd/sys/stat.h` user (`UF_*`) & superuser (`SF_*`) `chflags(2)` masks and flags:
pub const UF_SETTABLE_DARWIN: u32 = 0x0000_FFFF; // mask of owner-changeable flags
pub const UF_NODUMP_DARWIN: u32 = 0x0000_0001; // do not dump file
pub const UF_IMMUTABLE_DARWIN: u32 = 0x0000_0002; // file may not be changed
pub const UF_APPEND_DARWIN: u32 = 0x0000_0004; // writes to file may only append
pub const UF_OPAQUE_DARWIN: u32 = 0x0000_0008; // directory is opaque wrt. union
// Note: `UF_NOUNLINK` (`0x0000_0010`) is commented out in `xnu-12377.121.6/bsd/sys/stat.h:480`;
// RXNU preserves `UF_NOUNLINK_DARWIN = SF_NOUNLINK_DARWIN` (`0x0010_0000`) for existing callers.
pub const UF_COMPRESSED_DARWIN: u32 = 0x0000_0020; // file is compressed (some file-systems)
pub const UF_TRACKED_DARWIN: u32 = 0x0000_0040; // document ID tracking enabled
pub const UF_DATAVAULT_DARWIN: u32 = 0x0000_0080; // entitlement required for reading
pub const UF_HIDDEN_DARWIN: u32 = 0x0000_8000; // hint that this item should not be displayed
pub const UF_SF_PROTECTED_DARWIN: u32 = UF_COMPRESSED_DARWIN;

pub const SF_SUPPORTED_DARWIN: u32 = 0x009F_0000; // mask of superuser supported flags
pub const SF_SETTABLE_DARWIN: u32 = 0xFFFF_0000; // preserved RXNU mask covering all superuser flags
pub const SF_SETTABLE_XNU_DARWIN: u32 = 0x3FFF_0000; // exact `stat.h:497` `SF_SETTABLE` mask
pub const SF_SYNTHETIC_DARWIN: u32 = 0xC000_0000; // mask of system read-only synthetic flags
pub const SF_ARCHIVED_DARWIN: u32 = 0x0001_0000; // file is archived
pub const SF_IMMUTABLE_DARWIN: u32 = 0x0002_0000; // file may not be changed
pub const SF_APPEND_DARWIN: u32 = 0x0004_0000; // writes to file may only append
pub const SF_RESTRICTED_DARWIN: u32 = 0x0008_0000; // entitlement required for writing
pub const SF_NOUNLINK_DARWIN: u32 = 0x0010_0000; // item may not be removed, renamed or mounted on
pub const SF_FIRMLINK_DARWIN: u32 = 0x0080_0000; // file is a firmlink
pub const SF_DATALESS_DARWIN: u32 = 0x4000_0000; // file is dataless object
pub const UF_NOUNLINK_DARWIN: u32 = SF_NOUNLINK_DARWIN;

// Darwin 25 `bsd/sys/_types/_s_ifmt.h` & `bsd/sys/stat.h` file type and permission mode bits:
pub const S_IFMT_DARWIN: u16 = 0o170000;
pub const S_IFIFO_DARWIN: u16 = 0o010000;
pub const S_IFCHR_DARWIN: u16 = 0o020000;
pub const S_IFDIR_DARWIN: u16 = 0o040000;
pub const S_IFBLK_DARWIN: u16 = 0o060000;
pub const S_IFREG_DARWIN: u16 = 0o100000;
pub const S_IFLNK_DARWIN: u16 = 0o120000;
pub const S_IFSOCK_DARWIN: u16 = 0o140000;
pub const S_IFWHT_DARWIN: u16 = 0o160000;

pub const S_ISUID_DARWIN: u16 = 0o004000;
pub const S_ISGID_DARWIN: u16 = 0o002000;
pub const S_ISVTX_DARWIN: u16 = 0o001000;
pub const S_ISTXT_DARWIN: u16 = S_ISVTX_DARWIN;

pub const S_IRWXU_DARWIN: u16 = 0o000700;
pub const S_IRUSR_DARWIN: u16 = 0o000400;
pub const S_IWUSR_DARWIN: u16 = 0o000200;
pub const S_IXUSR_DARWIN: u16 = 0o000100;
pub const S_IRWXG_DARWIN: u16 = 0o000070;
pub const S_IRGRP_DARWIN: u16 = 0o000040;
pub const S_IWGRP_DARWIN: u16 = 0o000020;
pub const S_IXGRP_DARWIN: u16 = 0o000010;
pub const S_IRWXO_DARWIN: u16 = 0o000007;
pub const S_IROTH_DARWIN: u16 = 0o000004;
pub const S_IWOTH_DARWIN: u16 = 0o000002;
pub const S_IXOTH_DARWIN: u16 = 0o000001;

pub const S_IREAD_DARWIN: u16 = S_IRUSR_DARWIN;
pub const S_IWRITE_DARWIN: u16 = S_IWUSR_DARWIN;
pub const S_IEXEC_DARWIN: u16 = S_IXUSR_DARWIN;

pub const ACCESSPERMS_DARWIN: u16 = S_IRWXU_DARWIN | S_IRWXG_DARWIN | S_IRWXO_DARWIN;
pub const ALLPERMS_DARWIN: u16 =
    S_ISUID_DARWIN | S_ISGID_DARWIN | S_ISTXT_DARWIN | ACCESSPERMS_DARWIN;
pub const DEFFILEMODE_DARWIN: u16 = S_IRUSR_DARWIN
    | S_IWUSR_DARWIN
    | S_IRGRP_DARWIN
    | S_IWGRP_DARWIN
    | S_IROTH_DARWIN
    | S_IWOTH_DARWIN;
pub const S_BLKSIZE_DARWIN: u32 = 512;

// Darwin 25 `bsd/sys/fcntl.h` `*at()` descriptor & lookup flags:
pub const AT_FDCWD_DARWIN: i32 = -2;
pub const AT_EACCESS_DARWIN: i32 = 0x0010;
pub const AT_SYMLINK_NOFOLLOW_DARWIN: i32 = 0x0020;
pub const AT_SYMLINK_FOLLOW_DARWIN: i32 = 0x0040;
pub const AT_REMOVEDIR_DARWIN: i32 = 0x0080;
pub const AT_REALDEV_DARWIN: i32 = 0x0200;
pub const AT_FDONLY_DARWIN: i32 = 0x0400;
pub const AT_SYMLINK_NOFOLLOW_ANY_DARWIN: i32 = 0x0800;
pub const AT_RESOLVE_BENEATH_DARWIN: i32 = 0x2000;
pub const AT_NODELETEBUSY_DARWIN: i32 = 0x4000;
pub const AT_UNIQUE_DARWIN: i32 = 0x8000;

// Darwin 25 `bsd/sys/_types/_seek_set.h` `lseek(2)` whence aliases:
pub const SEEK_SET_DARWIN: i32 = SEEK_SET;
pub const SEEK_CUR_DARWIN: i32 = SEEK_CUR;
pub const SEEK_END_DARWIN: i32 = SEEK_END;
pub const SEEK_HOLE_DARWIN: i32 = SEEK_HOLE;
pub const SEEK_DATA_DARWIN: i32 = SEEK_DATA;

// Darwin 25 `bsd/sys/unistd.h` `access(2)` & extended `accessx_np(2)` permission bits:
pub const F_OK_DARWIN: i32 = 0;
pub const X_OK_DARWIN: i32 = 1 << 0;
pub const W_OK_DARWIN: i32 = 1 << 1;
pub const R_OK_DARWIN: i32 = 1 << 2;

pub const _READ_OK_DARWIN: i32 = 1 << 9;
pub const _WRITE_OK_DARWIN: i32 = 1 << 10;
pub const _EXECUTE_OK_DARWIN: i32 = 1 << 11;
pub const _DELETE_OK_DARWIN: i32 = 1 << 12;
pub const _APPEND_OK_DARWIN: i32 = 1 << 13;
pub const _RMFILE_OK_DARWIN: i32 = 1 << 14;
pub const _RATTR_OK_DARWIN: i32 = 1 << 15;
pub const _WATTR_OK_DARWIN: i32 = 1 << 16;
pub const _REXT_OK_DARWIN: i32 = 1 << 17;
pub const _WEXT_OK_DARWIN: i32 = 1 << 18;
pub const _RPERM_OK_DARWIN: i32 = 1 << 19;
pub const _WPERM_OK_DARWIN: i32 = 1 << 20;
pub const _CHOWN_OK_DARWIN: i32 = 1 << 21;
pub const _ACCESS_EXTENDED_MASK_DARWIN: i32 = _READ_OK_DARWIN
    | _WRITE_OK_DARWIN
    | _EXECUTE_OK_DARWIN
    | _DELETE_OK_DARWIN
    | _APPEND_OK_DARWIN
    | _RMFILE_OK_DARWIN
    | _REXT_OK_DARWIN
    | _WEXT_OK_DARWIN
    | _RATTR_OK_DARWIN
    | _WATTR_OK_DARWIN
    | _RPERM_OK_DARWIN
    | _WPERM_OK_DARWIN
    | _CHOWN_OK_DARWIN;

// Darwin 25 `bsd/sys/mount.h` extended mount flags (`statfs64.f_flags_ext`):
pub const MNT_EXT_ROOT_DATA_VOL: u32 = 0x0000_0001; // Data volume of root volume group
pub const MNT_EXT_FSKIT: u32 = 0x0000_0002; // this is an FSKit mount
pub const MNT_EXT_VALID_MASK: u32 = MNT_EXT_ROOT_DATA_VOL | MNT_EXT_FSKIT;

// Darwin 25 `bsd/sys/mount.h` user-specifiable, NFS, internal & MAC mount flags:
pub const MNT_RDONLY: u32 = 0x0000_0001;
pub const MNT_SYNCHRONOUS: u32 = 0x0000_0002;
pub const MNT_NOEXEC: u32 = 0x0000_0004;
pub const MNT_NOSUID: u32 = 0x0000_0008;
pub const MNT_NODEV: u32 = 0x0000_0010;
pub const MNT_UNION: u32 = 0x0000_0020;
pub const MNT_ASYNC: u32 = 0x0000_0040;
pub const MNT_CPROTECT: u32 = 0x0000_0080;
pub const MNT_EXPORTED: u32 = 0x0000_0100;
pub const MNT_REMOVABLE: u32 = 0x0000_0200;
pub const MNT_QUARANTINE: u32 = 0x0000_0400;
pub const MNT_LOCAL: u32 = 0x0000_1000;
pub const MNT_QUOTA: u32 = 0x0000_2000;
pub const MNT_ROOTFS: u32 = 0x0000_4000;
pub const MNT_DOVOLFS: u32 = 0x0000_8000;
pub const MNT_UPDATE: u32 = 0x0001_0000;
pub const MNT_NOBLOCK: u32 = 0x0002_0000;
pub const MNT_RELOAD: u32 = 0x0004_0000;
pub const MNT_FORCE: u32 = 0x0008_0000;
pub const MNT_CMDFLAGS: u32 = MNT_UPDATE | MNT_NOBLOCK | MNT_RELOAD | MNT_FORCE;
pub const MNT_DONTBROWSE: u32 = 0x0010_0000;
pub const MNT_IGNORE_OWNERSHIP: u32 = 0x0020_0000;
pub const MNT_AUTOMOUNTED: u32 = 0x0040_0000;
pub const MNT_JOURNALED: u32 = 0x0080_0000;
pub const MNT_NOUSERXATTR: u32 = 0x0100_0000;
pub const MNT_DEFWRITE: u32 = 0x0200_0000;
pub const MNT_MULTILABEL: u32 = 0x0400_0000;
pub const MNT_NOFOLLOW: u32 = 0x0800_0000;
pub const MNT_NOATIME: u32 = 0x1000_0000;
pub const MNT_IMGSRC_BY_INDEX: u32 = 0x2000_0000;
pub const MNT_SNAPSHOT: u32 = 0x4000_0000;
pub const MNT_STRICTATIME: u32 = 0x8000_0000;
pub const MNT_UNKNOWNPERMISSIONS: u32 = MNT_IGNORE_OWNERSHIP;

pub const MNT_VISFLAGMASK: u32 = MNT_RDONLY
    | MNT_SYNCHRONOUS
    | MNT_NOEXEC
    | MNT_NOSUID
    | MNT_NODEV
    | MNT_UNION
    | MNT_ASYNC
    | MNT_EXPORTED
    | MNT_QUARANTINE
    | MNT_LOCAL
    | MNT_QUOTA
    | MNT_REMOVABLE
    | MNT_ROOTFS
    | MNT_DOVOLFS
    | MNT_DONTBROWSE
    | MNT_IGNORE_OWNERSHIP
    | MNT_AUTOMOUNTED
    | MNT_JOURNALED
    | MNT_NOUSERXATTR
    | MNT_DEFWRITE
    | MNT_MULTILABEL
    | MNT_NOFOLLOW
    | MNT_NOATIME
    | MNT_STRICTATIME
    | MNT_SNAPSHOT
    | MNT_CPROTECT;

// Darwin `bsd/sys/mount.h` wait flags for `vfs_sync()` and `getfsstat()`/`getfsstat64()`:
pub const MNT_WAIT: i32 = 1;
pub const MNT_NOWAIT: i32 = 2;
pub const MNT_DWAIT: i32 = 4;

// Darwin LP64 `__DARWIN_STRUCT_STATFS64` (`2168` bytes) field offsets:
pub const STATFS64_F_FLAGS_OFFSET: usize = 64;
pub const STATFS64_F_FLAGS_EXT_OFFSET: usize = 2136;
pub const STATFS64_F_RESERVED_OFFSET: usize = 2140;
pub const STATFS64_F_RESERVED_LEN: usize = 28;


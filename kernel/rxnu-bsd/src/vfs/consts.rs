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

pub const UF_IMMUTABLE_DARWIN: u32 = 0x0000_0002;
pub const UF_APPEND_DARWIN: u32 = 0x0000_0004;
pub const UF_DATAVAULT_DARWIN: u32 = 0x0000_0080;
pub const UF_HIDDEN_DARWIN: u32 = 0x0000_8000;
pub const SF_SETTABLE_DARWIN: u32 = 0xFFFF_0000;
pub const SF_IMMUTABLE_DARWIN: u32 = 0x0002_0000;
pub const SF_APPEND_DARWIN: u32 = 0x0004_0000;
pub const SF_NOUNLINK_DARWIN: u32 = 0x0010_0000;
pub const UF_NOUNLINK_DARWIN: u32 = SF_NOUNLINK_DARWIN;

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


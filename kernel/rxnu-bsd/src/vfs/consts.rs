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

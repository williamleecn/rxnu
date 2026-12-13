#![forbid(unsafe_code)]

//! Stage M116 (`v22.1.0`, Phase XXIV) — Darwin Mach `fileport` Handle Bridge
//! (`#430 fileport_makeport`, `#431 fileport_makefd`), Classic Special Node Syscalls
//! (`#14 mknod`, `#132 mkfifo` — pure `RamFs`, zero APFS coupling), &
//! `sysctl kern.fileport_mknod_summary` (`[1, 197]`) ABI Constants.

/// Darwin BSD syscall `#14 mknod(const char *path, mode_t mode, dev_t dev)`.
pub const SYS_MKNOD: u32 = 14;

/// Darwin BSD syscall `#132 mkfifo(const char *path, mode_t mode)`.
pub const SYS_MKFIFO: u32 = 132;

/// Darwin BSD syscall `#430 fileport_makeport(int fd, mach_port_name_t *portnamep)`.
pub const SYS_FILEPORT_MAKEPORT: u32 = 430;

/// Darwin BSD syscall `#431 fileport_makefd(mach_port_name_t port)`.
pub const SYS_FILEPORT_MAKEFD: u32 = 431;

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.fileport_mknod_summary` (`[1, 197]`).
pub const KERN_FILEPORT_MKNOD_SUMMARY_OID: i32 = 197;

/// Alias for `sysctl [1, 197]` (`CTL_KERN` leaf OID `197`).
pub const CTL_KERN_FILEPORT_MKNOD_SUMMARY: i32 = KERN_FILEPORT_MKNOD_SUMMARY_OID;

/// POSIX / Darwin `st_mode` file-type bitmask (`S_IFMT = 0o170000`).
pub const S_IFMT_MODE: u16 = 0o170000;

/// POSIX / Darwin named pipe (FIFO) file-type mode bits (`S_IFIFO = 0o010000`).
pub const S_IFIFO_MODE: u16 = 0o010000;

/// POSIX / Darwin character special device file-type mode bits (`S_IFCHR = 0o020000`).
pub const S_IFCHR_MODE: u16 = 0o020000;

/// POSIX / Darwin block special device file-type mode bits (`S_IFBLK = 0o060000`).
pub const S_IFBLK_MODE: u16 = 0o060000;

/// POSIX / Darwin regular file-type mode bits (`S_IFREG = 0o100000`).
pub const S_IFREG_MODE: u16 = 0o100000;

/// POSIX / Darwin UNIX domain socket file-type mode bits (`S_IFSOCK = 0o140000`).
pub const S_IFSOCK_MODE: u16 = 0o140000;

/// POSIX / Darwin permission & setuid/setgid/sticky mode mask (`0o7777`).
pub const S_PERMS_MODE_MASK: u16 = 0o7777;

/// Maximum concurrent `(pid, port_name)` entries retained in the `FileportMknodSubsystem` tracker.
pub const MAX_TRACKED_FILEPORTS: usize = 256;

/// Maximum user C-string pathname byte length accepted by `#14 mknod` and `#132 mkfifo`.
pub const FILEPORT_PATH_MAX: usize = 1024;

/// Superuser effective UID (`0`) required for `S_IFCHR` / `S_IFBLK` device node creation in `#14 mknod`.
pub const MKNOD_SUPERUSER_EUID: u32 = 0;

/// Wire size in bytes of LP64 Darwin `mach_port_name_t` (`uint32_t`).
pub const FILEPORT_PORT_NAME_WIRE_LEN: usize = 4;

/// Canonical Mach kobject / `rio_kit::ServiceInstance` class identifier for Darwin `fileport` handles.
pub const FILEPORT_KOBJECT_CLASS_NAME: &str = "AppleMachFileport";

#![forbid(unsafe_code)]

//! Wave 25 Track 7 (Phase 153) — Darwin 25 (`xnu-12377.121.6`) OpenBSM Audit additions
//! from `bsd/bsm/audit.h` and `bsd/bsm/audit_kevents.h`.
//!
//! Only symbols NOT already exported by `crate::bsm_audit_consts` are defined here
//! to preserve zero duplicate symbol collisions.

use crate::bsm_audit_consts::MAXAUDITDATA;

// --- `bsd/bsm/audit.h` limits & triggers ---

pub const MAX_AUDIT_RECORDS: usize = 20;
pub const MAX_AUDIT_RECORD_SIZE: usize = MAXAUDITDATA;
pub const MIN_AUDIT_FILE_SIZE: usize = 512 * 1024;
pub const AUDIT_HARD_LIMIT_FREE_BLOCKS: u32 = 4;

pub const AUDIT_TRIGGER_LOW_SPACE: i32 = 1;
pub const AUDIT_TRIGGER_ROTATE_KERNEL: i32 = 2;
pub const AUDIT_TRIGGER_READ_FILE: i32 = 3;
pub const AUDIT_TRIGGER_CLOSE_AND_DIE: i32 = 4;
pub const AUDIT_TRIGGER_NO_SPACE: i32 = 5;
pub const AUDIT_TRIGGER_ROTATE_USER: i32 = 6;
pub const AUDIT_TRIGGER_INITIALIZE: i32 = 7;
pub const AUDIT_TRIGGER_EXPIRE_TRAILS: i32 = 8;

/// IPC token types (`bsd/bsm/audit.h`).
pub const AT_IPC_MSG: u8 = 1;
pub const AT_IPC_SEM: u8 = 2;
pub const AT_IPC_SHM: u8 = 3;

/// Additional Darwin 25 audit policy bitflags not yet in `bsm_audit_consts` (`bsd/bsm/audit.h`).
pub const AUDIT_SCNT: i32 = 0x0400;
pub const AUDIT_PUBLIC: i32 = 0x0800;
pub const AUDIT_ZONENAME: i32 = 0x1000;
pub const AUDIT_PERZONE: i32 = 0x2000;

/// Reserved audit class mask (`bsd/bsm/audit.h`).
pub const AU_CLASS_MASK_RESERVED: u32 = 0x1000_0000;

/// `au_expire_after` operator modes (`bsd/bsm/audit.h`).
pub const AUDIT_EXPIRE_OP_AND: u8 = 0;
pub const AUDIT_EXPIRE_OP_OR: u8 = 1;

/// LP64 size of `struct au_expire_after` (`time_t` + `size_t` + `u8` + 7B pad = `24` bytes).
pub const AUDIT_EXPIRE_AFTER_BYTES: usize = 24;

// --- `bsd/bsm/audit_kevents.h` kernel audit event codes (verified verbatim) ---

/// Returns `true` if `event` falls in the reserved kernel audit event ranges
/// (`1..=2047` or `43001..=44900`), matching `AUE_IS_A_KEVENT(e)` in `bsd/bsm/audit_kevents.h`.
#[inline]
pub const fn aue_is_a_kevent(event: u32) -> bool {
    (event > 0 && event < 2048) || (event > 43000 && event < 44901)
}

pub const AUE_NULL: u16 = 0;
pub const AUE_EXIT: u16 = 1;
pub const AUE_FORK: u16 = 2;
pub const AUE_OPEN: u16 = 3;
pub const AUE_CREAT: u16 = 4;
pub const AUE_LINK: u16 = 5;
pub const AUE_UNLINK: u16 = 6;
pub const AUE_DELETE: u16 = AUE_UNLINK;
pub const AUE_EXEC: u16 = 7;
pub const AUE_CHDIR: u16 = 8;
pub const AUE_MKNOD: u16 = 9;
pub const AUE_CHMOD: u16 = 10;
pub const AUE_CHOWN: u16 = 11;
pub const AUE_UMOUNT: u16 = 12;
pub const AUE_ACCESS: u16 = 14;
pub const AUE_KILL: u16 = 15;
pub const AUE_STAT: u16 = 16;
pub const AUE_LSTAT: u16 = 17;
pub const AUE_ACCT: u16 = 18;
pub const AUE_REBOOT: u16 = 20;
pub const AUE_SYMLINK: u16 = 21;
pub const AUE_READLINK: u16 = 22;
pub const AUE_EXECVE: u16 = 23;
pub const AUE_CHROOT: u16 = 24;
pub const AUE_VFORK: u16 = 25;
pub const AUE_SETGROUPS: u16 = 26;
pub const AUE_SETPGRP: u16 = 27;
pub const AUE_SWAPON: u16 = 28;
pub const AUE_FCNTL: u16 = 30;
pub const AUE_CONNECT: u16 = 32;
pub const AUE_ACCEPT: u16 = 33;
pub const AUE_BIND: u16 = 34;
pub const AUE_SETSOCKOPT: u16 = 35;
pub const AUE_SETTIMEOFDAY: u16 = 37;
pub const AUE_FCHOWN: u16 = 38;
pub const AUE_FCHMOD: u16 = 39;
pub const AUE_SETREUID: u16 = 40;
pub const AUE_SETREGID: u16 = 41;
pub const AUE_RENAME: u16 = 42;
pub const AUE_SHUTDOWN: u16 = 46;
pub const AUE_MKDIR: u16 = 47;
pub const AUE_RMDIR: u16 = 48;
pub const AUE_UTIMES: u16 = 49;
pub const AUE_ADJTIME: u16 = 50;
pub const AUE_SETRLIMIT: u16 = 51;
pub const AUE_KILLPG: u16 = 52;
pub const AUE_STATFS: u16 = 54;
pub const AUE_FSTATFS: u16 = 55;
pub const AUE_UNMOUNT: u16 = 56;
pub const AUE_MOUNT: u16 = 62;
pub const AUE_FCHDIR: u16 = 68;
pub const AUE_FCHROOT: u16 = 69;
pub const AUE_CLOSE: u16 = 112;
pub const AUE_GETAUID: u16 = 130;
pub const AUE_SETAUID: u16 = 131;
pub const AUE_GETAUDIT: u16 = 132;
pub const AUE_SETAUDIT: u16 = 133;
pub const AUE_AUDITON: u16 = 138;
pub const AUE_IOCTL: u16 = 158;
pub const AUE_SOCKET: u16 = 183;
pub const AUE_SENDTO: u16 = 184;
pub const AUE_PIPE: u16 = 185;
pub const AUE_SEND: u16 = 187;
pub const AUE_SENDMSG: u16 = 188;
pub const AUE_RECV: u16 = 189;
pub const AUE_RECVMSG: u16 = 190;
pub const AUE_RECVFROM: u16 = 191;
pub const AUE_READ: u16 = 192;
pub const AUE_WRITE: u16 = 195;
pub const AUE_SETUID: u16 = 200;
pub const AUE_SETGID: u16 = 205;
pub const AUE_FSTAT: u16 = 208;
pub const AUE_DUP2: u16 = 209;
pub const AUE_MMAP: u16 = 210;
pub const AUE_AUDIT: u16 = 211;
pub const AUE_MUNMAP: u16 = 213;
pub const AUE_SETEGID: u16 = 214;
pub const AUE_SETEUID: u16 = 215;
pub const AUE_SETAUDIT_ADDR: u16 = 266;
pub const AUE_GETAUDIT_ADDR: u16 = 267;
pub const AUE_OPENAT_R: u16 = 270;
pub const AUE_RENAMEAT: u16 = 282;
pub const AUE_UNLINKAT: u16 = 286;
pub const AUE_DARWIN_PTRACE: u16 = 302;

// OpenBSM / Darwin extended kernel event IDs (43001..=44900)
pub const AUE_GETFSSTAT: u16 = 43001;
pub const AUE_PTRACE: u16 = 43002;
pub const AUE_MPROTECT: u16 = 43010;
pub const AUE_SETSID: u16 = 43014;
pub const AUE_KDEBUGTRACE: u16 = 43017;
pub const AUE_SYSCTL: u16 = 43021;
pub const AUE_AUDITCTL: u16 = 43042;
pub const AUE_TASKFORPID: u16 = 43048;
pub const AUE_PIDFORTASK: u16 = 43049;
pub const AUE_KQUEUE: u16 = 43067;
pub const AUE_KEVENT: u16 = 43068;
pub const AUE_LISTEN: u16 = 43140;
pub const AUE_POSIX_SPAWN: u16 = 43190;
pub const AUE_FSGETPATH: u16 = 43191;
pub const AUE_CLONEFILEAT: u16 = 43210;

// Darwin audit session lifecycle events (outside AUE_IS_A_KEVENT range)
pub const AUE_SESSION_START: u16 = 44901;
pub const AUE_SESSION_UPDATE: u16 = 44902;
pub const AUE_SESSION_END: u16 = 44903;
pub const AUE_SESSION_CLOSE: u16 = 44904;

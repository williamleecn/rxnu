//! Unified `#![forbid(unsafe_code)]` Multi-Class XNU Syscall Router (`Mach 0x01` + `BSD 0x02` + `Mdep 0x03`)
//! supporting native macOS 15.2 `dyld-1241.17`, `libSystem.B.dylib`, `libobjc.A.dylib`, `CoreFoundation`,
//! `/bin/ps`, `/bin/bash`, and `/usr/bin/curl`, alongside all M1–M22 Framekernel verification suites.

use crate::errno::{BsdResult, Errno};
use crate::ipc_tty::{
    DarwinTermios, TIOCGETA, TIOCGPGRP, TIOCGWINSZ, TIOCSETA, TIOCSETAF, TIOCSETAW, TIOCSPGRP,
    TIOCSWINSZ,
};
use crate::kqueue::{KqueueInstance, Kevent64Wire, KeventQosWire, KeventWire};
use crate::proc::{BsdProcess, PthreadRegistration};
use crate::signal::{SigActionEntry, UContextWire};
use crate::vfs::{
    execute_hw_ping, pump_hw_network_io, query_hw_ifconfig, resolve_cwd_path, VfsEntry,
    VfsStatInfo,
};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::apic::online_cpu_count;
use rxnu_hal::arch::{
    current_syscall_user_gs_base, decode_xnu_syscall, run_forked_ring3_context,
    run_mapped_ring3_process, run_mapped_ring3_process_with_cr3, set_active_syscall_user_gs_base,
    SyscallAction, SyscallFrame, XnuSyscall, MACH_TRAP_CLOCK_SLEEP,
    MACH_TRAP_GENERATE_ACTIVITY_ID, MACH_TRAP_HOST_CREATE_MACH_VOUCHER, MACH_TRAP_HOST_SELF,
    MACH_TRAP_KERNELRPC_PORT_ALLOCATE, MACH_TRAP_KERNELRPC_PORT_CONSTRUCT,
    MACH_TRAP_KERNELRPC_PORT_DEALLOCATE, MACH_TRAP_KERNELRPC_PORT_DESTRUCT,
    MACH_TRAP_KERNELRPC_PORT_EXTRACT_MEMBER, MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES,
    MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES_40,
    MACH_TRAP_KERNELRPC_PORT_GUARD, MACH_TRAP_KERNELRPC_PORT_INSERT_MEMBER,
    MACH_TRAP_KERNELRPC_PORT_INSERT_RIGHT, MACH_TRAP_KERNELRPC_PORT_MOD_REFS,
    MACH_TRAP_KERNELRPC_PORT_MOVE_MEMBER, MACH_TRAP_KERNELRPC_PORT_TYPE,
    MACH_TRAP_KERNELRPC_PORT_UNGUARD, MACH_TRAP_KERNELRPC_VM_ALLOCATE,
    MACH_TRAP_KERNELRPC_VM_DEALLOCATE, MACH_TRAP_KERNELRPC_VM_MAP,
    MACH_TRAP_KERNELRPC_VM_PROTECT, MACH_TRAP_KERNELRPC_VM_PURGABLE_CONTROL, MACH_TRAP_MACH_MSG,
    MACH_TRAP_MACH_MSG2, MACH_TRAP_MACH_MSG_OVERWRITE, MACH_TRAP_MACH_TIMEBASE_INFO,
    MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE, MACH_TRAP_MACH_WAIT_UNTIL,
    MACH_TRAP_MK_TIMER_ARM, MACH_TRAP_MK_TIMER_CANCEL, MACH_TRAP_MK_TIMER_CREATE,
    MACH_TRAP_MK_TIMER_DESTROY, MACH_TRAP_PID_FOR_TASK, MACH_TRAP_REPLY_PORT,
    MACH_TRAP_SEMAPHORE_SIGNAL, MACH_TRAP_SEMAPHORE_SIGNAL_ALL,
    MACH_TRAP_SEMAPHORE_SIGNAL_THREAD, MACH_TRAP_SEMAPHORE_TIMEDWAIT, MACH_TRAP_SEMAPHORE_WAIT,
    MACH_TRAP_SEMAPHORE_WAIT_SIGNAL, MACH_TRAP_SWTCH, MACH_TRAP_SWTCH_PRI,
    MACH_TRAP_TASK_DYLD_PROCESS_INFO_NOTIFY_GET, MACH_TRAP_TASK_FOR_PID,
    MACH_TRAP_TASK_NAME_FOR_PID, MACH_TRAP_TASK_SELF,
    MACH_TRAP_THREAD_GET_SPECIAL_REPLY_PORT, MACH_TRAP_THREAD_SELF,
    MACH_TRAP_THREAD_SWITCH, MDEP_THREAD_FAST_SET_CTHREAD_SELF64, SYSCALL_CLASS_UNIX,
    SYSCALL_CLASS_SHIFT,
};
use rxnu_hal::kprintln;
use rxnu_hal::mm::{allocated_frame_count, kernel_heap_stats};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{finalize_mach_msg_size, MachMsgHeaderWire};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, MachMessage, PortName};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::SockAddrIn;

pub const SYS_SYSCALL: u32 = 0;
pub const SYS_EXIT: u32 = 1;
pub const SYS_FORK: u32 = 2;
pub const SYS_READ: u32 = 3;
pub const SYS_WRITE: u32 = 4;
pub const SYS_OPEN: u32 = 5;
pub const SYS_CLOSE: u32 = 6;
pub const SYS_WAIT4: u32 = 7;
pub const SYS_UNLINK: u32 = 10;
pub const SYS_CHDIR: u32 = 12;
pub const SYS_FCHDIR: u32 = 13;
pub const SYS_CHMOD: u32 = 15;
pub const SYS_CHOWN: u32 = 16;
pub const SYS_GETFSSTAT: u32 = 18;
pub const SYS_GETPID: u32 = 20;
pub const SYS_SETUID: u32 = 23;
pub const SYS_GETUID: u32 = 24;
pub const SYS_GETEUID: u32 = 25;
pub const SYS_RECVMSG: u32 = 27;
pub const SYS_SENDMSG: u32 = 28;
pub const SYS_RECVFROM: u32 = 29;
pub const SYS_ACCEPT: u32 = 30;
pub const SYS_GETPEERNAME: u32 = 31;
pub const SYS_GETSOCKNAME: u32 = 32;
pub const SYS_ACCESS: u32 = 33;
pub const SYS_CHFLAGS: u32 = 34;
pub const SYS_FCHFLAGS: u32 = 35;
pub const SYS_SYNC: u32 = 36;
pub const SYS_KILL: u32 = 37;
pub const SYS_GETPPID: u32 = 39;
pub const SYS_DUP: u32 = 41;
pub const SYS_PIPE: u32 = 42;
pub const SYS_GETEGID: u32 = 43;
pub const SYS_SIGACTION: u32 = 46;
pub const SYS_GETGID: u32 = 47;
pub const SYS_SIGPROCMASK: u32 = 48;
pub const SYS_GETLOGIN: u32 = 49;
pub const SYS_SETLOGIN: u32 = 50;
pub const SYS_SIGPENDING: u32 = 52;
pub const SYS_SIGALTSTACK: u32 = 53;
pub const SYS_IOCTL: u32 = 54;
pub const SYS_SYMLINK: u32 = 57;
pub const SYS_READLINK: u32 = 58;
pub const SYS_EXECVE: u32 = 59;
pub const SYS_UMASK: u32 = 60;
pub const SYS_MSYNC: u32 = 65;
pub const SYS_MUNMAP: u32 = 73;
pub const SYS_MPROTECT: u32 = 74;
pub const SYS_MADVISE: u32 = 75;
pub const SYS_MINCORE: u32 = 78;
pub const SYS_GETGROUPS: u32 = 79;
pub const SYS_SETGROUPS: u32 = 80;
pub const SYS_GETPGRP: u32 = 81;
pub const SYS_SETPGID: u32 = 82;
pub const SYS_SETITIMER: u32 = 83;
pub const SYS_GETITIMER: u32 = 86;
pub const SYS_GETDTABLESIZE: u32 = 89;
pub const SYS_DUP2: u32 = 90;
pub const SYS_FCNTL: u32 = 92;
pub const SYS_SELECT: u32 = 93;
pub const SYS_FSYNC: u32 = 95;
pub const SYS_SETPRIORITY: u32 = 96;
pub const SYS_SOCKET: u32 = 97;
pub const SYS_CONNECT: u32 = 98;
pub const SYS_GETPRIORITY: u32 = 100;
pub const SYS_BIND: u32 = 104;
pub const SYS_SETSOCKOPT: u32 = 105;
pub const SYS_LISTEN: u32 = 106;
pub const SYS_GETTIMEOFDAY: u32 = 116;
pub const SYS_GETRUSAGE: u32 = 117;
pub const SYS_GETSOCKOPT: u32 = 118;
pub const SYS_READV: u32 = 120;
pub const SYS_WRITEV: u32 = 121;
pub const SYS_FCHOWN: u32 = 123;
pub const SYS_FCHMOD: u32 = 124;
pub const SYS_SETREUID: u32 = 126;
pub const SYS_SETREGID: u32 = 127;
pub const SYS_RENAME: u32 = 128;
pub const SYS_FLOCK: u32 = 131;
pub const SYS_SENDTO: u32 = 133;
pub const SYS_SHUTDOWN: u32 = 134;
pub const SYS_SOCKETPAIR: u32 = 135;
pub const SYS_MKDIR: u32 = 136;
pub const SYS_RMDIR: u32 = 137;
pub const SYS_UTIMES: u32 = 138;
pub const SYS_FUTIMES: u32 = 139;
pub const SYS_GETHOSTUUID: u32 = 142;
pub const SYS_SETSID: u32 = 147;
pub const SYS_GETPGID: u32 = 151;
pub const SYS_PREAD: u32 = 153;
pub const SYS_PWRITE: u32 = 154;
pub const SYS_STATFS: u32 = 157;
pub const SYS_FSTATFS: u32 = 158;
pub const SYS_CSOPS: u32 = 169;
pub const SYS_CSOPS_AUDITTOKEN: u32 = 170;
pub const SYS_KDEBUG_TYPEFILTER: u32 = 177;
pub const SYS_KDEBUG_TRACE_STRING: u32 = 178;
pub const SYS_KDEBUG_TRACE64: u32 = 179;
pub const SYS_KDEBUG_TRACE: u32 = 180;
pub const SYS_SETGID: u32 = 181;
pub const SYS_SETEGID: u32 = 182;
pub const SYS_SETEUID: u32 = 183;
pub const SYS_SIGRETURN: u32 = 184;
pub const SYS_THREAD_SELFCOUNTS: u32 = 186;
pub const SYS_FDATASYNC: u32 = 187;
pub const SYS_STAT: u32 = 188;
pub const SYS_FSTAT: u32 = 189;
pub const SYS_LSTAT: u32 = 190;
pub const SYS_PATHCONF: u32 = 191;
pub const SYS_FPATHCONF: u32 = 192;
pub const SYS_GETRLIMIT: u32 = 194;
pub const SYS_SETRLIMIT: u32 = 195;
pub const SYS_MMAP: u32 = 197;
pub const SYS_LSEEK: u32 = 199;
pub const SYS_TRUNCATE: u32 = 200;
pub const SYS_FTRUNCATE: u32 = 201;
pub const SYS_SYSCTL: u32 = 202;
pub const SYS_MLOCK: u32 = 203;
pub const SYS_MUNLOCK: u32 = 204;
pub const SYS_OPEN_DPROTECTED_NP: u32 = 216;
pub const SYS_FSGETPATH_EXT: u32 = 217;
pub const SYS_OPENAT_DPROTECTED_NP: u32 = 218;
pub const SYS_GETATTRLIST: u32 = 220;
pub const SYS_SETATTRLIST: u32 = 221;
pub const SYS_FGETATTRLIST: u32 = 228;
pub const SYS_FSETATTRLIST: u32 = 229;
pub const SYS_POLL: u32 = 230;
pub const SYS_GETXATTR: u32 = 234;
pub const SYS_FGETXATTR: u32 = 235;
pub const SYS_SETXATTR: u32 = 236;
pub const SYS_FSETXATTR: u32 = 237;
pub const SYS_REMOVEXATTR: u32 = 238;
pub const SYS_FREMOVEXATTR: u32 = 239;
pub const SYS_LISTXATTR: u32 = 240;
pub const SYS_FLISTXATTR: u32 = 241;
pub const SYS_FSCTL: u32 = 242;
pub const SYS_INITGROUPS: u32 = 243;
pub const SYS_POSIX_SPAWN: u32 = 244;
pub const SYS_FFSCTL: u32 = 245;
pub const SYS_MINHERIT: u32 = 250;
pub const SYS_SHM_OPEN: u32 = 266;
pub const SYS_SYSCTLBYNAME: u32 = 274;
pub const SYS_OPEN_EXTENDED: u32 = 277;
pub const SYS_UMASK_EXTENDED: u32 = 278;
pub const SYS_STAT_EXTENDED: u32 = 279;
pub const SYS_LSTAT_EXTENDED: u32 = 280;
pub const SYS_FSTAT_EXTENDED: u32 = 281;
pub const SYS_CHMOD_EXTENDED: u32 = 282;
pub const SYS_FCHMOD_EXTENDED: u32 = 283;
pub const SYS_ACCESS_EXTENDED: u32 = 284;
pub const SYS_SETTID: u32 = 285;
pub const SYS_GETTID: u32 = 286;
pub const SYS_SETSGROUPS: u32 = 287;
pub const SYS_GETSGROUPS: u32 = 288;
pub const SYS_SETWGROUPS: u32 = 289;
pub const SYS_GETWGROUPS: u32 = 290;
pub const SYS_MKDIR_EXTENDED: u32 = 292;
pub const SYS_SHARED_REGION_CHECK_NP: u32 = 294;
pub const SYS_PSYNCH_MUTEXWAIT: u32 = 301;
pub const SYS_PSYNCH_MUTEXDROP: u32 = 302;
pub const SYS_PSYNCH_CVBROAD: u32 = 303;
pub const SYS_GETCWD: u32 = 304; // Legacy RXNU `bin-corebox` getcwd; native XNU `#304` is `__psynch_cvsignal`
pub const SYS_PSYNCH_CVWAIT: u32 = 305;
pub const SYS_PSYNCH_RW_RDLOCK: u32 = 306;
pub const SYS_PSYNCH_RW_WRLOCK: u32 = 307;
pub const SYS_PSYNCH_RW_UNLOCK: u32 = 308;
pub const SYS_PSYNCH_RW_UNLOCK2: u32 = 309;
pub const SYS_GETSID: u32 = 310;
pub const SYS_SETTID_WITH_PID: u32 = 311;
pub const SYS_PSYNCH_CVCLRPREPOST: u32 = 312;
pub const SYS_IOPOLICYSYS: u32 = 322;
pub const SYS_PROCESS_POLICY: u32 = 323;
pub const SYS_MLOCKALL: u32 = 324;
pub const SYS_MUNLOCKALL: u32 = 325;
pub const SYS_ISSETUGID: u32 = 327;
pub const SYS_PTHREAD_KILL: u32 = 328;
pub const SYS_PTHREAD_SIGMASK: u32 = 329;
pub const SYS_DISABLE_THREADSIGNAL: u32 = 331;
pub const SYS_PTHREAD_MARKCANCEL: u32 = 332;
pub const SYS_PTHREAD_CANCELED: u32 = 333;
pub const SYS_SEMWAIT_SIGNAL: u32 = 334;
pub const SYS_PROC_INFO: u32 = 336;
pub const SYS_STAT64: u32 = 338;
pub const SYS_FSTAT64: u32 = 339;
pub const SYS_LSTAT64: u32 = 340;
pub const SYS_STAT64_EXTENDED: u32 = 341;
pub const SYS_LSTAT64_EXTENDED: u32 = 342;
pub const SYS_FSTAT64_EXTENDED: u32 = 343;
pub const SYS_GETDIRENTRIES64: u32 = 344;
pub const SYS_STATFS64: u32 = 345;
pub const SYS_FSTATFS64: u32 = 346;
pub const SYS_GETFSSTAT64: u32 = 347;
pub const SYS_PTHREAD_CHDIR: u32 = 348;
pub const SYS_PTHREAD_FCHDIR: u32 = 349;
pub const SYS_AUDITON: u32 = 351;
pub const SYS_GETAUID: u32 = 353;
pub const SYS_GETAUDIT_ADDR: u32 = 357;
pub const SYS_KQUEUE: u32 = 362;
pub const SYS_KEVENT: u32 = 363;
pub const SYS_LCHOWN: u32 = 364;
pub const SYS_BSDTHREAD_REGISTER: u32 = 366;
pub const SYS_WORKQ_OPEN: u32 = 367;
pub const SYS_WORKQ_KERNRETURN: u32 = 368;
pub const SYS_KEVENT64: u32 = 369;
pub const SYS_THREAD_SELFID_BSD: u32 = 372;
pub const SYS_LEDGER: u32 = 373;
pub const SYS_KEVENT_QOS: u32 = 374;
pub const SYS_KEVENT_ID: u32 = 375;
pub const SYS_MAC_EXECVE: u32 = 380;
pub const SYS_MAC_SYSCALL: u32 = 381;
pub const SYS_PSELECT: u32 = 394;
pub const SYS_PSELECT_NOCANCEL: u32 = 395;
pub const SYS_READ_NOCANCEL: u32 = 396;
pub const SYS_WRITE_NOCANCEL: u32 = 397;
pub const SYS_OPEN_NOCANCEL: u32 = 398;
pub const SYS_CLOSE_NOCANCEL: u32 = 399;
pub const SYS_WAIT4_NOCANCEL: u32 = 400;
pub const SYS_RECVMSG_NOCANCEL: u32 = 401;
pub const SYS_SENDMSG_NOCANCEL: u32 = 402;
pub const SYS_RECVFROM_NOCANCEL: u32 = 403;
pub const SYS_ACCEPT_NOCANCEL: u32 = 404;
pub const SYS_MSYNC_NOCANCEL: u32 = 405;
pub const SYS_FCNTL_NOCANCEL: u32 = 406;
pub const SYS_SELECT_NOCANCEL: u32 = 407;
pub const SYS_FSYNC_NOCANCEL: u32 = 408;
pub const SYS_CONNECT_NOCANCEL: u32 = 409;
pub const SYS_READV_NOCANCEL: u32 = 411;
pub const SYS_WRITEV_NOCANCEL: u32 = 412;
pub const SYS_SENDTO_NOCANCEL: u32 = 413;
pub const SYS_PREAD_NOCANCEL: u32 = 414;
pub const SYS_PWRITE_NOCANCEL: u32 = 415;
pub const SYS_POLL_NOCANCEL: u32 = 417;
pub const SYS_SEMWAIT_SIGNAL_NOCANCEL: u32 = 423;
pub const SYS_FSGETPATH: u32 = 427;
pub const SYS_AUDIT_SESSION_SELF: u32 = 428;
pub const SYS_KAS_INFO: u32 = 439;
pub const SYS_MEMORYSTATUS_CONTROL: u32 = 440;
pub const SYS_GUARDED_OPEN_NP: u32 = 441;
pub const SYS_GUARDED_CLOSE_NP: u32 = 442;
pub const SYS_GUARDED_KQUEUE_NP: u32 = 443;
pub const SYS_CHANGE_FDGUARD_NP: u32 = 444;
pub const SYS_PROC_RLIMIT_CONTROL: u32 = 446;
pub const SYS_CONNECTX: u32 = 447;
pub const SYS_DISCONNECTX: u32 = 448;
pub const SYS_TELEMETRY: u32 = 451;
pub const SYS_PROC_UUID_POLICY: u32 = 452;
pub const SYS_MEMORYSTATUS_GET_LEVEL: u32 = 453;
pub const SYS_SFI_CTL: u32 = 456;
pub const SYS_COALITION: u32 = 458;
pub const SYS_COALITION_INFO: u32 = 459;
pub const SYS_NECP_MATCH_POLICY: u32 = 460;
pub const SYS_GETATTRLISTBULK: u32 = 461;
pub const SYS_OPENAT: u32 = 463;
pub const SYS_OPENAT_NOCANCEL: u32 = 464;
pub const SYS_RENAMEAT: u32 = 465;
pub const SYS_FACCESSAT: u32 = 466;
pub const SYS_FCHMODAT: u32 = 467;
pub const SYS_FCHOWNAT: u32 = 468;
pub const SYS_FSTATAT: u32 = 469;
pub const SYS_FSTATAT64: u32 = 470;
pub const SYS_LINKAT: u32 = 471;
pub const SYS_UNLINKAT: u32 = 472;
pub const SYS_READLINKAT: u32 = 473;
pub const SYS_SYMLINKAT: u32 = 474;
pub const SYS_MKDIRAT: u32 = 475;
pub const SYS_GETATTRLISTAT: u32 = 476;
pub const SYS_PROC_TRACE_LOG: u32 = 477;
pub const SYS_BSDTHREAD_CTL: u32 = 478;
pub const SYS_CSRCTL: u32 = 483;
pub const SYS_GUARDED_OPEN_DPROTECTED_NP: u32 = 484;
pub const SYS_GUARDED_WRITE_NP: u32 = 485;
pub const SYS_GUARDED_PWRITE_NP: u32 = 486;
pub const SYS_GUARDED_WRITEV_NP: u32 = 487;
pub const SYS_RENAMEATX_NP: u32 = 488;
pub const SYS_PERSONA: u32 = 494;
pub const SYS_WORK_INTERVAL_CTL: u32 = 499;
pub const SYS_GETENTROPY: u32 = 500;
pub const SYS_NECP_OPEN: u32 = 501;
pub const SYS_NECP_CLIENT_ACTION: u32 = 502;
pub const SYS_ULOCK_WAIT_BSD: u32 = 515;
pub const SYS_ULOCK_WAKE_BSD: u32 = 516;
pub const SYS_REGISTER_UEXC_HANDLER: u32 = 519;
pub const SYS_TERMINATE_WITH_PAYLOAD: u32 = 520;
pub const SYS_ABORT_WITH_PAYLOAD: u32 = 521;
pub const SYS_NECP_SESSION_OPEN: u32 = 522;
pub const SYS_NECP_SESSION_ACTION: u32 = 523;
pub const SYS_SETATTRLISTAT: u32 = 524;
pub const SYS_NET_QOS_GUIDELINE: u32 = 525;
pub const SYS_NTP_GETTIME: u32 = 528;
pub const SYS_OS_FAULT_WITH_PAYLOAD: u32 = 529;
pub const SYS_KQUEUE_WORKLOOP_CTL: u32 = 530;
pub const SYS_LOG_DATA: u32 = 533;
pub const SYS_MEMORYSTATUS_AVAILABLE_MEMORY: u32 = 534;
pub const SYS_OBJC_BP_ASSIST_CFG_NP: u32 = 535;
pub const SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP: u32 = 536;
pub const SYS_PREADV: u32 = 540;
pub const SYS_PWRITEV: u32 = 541;
pub const SYS_PREADV_NOCANCEL: u32 = 542;
pub const SYS_PWRITEV_NOCANCEL: u32 = 543;
pub const SYS_ULOCK_WAIT2_BSD: u32 = 544;
pub const SYS_PROC_INFO_EXTENDED_ID: u32 = 545;
pub const SYS_DEBUG_SYSCALL_REJECT: u32 = 547;
pub const SYS_DEBUG_SYSCALL_REJECT_CONFIG: u32 = 548;
pub const SYS_FREADLINK: u32 = 551;
pub const SYS_RECORD_SYSTEM_EVENT: u32 = 552;
pub const SYS_NANOSLEEP: u32 = 240;

pub const MAP_SHARED: i32 = 0x0001;
pub const MAP_PRIVATE: i32 = 0x0002;
pub const MAP_FIXED: i32 = 0x0010;
pub const MAP_ANON: i32 = 0x1000;

pub const AT_FDCWD_DARWIN: i32 = -2;
pub const AT_SYMLINK_NOFOLLOW_DARWIN: i32 = 0x0020;
pub const AT_SYMLINK_NOFOLLOW_ANY_DARWIN: i32 = 0x0800;
pub const AT_REMOVEDIR_DARWIN: i32 = 0x0080;

pub const F_DUPFD: i32 = 0;
pub const F_GETFD: i32 = 1;
pub const F_SETFD: i32 = 2;
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const F_RDADVISE: i32 = 44;
pub const F_NOCACHE: i32 = 48;
pub const F_GETPATH: i32 = 50;
pub const F_GLOBAL_NOCACHE: i32 = 55;
pub const F_ADDSIGS: i32 = 59;
pub const F_ADDFILESIGS: i32 = 61;
pub const F_DUPFD_CLOEXEC: i32 = 67;
pub const F_SINGLE_WRITER: i32 = 76;
pub const F_FINDSIGS: i32 = 78;
pub const F_ADDFILESIGS_FOR_DYLD_SIM: i32 = 83;
pub const F_BARRIERFSYNC: i32 = 85;
pub const F_ADDFILESIGS_RETURN: i32 = 97;
pub const F_CHECK_LV: i32 = 98;
pub const F_SPECULATIVE_READ: i32 = 101;
pub const F_GETPATH_NOFIRMLINK: i32 = 102;
pub const F_ADDFILESIGS_INFO: i32 = 103;

pub const FIONBIO: u64 = 0x8004_667E;
pub const FIONREAD: u64 = 0x4004_667F;
pub const FIOCLEX: u64 = 0x2000_6601;
pub const FIONCLEX: u64 = 0x2000_6602;
pub const TIOCSCTTY: u64 = 0x2000_7461;
pub const TIOCOUTQ: u64 = 0x4004_7473;

pub const POLLIN: i16 = 0x0001;
pub const POLLPRI: i16 = 0x0002;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;
pub const POLLRDNORM: i16 = 0x0040;
pub const POLLWRNORM: i16 = 0x0004;

static ENOSYS_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);

fn encode_darwin_stat64_info(info: VfsStatInfo, uid: u32, gid: u32) -> [u8; 144] {
    let mut b = [0u8; 144];
    b[0..4].copy_from_slice(&1i32.to_le_bytes()); // st_dev = 1 (matches `executable_file=0x0000000000000001,...`)
    b[4..6].copy_from_slice(&info.mode.to_le_bytes()); // st_mode
    b[6..8].copy_from_slice(&1u16.to_le_bytes()); // st_nlink
    b[8..16].copy_from_slice(&info.ino.to_le_bytes()); // st_ino
    b[16..20].copy_from_slice(&uid.to_le_bytes()); // st_uid
    b[20..24].copy_from_slice(&gid.to_le_bytes()); // st_gid
    let sec: i64 = 1_733_529_600; // Deterministic inode mtime (prevents dyld FileValidationInfo mid-load second-tick mismatch)
    b[32..40].copy_from_slice(&sec.to_le_bytes()); // st_atimespec.tv_sec
    b[48..56].copy_from_slice(&sec.to_le_bytes()); // st_mtimespec.tv_sec
    b[64..72].copy_from_slice(&sec.to_le_bytes()); // st_ctimespec.tv_sec
    b[80..88].copy_from_slice(&sec.to_le_bytes()); // st_birthtimespec.tv_sec
    b[96..104].copy_from_slice(&(info.size as i64).to_le_bytes()); // st_size
    let blocks = ((info.size + 511) / 512) as i64;
    b[104..112].copy_from_slice(&blocks.to_le_bytes()); // st_blocks
    b[112..116].copy_from_slice(&4096i32.to_le_bytes()); // st_blksize
    b
}

/// Encodes exact 2168-byte (`0x878`) Darwin `struct statfs64` (`bsd/sys/mount.h`).
fn encode_darwin_statfs64() -> [u8; 2168] {
    let mut s = [0u8; 2168];
    s[0..4].copy_from_slice(&4096u32.to_le_bytes()); // f_bsize
    s[4..8].copy_from_slice(&4096i32.to_le_bytes()); // f_iosize
    s[8..16].copy_from_slice(&131072u64.to_le_bytes()); // f_blocks
    s[16..24].copy_from_slice(&65536u64.to_le_bytes()); // f_bfree
    s[24..32].copy_from_slice(&65536u64.to_le_bytes()); // f_bavail
    s[32..40].copy_from_slice(&65536u64.to_le_bytes()); // f_files
    s[40..48].copy_from_slice(&32768u64.to_le_bytes()); // f_ffree
    s[48..52].copy_from_slice(&1i32.to_le_bytes()); // f_fsid.val[0]
    s[52..56].copy_from_slice(&1i32.to_le_bytes()); // f_fsid.val[1]
    s[56..60].copy_from_slice(&0u32.to_le_bytes()); // f_owner
    s[60..64].copy_from_slice(&0x1Au32.to_le_bytes()); // f_type (apfs)
    s[64..68].copy_from_slice(&0x0000_D000u32.to_le_bytes()); // MNT_LOCAL | MNT_ROOTFS | MNT_JOURNALED
    s[68..72].copy_from_slice(&1u32.to_le_bytes()); // f_fssubtype
    s[72..77].copy_from_slice(b"apfs\0");
    s[88..90].copy_from_slice(b"/\0");
    s[1112..1125].copy_from_slice(b"/dev/disk0s1\0");
    s
}

fn resolve_dirfd_path(proc: &BsdProcess, dirfd: i32, raw_path: &str) -> BsdResult<String> {
    if raw_path.starts_with('/') {
        return resolve_cwd_path("/", raw_path);
    }
    if dirfd == AT_FDCWD_DARWIN || dirfd == -100 {
        let cwd = proc.cwd.lock().clone();
        return resolve_cwd_path(&cwd, raw_path);
    }
    let base = proc.fds.lock().get_fd_path(dirfd)?;
    resolve_cwd_path(&base, raw_path)
}

fn map_sysctl_name_to_mib(name: &str) -> Option<&'static [i32]> {
    match name {
        "kern.ostype" => Some(&[1, 1]),
        "kern.osrelease" => Some(&[1, 2]),
        "kern.osrevision" => Some(&[1, 3]),
        "kern.version" => Some(&[1, 4]),
        "kern.maxvnodes" => Some(&[1, 5]),
        "kern.maxproc" => Some(&[1, 6]),
        "kern.maxfiles" => Some(&[1, 7]),
        "kern.argmax" => Some(&[1, 8]),
        "kern.securelevel" => Some(&[1, 9]),
        "kern.hostname" => Some(&[1, 10]),
        "kern.hostid" => Some(&[1, 11]),
        "kern.boottime" => Some(&[1, 21]),
        "kern.ngroups" => Some(&[1, 18]),
        "kern.saved_ids" => Some(&[1, 20]),
        "kern.osversion" => Some(&[1, 65]),
        "kern.usrstack64" => Some(&[1, 59]),
        "kern.osproductversion" => Some(&[1, 101]),
        "kern.bootargs" => Some(&[1, 102]),
        "kern.uuid" => Some(&[1, 103]),
        "kern.secure_kernel" => Some(&[1, 104]),
        "kern.singleuser" => Some(&[1, 105]),
        "kern.hv_vmm_present" => Some(&[1, 106]),
        "hw.machine" => Some(&[6, 1]),
        "hw.model" => Some(&[6, 2]),
        "hw.ncpu" => Some(&[6, 3]),
        "hw.byteorder" => Some(&[6, 4]),
        "hw.physmem" => Some(&[6, 5]),
        "hw.usermem" => Some(&[6, 6]),
        "hw.pagesize" | "hw.pagesize_compat" => Some(&[6, 7]),
        "hw.memsize" => Some(&[6, 240]),
        "hw.activecpu" | "hw.logicalcpu" | "hw.logicalcpu_max" | "hw.physicalcpu"
        | "hw.physicalcpu_max" => Some(&[6, 25]),
        "hw.cputype" => Some(&[6, 101]),
        "hw.cpusubtype" => Some(&[6, 102]),
        "hw.cpu64bit_capable" => Some(&[6, 103]),
        "hw.cpufamily" => Some(&[6, 104]),
        "hw.cachelinesize" | "hw.cachelinesize_compat" => Some(&[6, 105]),
        "hw.l1icachesize" | "hw.l1dcachesize" => Some(&[6, 106]),
        "hw.l2cachesize" => Some(&[6, 107]),
        "hw.packages" => Some(&[6, 108]),
        "hw.target" | "hw.product" => Some(&[6, 2]),
        "hw.optional.sse2"
        | "hw.optional.sse3"
        | "hw.optional.supplementalsse3"
        | "hw.optional.sse4_1"
        | "hw.optional.sse4_2"
        | "hw.optional.x86_64"
        | "hw.optional.floatingpoint"
        | "hw.optional.mmx" => Some(&[6, 103]),
        "hw.optional.avx1_0" | "hw.optional.avx2_0" | "hw.optional.avx512f" | "hw.optional.aes"
        | "hw.optional.rdrand" | "hw.optional.bmi1" | "hw.optional.bmi2" => Some(&[6, 109]),
        "machdep.cpu.brand_string" => Some(&[6, 110]),
        "security.mac.amfi.developer_mode_status" => Some(&[1, 106]),
        "security.mac.sandbox.sentinel" => Some(&[1, 107]),
        "vm.pagesize" => Some(&[6, 7]),
        _ => None,
    }
}

fn evaluate_sysctl_mib(proc: &BsdProcess, mib: &[i32], is_native: bool) -> BsdResult<(Vec<u8>, bool)> {
    if mib.len() < 2 {
        return Err(Errno::Einval);
    }
    match (mib[0], mib[1]) {
        (1, 1) => Ok((b"Darwin\0".to_vec(), false)),
        (1, 2) => Ok((if is_native { b"24.2.0\0".to_vec() } else { b"24.0.0\0".to_vec() }, false)),
        (1, 3) => Ok((199506i32.to_le_bytes().to_vec(), true)),
        (1, 4) => Ok((
            b"RXNU Kernel Version 4.0.0: Pure-Rust x86_64 Framekernel\0".to_vec(),
            false,
        )),
        (1, 5) => Ok((4096i32.to_le_bytes().to_vec(), true)),
        (1, 6) => Ok((512i32.to_le_bytes().to_vec(), true)),
        (1, 7) => Ok((4096i32.to_le_bytes().to_vec(), true)),
        (1, 8) => Ok(((262_144i32).to_le_bytes().to_vec(), true)), // KERN_ARGMAX
        (1, 9) => Ok((0i32.to_le_bytes().to_vec(), true)),
        (1, 10) => Ok((b"rxnu-q35.local\0".to_vec(), false)),
        (1, 11) => Ok((0i32.to_le_bytes().to_vec(), true)),
        (1, 14) => {
            if mib.len() == 2 && !is_native {
                Ok((proc.vfs.format_proc_table(), false))
            } else {
                let what = mib.get(2).copied().unwrap_or(0);
                let arg = mib.get(3).copied().unwrap_or(0);
                Ok((proc.vfs.encode_darwin_kinfo_procs(what, arg), false))
            }
        }
        (1, 18) => Ok((16i32.to_le_bytes().to_vec(), true)),
        (1, 20) => Ok((1i32.to_le_bytes().to_vec(), true)),
        (1, 21) => {
            let (sec, _) = rxnu_hal::time::wall_clock_unix_us();
            let mut tv = [0u8; 16];
            tv[0..8].copy_from_slice(&sec.saturating_sub(5).to_le_bytes());
            Ok((tv.to_vec(), false))
        }
        (1, 29) => Ok((256i32.to_le_bytes().to_vec(), true)), // KERN_MAXFILESPERPROC
        (1, 38) => {
            let target_pid = mib.get(2).copied().unwrap_or(proc.pid as i32) as u32;
            Ok((proc.vfs.encode_darwin_procargs2(target_pid)?, false))
        }
        (1, 59) => {
            let ustack = proc.user_stack_top.load(Ordering::Acquire);
            Ok((ustack.to_le_bytes().to_vec(), true))
        }
        (1, 65) => Ok((b"24C101\0".to_vec(), false)),
        (1, 101) => Ok((b"15.2\0".to_vec(), false)),
        (1, 102) => Ok((b"-v\0".to_vec(), false)),
        (1, 103) => Ok((b"52584E55-1502-4000-8000-001122334455\0".to_vec(), false)),
        (1, 104) | (1, 105) => Ok((0i32.to_le_bytes().to_vec(), true)),
        (1, 106) => Ok((1i32.to_le_bytes().to_vec(), true)),
        (1, 107) => Ok((b"\0".to_vec(), false)),
        (3, 1) => Ok((proc.vfs.format_df_table(), false)),
        (4, 17) => Ok((query_hw_ifconfig(), false)),
        (4, 18) => {
            let ip = if mib.len() >= 3 {
                (mib[2] as u32).to_be_bytes()
            } else {
                [10, 0, 3, 2]
            };
            let seq = if mib.len() >= 4 { mib[3] as u16 } else { 1 };
            let (ok, rtt_us) = execute_hw_ping(ip, seq);
            let mut b = Vec::with_capacity(16);
            b.extend_from_slice(&ok.to_le_bytes());
            b.extend_from_slice(&rtt_us.to_le_bytes());
            Ok((b, false))
        }
        (6, 1) => Ok((b"x86_64\0".to_vec(), false)),
        (6, 2) => Ok((b"MacPro7,1\0".to_vec(), false)),
        (6, 3) | (6, 25) => {
            let cpus = (online_cpu_count().max(1) as u64).to_le_bytes();
            Ok((cpus.to_vec(), true))
        }
        (6, 4) => Ok((1234i32.to_le_bytes().to_vec(), true)),
        (6, 5) | (6, 6) => Ok(((1024u64 * 1024 * 1024).to_le_bytes().to_vec(), true)),
        (6, 7) => Ok((4096u64.to_le_bytes().to_vec(), true)),
        (6, 24) => {
            if !is_native {
                let (arenas, heap_b) = kernel_heap_stats();
                let mut hw = Vec::with_capacity(32);
                hw.extend_from_slice(&(allocated_frame_count() as u64).to_le_bytes());
                hw.extend_from_slice(&(arenas as u64).to_le_bytes());
                hw.extend_from_slice(&(heap_b as u64).to_le_bytes());
                hw.extend_from_slice(&(online_cpu_count() as u64).to_le_bytes());
                Ok((hw, false))
            } else {
                // Standard Darwin `HW_MEMSIZE` IS `[6, 24]` (`1 GiB`)!
                Ok(((1024u64 * 1024 * 1024).to_le_bytes().to_vec(), true))
            }
        }
        (6, 240) => Ok(((1024u64 * 1024 * 1024).to_le_bytes().to_vec(), true)),
        (6, 101) => Ok((0x0100_0007u32.to_le_bytes().to_vec(), true)), // CPU_TYPE_X86_64
        (6, 102) => Ok((3u32.to_le_bytes().to_vec(), true)),           // CPU_SUBTYPE_X86_64_ALL
        (6, 103) => Ok((1u32.to_le_bytes().to_vec(), true)),
        (6, 104) => Ok((0x6B5A_4CD2u32.to_le_bytes().to_vec(), true)), // CPUFAMILY_INTEL_SKYLAKE
        (6, 105) => Ok((64u64.to_le_bytes().to_vec(), true)),
        (6, 106) => Ok((32768u64.to_le_bytes().to_vec(), true)),
        (6, 107) => Ok((262144u64.to_le_bytes().to_vec(), true)),
        (6, 108) => Ok((1u32.to_le_bytes().to_vec(), true)),
        (6, 109) => Ok((0u32.to_le_bytes().to_vec(), true)),
        (6, 110) => Ok((b"RXNU Virtual x86_64 CPU\0".to_vec(), false)),
        _ => Err(Errno::Enoent),
    }
}

fn write_sysctl_output(
    proc: &BsdProcess,
    oldp: u64,
    oldlenp: u64,
    val_bytes: &[u8],
    is_numeric: bool,
) -> BsdResult<i64> {
    let mut vm = proc.task.vm.lock();
    let caller_cap = if oldlenp != 0 {
        let b = vm
            .read_user_bytes(oldlenp, 8)
            .map_err(Errno::from_kern_return)?;
        Some(u64::from_le_bytes(b.try_into().unwrap()) as usize)
    } else {
        None
    };

    if oldp == 0 {
        let reported = if is_numeric {
            if let Some(cap) = caller_cap {
                if cap == 4 || cap == 8 {
                    cap
                } else {
                    val_bytes.len()
                }
            } else {
                val_bytes.len()
            }
        } else {
            val_bytes.len()
        };
        if oldlenp != 0 {
            vm.write_user_bytes(oldlenp, &(reported as u64).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        return Ok(0);
    }

    if is_numeric {
        let cap = caller_cap.unwrap_or(val_bytes.len());
        if cap == 4 && val_bytes.len() >= 4 {
            vm.write_user_bytes(oldp, &val_bytes[0..4])
                .map_err(Errno::from_kern_return)?;
            if oldlenp != 0 {
                vm.write_user_bytes(oldlenp, &4u64.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(0);
        } else if cap >= 8 && val_bytes.len() == 4 {
            let mut ext = [0u8; 8];
            ext[0..4].copy_from_slice(val_bytes);
            vm.write_user_bytes(oldp, &ext)
                .map_err(Errno::from_kern_return)?;
            if oldlenp != 0 {
                vm.write_user_bytes(oldlenp, &8u64.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(0);
        }
    }

    let copy_len = match caller_cap {
        Some(cap) => val_bytes.len().min(cap),
        None => val_bytes.len(),
    };
    if copy_len > 0 {
        vm.write_user_bytes(oldp, &val_bytes[..copy_len])
            .map_err(Errno::from_kern_return)?;
    }
    if oldlenp != 0 {
        vm.write_user_bytes(oldlenp, &(val_bytes.len() as u64).to_le_bytes())
            .map_err(Errno::from_kern_return)?;
    }
    if let Some(cap) = caller_cap {
        if cap < val_bytes.len() {
            return Err(Errno::Enomem);
        }
    }
    Ok(0)
}

#[derive(Default, Debug, Clone, Copy)]
pub struct SyscallStats {
    pub mach_traps: u64,
    pub bsd_syscalls: u64,
    pub mdep_traps: u64,
    pub spawned_children: u64,
}

pub struct XnuSyscallRouter {
    mig_server: Arc<IokitMigServer>,
    entropy_state: AtomicU64,
    next_activity_id: AtomicU64,
    active_proc_stack: IrqSpinLock<Vec<Arc<BsdProcess>>>,
    last_spawned_child: IrqSpinLock<Option<Arc<BsdProcess>>>,
}

impl XnuSyscallRouter {
    pub fn new(mig_server: Arc<IokitMigServer>) -> Arc<Self> {
        Arc::new(Self {
            mig_server,
            entropy_state: AtomicU64::new(0x9E37_79B9_7F4A_7C15),
            next_activity_id: AtomicU64::new(0x0001_0000),
            active_proc_stack: IrqSpinLock::new(Vec::new()),
            last_spawned_child: IrqSpinLock::new(None),
        })
    }

    pub fn push_active_process(&self, proc: Arc<BsdProcess>) {
        self.active_proc_stack.lock().push(proc);
    }

    pub fn pop_active_process(&self) -> Option<Arc<BsdProcess>> {
        self.active_proc_stack.lock().pop()
    }

    pub fn current_active_process(&self) -> Option<Arc<BsdProcess>> {
        self.active_proc_stack.lock().last().cloned()
    }

    pub fn resolve_page_fault(&self, cr2: u64, err_code: u64, cr3_phys: u64) -> bool {
        let matched = {
            let stack = self.active_proc_stack.lock();
            stack
                .iter()
                .rev()
                .find(|p| cr3_phys == 0 || p.cr3_phys() == cr3_phys)
                .cloned()
        };
        if let Some(p) = matched {
            p.task.vm.lock().handle_page_fault(cr2, err_code)
        } else {
            false
        }
    }

    pub fn take_last_spawned_child(&self) -> Option<Arc<BsdProcess>> {
        self.last_spawned_child.lock().take()
    }

    pub fn dispatch_active(&self, frame: &SyscallFrame, stats: &mut SyscallStats) -> SyscallAction {
        let Some(proc) = self.current_active_process() else {
            return SyscallAction::ReturnBsdError(Errno::Esrch.code());
        };
        self.dispatch(&proc, frame, stats)
    }

    fn log_abort_with_payload(&self, proc: &BsdProcess, is_520: bool, frame: &SyscallFrame) {
        let (ns, code, payload_va, payload_sz, str_va) = if is_520 {
            (
                frame.arg1_rsi,
                frame.arg2_rdx,
                frame.arg3_r10,
                (frame.arg4_r8 as usize).min(256),
                frame.arg5_r9,
            )
        } else {
            (
                frame.arg0_rdi,
                frame.arg1_rsi,
                frame.arg2_rdx,
                (frame.arg3_r10 as usize).min(256),
                frame.arg4_r8,
            )
        };
        let mut vm = proc.task.vm.lock();
        let msg = if str_va != 0 {
            vm.read_user_cstring(str_va, 256)
                .unwrap_or_else(|_| String::from("<unreadable>"))
        } else {
            String::new()
        };
        let mut payload_ascii = String::new();
        if payload_va != 0 && payload_sz > 0 {
            if let Ok(raw) = vm.read_user_bytes(payload_va, payload_sz) {
                for &b in &raw {
                    if (0x20..=0x7E).contains(&b) {
                        payload_ascii.push(b as char);
                    } else if !payload_ascii.ends_with(' ') && !payload_ascii.is_empty() {
                        payload_ascii.push(' ');
                    }
                }
            }
        }
        drop(vm);
        let comm = proc.comm.lock().clone();
        kprintln!(
            "  [abort_with_payload] pid={} ({}) ns={} code=0x{:x} str=\"{}\" payload=\"{}\"",
            proc.pid,
            comm,
            ns,
            code,
            msg,
            payload_ascii.trim()
        );
    }

    /// Evaluates `select` (`#93`/`#407`) or `pselect` (`#394`/`#395`) readiness WITHOUT mutating user
    /// bitmasks when `write_zero_on_empty == false` and `ready_bits == 0`, allowing `sched.rs` to
    /// suspend and restart `select` cleanly across timer slices!
    pub fn evaluate_select(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
        is_pselect: bool,
        write_zero_on_empty: bool,
    ) -> BsdResult<(i64, u64)> {
        pump_hw_network_io();
        let nfds = (frame.arg0_rdi as i32).clamp(0, 256) as usize;
        let rfds_va = frame.arg1_rsi;
        let wfds_va = frame.arg2_rdx;
        let efds_va = frame.arg3_r10;
        let timeout_va = frame.arg4_r8;

        let wait_ns = if timeout_va == 0 {
            5_000_000_000u64
        } else {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(timeout_va, 16)
                .map_err(Errno::from_kern_return)?;
            let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap()).max(0) as u64;
            // `xnu/bsd/sys/_types/_timeval.h`: on Darwin LP64, `timeval.tv_usec` (`__darwin_suseconds_t`)
            // is `int32_t` (`raw[8..12]`, followed by 4B uninitialized padding), whereas `timespec.tv_nsec` is `long` (`i64`)!
            let sub_ns = if is_pselect {
                i64::from_le_bytes(raw[8..16].try_into().unwrap()).max(0) as u64
            } else {
                (i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]).max(0) as u64)
                    .saturating_mul(1_000)
            };
            sec.saturating_mul(1_000_000_000).saturating_add(sub_ns)
        };

        let nbytes = ((nfds + 31) / 32) * 4;
        if nbytes == 0 {
            return Ok((0, wait_ns));
        }

        let (in_r, in_w, in_e) = {
            let mut vm = proc.task.vm.lock();
            let r = if rfds_va != 0 {
                vm.read_user_bytes(rfds_va, nbytes)
                    .map_err(Errno::from_kern_return)?
            } else {
                Vec::new()
            };
            let w = if wfds_va != 0 {
                vm.read_user_bytes(wfds_va, nbytes)
                    .map_err(Errno::from_kern_return)?
            } else {
                Vec::new()
            };
            let e = if efds_va != 0 {
                vm.read_user_bytes(efds_va, nbytes)
                    .map_err(Errno::from_kern_return)?
            } else {
                Vec::new()
            };
            (r, w, e)
        };

        let mut out_r = vec![0u8; nbytes];
        let mut out_w = vec![0u8; nbytes];
        let out_e = vec![0u8; nbytes];
        let mut total_bits = 0i64;

        {
            let fds_guard = proc.fds.lock();
            for fd in 0..nfds {
                let b_idx = fd / 8;
                let bit = 1u8 << (fd % 8);
                let want_r = !in_r.is_empty() && (in_r[b_idx] & bit) != 0;
                let want_w = !in_w.is_empty() && (in_w[b_idx] & bit) != 0;
                let want_e = !in_e.is_empty() && (in_e[b_idx] & bit) != 0;
                if !(want_r || want_w || want_e) {
                    continue;
                }
                let _ = fds_guard.get_fd_flags(fd as i32)?;
                let (rd_avail, wr_ok) = fds_guard.poll_fd_readiness(fd as i32);
                if want_r && rd_avail > 0 {
                    out_r[b_idx] |= bit;
                    total_bits += 1;
                }
                if want_w && wr_ok {
                    out_w[b_idx] |= bit;
                    total_bits += 1;
                }
            }
        }

        if total_bits > 0 || write_zero_on_empty || wait_ns == 0 {
            let mut vm = proc.task.vm.lock();
            if rfds_va != 0 {
                vm.write_user_bytes(rfds_va, &out_r)
                    .map_err(Errno::from_kern_return)?;
            }
            if wfds_va != 0 {
                vm.write_user_bytes(wfds_va, &out_w)
                    .map_err(Errno::from_kern_return)?;
            }
            if efds_va != 0 {
                vm.write_user_bytes(efds_va, &out_e)
                    .map_err(Errno::from_kern_return)?;
            }
        }
        Ok((total_bits, wait_ns))
    }

    /// Evaluates `poll` (`#230`/`#417`) readiness, returning `(ready_count, timeout_ns)`.
    pub fn evaluate_poll(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<(i64, u64)> {
        pump_hw_network_io();
        let fds_va = frame.arg0_rdi;
        let nfds = (frame.arg1_rsi as usize).min(64);
        let timeout_ms = frame.arg2_rdx as i32;
        let wait_ns = if timeout_ms < 0 {
            5_000_000_000u64
        } else {
            (timeout_ms as u64).saturating_mul(1_000_000)
        };
        if nfds == 0 {
            return Ok((0, wait_ns));
        }
        let mut raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(fds_va, nfds * 8)
            .map_err(Errno::from_kern_return)?;
        let mut ready_cnt = 0i64;
        {
            let fds_guard = proc.fds.lock();
            for chunk in raw.chunks_exact_mut(8) {
                let fd = i32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let events = i16::from_le_bytes([chunk[4], chunk[5]]);
                let mut revents = 0i16;
                if fd >= 0 {
                    if fds_guard.get_fd_flags(fd).is_err() {
                        revents = POLLNVAL;
                    } else {
                        let (rd_avail, wr_ok) = fds_guard.poll_fd_readiness(fd);
                        if (events & (POLLIN | POLLRDNORM)) != 0 && rd_avail > 0 {
                            revents |= events & (POLLIN | POLLRDNORM);
                        }
                        if (events & POLLOUT) != 0 && wr_ok {
                            revents |= POLLOUT;
                        }
                    }
                }
                chunk[6..8].copy_from_slice(&revents.to_le_bytes());
                if revents != 0 {
                    ready_cnt += 1;
                }
            }
        }
        proc.task
            .vm
            .lock()
            .write_user_bytes(fds_va, &raw)
            .map_err(Errno::from_kern_return)?;
        Ok((ready_cnt, wait_ns))
    }

    pub fn dispatch(
        &self,
        proc: &Arc<BsdProcess>,
        frame: &SyscallFrame,
        stats: &mut SyscallStats,
    ) -> SyscallAction {

        match decode_xnu_syscall(frame.raw_rax) {
            XnuSyscall::UnixBsd(SYS_SYSCALL) => {
                let target_num = (frame.arg0_rdi as u32) & 0x00FF_FFFF;
                if target_num == SYS_SYSCALL {
                    return SyscallAction::ReturnBsdError(Errno::Einval.code());
                }
                let stack_arg6 = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(frame.user_rsp.wrapping_add(8), 8)
                    .ok()
                    .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                    .unwrap_or(0);
                let shifted = SyscallFrame {
                    raw_rax: ((SYSCALL_CLASS_UNIX as u64) << SYSCALL_CLASS_SHIFT)
                        | (target_num as u64),
                    arg0_rdi: frame.arg1_rsi,
                    arg1_rsi: frame.arg2_rdx,
                    arg2_rdx: frame.arg3_r10,
                    arg3_r10: frame.arg4_r8,
                    arg4_r8: frame.arg5_r9,
                    arg5_r9: stack_arg6,
                    ..*frame
                };
                self.dispatch(proc, &shifted, stats)
            }
            XnuSyscall::IokitUserClientTrap => {
                stats.mach_traps += 1;
                let conn = PortName(frame.arg0_rdi as u32);
                let index = frame.arg1_rsi as u32;
                match self.mig_server.handle_fast_trap_100(
                    &proc.task,
                    conn,
                    index,
                    frame.arg2_rdx,
                    frame.arg3_r10,
                    frame.arg4_r8,
                    frame.arg5_r9,
                    0,
                    0,
                ) {
                    Ok(v) => SyscallAction::ReturnToUser(v as i64),
                    Err(kr) => SyscallAction::ReturnToUser(kr.code() as i64),
                }
            }
            XnuSyscall::MachTrap(num) => {
                stats.mach_traps += 1;
                let rc = self.handle_mach_trap(proc, num, frame);
                SyscallAction::ReturnToUser(rc)
            }
            XnuSyscall::UnixBsd(SYS_EXIT) => {
                stats.bsd_syscalls += 1;
                SyscallAction::ExitRing3Session((frame.arg0_rdi as i32) as i64)
            }
            XnuSyscall::UnixBsd(SYS_TERMINATE_WITH_PAYLOAD) => {
                stats.bsd_syscalls += 1;
                self.log_abort_with_payload(proc, true, frame);
                SyscallAction::ExitRing3Session(134)
            }
            XnuSyscall::UnixBsd(SYS_ABORT_WITH_PAYLOAD) => {
                stats.bsd_syscalls += 1;
                self.log_abort_with_payload(proc, false, frame);
                SyscallAction::ExitRing3Session(134)
            }
            XnuSyscall::UnixBsd(SYS_FORK) => {
                stats.bsd_syscalls += 1;
                let child_pid = proc.vfs.alloc_child_pid();
                let child = match proc.fork_cow_child(child_pid) {
                    Ok(c) => c,
                    Err(e) => return SyscallAction::ReturnBsdError(e.code()),
                };
                let gs_now = current_syscall_user_gs_base();
                let mut child_ctx =
                    frame.to_saved_ring3_context(proc.pid as u64, child.cr3_phys(), gs_now);
                child_ctx.rdx = 1; // Darwin x86_64 fork child: %rax = ppid, %rdx = 1, CF = 0!

                stats.spawned_children += 1;
                self.push_active_process(Arc::clone(&child));
                let child_exit = match run_forked_ring3_context(&child_ctx) {
                    Ok(rc) => rc,
                    Err(_) => {
                        let _ = self.pop_active_process();
                        return SyscallAction::ReturnBsdError(Errno::Eio.code());
                    }
                };
                let _ = self.pop_active_process();
                child.fds.lock().close_all();

                let encoded_wait_status = ((child_exit as i32) & 0xFF) << 8;
                proc.vfs.record_child_exit(child_pid, encoded_wait_status);
                proc.fds
                    .lock()
                    .notify_kqueues_proc_exit(child_pid, encoded_wait_status);
                *self.last_spawned_child.lock() = Some(child);

                SyscallAction::ReturnDualToUser(child_pid as i64, 0)
            }
            XnuSyscall::UnixBsd(SYS_EXECVE) => {
                stats.bsd_syscalls += 1;
                let (exec_path, args_vec, envs_vec) = {
                    let mut vm = proc.task.vm.lock();
                    let raw_ep = match vm.read_user_cstring(frame.arg0_rdi, 1024) {
                        Ok(s) => s,
                        Err(kr) => {
                            return SyscallAction::ReturnBsdError(Errno::from_kern_return(kr).code())
                        }
                    };
                    let cwd = proc.cwd.lock().clone();
                    let ep = match resolve_cwd_path(&cwd, &raw_ep) {
                        Ok(p) => p,
                        Err(e) => return SyscallAction::ReturnBsdError(e.code()),
                    };
                    let mut av = Vec::new();
                    if frame.arg1_rsi != 0 {
                        for idx in 0..128u64 {
                            let Ok(pb) = vm.read_user_bytes(frame.arg1_rsi + idx * 8, 8) else {
                                break;
                            };
                            let sp = u64::from_le_bytes(pb.try_into().unwrap());
                            if sp == 0 {
                                break;
                            }
                            if let Ok(s) = vm.read_user_cstring(sp, 4096) {
                                av.push(s);
                            }
                        }
                    }
                    if av.is_empty() {
                        av.push(ep.clone());
                    }
                    let mut ev = Vec::new();
                    if frame.arg2_rdx != 0 {
                        for idx in 0..128u64 {
                            let Ok(pb) = vm.read_user_bytes(frame.arg2_rdx + idx * 8, 8) else {
                                break;
                            };
                            let sp = u64::from_le_bytes(pb.try_into().unwrap());
                            if sp == 0 {
                                break;
                            }
                            if let Ok(s) = vm.read_user_cstring(sp, 4096) {
                                ev.push(s);
                            }
                        }
                    }
                    (ep, av, ev)
                };
                let argv_refs: Vec<&str> = args_vec.iter().map(|s| s.as_str()).collect();
                let envp_refs: Vec<&str> = if envs_vec.is_empty() {
                    vec!["PATH=/bin:/sbin:/usr/bin", "HOME=/var/root", "TERM=vt100"]
                } else {
                    envs_vec.iter().map(|s| s.as_str()).collect()
                };
                match proc.execve_replace_image(&exec_path, &argv_refs, &envp_refs) {
                    Ok(launch) => {
                        let _ = set_active_syscall_user_gs_base(0);
                        let new_ctx = rxnu_hal::arch::SavedRing3Context::new_entry(
                            launch.entry_rip,
                            launch.initial_user_rsp,
                            launch.mh_execute_header_vaddr,
                            proc.cr3_phys(),
                        );
                        SyscallAction::SwitchToRing3Context(new_ctx)
                    }
                    Err(e) => SyscallAction::ReturnBsdError(e.code()),
                }
            }
            XnuSyscall::UnixBsd(SYS_PIPE) => {
                stats.bsd_syscalls += 1;
                match proc.fds.lock().alloc_pipe_pair() {
                    Ok((rfd, wfd)) => SyscallAction::ReturnDualToUser(rfd as i64, wfd as u64),
                    Err(e) => SyscallAction::ReturnBsdError(e.code()),
                }
            }
            XnuSyscall::UnixBsd(SYS_SIGRETURN) => {
                stats.bsd_syscalls += 1;
                let uctx_ptr = frame.arg0_rdi;
                let raw = match proc.task.vm.lock().read_user_bytes(uctx_ptr, UContextWire::SIZE) {
                    Ok(b) => b,
                    Err(kr) => {
                        return SyscallAction::ReturnBsdError(Errno::from_kern_return(kr).code())
                    }
                };
                let gs_now = current_syscall_user_gs_base();
                match UContextWire::decode(&raw, proc.cr3_phys(), gs_now) {
                    Ok(uctx) => {
                        proc.signals.lock().blocked_mask = uctx.prev_blocked_mask;
                        SyscallAction::SwitchToRing3Context(uctx.ctx)
                    }
                    Err(e) => SyscallAction::ReturnBsdError(e.code()),
                }
            }
            XnuSyscall::UnixBsd(num) => {
                stats.bsd_syscalls += 1;
                match self.handle_bsd_syscall(proc, num, frame, stats) {
                    Ok(ret) => {
                        let deliverable = proc.signals.lock().take_next_deliverable();
                        if let Some((signo, act)) = deliverable {
                            let gs_now = current_syscall_user_gs_base();
                            let cr3 = proc.cr3_phys();
                            let prev_mask = {
                                let mut sigs = proc.signals.lock();
                                let pm = sigs.blocked_mask;
                                sigs.blocked_mask |= act.sa_mask | (1 << signo);
                                pm
                            };
                            let saved_ctx = frame.to_saved_ring3_context(ret as u64, cr3, gs_now);
                            let uctx_bytes = UContextWire {
                                ctx: saved_ctx,
                                prev_blocked_mask: prev_mask,
                            }
                            .encode();
                            let uctx_va = (frame
                                .user_rsp
                                .saturating_sub((UContextWire::SIZE as u64) + 128))
                                & !0xFu64;
                            let sig_rsp = (uctx_va - 16) & !0xFu64;
                            if proc
                                .task
                                .vm
                                .lock()
                                .write_user_bytes(uctx_va, &uctx_bytes)
                                .is_ok()
                            {
                                let mut sig_ctx = rxnu_hal::arch::SavedRing3Context::new_entry(
                                    act.handler_rip,
                                    sig_rsp - 8,
                                    signo as u64,
                                    cr3,
                                );
                                sig_ctx.rsi = uctx_va;
                                sig_ctx.user_gs_base = gs_now;
                                return SyscallAction::SwitchToRing3Context(sig_ctx);
                            }
                        }
                        SyscallAction::ReturnToUser(ret)
                    }
                    Err(errno) => SyscallAction::ReturnBsdError(errno.code()),
                }
            }
            XnuSyscall::MachineDep(MDEP_THREAD_FAST_SET_CTHREAD_SELF64) => {
                stats.mdep_traps += 1;
                match set_active_syscall_user_gs_base(frame.arg0_rdi) {
                    Ok(()) => {
                        *proc.cthread_tls_base.lock() = frame.arg0_rdi;
                        SyscallAction::ReturnToUser(0)
                    }
                    Err(_) => SyscallAction::ReturnToUser(KernReturn::InvalidAddress.code() as i64),
                }
            }
            XnuSyscall::MachineDep(5) | XnuSyscall::MachineDep(6) => {
                stats.mdep_traps += 1;
                SyscallAction::ReturnToUser(0)
            }
            XnuSyscall::MachineDep(_)
            | XnuSyscall::Diagnostics(_)
            | XnuSyscall::MachIpc(_)
            | XnuSyscall::Invalid { .. } => SyscallAction::ReturnBsdError(Errno::Enosys.code()),
        }
    }

    fn handle_mach_trap(&self, proc: &Arc<BsdProcess>, num: u32, frame: &SyscallFrame) -> i64 {
        match num {
            MACH_TRAP_KERNELRPC_VM_ALLOCATE => {
                let addr_va = frame.arg1_rsi;
                let size = frame.arg2_rdx as usize;
                let flags = frame.arg3_r10 as i32;
                let anywhere = (flags & 0x0001) != 0;
                let overwrite = (flags & 0x4000) != 0;
                let mut vm = proc.task.vm.lock();
                let hint = match vm.read_user_bytes(addr_va, 8) {
                    Ok(b) => u64::from_le_bytes(b.try_into().unwrap()),
                    Err(kr) => return kr.code() as i64,
                };
                if size == 0 {
                    if anywhere {
                        let _ = vm.write_user_bytes(addr_va, &0u64.to_le_bytes());
                    }
                    return KernReturn::Success.code() as i64;
                }
                match vm.map_mach_vm_anonymous_lazy(
                    hint,
                    anywhere,
                    overwrite,
                    size,
                    0,
                    VmProt::RW,
                ) {
                    Ok(va) => {
                        if let Err(kr) = vm.write_user_bytes(addr_va, &va.to_le_bytes()) {
                            return kr.code() as i64;
                        }
                        KernReturn::Success.code() as i64
                    }
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_KERNELRPC_VM_PURGABLE_CONTROL => {
                let state_va = frame.arg3_r10;
                if state_va != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(state_va, &0i32.to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_VM_DEALLOCATE => {
                let addr = frame.arg1_rsi;
                let size = frame.arg2_rdx;
                if size == 0 {
                    return KernReturn::Success.code() as i64;
                }
                let start = addr & !0xFFFu64;
                let end = (addr.saturating_add(size).saturating_add(0xFFF)) & !0xFFFu64;
                if end > start {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .unmap_range(start, (end - start) as usize);
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_TASK_DYLD_PROCESS_INFO_NOTIFY_GET => {
                let cnt_va = frame.arg1_rsi;
                if cnt_va != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(cnt_va, &0u32.to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_VM_PROTECT => {
                let addr = frame.arg1_rsi;
                let size = frame.arg2_rdx;
                if size == 0 {
                    return KernReturn::Success.code() as i64;
                }
                let prot_raw = (frame.arg4_r8 as i32) & 0x07;
                let Ok(prot) = VmProt::from_mach_prot(prot_raw) else {
                    return KernReturn::InvalidArgument.code() as i64;
                };
                let start = addr & !0xFFFu64;
                let end = (addr.saturating_add(size).saturating_add(0xFFF)) & !0xFFFu64;
                let mut vm = proc.task.vm.lock();
                let _ = vm.mprotect_region(start, (end - start) as usize, prot);
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_VM_MAP => {
                let addr_va = frame.arg1_rsi;
                let size = frame.arg2_rdx as usize;
                let mask = frame.arg3_r10;
                let flags = frame.arg4_r8 as i32;
                let cur_prot_raw = (frame.arg5_r9 as i32) & 0x07;
                let Ok(prot) = VmProt::from_mach_prot(cur_prot_raw) else {
                    return KernReturn::InvalidArgument.code() as i64;
                };
                let anywhere = (flags & 0x0001) != 0;
                let overwrite = (flags & 0x4000) != 0;
                let mut vm = proc.task.vm.lock();
                let hint = match vm.read_user_bytes(addr_va, 8) {
                    Ok(b) => u64::from_le_bytes(b.try_into().unwrap()),
                    Err(kr) => return kr.code() as i64,
                };
                if size == 0 {
                    return KernReturn::InvalidArgument.code() as i64;
                }
                match vm.map_mach_vm_anonymous_lazy(hint, anywhere, overwrite, size, mask, prot) {
                    Ok(va) => {
                        if let Err(kr) = vm.write_user_bytes(addr_va, &va.to_le_bytes()) {
                            return kr.code() as i64;
                        }
                        KernReturn::Success.code() as i64
                    }
                    Err(kr) => kr.code() as i64,
                }
            }
            MACH_TRAP_KERNELRPC_PORT_ALLOCATE => {
                let out_va = frame.arg2_rdx;
                let pname = proc.task.ipc.lock().allocate_receive_port();
                if let Err(kr) = proc
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(out_va, &pname.raw().to_le_bytes())
                {
                    return kr.code() as i64;
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_CONSTRUCT => {
                let opts_va = frame.arg1_rsi;
                let ctx_val = frame.arg2_rdx;
                let out_va = frame.arg3_r10;
                let opts_flags = if opts_va != 0 {
                    proc.task
                        .vm
                        .lock()
                        .read_user_bytes(opts_va, 4)
                        .ok()
                        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                        .unwrap_or(0)
                } else {
                    0
                };
                let pname = {
                    let mut ipc = proc.task.ipc.lock();
                    let p = ipc.allocate_receive_port();
                    // `MPO_INSERT_SEND_RIGHT` (0x10) in `osfmk/mach/mach_port.h`
                    if (opts_flags & 0x10) != 0 {
                        let _ = ipc.make_send_from_receive(p);
                    }
                    if ctx_val != 0 {
                        if let Ok(port_obj) = ipc.lookup_receive_or_send(p) {
                            port_obj.set_context(ctx_val);
                        }
                    }
                    p
                };
                if let Err(kr) = proc
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(out_va, &pname.raw().to_le_bytes())
                {
                    return kr.code() as i64;
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_DEALLOCATE | MACH_TRAP_KERNELRPC_PORT_DESTRUCT => {
                let name = PortName(frame.arg1_rsi as u32);
                if name.raw() != 0
                    && name != proc.task_self_port
                    && name != proc.thread_self_port
                    && name != proc.host_self_port
                {
                    let _ = proc.task.ipc.lock().deallocate_port(name);
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_MOD_REFS => {
                let name = PortName(frame.arg1_rsi as u32);
                let right = frame.arg2_rdx as u32;
                let delta = frame.arg3_r10 as i32;
                if name != proc.task_self_port
                    && name != proc.thread_self_port
                    && name != proc.host_self_port
                {
                    let _ = proc.task.ipc.lock().mod_refs(name, right, delta);
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_GUARD => {
                let name = PortName(frame.arg1_rsi as u32);
                let guard_ctx = frame.arg2_rdx;
                if let Ok(port_obj) = proc.task.ipc.lock().lookup_receive_or_send(name) {
                    port_obj.set_context(guard_ctx);
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_UNGUARD => {
                let name = PortName(frame.arg1_rsi as u32);
                if let Ok(port_obj) = proc.task.ipc.lock().lookup_receive_or_send(name) {
                    port_obj.set_context(0);
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_MOVE_MEMBER
            | MACH_TRAP_KERNELRPC_PORT_INSERT_RIGHT
            | MACH_TRAP_KERNELRPC_PORT_INSERT_MEMBER
            | MACH_TRAP_KERNELRPC_PORT_EXTRACT_MEMBER => KernReturn::Success.code() as i64,

            MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES | MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES_40 => {
                let flavor = frame.arg2_rdx as i32;
                let info_va = frame.arg3_r10;
                let cnt_va = frame.arg4_r8;
                let mut vm = proc.task.vm.lock();
                let max_words = vm
                    .read_user_bytes(cnt_va, 4)
                    .ok()
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
                    .unwrap_or(0)
                    .min(16);
                let mut words = vec![0u8; max_words * 4];
                if flavor == 1 && words.len() >= 4 {
                    words[0..4].copy_from_slice(&5u32.to_le_bytes()); // mpl_qlimit = 5
                }
                if info_va != 0 && !words.is_empty() {
                    let _ = vm.write_user_bytes(info_va, &words);
                }
                if cnt_va != 0 {
                    let _ = vm.write_user_bytes(cnt_va, &(max_words as u32).to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_KERNELRPC_PORT_TYPE => {
                let name = PortName(frame.arg1_rsi as u32);
                let out_va = frame.arg2_rdx;
                let ptype = proc
                    .task
                    .ipc
                    .lock()
                    .port_type_mask(name)
                    .unwrap_or(0x0003_0000);
                if let Err(kr) = proc
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(out_va, &ptype.to_le_bytes())
                {
                    return kr.code() as i64;
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_REPLY_PORT | MACH_TRAP_THREAD_GET_SPECIAL_REPLY_PORT => {
                let mut ipc = proc.task.ipc.lock();
                let p = ipc.allocate_receive_port();
                if num == MACH_TRAP_THREAD_GET_SPECIAL_REPLY_PORT {
                    let _ = ipc.make_send_once(p);
                }
                p.raw() as i64
            }
            MACH_TRAP_THREAD_SELF => proc.thread_self_port.raw() as i64,
            MACH_TRAP_TASK_SELF => proc.task_self_port.raw() as i64,
            MACH_TRAP_HOST_SELF => proc.host_self_port.raw() as i64,

            MACH_TRAP_SEMAPHORE_SIGNAL
            | MACH_TRAP_SEMAPHORE_SIGNAL_ALL
            | MACH_TRAP_SEMAPHORE_SIGNAL_THREAD
            | MACH_TRAP_SEMAPHORE_WAIT
            | MACH_TRAP_SEMAPHORE_WAIT_SIGNAL
            | MACH_TRAP_SEMAPHORE_TIMEDWAIT
            | MACH_TRAP_SWTCH_PRI
            | MACH_TRAP_SWTCH
            | MACH_TRAP_THREAD_SWITCH
            | MACH_TRAP_CLOCK_SLEEP => KernReturn::Success.code() as i64,

            MACH_TRAP_MACH_WAIT_UNTIL => {
                let target_ns = frame.arg0_rdi;
                let now = monotonic_ns();
                if target_ns > now {
                    let cap = now.saturating_add((target_ns - now).min(5_000_000));
                    while monotonic_ns() < cap {
                        pump_hw_network_io();
                        core::hint::spin_loop();
                    }
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_GENERATE_ACTIVITY_ID => {
                let count = (frame.arg1_rsi).max(1);
                let out_va = frame.arg2_rdx;
                let id = self.next_activity_id.fetch_add(count, Ordering::Relaxed);
                if out_va != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(out_va, &id.to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_TASK_NAME_FOR_PID | MACH_TRAP_TASK_FOR_PID => {
                let out_va = frame.arg2_rdx;
                if out_va != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(out_va, &proc.task_self_port.raw().to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_PID_FOR_TASK => {
                let out_va = frame.arg1_rsi;
                if out_va != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(out_va, &(proc.pid as i32).to_le_bytes());
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_MACH_TIMEBASE_INFO => {
                let out_va = frame.arg0_rdi;
                let mut tb = [0u8; 8];
                tb[0..4].copy_from_slice(&1u32.to_le_bytes());
                tb[4..8].copy_from_slice(&1u32.to_le_bytes());
                if let Err(kr) = proc.task.vm.lock().write_user_bytes(out_va, &tb) {
                    return kr.code() as i64;
                }
                KernReturn::Success.code() as i64
            }
            MACH_TRAP_MK_TIMER_CREATE => proc.task.ipc.lock().allocate_receive_port().raw() as i64,
            MACH_TRAP_MK_TIMER_DESTROY
            | MACH_TRAP_MK_TIMER_ARM
            | MACH_TRAP_MK_TIMER_CANCEL => KernReturn::Success.code() as i64,

            MACH_TRAP_HOST_CREATE_MACH_VOUCHER => {
                let recipes_va = frame.arg1_rsi;
                let recipes_sz = frame.arg2_rdx as usize;
                let out_voucher_va = frame.arg3_r10;
                if recipes_sz == 0 || recipes_sz > 4096 {
                    return KernReturn::InvalidArgument.code() as i64;
                }
                let recipe_bytes =
                    match proc.task.vm.lock().read_user_bytes(recipes_va, recipes_sz) {
                        Ok(b) => b,
                        Err(kr) => return kr.code() as i64,
                    };
                let vport = IpcPort::new_kobject(KernelObject::Voucher(Arc::new(recipe_bytes)));
                let vname = match proc.task.ipc.lock().insert_send_right(vport) {
                    Ok(n) => n,
                    Err(kr) => return kr.code() as i64,
                };
                if let Err(kr) = proc
                    .task
                    .vm
                    .lock()
                    .write_user_bytes(out_voucher_va, &vname.raw().to_le_bytes())
                {
                    return kr.code() as i64;
                }
                KernReturn::Success.code() as i64
            }

            MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE => {
                let vname = PortName(frame.arg0_rdi as u32);
                let out_recipe_va = frame.arg2_rdx;
                let inout_sz_va = frame.arg3_r10;

                let port = match proc.task.ipc.lock().lookup_send(vname) {
                    Ok(p) => p,
                    Err(kr) => return kr.code() as i64,
                };
                let KernelObject::Voucher(ref recipe) = *port.kobject() else {
                    return KernReturn::InvalidRight.code() as i64;
                };
                let sz_raw = match proc.task.vm.lock().read_user_bytes(inout_sz_va, 4) {
                    Ok(b) => b,
                    Err(kr) => return kr.code() as i64,
                };
                let max_sz =
                    u32::from_le_bytes([sz_raw[0], sz_raw[1], sz_raw[2], sz_raw[3]]) as usize;
                if recipe.len() > max_sz {
                    return KernReturn::NoSpace.code() as i64;
                }
                let mut vm = proc.task.vm.lock();
                if let Err(kr) = vm.write_user_bytes(out_recipe_va, recipe) {
                    return kr.code() as i64;
                }
                if let Err(kr) =
                    vm.write_user_bytes(inout_sz_va, &(recipe.len() as u32).to_le_bytes())
                {
                    return kr.code() as i64;
                }
                KernReturn::Success.code() as i64
            }

            MACH_TRAP_MACH_MSG | MACH_TRAP_MACH_MSG_OVERWRITE | MACH_TRAP_MACH_MSG2 => {
                // Verified against macOS 15.2 `libsystem_kernel.dylib` `_mach_msg2_internal @ 0xf5f5..0xf611`:
                // returning `0x0100_002F` triggers `libsystem_kernel`'s built-in one-time fallback to unpacked
                // `_mach_msg_trap` (`#31`) / `_mach_msg_overwrite_trap` (`#32`), while keeping `#47` active for M1–M22!
                if num == MACH_TRAP_MACH_MSG2
                    && proc.task.is_single_user_null_bootstrap()
                {
                    return 0x0100_002Fi64;
                }

                let msg_va = frame.arg0_rdi;
                let options = frame.arg1_rsi;
                let send_size = frame.arg2_rdx as usize;
                let rcv_limit = frame.arg3_r10 as usize;
                let rcv_port = PortName(frame.arg4_r8 as u32);

                let dst_msg_va = if num == MACH_TRAP_MACH_MSG_OVERWRITE {
                    let ov = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(frame.user_rsp.wrapping_add(16), 8)
                        .ok()
                        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                        .unwrap_or(0);
                    if ov != 0 {
                        ov
                    } else {
                        msg_va
                    }
                } else {
                    msg_va
                };

                let is_native_ipc = proc.task.is_single_user_null_bootstrap();
                if (options & 0x1) != 0 {
                    if send_size < MachMsgHeaderWire::SIZE || send_size > 65536 {
                        return if is_native_ipc {
                            0x1000_0010i64 // MACH_SEND_INVALID_HEADER (`osfmk/mach/message.h`)
                        } else {
                            KernReturn::InvalidArgument.code() as i64
                        };
                    }
                    let req = match proc.task.vm.lock().read_user_bytes(msg_va, send_size) {
                        Ok(b) => b,
                        Err(kr) => {
                            return if is_native_ipc {
                                0x1000_0002i64 // MACH_SEND_INVALID_DATA
                            } else {
                                kr.code() as i64
                            }
                        }
                    };
                    let Ok(hdr) = MachMsgHeaderWire::decode(&req) else {
                        return if is_native_ipc {
                            0x1000_0010i64 // MACH_SEND_INVALID_HEADER
                        } else {
                            KernReturn::MigBadArguments.code() as i64
                        };
                    };

                    let dest_port_res = proc.task.ipc.lock().lookup_receive_or_send(hdr.msgh_remote_port);
                    if is_native_ipc && dest_port_res.is_err() {
                        // `osfmk/ipc/ipc_kmsg.c`: `ipc_kmsg_copyin_header` returns `MACH_SEND_INVALID_DEST`
                        // when `msgh_remote_port` is `MACH_PORT_NULL` (0), `MACH_PORT_DEAD`, or unknown!
                        return 0x1000_0003i64;
                    }
                    let is_user_queue = dest_port_res
                        .map(|p| matches!(p.kobject(), KernelObject::None))
                        .unwrap_or(false);

                    if is_user_queue {
                        let res = proc.task.ipc.lock().post_message(
                            hdr.msgh_remote_port,
                            MachMessage {
                                msgh_bits: hdr.msgh_bits,
                                msgh_id: hdr.msgh_id,
                                remote_port: hdr.msgh_remote_port,
                                local_port: hdr.msgh_local_port,
                                payload: req[MachMsgHeaderWire::SIZE..].to_vec(),
                            },
                        );
                        if let Err(kr) = res {
                            return if is_native_ipc {
                                0x1000_0003i64 // MACH_SEND_INVALID_DEST
                            } else {
                                kr.code() as i64
                            };
                        }
                        if (options & 0x2) == 0 {
                            return KernReturn::Success.code() as i64;
                        }
                    } else {
                        let mut reply = self.mig_server.handle_request_packet(&proc.task, &req);
                        if is_native_ipc && reply.len() >= MachMsgHeaderWire::SIZE {
                            let orig_bits =
                                u32::from_le_bytes([reply[0], reply[1], reply[2], reply[3]]);
                            let copyout_bits = (orig_bits & 0x8000_0000) | (18u32 << 8);
                            let local_p = hdr.msgh_local_port.raw();
                            reply[0..4].copy_from_slice(&copyout_bits.to_le_bytes());
                            reply[8..12].copy_from_slice(&0u32.to_le_bytes());
                            reply[12..16].copy_from_slice(&local_p.to_le_bytes());
                        }
                        if (options & 0x2) != 0 {
                            if reply.len() > rcv_limit {
                                if is_native_ipc {
                                    if (options & 0x4) != 0 && rcv_limit >= 8 {
                                        let _ = proc.task.vm.lock().write_user_bytes(
                                            dst_msg_va + 4,
                                            &(reply.len() as u32).to_le_bytes(),
                                        );
                                    }
                                    return 0x1000_4004i64; // MACH_RCV_TOO_LARGE
                                }
                                return KernReturn::NoSpace.code() as i64;
                            }
                            let msg_sz = reply.len();
                            if is_native_ipc && rcv_limit > msg_sz {
                                let trailer_cap = (rcv_limit - msg_sz).min(68);
                                let mut trailer = vec![0u8; trailer_cap];
                                if trailer_cap >= 8 {
                                    trailer[4..8].copy_from_slice(&(trailer_cap as u32).to_le_bytes());
                                }
                                if trailer_cap >= 52 {
                                    // `mach_msg_audit_trailer_t`: `audit_token_t` at trailer[20..52]
                                    let uid = proc.euid.load(Ordering::Acquire);
                                    trailer[20..24].copy_from_slice(&uid.to_le_bytes());
                                    trailer[24..28].copy_from_slice(&uid.to_le_bytes());
                                    trailer[32..36].copy_from_slice(&uid.to_le_bytes());
                                    trailer[40..44].copy_from_slice(&proc.pid.to_le_bytes());
                                    trailer[44..48].copy_from_slice(&100_000u32.to_le_bytes());
                                    trailer[48..52].copy_from_slice(&1u32.to_le_bytes());
                                }
                                if trailer_cap >= 60 {
                                    let pctx = proc
                                        .task
                                        .ipc
                                        .lock()
                                        .lookup_receive_or_send(rcv_port)
                                        .map(|p| p.context())
                                        .unwrap_or(0);
                                    trailer[52..60].copy_from_slice(&pctx.to_le_bytes());
                                }
                                reply.extend_from_slice(&trailer);
                            }
                            if let Err(kr) =
                                proc.task.vm.lock().write_user_bytes(dst_msg_va, &reply)
                            {
                                return kr.code() as i64;
                            }
                        } else if is_native_ipc && hdr.msgh_local_port.raw() != 0 {
                            // `osfmk/ipc/ipc_kmsg.c`: caller split `MACH_SEND_MSG` and `MACH_RCV_MSG`
                            // into two `mach_msg` calls (e.g. `libdispatch` / `libxpc` synchronous RPC
                            // using `thread_get_special_reply_port()`): enqueue the kernel MIG reply on
                            // `hdr.msgh_local_port` so the subsequent `MACH_RCV_MSG` dequeues it!
                            if reply.len() >= MachMsgHeaderWire::SIZE {
                                if let Ok(rep_hdr) = MachMsgHeaderWire::decode(&reply) {
                                    let _ = proc.task.ipc.lock().post_message(
                                        hdr.msgh_local_port,
                                        MachMessage {
                                            msgh_bits: rep_hdr.msgh_bits,
                                            msgh_id: rep_hdr.msgh_id,
                                            remote_port: hdr.msgh_local_port,
                                            local_port: PortName::NULL,
                                            payload: reply[MachMsgHeaderWire::SIZE..].to_vec(),
                                        },
                                    );
                                }
                            }
                        }
                        return KernReturn::Success.code() as i64;
                    }
                }

                if (options & 0x2) != 0 {
                    let msg_opt = match proc.task.ipc.lock().try_recv_message(rcv_port) {
                        Ok(m) => m,
                        Err(kr) => {
                            return if is_native_ipc {
                                0x1000_4002i64 // MACH_RCV_INVALID_NAME (`osfmk/mach/message.h`)
                            } else {
                                kr.code() as i64
                            }
                        }
                    };
                    let Some(msg) = msg_opt else {
                        if is_native_ipc && (options & 0x0100) == 0 {
                            let _ = proc.task.ipc.lock().deallocate_port(rcv_port);
                            return 0x1000_4009i64; // MACH_RCV_PORT_DIED (`osfmk/ipc/ipc_mqueue.c`)
                        }
                        return 0x1000_4003i64; // MACH_RCV_TIMED_OUT
                    };
                    let mut wire =
                        Vec::with_capacity(MachMsgHeaderWire::SIZE + msg.payload.len());
                    MachMsgHeaderWire {
                        msgh_bits: msg.msgh_bits,
                        msgh_size: 0,
                        msgh_remote_port: msg.local_port,
                        msgh_local_port: msg.remote_port,
                        msgh_voucher_port: 0,
                        msgh_id: msg.msgh_id,
                    }
                    .encode(&mut wire);
                    wire.extend_from_slice(&msg.payload);
                    finalize_mach_msg_size(&mut wire);
                    if wire.len() > rcv_limit {
                        if is_native_ipc {
                            if (options & 0x4) != 0 && rcv_limit >= 8 {
                                let _ = proc.task.vm.lock().write_user_bytes(
                                    dst_msg_va + 4,
                                    &(wire.len() as u32).to_le_bytes(),
                                );
                            }
                            return 0x1000_4004i64; // MACH_RCV_TOO_LARGE
                        }
                        return KernReturn::NoSpace.code() as i64;
                    }
                    let msg_sz = wire.len();
                    if is_native_ipc && rcv_limit > msg_sz {
                        let trailer_cap = (rcv_limit - msg_sz).min(68);
                        let mut trailer = vec![0u8; trailer_cap];
                        if trailer_cap >= 8 {
                            trailer[4..8].copy_from_slice(&(trailer_cap as u32).to_le_bytes());
                        }
                        if trailer_cap >= 52 {
                            let uid = proc.euid.load(Ordering::Acquire);
                            trailer[20..24].copy_from_slice(&uid.to_le_bytes());
                            trailer[24..28].copy_from_slice(&uid.to_le_bytes());
                            trailer[32..36].copy_from_slice(&uid.to_le_bytes());
                            trailer[40..44].copy_from_slice(&proc.pid.to_le_bytes());
                            trailer[44..48].copy_from_slice(&100_000u32.to_le_bytes());
                            trailer[48..52].copy_from_slice(&1u32.to_le_bytes());
                        }
                        if trailer_cap >= 60 {
                            let pctx = proc
                                .task
                                .ipc
                                .lock()
                                .lookup_receive_or_send(rcv_port)
                                .map(|p| p.context())
                                .unwrap_or(0);
                            trailer[52..60].copy_from_slice(&pctx.to_le_bytes());
                        }
                        wire.extend_from_slice(&trailer);
                    }
                    if let Err(kr) = proc.task.vm.lock().write_user_bytes(dst_msg_va, &wire) {
                        return kr.code() as i64;
                    }
                    return KernReturn::Success.code() as i64;
                }

                KernReturn::InvalidArgument.code() as i64
            }
            _ => {
                if proc.task.is_single_user_null_bootstrap() {
                    let c = ENOSYS_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
                    if c < 32 {
                        kprintln!(
                            "  [rxnu-mach-enosys] pid={} trap=#{} rip=0x{:x} rdi=0x{:x} rsi=0x{:x}",
                            proc.pid,
                            num,
                            frame.user_rip,
                            frame.arg0_rdi,
                            frame.arg1_rsi
                        );
                    }
                }
                KernReturn::NotSupported.code() as i64
            }
        }
    }

    fn handle_bsd_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        stats: &mut SyscallStats,
    ) -> BsdResult<i64> {
        let is_native = proc.task.is_single_user_null_bootstrap();

        match num {
            SYS_GETPID => Ok(proc.pid as i64),
            SYS_GETPPID => Ok(proc.ppid as i64),
            SYS_THREAD_SELFID_BSD => Ok(proc.main_tid() as i64),
            SYS_GETUID => Ok(proc.uid as i64),
            SYS_GETEUID => Ok(proc.euid.load(Ordering::Acquire) as i64),
            SYS_GETGID => Ok(proc.gid.load(Ordering::Acquire) as i64),
            SYS_GETEGID => Ok(proc.egid.load(Ordering::Acquire) as i64),
            SYS_SETUID | SYS_SETEUID => {
                proc.euid.store(frame.arg0_rdi as u32, Ordering::Release);
                Ok(0)
            }
            SYS_SETREUID => {
                let euid = frame.arg1_rsi as u32;
                if euid != u32::MAX {
                    proc.euid.store(euid, Ordering::Release);
                }
                Ok(0)
            }
            SYS_SETGID | SYS_SETEGID => {
                let g = frame.arg0_rdi as u32;
                if num == SYS_SETGID {
                    proc.gid.store(g, Ordering::Release);
                }
                proc.egid.store(g, Ordering::Release);
                Ok(0)
            }
            SYS_SETREGID => {
                let rg = frame.arg0_rdi as u32;
                let eg = frame.arg1_rsi as u32;
                if rg != u32::MAX {
                    proc.gid.store(rg, Ordering::Release);
                }
                if eg != u32::MAX {
                    proc.egid.store(eg, Ordering::Release);
                }
                Ok(0)
            }
            SYS_GETGROUPS => {
                let max_cnt = frame.arg0_rdi as usize;
                let list_va = frame.arg1_rsi;
                let gid = proc.gid.load(Ordering::Acquire);
                if max_cnt == 0 {
                    return Ok(1);
                }
                if list_va != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(list_va, &gid.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(1)
            }
            SYS_SETGROUPS
            | SYS_INITGROUPS
            | SYS_SETTID
            | SYS_SETSGROUPS
            | SYS_SETWGROUPS
            | SYS_SETTID_WITH_PID => Ok(0),
            SYS_GETTID => {
                if frame.arg0_rdi != 0 {
                    let _ = proc.task.vm.lock().write_user_bytes(
                        frame.arg0_rdi,
                        &proc.euid.load(Ordering::Acquire).to_le_bytes(),
                    );
                }
                if frame.arg1_rsi != 0 {
                    let _ = proc.task.vm.lock().write_user_bytes(
                        frame.arg1_rsi,
                        &proc.egid.load(Ordering::Acquire).to_le_bytes(),
                    );
                }
                Ok(0)
            }
            SYS_GETSGROUPS | SYS_GETWGROUPS => Ok(0),
            SYS_GETLOGIN => {
                let buf_va = frame.arg0_rdi;
                let max_len = (frame.arg1_rsi as usize).min(64);
                let login = b"root\0";
                if buf_va != 0 && max_len >= login.len() {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, login)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_SETLOGIN => Ok(0),
            SYS_UMASK | SYS_UMASK_EXTENDED => Ok(0o022),
            SYS_GETDTABLESIZE => Ok(1024),
            SYS_SETPRIORITY | SYS_GETPRIORITY => Ok(0),
            SYS_GETPGRP => Ok(proc.pgid.load(Ordering::Acquire) as i64),
            SYS_GETPGID => {
                let raw_pid = frame.arg0_rdi as i32;
                if raw_pid == 0 || (raw_pid as u32) == proc.pid {
                    Ok(proc.pgid.load(Ordering::Acquire) as i64)
                } else {
                    Ok(raw_pid as i64)
                }
            }
            SYS_GETSID => Ok(proc.sid.load(Ordering::Acquire) as i64),
            SYS_SETPGID => {
                let raw_pid = frame.arg0_rdi as i32;
                let raw_pgid = frame.arg1_rsi as i32;
                if raw_pid < 0 || raw_pgid < 0 {
                    return Err(Errno::Einval);
                }
                let target_pid = if raw_pid == 0 {
                    proc.pid
                } else {
                    raw_pid as u32
                };
                let new_pgid = if raw_pgid == 0 {
                    target_pid
                } else {
                    raw_pgid as u32
                };
                if target_pid == proc.pid {
                    proc.pgid.store(new_pgid, Ordering::Release);
                    Ok(0)
                } else {
                    proc.vfs.set_pid_pgid(target_pid, new_pgid)?;
                    Ok(0)
                }
            }
            SYS_SETSID => {
                proc.sid.store(proc.pid, Ordering::Release);
                proc.pgid.store(proc.pid, Ordering::Release);
                Ok(proc.pid as i64)
            }
            SYS_ISSETUGID => Ok(0),

            SYS_GETRLIMIT => {
                let resource = (frame.arg0_rdi as u32) & !0x1000;
                let rlp_va = frame.arg1_rsi;
                let (cur, max): (u64, u64) = match resource {
                    3 => (8 * 1024 * 1024, 64 * 1024 * 1024), // RLIMIT_STACK
                    4 => (0, 0x7FFF_FFFF_FFFF_FFFF),          // RLIMIT_CORE
                    8 => (1024, 10240),                       // RLIMIT_NOFILE
                    _ => (0x7FFF_FFFF_FFFF_FFFF, 0x7FFF_FFFF_FFFF_FFFF),
                };
                let mut rl = [0u8; 16];
                rl[0..8].copy_from_slice(&cur.to_le_bytes());
                rl[8..16].copy_from_slice(&max.to_le_bytes());
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(rlp_va, &rl)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_SETRLIMIT | SYS_PROC_RLIMIT_CONTROL => Ok(0),

            SYS_GETRUSAGE => {
                let ru_va = frame.arg1_rsi;
                if ru_va != 0 {
                    let mut ru = [0u8; 144];
                    ru[8..16].copy_from_slice(&1000i64.to_le_bytes()); // ru_utime.tv_usec
                    ru[32..40].copy_from_slice(&(2i64 * 1024 * 1024).to_le_bytes()); // ru_maxrss
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ru_va, &ru)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_SETITIMER | SYS_GETITIMER => {
                let out_va = if num == SYS_SETITIMER {
                    frame.arg2_rdx
                } else {
                    frame.arg1_rsi
                };
                if out_va != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(out_va, &[0u8; 32])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_OPEN | SYS_OPEN_NOCANCEL | SYS_OPEN_EXTENDED | SYS_OPEN_DPROTECTED_NP => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                let flags = frame.arg1_rsi as i32;
                let fd = proc.fds.lock().open(&path, flags)?;
                Ok(fd as i64)
            }
            SYS_GUARDED_OPEN_NP | SYS_GUARDED_OPEN_DPROTECTED_NP => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                let flags = frame.arg3_r10 as i32;
                let fd = proc.fds.lock().open(&path, flags)?;
                Ok(fd as i64)
            }
            SYS_OPENAT | SYS_OPENAT_NOCANCEL | SYS_OPENAT_DPROTECTED_NP => {
                let dirfd = frame.arg0_rdi as i32;
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let path = resolve_dirfd_path(proc, dirfd, &raw_path)?;
                let flags = frame.arg2_rdx as i32;
                let fd = proc.fds.lock().open(&path, flags)?;
                Ok(fd as i64)
            }

            SYS_SYMLINK => {
                let (target, raw_link) = {
                    let mut vm = proc.task.vm.lock();
                    let t = vm
                        .read_user_cstring(frame.arg0_rdi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    let l = vm
                        .read_user_cstring(frame.arg1_rsi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    (t, l)
                };
                let cwd = proc.cwd.lock().clone();
                let link_path = resolve_cwd_path(&cwd, &raw_link)?;
                proc.vfs.insert_symlink(&link_path, &target)?;
                Ok(0)
            }
            SYS_SYMLINKAT => {
                let (target, raw_link) = {
                    let mut vm = proc.task.vm.lock();
                    let t = vm
                        .read_user_cstring(frame.arg0_rdi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    let l = vm
                        .read_user_cstring(frame.arg2_rdx, 1024)
                        .map_err(Errno::from_kern_return)?;
                    (t, l)
                };
                let link_path = resolve_dirfd_path(proc, frame.arg1_rsi as i32, &raw_link)?;
                proc.vfs.insert_symlink(&link_path, &target)?;
                Ok(0)
            }

            SYS_READLINK => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let buf_va = frame.arg1_rsi;
                let bufsiz = (frame.arg2_rdx as usize).min(4096);
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                let target = proc.vfs.readlink(&path)?;
                let tb = target.as_bytes();
                let copy_len = tb.len().min(bufsiz);
                if copy_len > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &tb[..copy_len])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(copy_len as i64)
            }
            SYS_READLINKAT => {
                let dirfd = frame.arg0_rdi as i32;
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let buf_va = frame.arg2_rdx;
                let bufsiz = (frame.arg3_r10 as usize).min(4096);
                let path = resolve_dirfd_path(proc, dirfd, &raw_path)?;
                let target = proc.vfs.readlink(&path)?;
                let tb = target.as_bytes();
                let copy_len = tb.len().min(bufsiz);
                if copy_len > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &tb[..copy_len])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(copy_len as i64)
            }
            SYS_FREADLINK => {
                let p = proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?;
                let target = proc.vfs.readlink(&p)?;
                let tb = target.as_bytes();
                let copy_len = tb.len().min((frame.arg2_rdx as usize).min(4096));
                if copy_len > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg1_rsi, &tb[..copy_len])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(copy_len as i64)
            }

            SYS_MKDIR | SYS_MKDIR_EXTENDED => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                proc.vfs.mkdir(&path)?;
                Ok(0)
            }
            SYS_MKDIRAT => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let path = resolve_dirfd_path(proc, frame.arg0_rdi as i32, &raw_path)?;
                proc.vfs.mkdir(&path)?;
                Ok(0)
            }

            SYS_RMDIR => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                proc.vfs.rmdir(&path)?;
                Ok(0)
            }

            SYS_UNLINK => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                proc.vfs.unlink(&path)?;
                Ok(0)
            }
            SYS_UNLINKAT => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let path = resolve_dirfd_path(proc, frame.arg0_rdi as i32, &raw_path)?;
                if (frame.arg2_rdx as i32 & AT_REMOVEDIR_DARWIN) != 0 {
                    proc.vfs.rmdir(&path)?;
                } else {
                    proc.vfs.unlink(&path)?;
                }
                Ok(0)
            }

            SYS_RENAME => {
                let (old_raw, new_raw) = {
                    let mut vm = proc.task.vm.lock();
                    let o = vm
                        .read_user_cstring(frame.arg0_rdi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    let n = vm
                        .read_user_cstring(frame.arg1_rsi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    (o, n)
                };
                let cwd = proc.cwd.lock().clone();
                let old_p = resolve_cwd_path(&cwd, &old_raw)?;
                let new_p = resolve_cwd_path(&cwd, &new_raw)?;
                proc.vfs.rename(&old_p, &new_p)?;
                Ok(0)
            }
            SYS_RENAMEAT | SYS_RENAMEATX_NP => {
                let (old_raw, new_raw) = {
                    let mut vm = proc.task.vm.lock();
                    let o = vm
                        .read_user_cstring(frame.arg1_rsi, 1024)
                        .map_err(Errno::from_kern_return)?;
                    let n = vm
                        .read_user_cstring(frame.arg3_r10, 1024)
                        .map_err(Errno::from_kern_return)?;
                    (o, n)
                };
                let old_p = resolve_dirfd_path(proc, frame.arg0_rdi as i32, &old_raw)?;
                let new_p = resolve_dirfd_path(proc, frame.arg2_rdx as i32, &new_raw)?;
                proc.vfs.rename(&old_p, &new_p)?;
                Ok(0)
            }

            SYS_CHDIR | SYS_PTHREAD_CHDIR => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cur_cwd = proc.cwd.lock().clone();
                let norm = resolve_cwd_path(&cur_cwd, &raw_path)?;
                let resolved = proc.vfs.resolve_path_with_symlinks(&norm, true)?;
                match proc.vfs.lookup_ex(&resolved, false)? {
                    VfsEntry::Directory(_) => {
                        *proc.cwd.lock() = resolved;
                        Ok(0)
                    }
                    _ => Err(Errno::Enotdir),
                }
            }
            SYS_FCHDIR | SYS_PTHREAD_FCHDIR => {
                let p = proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?;
                let resolved = proc.vfs.resolve_path_with_symlinks(&p, true)?;
                match proc.vfs.lookup_ex(&resolved, false)? {
                    VfsEntry::Directory(_) => {
                        *proc.cwd.lock() = resolved;
                        Ok(0)
                    }
                    _ => Err(Errno::Enotdir),
                }
            }

            SYS_GETCWD => {
                if is_native {
                    // On real Darwin XNU, BSD `#304` is `__psynch_cvsignal`!
                    return Ok(0);
                }
                let buf_va = frame.arg0_rdi;
                let max_sz = frame.arg1_rsi as usize;
                let cwd = proc.cwd.lock().clone();
                if cwd.len() + 1 > max_sz {
                    return Err(Errno::Einval);
                }
                let mut bytes = cwd.into_bytes();
                bytes.push(0);
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(buf_va, &bytes)
                    .map_err(Errno::from_kern_return)?;
                Ok(buf_va as i64)
            }

            SYS_ACCESS | SYS_ACCESS_EXTENDED | SYS_CHMOD | SYS_CHMOD_EXTENDED | SYS_CHOWN
            | SYS_LCHOWN | SYS_CHFLAGS | SYS_UTIMES => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let norm = resolve_cwd_path(&cwd, &raw_path)?;
                let follow = num != SYS_LCHOWN;
                let _ = proc.vfs.lookup_ex(&norm, follow)?;
                Ok(0)
            }
            SYS_FACCESSAT | SYS_FCHMODAT | SYS_FCHOWNAT => {
                let dirfd = frame.arg0_rdi as i32;
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let flag = if num == SYS_FCHOWNAT {
                    frame.arg4_r8 as i32
                } else {
                    frame.arg3_r10 as i32
                };
                let follow = (flag & (AT_SYMLINK_NOFOLLOW_DARWIN | AT_SYMLINK_NOFOLLOW_ANY_DARWIN)) == 0;
                let norm = resolve_dirfd_path(proc, dirfd, &raw_path)?;
                let _ = proc.vfs.lookup_ex(&norm, follow)?;
                Ok(0)
            }
            SYS_FCHMOD | SYS_FCHMOD_EXTENDED | SYS_FCHOWN | SYS_FCHFLAGS | SYS_FUTIMES
            | SYS_FLOCK | SYS_FSYNC | SYS_FSYNC_NOCANCEL | SYS_FDATASYNC | SYS_SYNC => Ok(0),

            SYS_STAT64
            | SYS_LSTAT64
            | SYS_STAT64_EXTENDED
            | SYS_LSTAT64_EXTENDED
            | SYS_STAT
            | SYS_LSTAT
            | SYS_STAT_EXTENDED
            | SYS_LSTAT_EXTENDED => {
                let follow_leaf = matches!(
                    num,
                    SYS_STAT64 | SYS_STAT64_EXTENDED | SYS_STAT | SYS_STAT_EXTENDED
                );
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let stat_va = frame.arg1_rsi;
                let cwd = proc.cwd.lock().clone();
                let norm = resolve_cwd_path(&cwd, &raw_path)?;
                let info = proc.vfs.stat_path_ex(&norm, follow_leaf)?;
                let wire = encode_darwin_stat64_info(
                    info,
                    proc.euid.load(Ordering::Acquire),
                    proc.egid.load(Ordering::Acquire),
                );
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(stat_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_FSTATAT64 | SYS_FSTATAT => {
                let dirfd = frame.arg0_rdi as i32;
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let stat_va = frame.arg2_rdx;
                let flag = frame.arg3_r10 as i32;
                let follow_leaf =
                    (flag & (AT_SYMLINK_NOFOLLOW_DARWIN | AT_SYMLINK_NOFOLLOW_ANY_DARWIN)) == 0;
                let norm = resolve_dirfd_path(proc, dirfd, &raw_path)?;
                let info = proc.vfs.stat_path_ex(&norm, follow_leaf)?;
                let wire = encode_darwin_stat64_info(
                    info,
                    proc.euid.load(Ordering::Acquire),
                    proc.egid.load(Ordering::Acquire),
                );
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(stat_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_FSTAT64 | SYS_FSTAT64_EXTENDED | SYS_FSTAT | SYS_FSTAT_EXTENDED => {
                let fd = frame.arg0_rdi as i32;
                let stat_va = frame.arg1_rsi;
                let info = proc.fds.lock().stat_fd_ex(fd)?;
                let wire = encode_darwin_stat64_info(
                    info,
                    proc.euid.load(Ordering::Acquire),
                    proc.egid.load(Ordering::Acquire),
                );
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(stat_va, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_STATFS64 | SYS_STATFS => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let norm = resolve_cwd_path(&cwd, &raw_path)?;
                let _ = proc.vfs.stat_path_ex(&norm, true)?;
                let wire = encode_darwin_statfs64();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(frame.arg1_rsi, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_FSTATFS64 | SYS_FSTATFS => {
                let _ = proc.fds.lock().stat_fd_ex(frame.arg0_rdi as i32)?;
                let wire = encode_darwin_statfs64();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(frame.arg1_rsi, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_GETFSSTAT64 | SYS_GETFSSTAT => {
                let buf_va = frame.arg0_rdi;
                let bufsize = frame.arg1_rsi as usize;
                if buf_va != 0 && bufsize >= 2168 {
                    let wire = encode_darwin_statfs64();
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &wire)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(1)
            }

            SYS_GETATTRLIST => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let opts = frame.arg4_r8 as u32;
                let follow = (opts & 0x1) == 0; // FSOPT_NOFOLLOW = 1
                let cwd = proc.cwd.lock().clone();
                let norm = resolve_cwd_path(&cwd, &raw_path)?;
                let _ = proc.vfs.stat_path_ex(&norm, follow)?;
                Err(Errno::Enotsup)
            }
            SYS_FGETATTRLIST => {
                let _ = proc.fds.lock().stat_fd_ex(frame.arg0_rdi as i32)?;
                Err(Errno::Enotsup)
            }
            SYS_GETATTRLISTAT => {
                let dirfd = frame.arg0_rdi as i32;
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg1_rsi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let opts = frame.arg5_r9 as u32;
                let follow = (opts & 0x1) == 0;
                let norm = resolve_dirfd_path(proc, dirfd, &raw_path)?;
                let _ = proc.vfs.stat_path_ex(&norm, follow)?;
                Err(Errno::Enotsup)
            }
            SYS_SETATTRLIST | SYS_FSETATTRLIST | SYS_SETATTRLISTAT | SYS_GETATTRLISTBULK => {
                Err(Errno::Enotsup)
            }

            SYS_GETXATTR | SYS_FGETXATTR => Err(Errno::Enoattr),
            SYS_FLISTXATTR => Ok(0),
            SYS_SETXATTR | SYS_FSETXATTR | SYS_REMOVEXATTR | SYS_FREMOVEXATTR => Ok(0),

            SYS_PATHCONF | SYS_FPATHCONF => {
                let name = frame.arg1_rsi as i32;
                let v = match name {
                    4 => 255,   // _PC_NAME_MAX
                    5 => 1024,  // _PC_PATH_MAX
                    6 => 16384, // _PC_PIPE_BUF
                    11 => 1,    // _PC_CASE_SENSITIVE
                    _ => 1024,
                };
                Ok(v)
            }
            SYS_FSGETPATH | SYS_FSGETPATH_EXT => Err(Errno::Enotsup),
            SYS_FSCTL | SYS_FFSCTL => Err(Errno::Enotsup),

            SYS_GETDIRENTRIES64 => {
                let fd = frame.arg0_rdi as i32;
                let buf_va = frame.arg1_rsi;
                let bufsize = (frame.arg2_rdx as usize).min(65536);
                let basep_va = frame.arg3_r10;
                let (bytes, base_off) = proc.fds.lock().read_direntries64(fd, bufsize)?;
                let mut vm = proc.task.vm.lock();
                if !bytes.is_empty() {
                    vm.write_user_bytes(buf_va, &bytes)
                        .map_err(Errno::from_kern_return)?;
                }
                if basep_va != 0 {
                    vm.write_user_bytes(basep_va, &base_off.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(bytes.len() as i64)
            }

            SYS_DUP => {
                let nfd = proc.fds.lock().dup_from(frame.arg0_rdi as i32, 0)?;
                Ok(nfd as i64)
            }
            SYS_DUP2 => {
                let nfd = proc
                    .fds
                    .lock()
                    .dup2(frame.arg0_rdi as i32, frame.arg1_rsi as i32)?;
                Ok(nfd as i64)
            }

            SYS_FCNTL | SYS_FCNTL_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let cmd = frame.arg1_rsi as i32;
                let arg = frame.arg2_rdx;
                match cmd {
                    F_DUPFD | F_DUPFD_CLOEXEC => {
                        let min_fd = (arg as i32).max(0);
                        let nfd = proc.fds.lock().dup_from(fd, min_fd)?;
                        Ok(nfd as i64)
                    }
                    F_GETFD | F_SETFD => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
                        Ok(0)
                    }
                    F_GETFL => Ok(proc.fds.lock().get_fd_flags(fd)? as i64),
                    F_SETFL => {
                        proc.fds.lock().set_fd_flags(fd, arg as i32)?;
                        Ok(0)
                    }
                    F_GETPATH | F_GETPATH_NOFIRMLINK => {
                        let p = proc.fds.lock().get_fd_path(fd)?;
                        let mut bytes = p.into_bytes();
                        bytes.push(0);
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(arg, &bytes)
                            .map_err(Errno::from_kern_return)?;
                        Ok(0)
                    }
                    F_ADDSIGS
                    | F_ADDFILESIGS
                    | F_ADDFILESIGS_FOR_DYLD_SIM
                    | F_ADDFILESIGS_RETURN
                    | F_ADDFILESIGS_INFO => {
                        let info = proc.fds.lock().stat_fd_ex(fd)?;
                        if (cmd == F_ADDFILESIGS_RETURN || cmd == F_ADDFILESIGS_INFO) && arg != 0 {
                            let covered_end: u64 = info.size.max(0x4000_0000);
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(arg, &covered_end.to_le_bytes())
                                .map_err(Errno::from_kern_return)?;
                        }
                        Ok(0)
                    }
                    F_CHECK_LV
                    | F_SPECULATIVE_READ
                    | F_FINDSIGS
                    | F_RDADVISE
                    | F_NOCACHE
                    | F_GLOBAL_NOCACHE
                    | F_SINGLE_WRITER
                    | F_BARRIERFSYNC => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
                        Ok(0)
                    }
                    _ => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
                        if cmd >= 40 {
                            Ok(0)
                        } else {
                            Err(Errno::Einval)
                        }
                    }
                }
            }

            SYS_SELECT | SYS_SELECT_NOCANCEL | SYS_PSELECT | SYS_PSELECT_NOCANCEL => {
                let is_p = num == SYS_PSELECT || num == SYS_PSELECT_NOCANCEL;
                let (mut ready, wait_ns) = self.evaluate_select(proc, frame, is_p, false)?;
                if ready == 0 && wait_ns > 0 {
                    let deadline = monotonic_ns().saturating_add(wait_ns.min(25_000_000));
                    while monotonic_ns() < deadline {
                        pump_hw_network_io();
                        let (r_now, _) = self.evaluate_select(proc, frame, is_p, false)?;
                        if r_now > 0 {
                            return Ok(r_now);
                        }
                        core::hint::spin_loop();
                    }
                    let (r_final, _) = self.evaluate_select(proc, frame, is_p, true)?;
                    ready = r_final;
                }
                Ok(ready)
            }

            SYS_POLL | SYS_POLL_NOCANCEL => {
                let (mut ready, wait_ns) = self.evaluate_poll(proc, frame)?;
                if ready == 0 && wait_ns > 0 {
                    let deadline = monotonic_ns().saturating_add(wait_ns.min(25_000_000));
                    while monotonic_ns() < deadline {
                        pump_hw_network_io();
                        let (r_now, _) = self.evaluate_poll(proc, frame)?;
                        if r_now > 0 {
                            ready = r_now;
                            break;
                        }
                        core::hint::spin_loop();
                    }
                }
                Ok(ready)
            }

            SYS_CLOSE | SYS_CLOSE_NOCANCEL | SYS_GUARDED_CLOSE_NP => {
                proc.fds.lock().close(frame.arg0_rdi as i32)?;
                pump_hw_network_io();
                Ok(0)
            }

            SYS_READ | SYS_READ_NOCANCEL => {
                pump_hw_network_io();
                let fd = frame.arg0_rdi as i32;
                let ubuf = frame.arg1_rsi;
                let len = (frame.arg2_rdx as usize).min(65536);
                let mut kbuf = vec![0u8; len];
                let n = proc.fds.lock().read(fd, &mut kbuf)?;
                if n > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ubuf, &kbuf[..n])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(n as i64)
            }

            SYS_READV | SYS_READV_NOCANCEL => {
                pump_hw_network_io();
                let fd = frame.arg0_rdi as i32;
                let iov_va = frame.arg1_rsi;
                let iovcnt = (frame.arg2_rdx as usize).min(64);
                let raw_iov = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(iov_va, iovcnt * 16)
                    .map_err(Errno::from_kern_return)?;
                let mut total = 0usize;
                for chunk in raw_iov.chunks_exact(16) {
                    let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let ilen = (u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize)
                        .min(65536);
                    if ilen == 0 {
                        continue;
                    }
                    let mut kbuf = vec![0u8; ilen];
                    match proc.fds.lock().read(fd, &mut kbuf) {
                        Ok(n) => {
                            if n > 0 {
                                proc.task
                                    .vm
                                    .lock()
                                    .write_user_bytes(base, &kbuf[..n])
                                    .map_err(Errno::from_kern_return)?;
                                total += n;
                            }
                            if n < ilen {
                                break;
                            }
                        }
                        Err(e) => {
                            if total > 0 {
                                break;
                            }
                            return Err(e);
                        }
                    }
                }
                Ok(total as i64)
            }

            SYS_WRITE | SYS_WRITE_NOCANCEL | SYS_GUARDED_WRITE_NP => {
                let fd = frame.arg0_rdi as i32;
                let (ubuf, len) = if num == SYS_GUARDED_WRITE_NP {
                    (frame.arg2_rdx, (frame.arg3_r10 as usize).min(65536))
                } else {
                    (frame.arg1_rsi, (frame.arg2_rdx as usize).min(65536))
                };
                let kbuf = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(ubuf, len)
                    .map_err(Errno::from_kern_return)?;
                let n = proc.fds.lock().write(fd, &kbuf)?;
                pump_hw_network_io();
                Ok(n as i64)
            }

            SYS_WRITEV | SYS_WRITEV_NOCANCEL | SYS_GUARDED_WRITEV_NP => {
                let fd = frame.arg0_rdi as i32;
                let (iov_va, iovcnt) = if num == SYS_GUARDED_WRITEV_NP {
                    (frame.arg2_rdx, (frame.arg3_r10 as usize).min(64))
                } else {
                    (frame.arg1_rsi, (frame.arg2_rdx as usize).min(64))
                };
                let raw_iov = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(iov_va, iovcnt * 16)
                    .map_err(Errno::from_kern_return)?;
                let mut total = 0usize;
                for chunk in raw_iov.chunks_exact(16) {
                    let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let ilen = (u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize)
                        .min(65536);
                    if ilen == 0 {
                        continue;
                    }
                    let kbuf = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(base, ilen)
                        .map_err(Errno::from_kern_return)?;
                    let n = proc.fds.lock().write(fd, &kbuf)?;
                    total += n;
                    if n < ilen {
                        break;
                    }
                }
                pump_hw_network_io();
                Ok(total as i64)
            }

            SYS_LSEEK => {
                let pos = proc.fds.lock().lseek(
                    frame.arg0_rdi as i32,
                    frame.arg1_rsi as i64,
                    frame.arg2_rdx as i32,
                )?;
                Ok(pos as i64)
            }

            SYS_MUNMAP => {
                let addr = frame.arg0_rdi;
                let len = frame.arg1_rsi as usize;
                if len == 0 {
                    return Err(Errno::Einval);
                }
                let start = addr & !0xFFFu64;
                let end = (addr.saturating_add(len as u64).saturating_add(0xFFF)) & !0xFFFu64;
                proc.task
                    .vm
                    .lock()
                    .unmap_range(start, (end - start) as usize)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_MPROTECT => {
                let addr = frame.arg0_rdi;
                let len = frame.arg1_rsi;
                if len == 0 {
                    return Ok(0);
                }
                let start = addr & !0xFFFu64;
                let end = (addr.saturating_add(len).saturating_add(0xFFF)) & !0xFFFu64;
                let prot = VmProt::from_mach_prot((frame.arg2_rdx as i32) & 0x07)
                    .map_err(Errno::from_kern_return)?;
                proc.task
                    .vm
                    .lock()
                    .mprotect_region(start, (end - start) as usize, prot)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_MADVISE | SYS_MINCORE | SYS_MLOCK | SYS_MUNLOCK | SYS_MLOCKALL
            | SYS_MUNLOCKALL | SYS_MINHERIT | SYS_MSYNC | SYS_MSYNC_NOCANCEL => Ok(0),

            SYS_FTRUNCATE => {
                proc.fds
                    .lock()
                    .ftruncate(frame.arg0_rdi as i32, frame.arg1_rsi as usize)?;
                Ok(0)
            }
            SYS_TRUNCATE => {
                let raw_path = proc
                    .task
                    .vm
                    .lock()
                    .read_user_cstring(frame.arg0_rdi, 1024)
                    .map_err(Errno::from_kern_return)?;
                let cwd = proc.cwd.lock().clone();
                let path = resolve_cwd_path(&cwd, &raw_path)?;
                let fd = proc.fds.lock().open(&path, 0x0002)?;
                let res = proc.fds.lock().ftruncate(fd, frame.arg1_rsi as usize);
                let _ = proc.fds.lock().close(fd);
                res?;
                Ok(0)
            }

            SYS_PREAD | SYS_PREAD_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let ubuf = frame.arg1_rsi;
                let len = (frame.arg2_rdx as usize).min(65536);
                let off = frame.arg3_r10 as usize;
                let mut kbuf = vec![0u8; len];
                let n = proc.fds.lock().pread(fd, &mut kbuf, off)?;
                if n > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ubuf, &kbuf[..n])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(n as i64)
            }

            SYS_PWRITE | SYS_PWRITE_NOCANCEL | SYS_GUARDED_PWRITE_NP => {
                let fd = frame.arg0_rdi as i32;
                let (ubuf, len, off) = if num == SYS_GUARDED_PWRITE_NP {
                    (
                        frame.arg2_rdx,
                        (frame.arg3_r10 as usize).min(65536),
                        frame.arg4_r8 as usize,
                    )
                } else {
                    (
                        frame.arg1_rsi,
                        (frame.arg2_rdx as usize).min(65536),
                        frame.arg3_r10 as usize,
                    )
                };
                let kbuf = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(ubuf, len)
                    .map_err(Errno::from_kern_return)?;
                let n = proc.fds.lock().pwrite(fd, &kbuf, off)?;
                Ok(n as i64)
            }

            SYS_PREADV | SYS_PREADV_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let iov_va = frame.arg1_rsi;
                let iovcnt = (frame.arg2_rdx as usize).min(64);
                let mut off = frame.arg3_r10 as usize;
                let raw_iov = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(iov_va, iovcnt * 16)
                    .map_err(Errno::from_kern_return)?;
                let mut total = 0usize;
                for chunk in raw_iov.chunks_exact(16) {
                    let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let ilen = (u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize)
                        .min(65536);
                    if ilen == 0 {
                        continue;
                    }
                    let mut kbuf = vec![0u8; ilen];
                    let n = proc.fds.lock().pread(fd, &mut kbuf, off)?;
                    if n > 0 {
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(base, &kbuf[..n])
                            .map_err(Errno::from_kern_return)?;
                        off += n;
                        total += n;
                    }
                    if n < ilen {
                        break;
                    }
                }
                Ok(total as i64)
            }
            SYS_PWRITEV | SYS_PWRITEV_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let iov_va = frame.arg1_rsi;
                let iovcnt = (frame.arg2_rdx as usize).min(64);
                let mut off = frame.arg3_r10 as usize;
                let raw_iov = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(iov_va, iovcnt * 16)
                    .map_err(Errno::from_kern_return)?;
                let mut total = 0usize;
                for chunk in raw_iov.chunks_exact(16) {
                    let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                    let ilen = (u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize)
                        .min(65536);
                    if ilen == 0 {
                        continue;
                    }
                    let kbuf = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(base, ilen)
                        .map_err(Errno::from_kern_return)?;
                    let n = proc.fds.lock().pwrite(fd, &kbuf, off)?;
                    off += n;
                    total += n;
                }
                Ok(total as i64)
            }

            SYS_GETTIMEOFDAY => {
                let tv_va = frame.arg0_rdi;
                let (sec, usec) = rxnu_hal::time::wall_clock_unix_us();
                if tv_va != 0 {
                    let mut out = [0u8; 16];
                    out[0..8].copy_from_slice(&sec.to_le_bytes());
                    out[8..12].copy_from_slice(&usec.to_le_bytes());
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(tv_va, &out)
                        .map_err(Errno::from_kern_return)?;
                }
                if frame.arg1_rsi != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg1_rsi, &[0u8; 8]);
                }
                Ok(0)
            }
            SYS_NTP_GETTIME => {
                if frame.arg0_rdi != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg0_rdi, &[0u8; 72]);
                }
                Ok(0)
            }

            SYS_NANOSLEEP => {
                if is_native {
                    // On real Darwin XNU, BSD `#240` is `listxattr` (`0` extended attributes)!
                    return Ok(0);
                }
                let req_va = frame.arg0_rdi;
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(req_va, 16)
                    .map_err(Errno::from_kern_return)?;
                let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap()).max(0) as u64;
                let nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap()).max(0) as u64;
                let wait_ns = (sec * 1_000_000_000 + nsec).min(50_000_000);
                let deadline = monotonic_ns().saturating_add(wait_ns);
                while monotonic_ns() < deadline {
                    pump_hw_network_io();
                    core::hint::spin_loop();
                }
                Ok(0)
            }

            SYS_SEMWAIT_SIGNAL | SYS_SEMWAIT_SIGNAL_NOCANCEL => {
                let sec = (frame.arg4_r8 as i64).max(0) as u64;
                let nsec = (frame.arg5_r9 as i64).max(0) as u64;
                let wait_ns = sec
                    .saturating_mul(1_000_000_000)
                    .saturating_add(nsec)
                    .min(20_000_000);
                let deadline = monotonic_ns().saturating_add(wait_ns);
                while monotonic_ns() < deadline {
                    pump_hw_network_io();
                    core::hint::spin_loop();
                }
                Ok(0)
            }

            SYS_MMAP => {
                let addr = frame.arg0_rdi;
                let len = frame.arg1_rsi as usize;
                let prot_raw = (frame.arg2_rdx as i32) & 0x07;
                let flags = frame.arg3_r10 as i32;
                let fd = frame.arg4_r8 as i32;
                let file_off = frame.arg5_r9;

                if len == 0 {
                    return Err(Errno::Einval);
                }
                let prot = VmProt::from_mach_prot(prot_raw).map_err(Errno::from_kern_return)?;
                let is_fixed = (flags & MAP_FIXED) != 0;

                let mapped_va = if (flags & MAP_ANON) != 0 {
                    proc.task
                        .vm
                        .lock()
                        .map_mmap_anonymous_lazy(addr, is_fixed, len, prot)
                        .map_err(Errno::from_kern_return)?
                } else {
                    let source = proc.fds.lock().get_file_page_source(fd)?;
                    let valid_bytes = source
                        .file_len()
                        .saturating_sub(file_off)
                        .min(len as u64);
                    proc.task
                        .vm
                        .lock()
                        .map_mmap_file_lazy(
                            addr,
                            is_fixed,
                            len,
                            prot,
                            source,
                            file_off,
                            valid_bytes,
                        )
                        .map_err(Errno::from_kern_return)?
                };
                Ok(mapped_va as i64)
            }

            SYS_SYSCTL => {
                let name_ptr = frame.arg0_rdi;
                let namelen = frame.arg1_rsi as usize;
                let oldp = frame.arg2_rdx;
                let oldlenp = frame.arg3_r10;
                let newp = frame.arg4_r8;
                let newlen = frame.arg5_r9 as usize;
                if !(2..=12).contains(&namelen) {
                    return Err(Errno::Einval);
                }
                let raw_mib = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(name_ptr, namelen * 4)
                    .map_err(Errno::from_kern_return)?;
                let mut mib = Vec::with_capacity(namelen);
                for ch in raw_mib.chunks_exact(4) {
                    mib.push(i32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]));
                }

                // `CTL_SYSCTL` `[0, 3]` (`sysctl.name2oid`) used by `libsystem_c` `sysctlbyname()`!
                if mib[0] == 0 && mib[1] == 3 {
                    if newp == 0 || newlen == 0 || newlen > 256 {
                        return Err(Errno::Einval);
                    }
                    let raw_str = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(newp, newlen)
                        .map_err(Errno::from_kern_return)?;
                    let clean_end = raw_str.iter().position(|&b| b == 0).unwrap_or(raw_str.len());
                    let s = core::str::from_utf8(&raw_str[..clean_end])
                        .map_err(|_| Errno::Einval)?;
                    let oid = map_sysctl_name_to_mib(s).ok_or(Errno::Enoent)?;
                    let mut oid_bytes = Vec::with_capacity(oid.len() * 4);
                    for &v in oid {
                        oid_bytes.extend_from_slice(&v.to_le_bytes());
                    }
                    return write_sysctl_output(proc, oldp, oldlenp, &oid_bytes, false);
                }

                let (val_bytes, is_num) = evaluate_sysctl_mib(proc, &mib, is_native)?;
                write_sysctl_output(proc, oldp, oldlenp, &val_bytes, is_num)
            }

            SYS_SYSCTLBYNAME => {
                let name_ptr = frame.arg0_rdi;
                let namelen = (frame.arg1_rsi as usize).min(256);
                let oldp = frame.arg2_rdx;
                let oldlenp = frame.arg3_r10;
                if name_ptr == 0 || namelen == 0 {
                    return Err(Errno::Einval);
                }
                let raw_str = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(name_ptr, namelen)
                    .map_err(Errno::from_kern_return)?;
                let clean_end = raw_str.iter().position(|&b| b == 0).unwrap_or(raw_str.len());
                let s = core::str::from_utf8(&raw_str[..clean_end]).map_err(|_| Errno::Einval)?;
                let oid = map_sysctl_name_to_mib(s).ok_or(Errno::Enoent)?;
                let (val_bytes, is_num) = evaluate_sysctl_mib(proc, oid, is_native)?;
                write_sysctl_output(proc, oldp, oldlenp, &val_bytes, is_num)
            }

            SYS_PROC_INFO | SYS_PROC_INFO_EXTENDED_ID => {
                let callnum = frame.arg0_rdi as i32;
                let pid = frame.arg1_rsi as i32;
                let flavor = frame.arg2_rdx as i32;
                let buf_va = frame.arg4_r8;
                let bufsize = if buf_va == 0 {
                    0
                } else {
                    (frame.arg5_r9 as usize).min(65536)
                };
                let (bytes, ret) = proc.vfs.query_proc_info(callnum, pid, flavor, bufsize)?;
                if buf_va != 0 && !bytes.is_empty() {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(buf_va, &bytes)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(ret)
            }

            SYS_BSDTHREAD_REGISTER => {
                if !is_native {
                    return Ok(0);
                }
                *proc.pthread_reg.lock() = PthreadRegistration {
                    threadstart: frame.arg0_rdi,
                    wqthread: frame.arg1_rsi,
                    pthsize: frame.arg2_rdx as u32,
                    stack_addr_hint: 0x0000_7000_0000_0000,
                    targetconc_ptr: frame.arg3_r10,
                    dispatchqueue_offset: frame.arg5_r9 as u32,
                };
                if frame.arg3_r10 != 0 && (frame.arg4_r8 as usize) >= 0x2c {
                    let hint: u64 = 0x0000_7000_0000_0000;
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg3_r10 + 0x24, &hint.to_le_bytes());
                }
                Ok(0x4000_00DF)
            }
            SYS_WORKQ_OPEN | SYS_WORKQ_KERNRETURN | SYS_BSDTHREAD_CTL => Ok(0),
            SYS_KQUEUE_WORKLOOP_CTL => Ok(0),
            SYS_WORK_INTERVAL_CTL => Err(Errno::Enotsup),

            SYS_PSYNCH_MUTEXWAIT => Ok(((frame.arg1_rsi as u32 & !0x7) | 1) as i64),
            SYS_PSYNCH_MUTEXDROP
            | SYS_PSYNCH_RW_RDLOCK
            | SYS_PSYNCH_RW_WRLOCK
            | SYS_PSYNCH_RW_UNLOCK
            | SYS_PSYNCH_RW_UNLOCK2 => Ok((frame.arg1_rsi as u32) as i64),
            297..=300 | SYS_PSYNCH_CVBROAD | SYS_PSYNCH_CVWAIT | SYS_PSYNCH_CVCLRPREPOST => Ok(0),
            SYS_ULOCK_WAIT_BSD | SYS_ULOCK_WAKE_BSD | SYS_ULOCK_WAIT2_BSD => Ok(0),

            SYS_PTHREAD_KILL | SYS_DISABLE_THREADSIGNAL | SYS_PTHREAD_MARKCANCEL => Ok(0),
            SYS_PTHREAD_CANCELED => {
                if frame.arg0_rdi == 0 {
                    Err(Errno::Einval)
                } else {
                    Ok(0)
                }
            }
            SYS_PTHREAD_SIGMASK => {
                let how = frame.arg0_rdi as i32;
                let set_uptr = frame.arg1_rsi;
                let oset_uptr = frame.arg2_rdx;
                let prev = proc.signals.lock().blocked_mask;
                if set_uptr != 0 {
                    let b = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(set_uptr, 4)
                        .map_err(Errno::from_kern_return)?;
                    let mask = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    let mut sigs = proc.signals.lock();
                    match how {
                        1 => sigs.blocked_mask |= mask,
                        2 => sigs.blocked_mask &= !mask,
                        3 => sigs.blocked_mask = mask,
                        _ => return Err(Errno::Einval),
                    }
                }
                if oset_uptr != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(oset_uptr, &prev.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_SIGALTSTACK => {
                if frame.arg1_rsi != 0 {
                    let mut oss = [0u8; 24];
                    oss[16..20].copy_from_slice(&4i32.to_le_bytes()); // SS_DISABLE
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg1_rsi, &oss)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_SIGPENDING => {
                if frame.arg0_rdi != 0 {
                    let p = proc.signals.lock().pending_mask;
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg0_rdi, &p.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_CSOPS | SYS_CSOPS_AUDITTOKEN => {
                let op = frame.arg1_rsi as u32;
                let uaddr = frame.arg2_rdx;
                let usize_b = frame.arg3_r10 as usize;
                match op {
                    0 => {
                        if uaddr != 0 && usize_b >= 4 {
                            let flags: u32 = 0x2400_0001; // CS_VALID | CS_PLATFORM_BINARY | CS_SIGNED
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(uaddr, &flags.to_le_bytes())
                                .map_err(Errno::from_kern_return)?;
                        }
                        Ok(0)
                    }
                    5 => {
                        if uaddr != 0 && usize_b > 0 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(uaddr, &vec![0u8; usize_b.min(20)])
                                .map_err(Errno::from_kern_return)?;
                        }
                        Ok(0)
                    }
                    17 => {
                        if uaddr != 0 && usize_b >= 4 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(uaddr, &1u32.to_le_bytes())
                                .map_err(Errno::from_kern_return)?;
                        }
                        Ok(0)
                    }
                    7 | 8 | 11 | 14 | 16 => Err(Errno::Einval),
                    _ => {
                        if uaddr != 0 && usize_b > 0 {
                            let _ = proc
                                .task
                                .vm
                                .lock()
                                .write_user_bytes(uaddr, &vec![0u8; usize_b.min(64)]);
                        }
                        Ok(0)
                    }
                }
            }
            SYS_CSRCTL => {
                if frame.arg0_rdi == 1 && frame.arg1_rsi != 0 && (frame.arg2_rdx as usize) >= 4 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg1_rsi, &0u32.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            380..=390 | 424..=426 => Ok(0),
            538 | 539 => {
                // `task_inspect_for_pid` (#538) / `task_read_for_pid` (#539): write task port to `*t` (%rdx)
                if frame.arg2_rdx != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(frame.arg2_rdx, &proc.task_self_port.raw().to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_GETHOSTUUID => {
                let uuid: [u8; 16] = [
                    0x52, 0x58, 0x4E, 0x55, 0x15, 0x02, 0x40, 0x00, 0x80, 0x00, 0x00, 0x11, 0x22,
                    0x33, 0x44, 0x55,
                ];
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(frame.arg0_rdi, &uuid)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_KDEBUG_TYPEFILTER => Err(Errno::Einval),
            SYS_KDEBUG_TRACE_STRING | SYS_KDEBUG_TRACE64 | SYS_KDEBUG_TRACE => Ok(0),
            SYS_SHM_OPEN => Err(Errno::Enoent),
            SYS_NECP_OPEN
            | SYS_NECP_CLIENT_ACTION
            | SYS_NECP_MATCH_POLICY
            | SYS_NECP_SESSION_OPEN
            | SYS_NECP_SESSION_ACTION => Err(Errno::Enosys),
            SYS_IOPOLICYSYS
            | SYS_PROCESS_POLICY
            | SYS_LEDGER
            | SYS_AUDITON
            | SYS_GETAUID
            | SYS_GETAUDIT_ADDR
            | SYS_AUDIT_SESSION_SELF
            | SYS_KAS_INFO
            | SYS_MEMORYSTATUS_CONTROL
            | SYS_MEMORYSTATUS_GET_LEVEL
            | SYS_MEMORYSTATUS_AVAILABLE_MEMORY
            | SYS_TELEMETRY
            | SYS_PROC_UUID_POLICY
            | SYS_SFI_CTL
            | SYS_COALITION
            | SYS_COALITION_INFO
            | SYS_PROC_TRACE_LOG
            | SYS_PERSONA
            | SYS_REGISTER_UEXC_HANDLER
            | SYS_NET_QOS_GUIDELINE
            | SYS_OS_FAULT_WITH_PAYLOAD
            | SYS_LOG_DATA
            | SYS_OBJC_BP_ASSIST_CFG_NP
            | SYS_DEBUG_SYSCALL_REJECT
            | SYS_DEBUG_SYSCALL_REJECT_CONFIG
            | SYS_RECORD_SYSTEM_EVENT
            | SYS_THREAD_SELFCOUNTS => Ok(0),

            SYS_SOCKET => {
                let domain = frame.arg0_rdi as u8;
                let sock_type = (frame.arg1_rsi as i32) & 0xFF;
                let sid = proc
                    .vfs
                    .net_stack
                    .socket(domain, sock_type)
                    .map_err(Errno::from_net_error)?;
                let fd = proc.fds.lock().alloc_socket_fd(sid)?;
                Ok(fd as i64)
            }
            SYS_SOCKETPAIR => {
                let sock_type = frame.arg1_rsi as i32;
                let sv_va = frame.arg3_r10;
                let (sid_a, sid_b) = proc
                    .vfs
                    .net_stack
                    .socketpair(sock_type)
                    .map_err(Errno::from_net_error)?;
                let (fd_a, fd_b) = {
                    let mut fg = proc.fds.lock();
                    let a = fg.alloc_socket_fd(sid_a)?;
                    let b = match fg.alloc_socket_fd(sid_b) {
                        Ok(fd) => fd,
                        Err(e) => {
                            let _ = fg.close(a);
                            return Err(e);
                        }
                    };
                    (a, b)
                };
                let mut pair = [0u8; 8];
                pair[0..4].copy_from_slice(&fd_a.to_le_bytes());
                pair[4..8].copy_from_slice(&fd_b.to_le_bytes());
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(sv_va, &pair)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_BIND => {
                let fd = frame.arg0_rdi as i32;
                let addr_va = frame.arg1_rsi;
                let addr_len = frame.arg2_rdx as usize;
                if addr_len < SockAddrIn::SIZE {
                    return Err(Errno::Einval);
                }
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(addr_va, SockAddrIn::SIZE)
                    .map_err(Errno::from_kern_return)?;
                let sa = SockAddrIn::decode_darwin(&raw).map_err(Errno::from_net_error)?;
                proc.vfs
                    .net_stack
                    .bind(sid, sa)
                    .map_err(Errno::from_net_error)?;
                Ok(0)
            }

            SYS_SETSOCKOPT => {
                let _sid = proc.fds.lock().get_socket_id(frame.arg0_rdi as i32)?;
                Ok(0)
            }
            SYS_GETSOCKOPT => {
                pump_hw_network_io();
                let fd = frame.arg0_rdi as i32;
                let level = frame.arg1_rsi as i32;
                let optname = frame.arg2_rdx as i32;
                let optval_va = frame.arg3_r10;
                let optlen_va = frame.arg4_r8;
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let (rd_avail, _) = proc.vfs.net_stack.poll_readiness(sid);
                let val_i32: i32 = match (level, optname) {
                    (0xFFFF, 0x1007) => proc
                        .vfs
                        .net_stack
                        .take_socket_error(sid)
                        .map_err(Errno::from_net_error)?, // SO_ERROR
                    (0xFFFF, 0x1008) => proc
                        .vfs
                        .net_stack
                        .socket_type(sid)
                        .map_err(Errno::from_net_error)?, // SO_TYPE
                    (0xFFFF, 0x1020) => rd_avail as i32, // SO_NREAD
                    (0xFFFF, 0x1001 | 0x1002) => 65536,  // SO_SNDBUF / SO_RCVBUF
                    _ => 0,
                };
                let mut vm = proc.task.vm.lock();
                if optval_va != 0 {
                    vm.write_user_bytes(optval_va, &val_i32.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                if optlen_va != 0 {
                    vm.write_user_bytes(optlen_va, &4u32.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_GETSOCKNAME | SYS_GETPEERNAME => {
                let fd = frame.arg0_rdi as i32;
                let addr_va = frame.arg1_rsi;
                let len_va = frame.arg2_rdx;
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let sa = if num == SYS_GETSOCKNAME {
                    proc.vfs
                        .net_stack
                        .getsockname(sid)
                        .map_err(Errno::from_net_error)?
                } else {
                    proc.vfs
                        .net_stack
                        .getpeername(sid)
                        .map_err(Errno::from_net_error)?
                };
                let mut vm = proc.task.vm.lock();
                if addr_va != 0 {
                    vm.write_user_bytes(addr_va, &sa.encode_darwin())
                        .map_err(Errno::from_kern_return)?;
                }
                if len_va != 0 {
                    vm.write_user_bytes(len_va, &(SockAddrIn::SIZE as u32).to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_LISTEN => {
                let sid = proc.fds.lock().get_socket_id(frame.arg0_rdi as i32)?;
                proc.vfs
                    .net_stack
                    .listen(sid)
                    .map_err(Errno::from_net_error)?;
                Ok(0)
            }

            SYS_CONNECT | SYS_CONNECT_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let addr_va = frame.arg1_rsi;
                let addr_len = frame.arg2_rdx as usize;
                if addr_len < SockAddrIn::SIZE {
                    return Err(Errno::Einval);
                }
                let (sid, is_nb) = {
                    let fg = proc.fds.lock();
                    (fg.get_socket_id(fd)?, fg.is_fd_nonblocking(fd))
                };
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(addr_va, SockAddrIn::SIZE)
                    .map_err(Errno::from_kern_return)?;
                let sa = SockAddrIn::decode_darwin(&raw).map_err(Errno::from_net_error)?;
                proc.vfs
                    .net_stack
                    .connect(sid, sa)
                    .map_err(Errno::from_net_error)?;
                pump_hw_network_io();
                let (_, wr_ready) = proc.vfs.net_stack.poll_readiness(sid);
                if sa.ip[0] != 127 && !wr_ready {
                    if is_nb {
                        return Err(Errno::Einprogress);
                    }
                    let deadline = monotonic_ns().saturating_add(1_500_000_000);
                    while monotonic_ns() < deadline {
                        pump_hw_network_io();
                        let (_, w) = proc.vfs.net_stack.poll_readiness(sid);
                        if w {
                            break;
                        }
                        core::hint::spin_loop();
                    }
                }
                Ok(0)
            }
            SYS_CONNECTX | SYS_DISCONNECTX => Err(Errno::Enotsup),

            SYS_ACCEPT | SYS_ACCEPT_NOCANCEL => {
                pump_hw_network_io();
                let fd = frame.arg0_rdi as i32;
                let addr_va = frame.arg1_rsi;
                let addrlen_va = frame.arg2_rdx;
                let listen_sid = proc.fds.lock().get_socket_id(fd)?;
                let (peer_sid, peer_sa) = proc
                    .vfs
                    .net_stack
                    .accept(listen_sid)
                    .map_err(Errno::from_net_error)?;
                let new_fd = proc.fds.lock().alloc_socket_fd(peer_sid)?;
                if addr_va != 0 {
                    let mut vm = proc.task.vm.lock();
                    vm.write_user_bytes(addr_va, &peer_sa.encode_darwin())
                        .map_err(Errno::from_kern_return)?;
                    if addrlen_va != 0 {
                        vm.write_user_bytes(addrlen_va, &(SockAddrIn::SIZE as u32).to_le_bytes())
                            .map_err(Errno::from_kern_return)?;
                    }
                }
                Ok(new_fd as i64)
            }

            SYS_SENDTO | SYS_SENDTO_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let buf_va = frame.arg1_rsi;
                let len = (frame.arg2_rdx as usize).min(65536);
                let to_va = frame.arg4_r8;
                let to_len = frame.arg5_r9 as usize;
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let (kbuf, dst_opt) = {
                    let mut vm = proc.task.vm.lock();
                    let b = vm
                        .read_user_bytes(buf_va, len)
                        .map_err(Errno::from_kern_return)?;
                    let d = if to_va != 0 && to_len >= SockAddrIn::SIZE {
                        let raw_sa = vm
                            .read_user_bytes(to_va, SockAddrIn::SIZE)
                            .map_err(Errno::from_kern_return)?;
                        Some(SockAddrIn::decode_darwin(&raw_sa).map_err(Errno::from_net_error)?)
                    } else {
                        None
                    };
                    (b, d)
                };
                let sent = proc
                    .vfs
                    .net_stack
                    .sendto(sid, &kbuf, dst_opt)
                    .map_err(Errno::from_net_error)?;
                pump_hw_network_io();
                Ok(sent as i64)
            }

            SYS_SENDMSG | SYS_SENDMSG_NOCANCEL => {
                let fd = frame.arg0_rdi as i32;
                let msg_va = frame.arg1_rsi;
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let (payload, dst_opt) = {
                    let mut vm = proc.task.vm.lock();
                    let mh = vm
                        .read_user_bytes(msg_va, 48)
                        .map_err(Errno::from_kern_return)?;
                    let name_va = u64::from_le_bytes(mh[0..8].try_into().unwrap());
                    let namelen = u32::from_le_bytes(mh[8..12].try_into().unwrap()) as usize;
                    let iov_va = u64::from_le_bytes(mh[16..24].try_into().unwrap());
                    let iovlen =
                        (i32::from_le_bytes(mh[24..28].try_into().unwrap()).max(0) as usize)
                            .min(32);
                    let dst = if name_va != 0 && namelen >= SockAddrIn::SIZE {
                        let raw_sa = vm
                            .read_user_bytes(name_va, SockAddrIn::SIZE)
                            .map_err(Errno::from_kern_return)?;
                        Some(SockAddrIn::decode_darwin(&raw_sa).map_err(Errno::from_net_error)?)
                    } else {
                        None
                    };
                    let raw_iov = vm
                        .read_user_bytes(iov_va, iovlen * 16)
                        .map_err(Errno::from_kern_return)?;
                    let mut all = Vec::new();
                    for ch in raw_iov.chunks_exact(16) {
                        let b_va = u64::from_le_bytes(ch[0..8].try_into().unwrap());
                        let b_ln = (u64::from_le_bytes(ch[8..16].try_into().unwrap()) as usize)
                            .min(65536);
                        if b_ln > 0 {
                            all.extend_from_slice(
                                &vm.read_user_bytes(b_va, b_ln)
                                    .map_err(Errno::from_kern_return)?,
                            );
                        }
                    }
                    (all, dst)
                };
                let sent = proc
                    .vfs
                    .net_stack
                    .sendto(sid, &payload, dst_opt)
                    .map_err(Errno::from_net_error)?;
                pump_hw_network_io();
                Ok(sent as i64)
            }

            SYS_RECVFROM | SYS_RECVFROM_NOCANCEL => {
                pump_hw_network_io();
                let fd = frame.arg0_rdi as i32;
                let buf_va = frame.arg1_rsi;
                let len = (frame.arg2_rdx as usize).min(65536);
                let from_va = frame.arg4_r8;
                let fromlen_va = frame.arg5_r9;
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let mut kbuf = vec![0u8; len];
                let (n, peer_opt) = proc
                    .vfs
                    .net_stack
                    .recvfrom(sid, &mut kbuf)
                    .map_err(Errno::from_net_error)?;
                let mut vm = proc.task.vm.lock();
                if n > 0 {
                    vm.write_user_bytes(buf_va, &kbuf[..n])
                        .map_err(Errno::from_kern_return)?;
                }
                if from_va != 0 {
                    if let Some(peer) = peer_opt {
                        vm.write_user_bytes(from_va, &peer.encode_darwin())
                            .map_err(Errno::from_kern_return)?;
                        if fromlen_va != 0 {
                            vm.write_user_bytes(
                                fromlen_va,
                                &(SockAddrIn::SIZE as u32).to_le_bytes(),
                            )
                            .map_err(Errno::from_kern_return)?;
                        }
                    }
                }
                Ok(n as i64)
            }

            SYS_RECVMSG | SYS_RECVMSG_NOCANCEL => {
                pump_hw_network_io();
                let fd = frame.arg0_rdi as i32;
                let msg_va = frame.arg1_rsi;
                let sid = proc.fds.lock().get_socket_id(fd)?;
                let (name_va, namelen, iovs) = {
                    let mut vm = proc.task.vm.lock();
                    let mh = vm
                        .read_user_bytes(msg_va, 48)
                        .map_err(Errno::from_kern_return)?;
                    let n_va = u64::from_le_bytes(mh[0..8].try_into().unwrap());
                    let n_ln = u32::from_le_bytes(mh[8..12].try_into().unwrap()) as usize;
                    let iov_va = u64::from_le_bytes(mh[16..24].try_into().unwrap());
                    let iovlen =
                        (i32::from_le_bytes(mh[24..28].try_into().unwrap()).max(0) as usize)
                            .min(32);
                    let raw_iov = vm
                        .read_user_bytes(iov_va, iovlen * 16)
                        .map_err(Errno::from_kern_return)?;
                    let mut list = Vec::with_capacity(iovlen);
                    let mut total_cap = 0usize;
                    for ch in raw_iov.chunks_exact(16) {
                        let b_va = u64::from_le_bytes(ch[0..8].try_into().unwrap());
                        let b_ln = (u64::from_le_bytes(ch[8..16].try_into().unwrap()) as usize)
                            .min(65536);
                        total_cap = total_cap.saturating_add(b_ln);
                        list.push((b_va, b_ln));
                    }
                    (n_va, n_ln, (list, total_cap.min(65536)))
                };
                let mut kbuf = vec![0u8; iovs.1];
                let (n, peer_opt) = proc
                    .vfs
                    .net_stack
                    .recvfrom(sid, &mut kbuf)
                    .map_err(Errno::from_net_error)?;
                let mut vm = proc.task.vm.lock();
                let mut pos = 0usize;
                for (b_va, b_ln) in iovs.0 {
                    if pos >= n {
                        break;
                    }
                    let take = (n - pos).min(b_ln);
                    if take > 0 {
                        vm.write_user_bytes(b_va, &kbuf[pos..pos + take])
                            .map_err(Errno::from_kern_return)?;
                        pos += take;
                    }
                }
                if name_va != 0 && namelen >= SockAddrIn::SIZE {
                    if let Some(peer) = peer_opt {
                        vm.write_user_bytes(name_va, &peer.encode_darwin())
                            .map_err(Errno::from_kern_return)?;
                        vm.write_user_bytes(
                            msg_va + 8,
                            &(SockAddrIn::SIZE as u32).to_le_bytes(),
                        )
                        .map_err(Errno::from_kern_return)?;
                    }
                }
                let _ = vm.write_user_bytes(msg_va + 40, &0u32.to_le_bytes()); // msg_controllen = 0
                let _ = vm.write_user_bytes(msg_va + 44, &0i32.to_le_bytes()); // msg_flags = 0
                Ok(n as i64)
            }

            SYS_SHUTDOWN => {
                let sid = proc.fds.lock().get_socket_id(frame.arg0_rdi as i32)?;
                proc.vfs
                    .net_stack
                    .shutdown_or_close(sid, false)
                    .map_err(Errno::from_net_error)?;
                pump_hw_network_io();
                Ok(0)
            }

            SYS_IOCTL => {
                let fd = frame.arg0_rdi as i32;
                let cmd = frame.arg1_rsi;
                let arg_uptr = frame.arg2_rdx;
                match cmd {
                    FIOCLEX | FIONCLEX => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
                        return Ok(0);
                    }
                    FIONBIO => {
                        let raw = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(arg_uptr, 4)
                            .map_err(Errno::from_kern_return)?;
                        let nb = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != 0;
                        let mut fg = proc.fds.lock();
                        let cur = fg.get_fd_flags(fd)?;
                        let next = if nb { cur | 0x0004 } else { cur & !0x0004 };
                        fg.set_fd_flags(fd, next)?;
                        return Ok(0);
                    }
                    FIONREAD => {
                        pump_hw_network_io();
                        let fg = proc.fds.lock();
                        let _ = fg.get_fd_flags(fd)?;
                        let (rd, _) = fg.poll_fd_readiness(fd);
                        drop(fg);
                        if arg_uptr != 0 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(arg_uptr, &(rd as i32).to_le_bytes())
                                .map_err(Errno::from_kern_return)?;
                        }
                        return Ok(0);
                    }
                    TIOCSCTTY => {
                        let _ = proc.fds.lock().get_tty_pty(fd)?;
                        return Ok(0);
                    }
                    TIOCOUTQ => {
                        let _ = proc.fds.lock().get_tty_pty(fd)?;
                        if arg_uptr != 0 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(arg_uptr, &0i32.to_le_bytes())
                                .map_err(Errno::from_kern_return)?;
                        }
                        return Ok(0);
                    }
                    _ => {}
                }
                let pty_opt = proc.fds.lock().get_tty_pty(fd)?;
                match cmd {
                    TIOCGWINSZ => {
                        let out = if let Some(pty) = pty_opt {
                            pty.winsize_bytes()
                        } else {
                            [25, 0, 80, 0, 0, 0, 0, 0]
                        };
                        if arg_uptr != 0 {
                            proc.task
                                .vm
                                .lock()
                                .write_user_bytes(arg_uptr, &out)
                                .map_err(Errno::from_kern_return)?;
                        }
                        Ok(0)
                    }
                    TIOCSWINSZ => {
                        let raw = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(arg_uptr, 8)
                            .map_err(Errno::from_kern_return)?;
                        if let Some(pty) = pty_opt {
                            pty.set_winsize_bytes(&raw)?;
                        }
                        Ok(0)
                    }
                    TIOCGETA => {
                        let t = pty_opt.map(|p| p.get_termios()).unwrap_or_default();
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(arg_uptr, &t.encode())
                            .map_err(Errno::from_kern_return)?;
                        Ok(0)
                    }
                    TIOCSETA | TIOCSETAW | TIOCSETAF => {
                        let raw = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(arg_uptr, DarwinTermios::SIZE)
                            .map_err(Errno::from_kern_return)?;
                        let decoded = DarwinTermios::decode(&raw)?;
                        if let Some(pty) = pty_opt {
                            pty.set_termios(decoded, cmd == TIOCSETAF);
                        }
                        Ok(0)
                    }
                    TIOCGPGRP => {
                        let fg = pty_opt
                            .map(|p| p.foreground_pgid())
                            .unwrap_or_else(|| proc.pgid.load(Ordering::Acquire));
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(arg_uptr, &(fg as i32).to_le_bytes())
                            .map_err(Errno::from_kern_return)?;
                        Ok(0)
                    }
                    TIOCSPGRP => {
                        let raw = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(arg_uptr, 4)
                            .map_err(Errno::from_kern_return)?;
                        let pgid = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                        if pgid <= 0 {
                            return Err(Errno::Einval);
                        }
                        if let Some(pty) = pty_opt {
                            pty.set_foreground_pgid(pgid as u32);
                        }
                        Ok(0)
                    }
                    _ => Err(Errno::Enotty),
                }
            }

            SYS_SIGACTION => {
                let sig = frame.arg0_rdi as u32;
                let act_uptr = frame.arg1_rsi;
                let oact_uptr = frame.arg2_rdx;
                let new_entry = if act_uptr != 0 {
                    let b = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(act_uptr, 24)
                        .map_err(Errno::from_kern_return)?;
                    SigActionEntry {
                        handler_rip: u64::from_le_bytes(b[0..8].try_into().unwrap()),
                        tramp_rip: u64::from_le_bytes(b[8..16].try_into().unwrap()),
                        sa_mask: u32::from_le_bytes(b[16..20].try_into().unwrap()),
                        sa_flags: i32::from_le_bytes(b[20..24].try_into().unwrap()),
                    }
                } else {
                    proc.signals
                        .lock()
                        .set_action(sig, SigActionEntry::default())?
                };
                let prev = if act_uptr != 0 {
                    proc.signals.lock().set_action(sig, new_entry)?
                } else {
                    new_entry
                };
                if oact_uptr != 0 {
                    if is_native {
                        // Darwin `struct sigaction` (`oact`) is 16 bytes (`{ __sigaction_u(8B), sa_mask(4B), sa_flags(4B) }`)!
                        let mut ob = [0u8; 16];
                        ob[0..8].copy_from_slice(&prev.handler_rip.to_le_bytes());
                        ob[8..12].copy_from_slice(&prev.sa_mask.to_le_bytes());
                        ob[12..16].copy_from_slice(&prev.sa_flags.to_le_bytes());
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(oact_uptr, &ob)
                            .map_err(Errno::from_kern_return)?;
                    } else {
                        let mut ob = [0u8; 24];
                        ob[0..8].copy_from_slice(&prev.handler_rip.to_le_bytes());
                        ob[8..16].copy_from_slice(&prev.tramp_rip.to_le_bytes());
                        ob[16..20].copy_from_slice(&prev.sa_mask.to_le_bytes());
                        ob[20..24].copy_from_slice(&prev.sa_flags.to_le_bytes());
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(oact_uptr, &ob)
                            .map_err(Errno::from_kern_return)?;
                    }
                }
                Ok(0)
            }

            SYS_SIGPROCMASK => {
                let how = frame.arg0_rdi as i32;
                let set_uptr = frame.arg1_rsi;
                let oset_uptr = frame.arg2_rdx;
                let prev = proc.signals.lock().blocked_mask;
                if set_uptr != 0 {
                    let b = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(set_uptr, 4)
                        .map_err(Errno::from_kern_return)?;
                    let mask = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    let mut sigs = proc.signals.lock();
                    match how {
                        1 => sigs.blocked_mask |= mask,
                        2 => sigs.blocked_mask &= !mask,
                        3 => sigs.blocked_mask = mask,
                        _ => return Err(Errno::Einval),
                    }
                }
                if oset_uptr != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(oset_uptr, &prev.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_KILL => {
                let raw_pid = frame.arg0_rdi as i32;
                let sig = frame.arg1_rsi as u32;
                if raw_pid == (proc.pid as i32) {
                    if sig != 0 {
                        proc.signals.lock().post_signal(sig)?;
                    }
                    Ok(0)
                } else if raw_pid == 0 {
                    let pg = proc.pgid.load(Ordering::Acquire);
                    proc.vfs.signal_process_group(pg, sig)?;
                    Ok(0)
                } else if raw_pid < -1 {
                    proc.vfs.signal_process_group((-raw_pid) as u32, sig)?;
                    Ok(0)
                } else if raw_pid > 0 {
                    proc.vfs.signal_pid(raw_pid as u32, sig)?;
                    Ok(0)
                } else {
                    Err(Errno::Einval)
                }
            }

            SYS_KQUEUE | SYS_GUARDED_KQUEUE_NP => {
                let fd = proc.fds.lock().alloc_kqueue()?;
                Ok(fd as i64)
            }

            SYS_KEVENT => {
                pump_hw_network_io();
                let kq_fd = frame.arg0_rdi as i32;
                let ch_ptr = frame.arg1_rsi;
                let nchanges = (frame.arg2_rdx as usize).min(64);
                let ev_ptr = frame.arg3_r10;
                let nevents = (frame.arg4_r8 as usize).min(64);
                let timeout_va = frame.arg5_r9;

                let kq = proc.fds.lock().get_kqueue(kq_fd)?;
                let mut changes = Vec::with_capacity(nchanges);
                if ch_ptr != 0 && nchanges > 0 {
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(ch_ptr, nchanges * KeventWire::SIZE)
                        .map_err(Errno::from_kern_return)?;
                    for chunk in raw.chunks_exact(KeventWire::SIZE) {
                        changes.push(KeventWire::decode(chunk)?);
                    }
                }
                let mut ready = {
                    let fds_guard = proc.fds.lock();
                    let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                    kq.process_kevent_with_fd_poll(
                        &proc.task.ipc.lock(),
                        Some(&poll_cb),
                        &changes,
                        nevents,
                    )
                };
                if ready.is_empty() && nevents > 0 {
                    let wait_ns = if timeout_va == 0 {
                        25_000_000u64
                    } else {
                        let tb = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(timeout_va, 16)
                            .map_err(Errno::from_kern_return)?;
                        let s = i64::from_le_bytes(tb[0..8].try_into().unwrap()).max(0) as u64;
                        let ns = i64::from_le_bytes(tb[8..16].try_into().unwrap()).max(0) as u64;
                        s.saturating_mul(1_000_000_000)
                            .saturating_add(ns)
                            .min(25_000_000)
                    };
                    if wait_ns > 0 {
                        let deadline = monotonic_ns().saturating_add(wait_ns);
                        while monotonic_ns() < deadline {
                            pump_hw_network_io();
                            let fds_guard = proc.fds.lock();
                            let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                            ready = kq.process_kevent_with_fd_poll(
                                &proc.task.ipc.lock(),
                                Some(&poll_cb),
                                &[],
                                nevents,
                            );
                            if !ready.is_empty() {
                                break;
                            }
                            core::hint::spin_loop();
                        }
                    }
                }
                if ev_ptr != 0 && !ready.is_empty() {
                    let mut out_bytes = Vec::with_capacity(ready.len() * KeventWire::SIZE);
                    for ev in &ready {
                        ev.encode(&mut out_bytes);
                    }
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ev_ptr, &out_bytes)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(ready.len() as i64)
            }

            SYS_KEVENT64 => {
                pump_hw_network_io();
                let kq_fd = frame.arg0_rdi as i32;
                let ch_ptr = frame.arg1_rsi;
                let nchanges = (frame.arg2_rdx as usize).min(64);
                let ev_ptr = frame.arg3_r10;
                let kevent64_flags = frame.arg5_r9 as u32;
                let nevents = if (kevent64_flags & 0x0002) != 0 {
                    0
                } else {
                    (frame.arg4_r8 as usize).min(64)
                };

                let kq = if kq_fd == -1 || (kevent64_flags & 0x0020) != 0 {
                    Arc::clone(&proc.workq_kqueue.lock())
                } else {
                    proc.fds.lock().get_kqueue(kq_fd)?
                };
                let mut changes = Vec::with_capacity(nchanges);
                if ch_ptr != 0 && nchanges > 0 {
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(ch_ptr, nchanges * Kevent64Wire::SIZE)
                        .map_err(Errno::from_kern_return)?;
                    for chunk in raw.chunks_exact(Kevent64Wire::SIZE) {
                        changes.push(Kevent64Wire::decode(chunk)?);
                    }
                }

                let ready = {
                    let fds_guard = proc.fds.lock();
                    let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                    kq.process_kevent64_with_fd_poll(
                        &proc.task.ipc.lock(),
                        Some(&poll_cb),
                        &changes,
                        nevents,
                    )
                };
                if ev_ptr != 0 && !ready.is_empty() {
                    let mut out_bytes = Vec::with_capacity(ready.len() * Kevent64Wire::SIZE);
                    for ev in &ready {
                        ev.encode(&mut out_bytes);
                    }
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ev_ptr, &out_bytes)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(ready.len() as i64)
            }

            SYS_KEVENT_QOS | SYS_KEVENT_ID => {
                pump_hw_network_io();
                let ch_ptr = frame.arg1_rsi;
                let nchanges = (frame.arg2_rdx as usize).min(64);
                let ev_ptr = frame.arg3_r10;
                let (data_avail_ptr, kevent_flags) = {
                    let mut vm = proc.task.vm.lock();
                    let da = vm
                        .read_user_bytes(frame.user_rsp.wrapping_add(8), 8)
                        .ok()
                        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                        .unwrap_or(0);
                    let fl = vm
                        .read_user_bytes(frame.user_rsp.wrapping_add(16), 4)
                        .ok()
                        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                        .unwrap_or(0);
                    (da, fl)
                };
                // KEVENT_FLAG_ERROR_EVENTS (0x0002): register changes only, return 0 when all changes succeed!
                let nevents = if (kevent_flags & 0x0002) != 0 {
                    0
                } else {
                    (frame.arg4_r8 as usize).min(64)
                };

                let kq = if num == SYS_KEVENT_ID {
                    let wl_id = frame.arg0_rdi;
                    Arc::clone(
                        proc.workloop_kqueues
                            .lock()
                            .entry(wl_id)
                            .or_insert_with(KqueueInstance::new),
                    )
                } else {
                    let kq_fd = frame.arg0_rdi as i32;
                    if kq_fd == -1 || (kevent_flags & 0x0020) != 0 {
                        Arc::clone(&proc.workq_kqueue.lock())
                    } else {
                        proc.fds.lock().get_kqueue(kq_fd)?
                    }
                };
                let mut changes = Vec::with_capacity(nchanges);
                if ch_ptr != 0 && nchanges > 0 {
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(ch_ptr, nchanges * KeventQosWire::SIZE)
                        .map_err(Errno::from_kern_return)?;
                    for chunk in raw.chunks_exact(KeventQosWire::SIZE) {
                        changes.push(KeventQosWire::decode(chunk)?);
                    }
                }

                let ready = {
                    let fds_guard = proc.fds.lock();
                    let poll_cb = |fd: i32| fds_guard.poll_fd_readiness(fd);
                    kq.process_qos_with_fd_poll(
                        &proc.task.ipc.lock(),
                        Some(&poll_cb),
                        &changes,
                        nevents,
                    )
                };
                if data_avail_ptr != 0 {
                    let _ = proc
                        .task
                        .vm
                        .lock()
                        .write_user_bytes(data_avail_ptr, &0u64.to_le_bytes());
                }
                if ev_ptr != 0 && !ready.is_empty() {
                    let mut out_bytes = Vec::with_capacity(ready.len() * KeventQosWire::SIZE);
                    for ev in &ready {
                        ev.encode(&mut out_bytes);
                    }
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(ev_ptr, &out_bytes)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(ready.len() as i64)
            }

            SYS_POSIX_SPAWN => {
                let pid_out_uptr = frame.arg0_rdi;
                let path_uptr = frame.arg1_rsi;
                let raw_rdx = frame.arg2_rdx;
                let argv_uptr = frame.arg3_r10;
                let envp_uptr = frame.arg4_r8;

                let (exec_path, owned_argv, owned_envp, is_iso_cr3, use_hw_pmap) = {
                    let mut vm = proc.task.vm.lock();
                    let raw_ep = vm
                        .read_user_cstring(path_uptr, 1024)
                        .map_err(Errno::from_kern_return)?;
                    let cwd = proc.cwd.lock().clone();
                    let ep = resolve_cwd_path(&cwd, &raw_ep)?;
                    let mut args_vec: Vec<String> = Vec::new();
                    if argv_uptr != 0 {
                        for idx in 0..128u64 {
                            let Ok(ptr_bytes) = vm.read_user_bytes(argv_uptr + idx * 8, 8) else {
                                break;
                            };
                            let s_ptr = u64::from_le_bytes(ptr_bytes.try_into().unwrap());
                            if s_ptr == 0 {
                                break;
                            }
                            if let Ok(arg_s) = vm.read_user_cstring(s_ptr, 4096) {
                                args_vec.push(arg_s);
                            }
                        }
                    }
                    if args_vec.is_empty() {
                        args_vec.push(ep.clone());
                    }
                    let mut envs_vec: Vec<String> = Vec::new();
                    if envp_uptr != 0 && is_native {
                        for idx in 0..128u64 {
                            let Ok(ptr_bytes) = vm.read_user_bytes(envp_uptr + idx * 8, 8) else {
                                break;
                            };
                            let s_ptr = u64::from_le_bytes(ptr_bytes.try_into().unwrap());
                            if s_ptr == 0 {
                                break;
                            }
                            if let Ok(env_s) = vm.read_user_cstring(s_ptr, 4096) {
                                envs_vec.push(env_s);
                            }
                        }
                    }
                    (
                        ep,
                        args_vec,
                        envs_vec,
                        vm.is_isolated_cr3(),
                        vm.uses_hardware_pmap(),
                    )
                };

                let child_pid = proc.vfs.alloc_child_pid();
                let child = if is_iso_cr3 {
                    BsdProcess::spawn_isolated_cr3(child_pid, proc.uid, Arc::clone(&proc.vfs))?
                } else {
                    BsdProcess::spawn_new(
                        child_pid,
                        proc.uid,
                        Arc::clone(&proc.vfs),
                        use_hw_pmap,
                    )
                };

                if !is_native && raw_rdx > 0 && raw_rdx < 256 {
                    let inherited = proc.fds.lock().clone_fd_entry(raw_rdx as i32)?;
                    child.fds.lock().install_inherited_fd(1, inherited)?;
                } else if is_native {
                    *child.fds.lock() = proc.fds.lock().clone_for_fork();
                    *child.cwd.lock() = proc.cwd.lock().clone();
                }

                let argv_refs: Vec<&str> = owned_argv.iter().map(|s| s.as_str()).collect();
                let envp_refs: Vec<&str> = if owned_envp.is_empty() {
                    vec!["LAUNCHED_BY=launchd", "PATH=/bin:/sbin:/usr/bin"]
                } else {
                    owned_envp.iter().map(|s| s.as_str()).collect()
                };
                let launch = child.execve_from_vfs(&exec_path, &argv_refs, &envp_refs)?;

                stats.spawned_children += 1;
                self.push_active_process(Arc::clone(&child));
                let child_cr3 = child.cr3_phys();
                let child_exit = if child_cr3 != 0 {
                    run_mapped_ring3_process_with_cr3(
                        launch.entry_rip,
                        launch.initial_user_rsp,
                        launch.mh_execute_header_vaddr,
                        child_cr3,
                        false,
                    )
                    .map_err(|_| Errno::Eio)?
                } else {
                    run_mapped_ring3_process(
                        launch.entry_rip,
                        launch.initial_user_rsp,
                        launch.mh_execute_header_vaddr,
                    )
                    .map_err(|_| Errno::Eio)?
                };
                let _ = self.pop_active_process();
                child.fds.lock().close_all();

                let encoded_wait_status = ((child_exit as i32) & 0xFF) << 8;
                proc.vfs.record_child_exit(child_pid, encoded_wait_status);
                proc.fds
                    .lock()
                    .notify_kqueues_proc_exit(child_pid, encoded_wait_status);
                *self.last_spawned_child.lock() = Some(child);

                if pid_out_uptr != 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(pid_out_uptr, &(child_pid as i32).to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_WAIT4 | SYS_WAIT4_NOCANCEL => {
                let req_pid = frame.arg0_rdi as i32;
                let status_uptr = frame.arg1_rsi;
                let options = frame.arg2_rdx as i32;
                if let Some((reaped_pid, wait_status)) = proc.vfs.reap_child_exit(req_pid) {
                    if status_uptr != 0 {
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(status_uptr, &wait_status.to_le_bytes())
                            .map_err(Errno::from_kern_return)?;
                    }
                    return Ok(reaped_pid as i64);
                }
                if (options & 1) != 0 {
                    return Ok(0);
                }
                Err(Errno::Echild)
            }

            SYS_GETENTROPY => {
                let ubuf = frame.arg0_rdi;
                let len = frame.arg1_rsi as usize;
                if len > 256 {
                    return Err(Errno::Einval);
                }
                let mut out = Vec::with_capacity(len);
                while out.len() < len {
                    let prev = self
                        .entropy_state
                        .fetch_add(monotonic_ns() ^ 0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
                    let mut z = prev.wrapping_add(0x9E37_79B9_7F4A_7C15);
                    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                    z ^= z >> 31;
                    for &b in &z.to_le_bytes() {
                        if out.len() < len {
                            out.push(b);
                        }
                    }
                }
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(ubuf, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }

            SYS_SHARED_REGION_CHECK_NP => {
                if is_native {
                    // Signal `dyld-1241.17` that no `dyld_shared_cache_x86_64` is mapped -> load `.dylib`s directly from `/` APFS disk!
                    return Err(Errno::Einval);
                }
                let mut vm = proc.task.vm.lock();
                proc.vfs
                    .shared_region_state
                    .lock()
                    .check_np(&mut vm, frame.arg0_rdi)?;
                if vm.is_isolated_cr3() {
                    let sr_pages = proc.vfs.shared_region_vm.lock().export_physical_mappings();
                    vm.mirror_shared_phys_mappings(&sr_pages)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            SYS_SHARED_REGION_MAP_AND_SLIDE_2_NP => {
                let fds = proc.fds.lock();
                let mut caller_vm = proc.task.vm.lock();
                let mut sr_vm = proc.vfs.shared_region_vm.lock();
                proc.vfs.shared_region_state.lock().map_and_slide_2_np_into(
                    &mut caller_vm,
                    &mut sr_vm,
                    &fds,
                    frame.arg0_rdi as u32,
                    frame.arg1_rsi,
                    frame.arg2_rdx as u32,
                    frame.arg3_r10,
                )?;
                if caller_vm.is_isolated_cr3() {
                    let sr_pages = sr_vm.export_physical_mappings();
                    caller_vm
                        .mirror_shared_phys_mappings(&sr_pages)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }

            _ => {
                if is_native {
                    let c = ENOSYS_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
                    if c < 32 {
                        kprintln!(
                            "  [rxnu-bsd-enosys] pid={} ({}) bsd=#{} rip=0x{:x} rdi=0x{:x} rsi=0x{:x}",
                            proc.pid,
                            proc.comm.lock().as_str(),
                            num,
                            frame.user_rip,
                            frame.arg0_rdi,
                            frame.arg1_rsi
                        );
                    }
                }
                Err(Errno::Enosys)
            }
        }
    }
}

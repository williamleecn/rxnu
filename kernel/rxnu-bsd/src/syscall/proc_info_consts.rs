#![forbid(unsafe_code)]

//! Darwin `xnu/bsd/sys/proc_info.h` & `proc_info_private.h` Process, Thread, IPC, Dyld, Coalition & FD Constants.

pub const PROC_INFO_CALL_LISTPIDS: i32 = 1;
pub const PROC_INFO_CALL_PIDINFO: i32 = 2;
pub const PROC_INFO_CALL_PIDFDINFO: i32 = 3;
pub const PROC_INFO_CALL_KERNMSGBUF: i32 = 4;
pub const PROC_INFO_CALL_SETCONTROL: i32 = 5;
pub const PROC_INFO_CALL_PIDFILEPORTINFO: i32 = 6;
pub const PROC_INFO_CALL_TERMINATE: i32 = 7;
pub const PROC_INFO_CALL_DIRTYCONTROL: i32 = 8;
pub const PROC_INFO_CALL_PIDRUSAGE: i32 = 9;
pub const PROC_INFO_CALL_PIDORIGINATORINFO: i32 = 10;
pub const PROC_INFO_CALL_LISTCOALITIONS: i32 = 11;
pub const PROC_INFO_CALL_CANUSEFGHW: i32 = 12;
pub const PROC_INFO_CALL_CANUSEFGHW_DARWIN: i32 = 12;
pub const PROC_INFO_CALL_PIDDYNKQUEUEINFO: i32 = 13;
pub const PROC_INFO_CALL_UDATA_INFO: i32 = 14;
pub const PROC_INFO_CALL_UDATA_INFO_DARWIN: i32 = 14;
pub const PROC_PIDORIGINATOR_UUID: i32 = 1;
pub const PROC_PIDORIGINATOR_BGSTATE: i32 = 2;
pub const PROC_PIDORIGINATOR_PID_UUID: i32 = 3;
pub const PROC_INFO_CALL_SET_DYLD_ALL_IMAGE_INFO: i32 = 15;
pub const PROC_INFO_CALL_TERMINATE_RSR: i32 = 0x10;

// `PROC_INFO_CALL_LISTCOALITIONS` (`callnum = 10`), `CANUSEFGHW` (`11`), & `UDATA_INFO` (`13`) constants
pub const LISTCOALITIONS_ALL_COALS: i32 = 1;
pub const LISTCOALITIONS_SINGLE_TYPE: i32 = 2;
pub const SIZEOF_PROCINFO_COALINFO: usize = 40;
pub const PROC_FGHW_OK_AQUA: u32 = 1;
pub const PROC_UDATA_INFO_GET: i32 = 1;
pub const PROC_UDATA_INFO_SET: i32 = 2;
pub const SIZEOF_PROC_UDATA_INFO: usize = 8;

// `PROC_INFO_CALL_SETCONTROL` (`callnum = 5`) flavors (`xnu/bsd/sys/proc_info.h`)
pub const PROC_SELFSET_PCONTROL: i32 = 1;
pub const PROC_SELFSET_THREADNAME: i32 = 2;
pub const PROC_SELFSET_VMRSRCOWNER: i32 = 3;
pub const PROC_SELFSET_DELAYIDLESLEEP: i32 = 4;
pub const MAXTHREADNAMESIZE_DARWIN: usize = 64;
pub const PROC_SELFSET_THREADNAME_SIZE: usize = MAXTHREADNAMESIZE_DARWIN - 1;

// `PROC_INFO_CALL_SET_DYLD_ALL_IMAGE_INFO` (`callnum = 15`) user VA & byte-length bounds
pub const PROC_DYLD_ALL_IMAGE_INFO_MIN_VA: u64 = 0x1000;
pub const PROC_DYLD_ALL_IMAGE_INFO_MAX_VA_EXCL: u64 = 0x0000_7FFF_FFFF_F000;
pub const PROC_DYLD_ALL_IMAGE_INFO_MIN_SIZE: usize = 32;
pub const PROC_DYLD_ALL_IMAGE_INFO_MAX_SIZE: usize = 65536;
pub const PROC_INFO_CALL_SIGNAL_AUDITTOKEN: i32 = 0x11;
pub const PROC_INFO_CALL_TERMINATE_AUDITTOKEN: i32 = 0x12;
pub const PROC_INFO_CALL_DELEGATE_SIGNAL: i32 = 0x13;
pub const PROC_INFO_CALL_DELEGATE_TERMINATE: i32 = 0x14;

// `PROC_INFO_CALL_DIRTYCONTROL` flavors & flags (`xnu/bsd/sys/proc_info.h`)
pub const PROC_DIRTYCONTROL_TRACK: i32 = 1;
pub const PROC_DIRTYCONTROL_SET: i32 = 2;
pub const PROC_DIRTYCONTROL_GET: i32 = 3;
pub const PROC_DIRTYCONTROL_CLEAR: i32 = 4;
pub const PROC_DIRTY_TRACK: u32 = 0x1;
pub const PROC_DIRTY_ALLOW_IDLE_EXIT: u32 = 0x2;
pub const PROC_DIRTY_DEFER: u32 = 0x4;
pub const PROC_DIRTY_LAUNCH_IN_PROGRESS: u32 = 0x8;
pub const PROC_DIRTY_TRACKED: u32 = 0x1;
pub const PROC_DIRTY_ALLOWS_IDLE_EXIT: u32 = 0x2;
pub const PROC_DIRTY_IS_DIRTY: u32 = 0x4;
pub const PROC_DIRTY_LAUNCH_IS_IN_PROGRESS: u32 = 0x8;
pub const SIZEOF_AUDIT_TOKEN_T: usize = 32;
pub const SIZEOF_PROC_DELEGATED_SIGNAL_INFO: usize = 64;

// `PROC_INFO_CALL_PIDINFO` flavors (`xnu/bsd/sys/proc_info.h` & `proc_info_private.h`)
pub const PROC_PIDLISTFDS: i32 = 1;
pub const PROC_PIDTASKALLINFO: i32 = 2;
pub const PROC_PIDTBSDINFO: i32 = 3;
pub const PROC_PIDTASKINFO: i32 = 4;
pub const PROC_PIDTHREADINFO: i32 = 5;
pub const PROC_PIDLISTTHREADS: i32 = 6;
pub const PROC_PIDREGIONINFO: i32 = 7;
pub const PROC_PIDREGIONPATHINFO: i32 = 8;
pub const PROC_PIDVNODEPATHINFO: i32 = 9;
pub const PROC_PIDTHREADPATHINFO: i32 = 10;
pub const PROC_PIDPATHINFO: i32 = 11;
pub const PROC_PIDWORKQUEUEINFO: i32 = 12;
pub const PROC_PIDT_SHORTBSDINFO: i32 = 13;
pub const PROC_PIDLISTFILEPORTS: i32 = 14;
pub const PROC_PIDTHREADID64INFO: i32 = 15;
pub const PROC_PID_RUSAGE: i32 = 16;
pub const PROC_PIDUNIQIDENTIFIERINFO: i32 = 17;
pub const PROC_PIDT_BSDINFOWITHUNIQID: i32 = 18;
pub const PROC_PIDARCHINFO: i32 = 19;
pub const PROC_PIDCOALITIONINFO: i32 = 20;
pub const PROC_PIDNOTEEXIT: i32 = 21;
pub const PROC_PIDREGIONPATHINFO2: i32 = 22;
pub const PROC_PIDREGIONPATHINFO3: i32 = 23;
pub const PROC_PIDEXITREASONINFO: i32 = 24;
pub const PROC_PIDEXITREASONBASICINFO: i32 = 25;
pub const PROC_PIDLISTUPTRS: i32 = 26;
pub const PROC_PIDLISTDYNKQUEUES: i32 = 27;
pub const PROC_PIDLISTTHREADIDS: i32 = 28;
pub const PROC_PIDVMRTFAULTINFO: i32 = 29;
pub const PROC_PIDPLATFORMINFO: i32 = 30;
pub const PROC_PIDREGIONPATH: i32 = 31;
pub const PROC_PIDIPCTABLEINFO: i32 = 32;
pub const PROC_PIDTHREADSCHEDINFO: i32 = 33;
pub const PROC_PIDTHREADCOUNTS: i32 = 34;
pub const PROC_PIDTHREADCOUNTS_DARWIN: i32 = 34;
pub const PROC_PIDORIGINATORINFO: i32 = 1021;
pub const PROC_PIDDYLDINFO: i32 = 1027;
pub const DARWIN_PLATFORM_MACOS: u32 = 1;
pub const CPU_TYPE_X86_64_DARWIN: i32 = 0x0100_0007;
pub const CPU_SUBTYPE_X86_64_ALL_DARWIN: i32 = 3;

// `PROC_PIDDYLDINFO` (`27`) format tags & fallback region defaults (`xnu/bsd/sys/proc_info_private.h`)
pub const DYLD_ALL_IMAGE_INFO_32: i32 = 1;
pub const DYLD_ALL_IMAGE_INFO_64: i32 = 2;
pub const DYLD_ALL_IMAGE_INFO_FALLBACK_ADDR: u64 = 0x0001_0000_4000;
pub const DYLD_ALL_IMAGE_INFO_FALLBACK_SIZE: u64 = 320;

// `proc_threadinfo` run-state / flag constants (`xnu/bsd/sys/proc_info.h`)
pub const PTH_FLAG_SWAPPED: i32 = 0x01;
pub const PTH_FLAG_IDLE: i32 = 0x20;

// `PROC_INFO_CALL_PIDFDINFO` flavors (`xnu/bsd/sys/proc_info.h`)
pub const PROC_PIDFDVNODEINFO: i32 = 1;
pub const PROC_PIDFDVNODEPATHINFO: i32 = 2;
pub const PROC_PIDFDSOCKETINFO: i32 = 3;
pub const PROC_PIDFDPSEMINFO: i32 = 4;
pub const PROC_PIDFDPSHMINFO: i32 = 5;
pub const PROC_PIDFDPIPEINFO: i32 = 6;
pub const PROC_PIDFDKQUEUEINFO: i32 = 7;
pub const PROC_PIDFDCHANNELINFO: i32 = 10;
pub const PROC_PIDFDGUARDINFO: i32 = 12;

// `PROC_INFO_CALL_PIDFILEPORTINFO` flavors & `PROC_PIDFDATALKINFO` (`xnu/bsd/sys/proc_info.h`)
pub const PROC_PIDFDATALKINFO: u32 = 8;
pub const PROC_PIDFILEPORTVNODEPATHINFO: u32 = 2;
pub const PROC_PIDFILEPORTSOCKETINFO: u32 = 3;
pub const PROC_PIDFILEPORTPSHMINFO: u32 = 5;
pub const PROC_PIDFILEPORTPIPEINFO: u32 = 6;

// `PROX_FDTYPE_*` descriptor types (`struct proc_fdinfo.proc_fdtype`)
pub const PROX_FDTYPE_VNODE: u32 = 1;
pub const PROX_FDTYPE_SOCKET: u32 = 2;
pub const PROX_FDTYPE_PSHM: u32 = 3;
pub const PROX_FDTYPE_PSEM: u32 = 4;
pub const PROX_FDTYPE_KQUEUE: u32 = 5;
pub const PROX_FDTYPE_PIPE: u32 = 6;
pub const PROX_FDTYPE_FSEVENTS: u32 = 7;
pub const PROX_FDTYPE_NETPOLICY: u32 = 9;
pub const PROX_FDTYPE_CHANNEL: u32 = 10;
pub const PROX_FDTYPE_NEXUS: u32 = 11;

// `proc_fileinfo.fi_status` flags (`xnu-12377.121.6/bsd/sys/proc_info.h`)
pub const PROC_FP_SHARED: u32 = 1;
pub const PROC_FP_CLEXEC: u32 = 2;
pub const PROC_FP_GUARDED: u32 = 4;
pub const PROC_FP_CLFORK: u32 = 8;

// `proc_fileinfo.fi_guardflags` flags (`xnu-12377.121.6/bsd/sys/proc_info.h`)
pub const PROC_FI_GUARD_CLOSE: u32 = 1 << 0;
pub const PROC_FI_GUARD_DUP: u32 = 1 << 1;
pub const PROC_FI_GUARD_SOCKET_IPC: u32 = 1 << 2;
pub const PROC_FI_GUARD_FILEPORT: u32 = 1 << 3;

// `proc_regioninfo.pri_flags` / `pri_share_mode` region flags (`xnu-12377.121.6/bsd/sys/proc_info.h`)
pub const PROC_REGION_SUBMAP: u32 = 1;

// `kqueue_info.kq_state` flags (`xnu-12377.121.6/bsd/sys/proc_info.h` & `proc_info_private.h`)
pub const PROC_KQUEUE_SELECT: u32 = 0x0001;
pub const PROC_KQUEUE_SLEEP: u32 = 0x0002;
pub const PROC_KQUEUE_32: u32 = 0x0008;
pub const PROC_KQUEUE_64: u32 = 0x0010;
pub const PROC_KQUEUE_QOS: u32 = 0x0020;
pub const PROC_KQUEUE_WORKQ: u32 = 0x0040;
pub const PROC_KQUEUE_WORKLOOP: u32 = 0x0080;

// `vnode_info.vi_type` (`enum vtype` in `xnu/bsd/sys/vnode.h`)
pub const VREG_DARWIN: i32 = 1;
pub const VDIR_DARWIN: i32 = 2;
pub const VBLK_DARWIN: i32 = 3;
pub const VCHR_DARWIN: i32 = 4;
pub const VLNK_DARWIN: i32 = 5;
pub const VSOCK_DARWIN: i32 = 6;
pub const VFIFO_DARWIN: i32 = 7;

// `socket_info` kinds, address-family vflags, & `soi_state` flags
pub const SOCKINFO_GENERIC: i32 = 0;
pub const SOCKINFO_IN: i32 = 1;
pub const SOCKINFO_TCP: i32 = 2;
pub const SOCKINFO_UN: i32 = 3;
pub const INI_IPV4: u8 = 0x1;
pub const INI_IPV6: u8 = 0x2;
pub const SOI_S_ACCEPTCONN: i16 = 0x0001;
pub const SOI_S_ISCONNECTED: i16 = 0x0002;
pub const SOI_S_CANTSENDMORE: i16 = 0x0010;
pub const SOI_S_CANTRCVMORE: i16 = 0x0020;

// `tcp_sockinfo.tcpsi_state` (`TSI_S_*`) & MSS defaults
pub const TSI_S_CLOSED: i32 = 0;
pub const TSI_S_LISTEN: i32 = 1;
pub const TSI_S_SYN_SENT: i32 = 2;
pub const TSI_S_SYN_RECEIVED: i32 = 3;
pub const TSI_S_ESTABLISHED: i32 = 4;
pub const TSI_S_CLOSE_WAIT: i32 = 5;
pub const TSI_S_FIN_WAIT_1: i32 = 6;
pub const TSI_S_CLOSING: i32 = 7;
pub const TSI_S_LAST_ACK: i32 = 8;
pub const TSI_S_FIN_WAIT_2: i32 = 9;
pub const TSI_S_TIME_WAIT: i32 = 10;
pub const DARWIN_TCP_LOOPBACK_MSS: i32 = 16_344;
pub const DARWIN_TCP_DEFAULT_MSS: i32 = 1_448;
pub const SOCK_MAXADDRLEN_DARWIN: usize = 255;
pub const UN_SOCKINFO_ADDR_UNION_SIZE: usize = 256;

// Exact x86_64 struct byte sizes verified against `xnu/bsd/sys/proc_info.h` & `proc_info_private.h`
pub const SIZEOF_PROC_FDINFO: usize = 8;
pub const SIZEOF_PROC_FILEINFO: usize = 24;
pub const SIZEOF_VINFO_STAT: usize = 136;
pub const SIZEOF_VNODE_INFO: usize = 152;
pub const SIZEOF_VNODE_INFO_PATH: usize = 1176;
pub const SIZEOF_PROC_VNODEPATHINFO: usize = 2352;
pub const SIZEOF_VNODE_FDINFO: usize = 176;
pub const SIZEOF_VNODE_FDINFOWITHPATH: usize = 1200;
pub const SIZEOF_PIPE_FDINFO: usize = 184;
pub const SIZEOF_KQUEUE_FDINFO: usize = 168;
pub const SIZEOF_SOCKET_FDINFO: usize = 792;
pub const SIZEOF_PSHM_FDINFO: usize = 1192;
pub const SIZEOF_PROC_REGIONINFO: usize = 96;
pub const SIZEOF_PROC_REGIONWITHPATHINFO: usize = 1272;
pub const SIZEOF_PROC_IPCTABLEINFO: usize = 8;
pub const SIZEOF_PROC_UNIQIDENTIFIERINFO: usize = 56;
pub const SIZEOF_PROC_ARCHINFO: usize = 8;
pub const SIZEOF_PROC_PIDCOALITIONINFO: usize = 24;
pub const SIZEOF_PROC_ORIGINATORINFO: usize = 36;
pub const SIZEOF_PROC_UPTR: usize = 8;
pub const SIZEOF_PROC_DYLDINFO: usize = 24;
pub const SIZEOF_PROC_PLATFORMINFO: usize = 4;
pub const SIZEOF_PROC_THREADINFO_DARWIN: usize = 112;
pub const SIZEOF_PROC_THREADINFO_C_ABI: usize = 112;
pub const SIZEOF_PROC_THREADWITHPATHINFO: usize =
    SIZEOF_PROC_THREADINFO_DARWIN + SIZEOF_VNODE_INFO_PATH;
pub const SIZEOF_PROC_THREADWITHPATHINFO_C_ABI: usize =
    SIZEOF_PROC_THREADINFO_C_ABI + SIZEOF_VNODE_INFO_PATH;
pub const SIZEOF_PROC_THREADCOUNTS_HEADER: usize = 8;
pub const SIZEOF_PROC_THREADCOUNTS_DATA: usize = 40;
pub const SIZEOF_PROC_THREADCOUNTS: usize =
    SIZEOF_PROC_THREADCOUNTS_HEADER + SIZEOF_PROC_THREADCOUNTS_DATA;
pub const SIZEOF_PROC_EXITREASONINFO: usize = 32;
pub const SIZEOF_PROC_EXITREASONINFO_WITH_KCDBUF: usize = 32;
pub const SIZEOF_PROC_EXITREASONBASICINFO: usize = 24;
pub const SIZEOF_PROC_EXITREASONBASICINFO_PACKED: usize = 24;

// Phase LXV (`M322`) — `PROC_PIDWORKQUEUEINFO(12)` & `PROC_PIDFD*` wire sizes / flags
pub const SIZEOF_PROC_WORKQUEUEINFO: usize = 16;
pub const SIZEOF_PROC_WORKQUEUEINFO_EXT_DARWIN25: usize = 32;
pub const SIZEOF_PROC_FDGUARDINFO: usize = 24;
pub const SIZEOF_PROC_FDCHANNELINFO: usize = 24;
pub const WQ_EXCEEDED_CONSTRAINED_THREAD_LIMIT: u32 = 0x1;
pub const WQ_EXCEEDED_TOTAL_THREAD_LIMIT: u32 = 0x2;
pub const WQ_FLAGS_AVAILABLE: u32 = 0x4;

// Darwin 25 (`xnu-12377.121.6`) Wave 7 Track 10 wire sizes & flavors
pub const SIZEOF_PROC_BSDSHORTINFO: usize = 64;
pub const SIZEOF_KQUEUE_ID: usize = 8;
pub const SIZEOF_KQUEUE_INFO: usize = 144;
pub const SIZEOF_KQUEUE_DYNINFO: usize = 208;
pub const PROC_PIDDYNKQUEUE_INFO: i32 = 0;
pub const PROC_PIDDYNKQUEUE_EXTINFO: i32 = 1;
pub const BSD_SRUN_PROCINFO: u32 = 2;
pub const PROC_FLAG_LP64_PROCINFO: u32 = 0x10;
pub const PROC_FLAG_SLEADER_PROCINFO: u32 = 0x20;

// Darwin 25 (`xnu-12377.121.6/bsd/sys/proc_info.h`) `pbi_flags` / `pbsi_flags` bitmask constants
pub const PROC_FLAG_SYSTEM: u32 = 0x0001;
pub const PROC_FLAG_TRACED: u32 = 0x0002;
pub const PROC_FLAG_INEXIT: u32 = 0x0004;
pub const PROC_FLAG_PPWAIT: u32 = 0x0008;
pub const PROC_FLAG_LP64: u32 = 0x0010;
pub const PROC_FLAG_SLEADER: u32 = 0x0020;
pub const PROC_FLAG_CTTY: u32 = 0x0040;
pub const PROC_FLAG_CONTROLT: u32 = 0x0080;
pub const PROC_FLAG_THCWD: u32 = 0x0100;
pub const PROC_FLAG_PC_THROTTLE: u32 = 0x0200;
pub const PROC_FLAG_PC_SUSP: u32 = 0x0400;
pub const PROC_FLAG_PC_KILL: u32 = 0x0600;
pub const PROC_FLAG_PC_MASK: u32 = 0x0600;
pub const PROC_FLAG_PA_THROTTLE: u32 = 0x0800;
pub const PROC_FLAG_PA_SUSP: u32 = 0x1000;
pub const PROC_FLAG_PSUGID: u32 = 0x2000;
pub const PROC_FLAG_EXEC: u32 = 0x4000;

/// Maps `GuardedFd` / `FdEntry.guard_flags` (`GUARD_CLOSE`, `GUARD_DUP`, `GUARD_SOCKET_IPC`,
/// `GUARD_FILEPORT`) to Darwin `proc_fileinfo.fi_guardflags` (`PROC_FI_GUARD_*`).
#[inline]
pub const fn guard_attrs_to_proc_fi_guardflags(guard_flags: u32) -> u32 {
    let mut out = 0u32;
    if (guard_flags & crate::guarded_fd_consts::GUARD_CLOSE) != 0 {
        out |= PROC_FI_GUARD_CLOSE;
    }
    if (guard_flags & crate::guarded_fd_consts::GUARD_DUP) != 0 {
        out |= PROC_FI_GUARD_DUP;
    }
    if (guard_flags & crate::guarded_fd_consts::GUARD_SOCKET_IPC) != 0 {
        out |= PROC_FI_GUARD_SOCKET_IPC;
    }
    if (guard_flags & crate::guarded_fd_consts::GUARD_FILEPORT) != 0 {
        out |= PROC_FI_GUARD_FILEPORT;
    }
    out
}

/// Maps `POSIX_SPAWN_PCONTROL_*` (from `lookup_spawn_pcontrol`) to `PROC_FLAG_PC_*` bits.
#[inline]
pub const fn pcontrol_to_proc_flag_pc(pcontrol: i32) -> u32 {
    match pcontrol {
        1 => PROC_FLAG_PC_THROTTLE,
        2 => PROC_FLAG_PC_SUSP,
        3 => PROC_FLAG_PC_KILL,
        _ => 0,
    }
}

#![forbid(unsafe_code)]

//! Authoritative Apple XNU Darwin 25 (`xnu-12377.121.6`) parity definitions for:
//! - `bsd/sys/file_internal.h` (`fileproc_vflags_t`, `fileproc_flags_t`, `file_type_t`, `fg_lflags`)
//! - `bsd/sys/vnode_internal.h` (`v_iterblkflags`, `v_listflag`, `v_lflag`, `v_flag`, `v_ext_flag`)
//! - `bsd/sys/eventvar.h` (`kq_state_t`, `KQEXTENT`) & `bsd/sys/event_private.h` (`KN_*` status bits)
//! - `bsd/sys/event.h` (`EV_*` flags used by `knote_should_defer_delete`)
//! - `bsd/sys/proc.h` (`SIDL`..`SZOMB`) & `bsd/sys/proc_internal.h` (`P_LIST_*`, `P_L*`, `P_JETSAM_*`, `P_LADVLOCK`)
//!
//! Verified absences in `xnu-12377.121.6`:
//! - `file_internal.h`: `FP_WAITEVENT` and `FG_Fungible` are not defined; `FG_TERM` (`0x01`) is commented out.
//! - `vnode_internal.h`: `VBI_DIRTY_SYNC` and `VBI_FROZEN` are not defined. Named stream/shadow flags are
//!   spelled `VISSHADOW` (`0x008000`) and `VISNAMEDSTREAM` (`0x400000`) in `v_flag` (no underscores).
//! - `eventvar.h`: `KQ_SEL` (`0x0001`) is not defined.
//! - `event_private.h`: `KN_STAYACTIVE` (`0x040`) is commented out (`// was KN_STAYACTIVE = 0x040`).
//! - `proc_internal.h`: `P_LXIT` is spelled `P_LEXIT` (`0x00000008`). `P_LNOWAIT`, `P_LCHGE`, `P_LSIGMASK`,
//!   `P_LVFORK`, `P_LINVFORK`, `P_LTRACETRAP`, and `P_LNOZOMB` are not defined.

// ============================================================================
// 1. bsd/sys/file_internal.h — fileproc, fileglob, and file_type_t (DTYPE_*)
// ============================================================================

/// `fileproc_vflags_t` (`bsd/sys/file_internal.h:97-100`).
pub const FPV_NONE: u32 = 0;
pub const FPV_DRAIN: u32 = 0x01;

/// `fileproc_flags_t` (`bsd/sys/file_internal.h:102-109`).
pub const FP_NONE: u16 = 0;
pub const FP_CLOEXEC: u16 = 0x01;
pub const FP_CLOFORK: u16 = 0x02;
pub const FP_INSELECT: u16 = 0x04;
pub const FP_AIOISSUED: u16 = 0x08;
pub const FP_SELCONFLICT: u16 = 0x10;

/// `file_type_t` descriptor types (`bsd/sys/file_internal.h:135-147`).
pub const DTYPE_VNODE: u32 = 1;
pub const DTYPE_SOCKET: u32 = 2;
pub const DTYPE_PSXSHM: u32 = 3;
pub const DTYPE_PSXSEM: u32 = 4;
pub const DTYPE_KQUEUE: u32 = 5;
pub const DTYPE_PIPE: u32 = 6;
pub const DTYPE_FSEVENTS: u32 = 7;
pub const DTYPE_ATALK: u32 = 8;
pub const DTYPE_NETPOLICY: u32 = 9;
pub const DTYPE_CHANNEL: u32 = 10;
pub const DTYPE_NEXUS: u32 = 11;

/// `fileglob.fg_lflags` (`bsd/sys/file_internal.h:149-160`).
/// Note: `0x01` was `FG_TERM` and is retired in `xnu-12377.121.6`.
pub const FG_INSMSGQ: u32 = 0x02;
pub const FG_WINSMSGQ: u32 = 0x04;
pub const FG_RMMSGQ: u32 = 0x08;
pub const FG_WRMMSGQ: u32 = 0x10;
pub const FG_PORTMADE: u32 = 0x20;
pub const FG_NOSIGPIPE: u32 = 0x40;
pub const FG_OFF_LOCKED: u32 = 0x80;
pub const FG_OFF_LOCKWANT: u32 = 0x100;
pub const FG_CONFINED: u32 = 0x200;
pub const FG_HAS_OFDLOCK: u32 = 0x400;

/// `fileops.fo_write` offset flag (`bsd/sys/file_internal.h:168`).
pub const FOF_OFFSET: u32 = 0x0000_0001;

// ============================================================================
// 2. bsd/sys/vnode_internal.h — vnode lifecycle, list, iterblk, and v_flags
// ============================================================================

/// `vnode.v_iterblkflags` (`bsd/sys/vnode_internal.h:244-248`).
pub const VBI_ITER: u8 = 0x1;
pub const VBI_ITERWANT: u8 = 0x2;
pub const VBI_CLEAN: u8 = 0x4;
pub const VBI_DIRTY: u8 = 0x8;
pub const VBI_NEWBUF: u8 = 0x10;

/// `vnode.v_listflag` (`bsd/sys/vnode_internal.h:253-256`).
pub const VLIST_RAGE: u32 = 0x01;
pub const VLIST_DEAD: u32 = 0x02;
pub const VLIST_ASYNC_WORK: u32 = 0x04;
pub const VLIST_NO_REUSE: u32 = 0x08;

/// `vnode.v_lflag` (`bsd/sys/vnode_internal.h:261-278`).
pub const VL_SUSPENDED: u16 = 0x0001;
pub const VL_DRAIN: u16 = 0x0002;
pub const VL_TERMINATE: u16 = 0x0004;
pub const VL_TERMWANT: u16 = 0x0008;
pub const VL_DEAD: u16 = 0x0010;
pub const VL_MARKTERM: u16 = 0x0020;
pub const VL_OPSCHANGE: u16 = 0x0040;
pub const VL_NEEDINACTIVE: u16 = 0x0080;
pub const VL_LABEL: u16 = 0x0100;
pub const VL_LABELWAIT: u16 = 0x0200;
pub const VL_LABELED: u16 = 0x0400;
pub const VL_LWARNED: u16 = 0x0800;
pub const VL_HASSTREAMS: u16 = 0x1000;
pub const VNAMED_UBC: u16 = 0x2000;
pub const VNAMED_MOUNT: u16 = 0x4000;
pub const VNAMED_FSHASH: u16 = 0x8000;

/// `vnode.v_flag` (`bsd/sys/vnode_internal.h:283-316`).
pub const VROOT: u32 = 0x0000_0001;
pub const VTEXT: u32 = 0x0000_0002;
pub const VSYSTEM: u32 = 0x0000_0004;
pub const VISTTY: u32 = 0x0000_0008;
pub const VRAGE: u32 = 0x0000_0010;
pub const VBDEVVP: u32 = 0x0000_0020;
pub const VDEVFLUSH: u32 = 0x0000_0040;
pub const VMOUNT: u32 = 0x0000_0080;
pub const VBWAIT: u32 = 0x0000_0100;
pub const VSHARED_DYLD: u32 = 0x0000_0200;
pub const VNOCACHE_DATA: u32 = 0x0000_0400;
pub const VSTANDARD: u32 = 0x0000_0800;
pub const VAGE: u32 = 0x0000_1000;
pub const VRAOFF: u32 = 0x0000_2000;
pub const VNCACHEABLE: u32 = 0x0000_4000;
pub const VISSHADOW: u32 = 0x0000_8000;
pub const VSWAP: u32 = 0x0001_0000;
pub const VTHROTTLED: u32 = 0x0002_0000;
pub const VNOFLUSH: u32 = 0x0004_0000;
pub const VLOCKLOCAL: u32 = 0x0008_0000;
pub const VISHARDLINK: u32 = 0x0010_0000;
pub const VISUNION: u32 = 0x0020_0000;
pub const VISNAMEDSTREAM: u32 = 0x0040_0000;
pub const VOPENEVT: u32 = 0x0080_0000;
pub const VCANDEALLOC: u32 = 0x0100_0000;
pub const VNOCS: u32 = 0x0200_0000;
pub const VISDIRTY: u32 = 0x0400_0000;
pub const VFASTDEVCANDIDATE: u32 = 0x0800_0000;
pub const VAUTOCANDIDATE: u32 = 0x1000_0000;
pub const VFMLINKTARGET: u32 = 0x2000_0000;
pub const VMOUNTEDHERE: u32 = 0x4000_0000;

/// `vnode.v_ext_flag` (`bsd/sys/vnode_internal.h:322-327`).
pub const VE_LINKCHANGE: u8 = 0x01;
pub const VE_LINKCHANGEWAIT: u8 = 0x02;
pub const VE_NOT_HARDLINK: u8 = 0x04;
pub const VE_APPENDONLY: u8 = 0x08;
pub const VE_CHOWN_CHMOD_BUSY: u8 = 0x10;
pub const VE_CHOWN_CHMOD_WAITING: u8 = 0x20;

// ============================================================================
// 3. bsd/sys/eventvar.h, event_private.h & event.h — kqueue/knote state bits
// ============================================================================

/// Linear growth extent for kqueue descriptor tables (`bsd/sys/eventvar.h:97`).
pub const KQEXTENT: usize = 256;

/// `kq_state_t` (`bsd/sys/eventvar.h:134-147`).
pub const KQ_SLEEP: u16 = 0x0002;
pub const KQ_PROCWAIT: u16 = 0x0004;
pub const KQ_KEV32: u16 = 0x0008;
pub const KQ_KEV64: u16 = 0x0010;
pub const KQ_KEV_QOS: u16 = 0x0020;
pub const KQ_WORKQ: u16 = 0x0040;
pub const KQ_WORKLOOP: u16 = 0x0080;
pub const KQ_PROCESSING: u16 = 0x0100;
pub const KQ_DRAIN: u16 = 0x0200;
pub const KQ_DYNAMIC: u16 = 0x0800;
pub const KQ_R2K_ARMED: u16 = 0x1000;
pub const KQ_HAS_TURNSTILE: u16 = 0x2000;

/// `knote.kn_status` (`bsd/sys/event_private.h:395-406`).
/// Note: `0x040` was `KN_STAYACTIVE` and is retired in `xnu-12377.121.6`.
pub const KN_ACTIVE: u16 = 0x0001;
pub const KN_QUEUED: u16 = 0x0002;
pub const KN_DISABLED: u16 = 0x0004;
pub const KN_DROPPING: u16 = 0x0008;
pub const KN_LOCKED: u16 = 0x0010;
pub const KN_POSTING: u16 = 0x0020;
pub const KN_DEFERDELETE: u16 = 0x0080;
pub const KN_MERGE_QOS: u16 = 0x0100;
pub const KN_REQVANISH: u16 = 0x0200;
pub const KN_VANISHED: u16 = 0x0400;
pub const KN_SUPPRESSED: u16 = 0x0800;

/// Relevant `EV_*` flags (`bsd/sys/event.h:144-166`).
pub const EV_ADD: u16 = 0x0001;
pub const EV_DELETE: u16 = 0x0002;
pub const EV_ENABLE: u16 = 0x0004;
pub const EV_DISABLE: u16 = 0x0008;
pub const EV_ONESHOT: u16 = 0x0010;
pub const EV_CLEAR: u16 = 0x0020;
pub const EV_RECEIPT: u16 = 0x0040;
pub const EV_DISPATCH: u16 = 0x0080;
pub const EV_UDATA_SPECIFIC: u16 = 0x0100;
pub const EV_DISPATCH2: u16 = EV_DISPATCH | EV_UDATA_SPECIFIC;
pub const EV_VANISHED: u16 = 0x0200;

// ============================================================================
// 4. bsd/sys/proc.h & proc_internal.h — p_stat, P_LIST_*, P_L*, P_JETSAM_*
// ============================================================================

/// Process states (`bsd/sys/proc.h:155-159`).
pub const SIDL: u8 = 1;
pub const SRUN: u8 = 2;
pub const SSLEEP: u8 = 3;
pub const SSTOP: u8 = 4;
pub const SZOMB: u8 = 5;

/// Dead process group sentinel (`bsd/sys/proc_internal.h:517`).
pub const PGRPID_DEAD: u32 = 0xdead_dead;

/// `proc.p_listflag` (`bsd/sys/proc_internal.h:521-528`).
pub const P_LIST_WAITING: u32 = 0x0000_0010;
pub const P_LIST_CHILDDRSTART: u32 = 0x0000_0080;
pub const P_LIST_CHILDDRAINED: u32 = 0x0000_0100;
pub const P_LIST_CHILDDRWAIT: u32 = 0x0000_0200;
pub const P_LIST_CHILDLKWAIT: u32 = 0x0000_0400;
pub const P_LIST_DEADPARENT: u32 = 0x0000_0800;
pub const P_LIST_PARENTREFWAIT: u32 = 0x0000_1000;
pub const P_LIST_EXITCOUNT: u32 = 0x0010_0000;

/// `proc.p_lflag` (`bsd/sys/proc_internal.h:531-566`).
pub const P_LDELAYTERM: u32 = 0x0000_0001;
pub const P_LHASTASK: u32 = 0x0000_0002;
pub const P_LTERM: u32 = 0x0000_0004;
pub const P_LEXIT: u32 = 0x0000_0008;
pub const P_LPEXIT: u32 = 0x0000_0010;
pub const P_LTRANSCOMMIT: u32 = 0x0000_0020;
pub const P_LINTRANSIT: u32 = 0x0000_0040;
pub const P_LTRANSWAIT: u32 = 0x0000_0080;
pub const P_LTRACED: u32 = 0x0000_0400;
pub const P_LSIGEXC: u32 = 0x0000_0800;
pub const P_LNOATTACH: u32 = 0x0000_1000;
pub const P_LPPWAIT: u32 = 0x0000_2000;
pub const P_LPTHREADJITALLOWLIST: u32 = 0x0000_4000;
pub const P_LPTHREADJITFREEZELATE: u32 = 0x0000_8000;
pub const P_LTRACE_WAIT: u32 = 0x0001_0000;
pub const P_LLIMCHANGE: u32 = 0x0002_0000;
pub const P_LLIMWAIT: u32 = 0x0004_0000;
pub const P_LWAITED: u32 = 0x0008_0000;
pub const P_LINSIGNAL: u32 = 0x0010_0000;
pub const P_LCUSTOM_STACK: u32 = 0x0020_0000;
pub const P_LRAGE_VNODES: u32 = 0x0040_0000;
pub const P_LREGISTER: u32 = 0x0080_0000;
pub const P_LVMRSRCOWNER: u32 = 0x0100_0000;
pub const P_LTERM_DECRYPTFAIL: u32 = 0x0400_0000;
pub const P_LTERM_JETSAM: u32 = 0x0800_0000;
pub const P_LWASSOFT: u32 = 0x1000_0000;
pub const P_LNSPACE_RESOLVER: u32 = 0x8000_0000;

/// Jetsam termination reason nibbles (`bsd/sys/proc_internal.h:558-565`).
pub const P_JETSAM_VMPAGESHORTAGE: u32 = 0x0000_0000;
pub const P_JETSAM_VMTHRASHING: u32 = 0x1000_0000;
pub const P_JETSAM_HIWAT: u32 = 0x2000_0000;
pub const P_JETSAM_PID: u32 = 0x3000_0000;
pub const P_JETSAM_IDLEEXIT: u32 = 0x4000_0000;
pub const P_JETSAM_VNODE: u32 = 0x5000_0000;
pub const P_JETSAM_FCTHRASHING: u32 = 0x6000_0000;
pub const P_JETSAM_MASK: u32 = 0x7000_0000;

/// Additional process flags (`bsd/sys/proc_internal.h:586-588`).
pub const P_LADVLOCK: u32 = 0x01;
pub const P_LXBKIDLEINPROG: u32 = 0x02;
pub const P_RSR: u32 = 0x04;

/// Process control states for resource starvation (`bsd/sys/proc_internal.h:569-572`).
pub const P_PCTHROTTLE: u32 = 1;
pub const P_PCSUSP: u32 = 2;
pub const P_PCKILL: u32 = 3;
pub const P_PCMAX: u32 = 3;

// ============================================================================
// 5. Pure state-machine helpers
// ============================================================================

/// Implements the Darwin 25 deferred-delete rule from `bsd/kern/kern_event.c`:
/// - `kern_event.c:4207-4210` (delete path): defer if `(kev_flags & EV_ENABLE) == 0`,
///   `(kn_flags & EV_DISPATCH2) == EV_DISPATCH2`, and `(kn_status & KN_DISABLED) != 0`.
/// - `kern_event.c:4430-4433` (delivery path): defer if `(kev_flags & EV_ONESHOT) != 0`,
///   `(kn_flags & EV_DISPATCH2) == EV_DISPATCH2`, and `(kn_status & KN_DEFERDELETE) == 0`.
#[must_use]
pub const fn knote_should_defer_delete(kn_flags: u16, kn_status: u16, kev_flags: u16) -> bool {
    if (kn_flags & EV_DISPATCH2) != EV_DISPATCH2 {
        return false;
    }
    let delete_path = (kev_flags & EV_ENABLE) == 0 && (kn_status & KN_DISABLED) != 0;
    let oneshot_delivery_path = (kev_flags & EV_ONESHOT) != 0 && (kn_status & KN_DEFERDELETE) == 0;
    delete_path || oneshot_delivery_path
}

/// Returns `true` when `v_lflag` indicates the vnode is terminating or already dead
/// (`VL_TERMINATE | VL_DEAD` in `bsd/sys/vnode_internal.h:263,265`).
#[must_use]
pub const fn vnode_is_terminating_or_dead(v_lflag: u16) -> bool {
    (v_lflag & (VL_TERMINATE | VL_DEAD)) != 0
}

/// Maps a Darwin 25 `file_type_t` (`DTYPE_*`) value to its canonical short name.
#[must_use]
pub const fn dtype_name(dtype: u32) -> Option<&'static str> {
    match dtype {
        DTYPE_VNODE => Some("vnode"),
        DTYPE_SOCKET => Some("socket"),
        DTYPE_PSXSHM => Some("psxshm"),
        DTYPE_PSXSEM => Some("psxsem"),
        DTYPE_KQUEUE => Some("kqueue"),
        DTYPE_PIPE => Some("pipe"),
        DTYPE_FSEVENTS => Some("fsevents"),
        DTYPE_ATALK => Some("atalk"),
        DTYPE_NETPOLICY => Some("netpolicy"),
        DTYPE_CHANNEL => Some("channel"),
        DTYPE_NEXUS => Some("nexus"),
        _ => None,
    }
}

/// Returns `true` if `p_stat` is one of the valid Darwin 25 process states (`SIDL`..=`SZOMB`).
#[must_use]
pub const fn proc_stat_is_valid(p_stat: u8) -> bool {
    matches!(p_stat, SIDL | SRUN | SSLEEP | SSTOP | SZOMB)
}

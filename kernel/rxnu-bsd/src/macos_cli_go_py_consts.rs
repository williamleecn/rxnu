#![forbid(unsafe_code)]

//! Wave 1 Track A4 — Darwin 24.2 `x86_64` Runtime Parity Constants & Fixed-Size Wire Codecs for
//! Unmodified Native macOS `go` (`go1.23.x darwin/amd64`) and `python3` (`cpython-3.12 x86_64-apple-darwin`):
//! - `#53 sigaltstack` (`stack_t` `24B`, `SS_ONSTACK`, `SS_DISABLE`, `MINSIGSTKSZ = 32 KiB`),
//!   `#46 sigaction` (`SA_ONSTACK | SA_SIGINFO | SA_USERTRAMP | SA_64REGSET`), `#184 sigreturn`
//!   (`UC_TRAD = 1`, `UC_FLAVOR = 30`), `#328 __pthread_kill`, and Darwin `SIGURG = 16`
//! - Authentic `<sys/_types/_ucontext.h>` `ucontext64_t` (`56B`) + `<mach/i386/_structs.h>`
//!   `__darwin_mcontext64` (`712B`: `16B __es + 168B __ss + 528B __fs`) + `siginfo_t` (`104B`)
//! - `#366 bsdthread_register` (`PTHREAD_FEATURE_*` = `0x4000_00DF`, `_pthread_registration_data`
//!   `44B`) & `#360 bsdthread_create` (`PTHREAD_START_*`, `%gs:0x00` `tsd_offset = 0xE0`)
//! - `#362/#363/#369/#374 kqueue` `EVFILT_USER = -10` (`NOTE_TRIGGER`, `NOTE_FF*`), `#92 fcntl`
//!   (`F_GETPATH = 50`, `F_DUPFD_CLOEXEC = 67`, `F_SETNOSIGPIPE = 73`, `F_GETNOSIGPIPE = 74`),
//!   and `x86_64` `Commpage` (`0x0000_7FFF_FFE0_0000` native vs `0x0000_7FFE_FE00_0000` Rosetta).

#[path = "macos_cli_go_py_consts_ext.rs"]
mod macos_cli_go_py_consts_ext;
pub use self::macos_cli_go_py_consts_ext::*;

// ── Darwin x86_64 BSD Syscall Numbers Required by Go 1.23 & CPython 3.12 ────

pub const SYS_SIGACTION_DARWIN: u32 = 46;
pub const SYS_SIGPROCMASK_DARWIN: u32 = 48;
pub const SYS_SIGALTSTACK_DARWIN: u32 = 53;
pub const SYS_MADVISE_DARWIN: u32 = 75;
pub const SYS_FCNTL_DARWIN: u32 = 92;
pub const SYS_SIGRETURN_DARWIN: u32 = 184;
pub const SYS_PTHREAD_KILL_DARWIN: u32 = 328;
pub const SYS_BSDTHREAD_CREATE_DARWIN: u32 = 360;
pub const SYS_KQUEUE_DARWIN: u32 = 362;
pub const SYS_KEVENT_DARWIN: u32 = 363;
pub const SYS_BSDTHREAD_REGISTER_DARWIN: u32 = 366;
pub const SYS_KEVENT64_DARWIN: u32 = 369;
pub const SYS_KEVENT_QOS_DARWIN: u32 = 374;
pub const SYS_GETATTRLISTBULK_DARWIN: u32 = 461;
pub const SYS_GETENTROPY_DARWIN: u32 = 500;
pub const SYS_ULOCK_WAIT_DARWIN: u32 = 515;
pub const SYS_ULOCK_WAKE_DARWIN: u32 = 516;
pub const SYS_ULOCK_WAIT2_DARWIN: u32 = 544;

// ── Darwin `<sys/signal.h>` Signal Numbers, `sigaction` Flags & `sigaltstack` ─

/// Darwin `SIGBUS` (`10`).
pub const DARWIN_SIGBUS: u32 = 10;
/// Darwin `SIGSEGV` (`11`).
pub const DARWIN_SIGSEGV: u32 = 11;
/// Darwin `SIGPIPE` (`13`).
pub const DARWIN_SIGPIPE: u32 = 13;
/// Darwin `SIGURG` (`16` — NOT Linux's `23`!): used by Go `darwin/amd64` (`sigPreempt`) via
/// `pthread_kill` (`#328`) for asynchronous goroutine preemption onto `m.gsignal`.
pub const DARWIN_SIGURG: u32 = 16;
/// Darwin `SIGCHLD` (`20`).
pub const DARWIN_SIGCHLD: u32 = 20;
/// Darwin `SIGIO` (`23`).
pub const DARWIN_SIGIO: u32 = 23;
/// Darwin `SIGPROF` (`27`).
pub const DARWIN_SIGPROF: u32 = 27;
/// Maximum valid Darwin signal number (`32`).
pub const DARWIN_NSIG_MAX: u32 = 32;

/// Deliver signal on per-thread `sigaltstack` (`gsignal` in Go runtime).
pub const SA_ONSTACK: i32 = 0x0001;
/// Restart syscall on signal return.
pub const SA_RESTART: i32 = 0x0002;
/// Reset signal disposition to `SIG_DFL` upon entry.
pub const SA_RESETHAND: i32 = 0x0004;
/// Do not generate `SIGCHLD` on child stop.
pub const SA_NOCLDSTOP: i32 = 0x0008;
/// Do not automatically mask the delivered signal during handler execution.
pub const SA_NODEFER: i32 = 0x0010;
/// Do not create zombies on child exit.
pub const SA_NOCLDWAIT: i32 = 0x0020;
/// Deliver 3-argument `(signo, *siginfo_t, *ucontext_t)` handler frame.
pub const SA_SIGINFO: i32 = 0x0040;
/// `struct __sigaction` supplies explicit user-space `_sigtramp` function pointer.
pub const SA_USERTRAMP: i32 = 0x0100;
/// Deliver 64-bit `__darwin_mcontext64` (`UC_FLAVOR = 30`) register set to `_sigtramp`.
pub const SA_64REGSET: i32 = 0x0200;

/// Thread is currently executing on its registered `sigaltstack`.
pub const SS_ONSTACK: i32 = 0x0001;
/// Per-thread `sigaltstack` is disabled.
pub const SS_DISABLE: i32 = 0x0004;

/// Darwin `<sys/signal.h>` `MINSIGSTKSZ` (`32 KiB`, matching Go `os_darwin.go` `malg(32*1024)`).
pub const DARWIN_MINSIGSTKSZ: u64 = 32_768;
/// Darwin `<sys/signal.h>` recommended `SIGSTKSZ` (`128 KiB`).
pub const DARWIN_SIGSTKSZ: u64 = 131_072;

// ── Darwin 25 (`xnu-12377.121.6`) Complete `bsd/sys/signal.h` Parity ────────

pub const SIGHUP_DARWIN: i32 = 1;
pub const SIGINT_DARWIN: i32 = 2;
pub const SIGQUIT_DARWIN: i32 = 3;
pub const SIGILL_DARWIN: i32 = 4;
pub const SIGTRAP_DARWIN: i32 = 5;
pub const SIGABRT_DARWIN: i32 = 6;
pub const SIGIOT_DARWIN: i32 = SIGABRT_DARWIN;
pub const SIGEMT_DARWIN: i32 = 7;
/// POSIX `_POSIX_C_SOURCE && !_DARWIN_C_SOURCE` alias for signal `7`.
pub const SIGPOLL_DARWIN: i32 = 7;
pub const SIGFPE_DARWIN: i32 = 8;
pub const SIGKILL_DARWIN: i32 = 9;
pub const SIGBUS_DARWIN: i32 = 10;
pub const SIGSEGV_DARWIN: i32 = 11;
pub const SIGSYS_DARWIN: i32 = 12;
pub const SIGPIPE_DARWIN: i32 = 13;
pub const SIGALRM_DARWIN: i32 = 14;
pub const SIGTERM_DARWIN: i32 = 15;
pub const SIGURG_DARWIN: i32 = 16;
pub const SIGSTOP_DARWIN: i32 = 17;
pub const SIGTSTP_DARWIN: i32 = 18;
pub const SIGCONT_DARWIN: i32 = 19;
pub const SIGCHLD_DARWIN: i32 = 20;
pub const SIGTTIN_DARWIN: i32 = 21;
pub const SIGTTOU_DARWIN: i32 = 22;
pub const SIGIO_DARWIN: i32 = 23;
pub const SIGXCPU_DARWIN: i32 = 24;
pub const SIGXFSZ_DARWIN: i32 = 25;
pub const SIGVTALRM_DARWIN: i32 = 26;
pub const SIGPROF_DARWIN: i32 = 27;
pub const SIGWINCH_DARWIN: i32 = 28;
pub const SIGINFO_DARWIN: i32 = 29;
pub const SIGUSR1_DARWIN: i32 = 30;
pub const SIGUSR2_DARWIN: i32 = 31;
pub const NSIG_DARWIN: i32 = 32;

/// `BSD_KERNEL_PRIVATE` `user_sigaltstack.ss_flags` disable bit (`0x0004`).
pub const SA_DISABLE: i32 = 0x0004;
/// `BSD_KERNEL_PRIVATE` token validation flag for `sigreturn` from `sigtramp` (`0x0400`).
pub const SA_VALIDATE_SIGRETURN_FROM_SIGTRAMP: i32 = 0x0400;
/// `SA_USERSPACE_MASK` bits supported from user space (`0x007F`).
pub const SA_USERSPACE_MASK: i32 = SA_ONSTACK
    | SA_RESTART
    | SA_RESETHAND
    | SA_NOCLDSTOP
    | SA_NODEFER
    | SA_NOCLDWAIT
    | SA_SIGINFO;

/// `sigprocmask(2)` operation constants (`bsd/sys/signal.h`).
pub const SIG_BLOCK_DARWIN: i32 = 1;
pub const SIG_UNBLOCK_DARWIN: i32 = 2;
pub const SIG_SETMASK_DARWIN: i32 = 3;

/// Alternate signal stack size aliases matching `bsd/sys/signal.h`.
pub const MINSIGSTKSZ_DARWIN: u64 = 32_768;
pub const SIGSTKSZ_DARWIN: u64 = 131_072;

/// 4.3BSD `sigvec(2)` compatibility flags (`bsd/sys/signal.h`).
pub const SV_ONSTACK: i32 = SA_ONSTACK;
/// Same bit as `SA_RESTART`, opposite sense in `sigvec(2)`.
pub const SV_INTERRUPT: i32 = SA_RESTART;
pub const SV_RESETHAND: i32 = SA_RESETHAND;
pub const SV_NOCLDSTOP: i32 = SA_NOCLDSTOP;
pub const SV_NODEFER: i32 = SA_NODEFER;
pub const SV_SIGINFO: i32 = SA_SIGINFO;

/// `struct sigevent` notification types (`bsd/sys/signal.h`).
pub const SIGEV_NONE: i32 = 0;
pub const SIGEV_SIGNAL: i32 = 1;
pub const SIGEV_THREAD: i32 = 3;
pub const SIGEV_KEVENT: i32 = 4;

/// POSIX 1003.1b `siginfo_t.si_code` values (`bsd/sys/signal.h`).
pub const SI_USER: i32 = 0x10001;
pub const SI_QUEUE: i32 = 0x10002;
pub const SI_TIMER: i32 = 0x10003;
pub const SI_ASYNCIO: i32 = 0x10004;
pub const SI_MESGQ: i32 = 0x10005;

/// `SIGILL` `siginfo_t.si_code` values (`bsd/sys/signal.h`).
pub const ILL_NOOP: i32 = 0;
pub const ILL_ILLOPC: i32 = 1;
pub const ILL_ILLTRP: i32 = 2;
pub const ILL_PRVOPC: i32 = 3;
pub const ILL_ILLOPN: i32 = 4;
pub const ILL_ILLADR: i32 = 5;
pub const ILL_PRVREG: i32 = 6;
pub const ILL_COPROC: i32 = 7;
pub const ILL_BADSTK: i32 = 8;

/// `SIGFPE` `siginfo_t.si_code` values (`bsd/sys/signal.h`).
pub const FPE_NOOP: i32 = 0;
pub const FPE_FLTDIV: i32 = 1;
pub const FPE_FLTOVF: i32 = 2;
pub const FPE_FLTUND: i32 = 3;
pub const FPE_FLTRES: i32 = 4;
pub const FPE_FLTINV: i32 = 5;
pub const FPE_FLTSUB: i32 = 6;
pub const FPE_INTDIV: i32 = 7;
pub const FPE_INTOVF: i32 = 8;

/// `SIGSEGV` `siginfo_t.si_code` values (`bsd/sys/signal.h`).
pub const SEGV_NOOP: i32 = 0;
pub const SEGV_MAPERR: i32 = 1;
pub const SEGV_ACCERR: i32 = 2;

/// `SIGBUS` `siginfo_t.si_code` values (`bsd/sys/signal.h`).
pub const BUS_NOOP: i32 = 0;
pub const BUS_ADRALN: i32 = 1;
pub const BUS_ADRERR: i32 = 2;
pub const BUS_OBJERR: i32 = 3;

/// `SIGTRAP` `siginfo_t.si_code` values (`bsd/sys/signal.h`).
pub const TRAP_BRKPT: i32 = 1;
pub const TRAP_TRACE: i32 = 2;

/// `SIGCHLD` `siginfo_t.si_code` values (`bsd/sys/signal.h`).
pub const CLD_NOOP: i32 = 0;
pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;
pub const CLD_DUMPED: i32 = 3;
pub const CLD_TRAPPED: i32 = 4;
pub const CLD_STOPPED: i32 = 5;
pub const CLD_CONTINUED: i32 = 6;

/// `SIGPOLL` `siginfo_t.si_code` values (`bsd/sys/signal.h`).
pub const POLL_IN: i32 = 1;
pub const POLL_OUT: i32 = 2;
pub const POLL_MSG: i32 = 3;
pub const POLL_ERR: i32 = 4;
pub const POLL_PRI: i32 = 5;
pub const POLL_HUP: i32 = 6;

/// Returns the canonical Darwin signal name for `1..=31`, or `"UNKNOWN"`.
#[inline]
pub const fn darwin_signal_name(sig: i32) -> &'static str {
    match sig {
        SIGHUP_DARWIN => "SIGHUP",
        SIGINT_DARWIN => "SIGINT",
        SIGQUIT_DARWIN => "SIGQUIT",
        SIGILL_DARWIN => "SIGILL",
        SIGTRAP_DARWIN => "SIGTRAP",
        SIGABRT_DARWIN => "SIGABRT",
        SIGEMT_DARWIN => "SIGEMT",
        SIGFPE_DARWIN => "SIGFPE",
        SIGKILL_DARWIN => "SIGKILL",
        SIGBUS_DARWIN => "SIGBUS",
        SIGSEGV_DARWIN => "SIGSEGV",
        SIGSYS_DARWIN => "SIGSYS",
        SIGPIPE_DARWIN => "SIGPIPE",
        SIGALRM_DARWIN => "SIGALRM",
        SIGTERM_DARWIN => "SIGTERM",
        SIGURG_DARWIN => "SIGURG",
        SIGSTOP_DARWIN => "SIGSTOP",
        SIGTSTP_DARWIN => "SIGTSTP",
        SIGCONT_DARWIN => "SIGCONT",
        SIGCHLD_DARWIN => "SIGCHLD",
        SIGTTIN_DARWIN => "SIGTTIN",
        SIGTTOU_DARWIN => "SIGTTOU",
        SIGIO_DARWIN => "SIGIO",
        SIGXCPU_DARWIN => "SIGXCPU",
        SIGXFSZ_DARWIN => "SIGXFSZ",
        SIGVTALRM_DARWIN => "SIGVTALRM",
        SIGPROF_DARWIN => "SIGPROF",
        SIGWINCH_DARWIN => "SIGWINCH",
        SIGINFO_DARWIN => "SIGINFO",
        SIGUSR1_DARWIN => "SIGUSR1",
        SIGUSR2_DARWIN => "SIGUSR2",
        _ => "UNKNOWN",
    }
}

/// System V AMD64 ABI leaf-function red-zone size (`128` bytes) preserved below interrupted `%rsp`.
pub const X86_64_RED_ZONE_BYTES: u64 = 128;

/// XNU `bsd/dev/i386/unix_signal.c` traditional `ucontext` flavor (`1`).
pub const UC_TRAD: u32 = 1;
/// XNU `bsd/dev/i386/unix_signal.c` 64-bit `ucontext64_t` flavor (`30`, selected by `SA_64REGSET`).
pub const UC_FLAVOR_64: u32 = 30;
/// XNU `sigreturn` flag marking altstack active (`0x4000_0000`).
pub const UC_SET_ALT_STACK: u32 = 0x4000_0000;
/// XNU `sigreturn` flag clearing altstack active state (`0x8000_0000`).
pub const UC_RESET_ALT_STACK: u32 = 0x8000_0000;

/// Canonical Ring-3 x86_64 `CS` selector (`0x2B` / `RPL=3`).
pub const USER64_CS_SELECTOR: u64 = 0x2B;
/// Canonical Ring-3 x86_64 `SS` selector (`0x23` / `RPL=3`).
pub const USER64_SS_SELECTOR: u64 = 0x23;
/// Mandatory Ring-3 `RFLAGS` (`IF = 0x200 | bit 1 = 0x002`).
pub const USER64_RFLAGS_IF_SET: u64 = 0x0202;
/// Allowed user-modifiable `RFLAGS` arithmetic/direction mask (`CF|PF|AF|ZF|SF|DF|OF`).
pub const USER64_RFLAGS_SAFE_MASK: u64 = 0x0CD5;

// ── Wire Sizes for Darwin `x86_64` Signal Delivery Structs ──────────────────

pub const DARWIN_STACK_T_WIRE_LEN: usize = 24;
pub const DARWIN_SIGINFO64_WIRE_LEN: usize = 104;
pub const DARWIN_X86_EXCEPTION_STATE64_LEN: usize = 16;
pub const DARWIN_X86_THREAD_STATE64_LEN: usize = 168;
pub const DARWIN_X86_FLOAT_STATE64_LEN: usize = 528;
pub const DARWIN_FXSAVE64_LEN: usize = 512;
pub const DARWIN_MCONTEXT64_WIRE_LEN: usize =
    DARWIN_X86_EXCEPTION_STATE64_LEN + DARWIN_X86_THREAD_STATE64_LEN + DARWIN_X86_FLOAT_STATE64_LEN;
pub const DARWIN_UCONTEXT64_WIRE_LEN: usize = 56;

// ── `#366 bsdthread_register` & `#360 bsdthread_create` ABI Constants ───────

pub const PTHREAD_FEATURE_DISPATCHFUNC: u32 = 0x0000_0001;
pub const PTHREAD_FEATURE_FINEPRIO: u32 = 0x0000_0002;
pub const PTHREAD_FEATURE_BSDTHREADCTL: u32 = 0x0000_0004;
pub const PTHREAD_FEATURE_SETSELF: u32 = 0x0000_0008;
pub const PTHREAD_FEATURE_QOS_MAINTENANCE: u32 = 0x0000_0010;
pub const PTHREAD_FEATURE_KEVENT: u32 = 0x0000_0040;
pub const PTHREAD_FEATURE_WORKLOOP: u32 = 0x0000_0080;
pub const PTHREAD_FEATURE_QOS_DEFAULT: u32 = 0x4000_0000;

/// Full Darwin 24.2 `bsdthread_register` feature bitmask (`0x4000_00DF`).
pub const DARWIN24_PTHREAD_FEATURES_DEFAULT: u32 = PTHREAD_FEATURE_DISPATCHFUNC
    | PTHREAD_FEATURE_FINEPRIO
    | PTHREAD_FEATURE_BSDTHREADCTL
    | PTHREAD_FEATURE_SETSELF
    | PTHREAD_FEATURE_QOS_MAINTENANCE
    | PTHREAD_FEATURE_KEVENT
    | PTHREAD_FEATURE_WORKLOOP
    | PTHREAD_FEATURE_QOS_DEFAULT;

/// `bsdthread_create` flag: caller supplied pre-allocated custom stack + `pthread_t` pointer.
pub const PTHREAD_START_CUSTOM: u32 = 0x0100_0000;
/// `bsdthread_create` flag: scheduling parameters attached.
pub const PTHREAD_START_SETSCHED: u32 = 0x0200_0000;
/// `bsdthread_create` flag: thread created detached.
pub const PTHREAD_START_DETACHED: u32 = 0x0400_0000;
/// `bsdthread_create` flag: QoS class encoded in low bits of `flags`.
pub const PTHREAD_START_QOSCLASS: u32 = 0x0800_0000;
/// Kernel -> `_pthread_start` `%r9` flag indicating `%gs` is already set to `pthread + tsd_offset`.
pub const PTHREAD_START_TSD_BASE_SET: u32 = 0x1000_0000;

/// Default offset of `tsd[0]` (`%gs:0x00` = `pthread_t` self; Go `g` slot at `%gs:0x30` = `tsd[6]`).
pub const DEFAULT_PTHREAD_TSD_OFFSET_X86_64: u32 = 0x00E0;
/// Default offset of `mach_thread_self` port name inside `struct _pthread_s`.
pub const DEFAULT_PTHREAD_MACH_SELF_OFFSET_X86_64: u32 = 0x00F8;
/// Default `pthread_t` structure allocation size (`4096` bytes / 1 page) when `pthsize == 0`.
pub const DEFAULT_PTHREAD_STRUCT_SIZE_X86_64: u32 = 4_096;
/// Default thread stack allocation base hint (`0x0000_7000_0000_0000`) written to `init_data + 0x24`.
pub const DEFAULT_PTHREAD_STACK_ADDR_HINT_X86_64: u64 = 0x0000_7000_0000_0000;
/// Default Darwin secondary `pthread` stack size (`512 KiB`) when caller passes `0`.
pub const DEFAULT_PTHREAD_STACK_SIZE_X86_64: u64 = 512 * 1024;
/// Guard page size placed below each kernel-allocated `pthread` stack (`4 KiB`).
pub const PTHREAD_GUARD_PAGE_BYTES: u64 = 4_096;
/// Minimum `pthread_init_data_size` (`0x2C` = `44` bytes) containing `stack_addr_hint` at `+0x24`.
pub const PTHREAD_INIT_DATA_MIN_WIRE_LEN: usize = 0x2C;

// ── `#92 fcntl`, `kqueue` `EVFILT_USER` & `Commpage` Constants ──────────────

pub const F_NOCACHE_DARWIN: i32 = 48;
pub const F_GETPATH_DARWIN: i32 = 50;
pub const F_FULLFSYNC_DARWIN: i32 = 51;
pub const F_DUPFD_CLOEXEC_DARWIN: i32 = 67;
pub const F_SETNOSIGPIPE_DARWIN: i32 = 73;
pub const F_GETNOSIGPIPE_DARWIN: i32 = 74;
pub const F_GETPATH_NOFIRMLINK_DARWIN: i32 = 102;
pub const FD_CLOEXEC_DARWIN: u32 = 1;
pub const DARWIN_MAXPATHLEN: usize = 1_024;

pub const EVFILT_READ_DARWIN: i16 = -1;
pub const EVFILT_WRITE_DARWIN: i16 = -2;
pub const EVFILT_USER_DARWIN: i16 = -10;

pub const EV_ADD_DARWIN: u16 = 0x0001;
pub const EV_DELETE_DARWIN: u16 = 0x0002;
pub const EV_ENABLE_DARWIN: u16 = 0x0004;
pub const EV_DISABLE_DARWIN: u16 = 0x0008;
pub const EV_ONESHOT_DARWIN: u16 = 0x0010;
pub const EV_CLEAR_DARWIN: u16 = 0x0020;
pub const EV_RECEIPT_DARWIN: u16 = 0x0040;
pub const EV_DISPATCH_DARWIN: u16 = 0x0080;
pub const EV_ERROR_DARWIN: u16 = 0x4000;

/// `EVFILT_USER` (`xnu/bsd/sys/event.h`): trigger knote ready for Go `netpollBreak` / `libdispatch`.
pub const NOTE_TRIGGER: u32 = 0x0100_0000;
pub const NOTE_FFNOP: u32 = 0x0000_0000;
pub const NOTE_FFAND: u32 = 0x4000_0000;
pub const NOTE_FFOR: u32 = 0x8000_0000;
pub const NOTE_FFCOPY: u32 = 0xC000_0000;
pub const NOTE_FFCTRLMASK: u32 = 0xC000_0000;
pub const NOTE_FFLAGSMASK: u32 = 0x00FF_FFFF;

pub const KEVENT_FLAG_IMMEDIATE_DARWIN: u32 = 0x0001;
pub const KEVENT_FLAG_ERROR_EVENTS_DARWIN: u32 = 0x0002;

/// Native 64-bit x86_64 XNU `_COMM_PAGE64_BASE_ADDRESS` read by `libSystem.B.dylib`.
pub const COMM_PAGE64_NATIVE_BASE_X86_64: u64 = 0x0000_7FFF_FFE0_0000;
/// Rosetta 2 `_COMM_PAGE64_ROSETTA_BASE_ADDRESS` (only referenced when `kIsTranslated` bit 62 = 1).
pub const COMM_PAGE64_ROSETTA_BASE_X86_64: u64 = 0x0000_7FFE_FE00_0000;

/// Applies XNU `filt_user` (`EVFILT_USER`) `NOTE_FF*` bitwise control algebra to `stored_fflags`.
#[inline]
pub const fn apply_evfilt_user_fflags(stored_fflags: u32, input_fflags: u32) -> u32 {
    let cur = stored_fflags & NOTE_FFLAGSMASK;
    let rhs = input_fflags & NOTE_FFLAGSMASK;
    match input_fflags & NOTE_FFCTRLMASK {
        NOTE_FFAND => cur & rhs,
        NOTE_FFOR => cur | rhs,
        NOTE_FFCOPY => rhs,
        _ => cur,
    }
}

/// Sanitizes an untrusted `RFLAGS` value from `ucontext64_t` during `SYS_sigreturn (#184)`.
#[inline]
pub const fn sanitize_ring3_rflags(raw_rflags: u64) -> u64 {
    (raw_rflags & USER64_RFLAGS_SAFE_MASK) | USER64_RFLAGS_IF_SET
}

/// 24-byte Darwin `x86_64` `stack_t` (`struct sigaltstack`, `<sys/_types/_sigaltstack.h>`):
/// - `[0..8]`   `ss_sp: u64`
/// - `[8..16]`  `ss_size: u64`
/// - `[16..20]` `ss_flags: i32`
/// - `[20..24]` `_pad: i32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DarwinStackT {
    pub ss_sp: u64,
    pub ss_size: u64,
    pub ss_flags: i32,
    pub _pad: i32,
}

const _: () = assert!(core::mem::size_of::<DarwinStackT>() == DARWIN_STACK_T_WIRE_LEN);

impl DarwinStackT {
    pub const SIZE: usize = DARWIN_STACK_T_WIRE_LEN;

    #[inline]
    pub const fn disabled() -> Self {
        Self {
            ss_sp: 0,
            ss_size: 0,
            ss_flags: SS_DISABLE,
            _pad: 0,
        }
    }

    #[inline]
    pub const fn new(ss_sp: u64, ss_size: u64, ss_flags: i32) -> Self {
        Self {
            ss_sp,
            ss_size,
            ss_flags,
            _pad: 0,
        }
    }

    #[inline]
    pub const fn contains_rsp(&self, rsp: u64) -> bool {
        if (self.ss_flags & SS_DISABLE) != 0 || self.ss_size == 0 {
            return false;
        }
        match self.ss_sp.checked_add(self.ss_size) {
            Some(top) => rsp >= self.ss_sp && rsp < top,
            None => false,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; DARWIN_STACK_T_WIRE_LEN] {
        let mut out = [0u8; DARWIN_STACK_T_WIRE_LEN];
        out[0..8].copy_from_slice(&self.ss_sp.to_le_bytes());
        out[8..16].copy_from_slice(&self.ss_size.to_le_bytes());
        out[16..20].copy_from_slice(&self.ss_flags.to_le_bytes());
        out[20..24].copy_from_slice(&self._pad.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DARWIN_STACK_T_WIRE_LEN {
            return None;
        }
        Some(Self {
            ss_sp: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            ss_size: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            ss_flags: i32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            _pad: i32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}
